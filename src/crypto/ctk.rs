use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zeroize::Zeroize;

pub const CRYPTO_CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB streaming chunks

pub trait CipherEngine: Send + Sync {
    fn name(&self) -> &'static str;

    fn encrypt_file(
        &self,
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String>;

    fn decrypt_file(
        &self,
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String>;
}

fn chunk_nonce(prefix: &[u8; 4], chunk_idx: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(prefix);
    nonce[4..12].copy_from_slice(&chunk_idx.to_le_bytes());
    nonce
}

fn nonce_prefix_from_key(domain: &str, key: &[u8; 32]) -> [u8; 4] {
    let derived = blake3::derive_key(domain, key);
    [derived[0], derived[1], derived[2], derived[3]]
}

pub struct Aes256GcmEngine;
pub struct Aes256CtrHmacEngine;
pub struct CtkHybridEngine;

mod aes_impl {
    use super::*;
    use aes_gcm::aead::AeadInPlace;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};

    pub fn encrypt(
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| format!("Init AES-256-GCM impossible : {:?}", e))?;
        let prefix = nonce_prefix_from_key("TITAN_AES256GCM_NONCE", key);

        let src = File::open(input).map_err(|e| format!("Ouverture source : {}", e))?;
        let total_size = src.metadata().map(|m| m.len()).unwrap_or(1).max(1);
        let mut reader = BufReader::with_capacity(CRYPTO_CHUNK_SIZE, src);

        let dst = File::create(output).map_err(|e| format!("Création .enc : {}", e))?;
        let mut writer = BufWriter::with_capacity(CRYPTO_CHUNK_SIZE, dst);

        let mut buf = vec![0u8; CRYPTO_CHUNK_SIZE];
        let mut chunk_idx: u64 = 0;
        let mut processed: u64 = 0;
        let start = Instant::now();

        loop {
            if cancel.load(Ordering::Relaxed) {
                buf.zeroize();
                return Err("Annulé par l'utilisateur".to_string());
            }
            let n = reader.read(&mut buf).map_err(|e| format!("Lecture : {}", e))?;
            if n == 0 {
                break;
            }

            let nonce_bytes = chunk_nonce(&prefix, chunk_idx);
            let aad = chunk_idx.to_le_bytes();
            let tag = cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut buf[..n])
                .map_err(|_| "Erreur chiffrement AES-256-GCM".to_string())?;

            writer.write_all(&(n as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            writer.write_all(tag.as_slice()).map_err(|e| e.to_string())?;
            writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;

            chunk_idx += 1;
            processed += n as u64;
            let elapsed = start.elapsed().as_secs_f64().max(0.0001);
            on_progress(processed as f32 / total_size as f32, (processed as f64 / 1048576.0) / elapsed);
        }

        writer.flush().map_err(|e| e.to_string())?;
        buf.zeroize();
        let elapsed = start.elapsed().as_secs_f64().max(0.0001);
        Ok(((processed as f64 / 1048576.0) / elapsed, elapsed))
    }

    pub fn decrypt(
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| format!("Init AES-256-GCM impossible : {:?}", e))?;
        let prefix = nonce_prefix_from_key("TITAN_AES256GCM_NONCE", key);

        let src = File::open(input).map_err(|e| format!("Ouverture .enc : {}", e))?;
        let total_size = src.metadata().map(|m| m.len()).unwrap_or(1).max(1);
        let mut reader = BufReader::with_capacity(CRYPTO_CHUNK_SIZE, src);

        let dst = File::create(output).map_err(|e| format!("Création .dec : {}", e))?;
        let mut writer = BufWriter::with_capacity(CRYPTO_CHUNK_SIZE, dst);

        let mut buf = vec![0u8; CRYPTO_CHUNK_SIZE];
        let mut len_buf = [0u8; 4];
        let mut tag_buf = [0u8; 16];
        let mut chunk_idx: u64 = 0;
        let mut processed: u64 = 0;
        let start = Instant::now();

        loop {
            if cancel.load(Ordering::Relaxed) {
                buf.zeroize();
                return Err("Annulé par l'utilisateur".to_string());
            }
            match reader.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("Lecture taille bloc : {}", e)),
            }

            let chunk_len = u32::from_le_bytes(len_buf) as usize;
            if chunk_len > buf.len() {
                buf.resize(chunk_len, 0);
            }
            reader.read_exact(&mut tag_buf).map_err(|e| e.to_string())?;
            reader.read_exact(&mut buf[..chunk_len]).map_err(|e| e.to_string())?;

            let nonce_bytes = chunk_nonce(&prefix, chunk_idx);
            let aad = chunk_idx.to_le_bytes();
            cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    &aad,
                    &mut buf[..chunk_len],
                    Tag::from_slice(&tag_buf),
                )
                .map_err(|_| "Échec authentification AES-256-GCM".to_string())?;

            writer.write_all(&buf[..chunk_len]).map_err(|e| e.to_string())?;

            chunk_idx += 1;
            processed += chunk_len as u64;
            let elapsed = start.elapsed().as_secs_f64().max(0.0001);
            on_progress((processed as f32 / total_size as f32).min(1.0), (processed as f64 / 1048576.0) / elapsed);
        }

        writer.flush().map_err(|e| e.to_string())?;
        buf.zeroize();
        let elapsed = start.elapsed().as_secs_f64().max(0.0001);
        Ok(((processed as f64 / 1048576.0) / elapsed, elapsed))
    }
}

mod aes_ctr_hmac_impl {
    use super::*;
    use aes::Aes256;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type Aes256Ctr = ctr::Ctr128BE<Aes256>;
    type HmacSha256 = Hmac<Sha256>;

    fn chunk_iv(prefix: &[u8; 8], chunk_idx: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[0..8].copy_from_slice(prefix);
        iv[8..16].copy_from_slice(&chunk_idx.to_le_bytes());
        iv
    }

    fn derive_keys(master: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 8]) {
        let enc_key = blake3::derive_key("TITAN_AES256CTR_HMAC_ENC_V1", master);
        let mac_key = blake3::derive_key("TITAN_AES256CTR_HMAC_MAC_V1", master);
        let iv_src = blake3::derive_key("TITAN_AES256CTR_HMAC_IV_V1", master);
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&iv_src[0..8]);
        (enc_key, mac_key, prefix)
    }

    pub fn encrypt(
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String> {
        let (mut enc_key, mut mac_key, prefix) = derive_keys(key);

        let src = File::open(input).map_err(|e| format!("Ouverture source : {}", e))?;
        let total_size = src.metadata().map(|m| m.len()).unwrap_or(1).max(1);
        let mut reader = BufReader::with_capacity(CRYPTO_CHUNK_SIZE, src);

        let dst = File::create(output).map_err(|e| format!("Création .enc : {}", e))?;
        let mut writer = BufWriter::with_capacity(CRYPTO_CHUNK_SIZE, dst);

        let mut buf = vec![0u8; CRYPTO_CHUNK_SIZE];
        let mut chunk_idx: u64 = 0;
        let mut processed: u64 = 0;
        let start = Instant::now();

        loop {
            if cancel.load(Ordering::Relaxed) {
                buf.zeroize();
                enc_key.zeroize();
                mac_key.zeroize();
                return Err("Annulé par l'utilisateur".to_string());
            }
            let n = reader.read(&mut buf).map_err(|e| format!("Lecture : {}", e))?;
            if n == 0 {
                break;
            }

            let iv = chunk_iv(&prefix, chunk_idx);
            let mut cipher = Aes256Ctr::new_from_slices(&enc_key, &iv)
                .map_err(|_| "Init AES-256-CTR impossible".to_string())?;
            cipher.apply_keystream(&mut buf[..n]);

            // Encrypt-then-MAC (HMAC-SHA256 sur index + longueur + texte chiffré)
            let mut mac = HmacSha256::new_from_slice(&mac_key)
                .map_err(|_| "Init HMAC-SHA256 impossible".to_string())?;
            mac.update(&chunk_idx.to_le_bytes());
            mac.update(&(n as u32).to_le_bytes());
            mac.update(&buf[..n]);
            let tag = mac.finalize().into_bytes();

            writer.write_all(&(n as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            writer.write_all(tag.as_slice()).map_err(|e| e.to_string())?;
            writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;

            chunk_idx += 1;
            processed += n as u64;
            let elapsed = start.elapsed().as_secs_f64().max(0.0001);
            on_progress(processed as f32 / total_size as f32, (processed as f64 / 1048576.0) / elapsed);
        }

        writer.flush().map_err(|e| e.to_string())?;
        buf.zeroize();
        enc_key.zeroize();
        mac_key.zeroize();
        let elapsed = start.elapsed().as_secs_f64().max(0.0001);
        Ok(((processed as f64 / 1048576.0) / elapsed, elapsed))
    }

    pub fn decrypt(
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String> {
        let (mut enc_key, mut mac_key, prefix) = derive_keys(key);

        let src = File::open(input).map_err(|e| format!("Ouverture .enc : {}", e))?;
        let total_size = src.metadata().map(|m| m.len()).unwrap_or(1).max(1);
        let mut reader = BufReader::with_capacity(CRYPTO_CHUNK_SIZE, src);

        let dst = File::create(output).map_err(|e| format!("Création .dec : {}", e))?;
        let mut writer = BufWriter::with_capacity(CRYPTO_CHUNK_SIZE, dst);

        let mut buf = vec![0u8; CRYPTO_CHUNK_SIZE];
        let mut len_buf = [0u8; 4];
        let mut tag_buf = [0u8; 32];
        let mut chunk_idx: u64 = 0;
        let mut processed: u64 = 0;
        let start = Instant::now();

        loop {
            if cancel.load(Ordering::Relaxed) {
                buf.zeroize();
                enc_key.zeroize();
                mac_key.zeroize();
                return Err("Annulé par l'utilisateur".to_string());
            }
            match reader.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("Lecture taille bloc : {}", e)),
            }

            let chunk_len = u32::from_le_bytes(len_buf) as usize;
            if chunk_len > buf.len() {
                buf.resize(chunk_len, 0);
            }
            reader.read_exact(&mut tag_buf).map_err(|e| e.to_string())?;
            reader.read_exact(&mut buf[..chunk_len]).map_err(|e| e.to_string())?;

            // Vérification HMAC-SHA256 en temps constant AVANT déchiffrement
            let mut mac = HmacSha256::new_from_slice(&mac_key)
                .map_err(|_| "Init HMAC-SHA256 impossible".to_string())?;
            mac.update(&chunk_idx.to_le_bytes());
            mac.update(&(chunk_len as u32).to_le_bytes());
            mac.update(&buf[..chunk_len]);
            mac.verify_slice(&tag_buf)
                .map_err(|_| "Échec authentification HMAC-SHA256".to_string())?;

            let iv = chunk_iv(&prefix, chunk_idx);
            let mut cipher = Aes256Ctr::new_from_slices(&enc_key, &iv)
                .map_err(|_| "Init AES-256-CTR impossible".to_string())?;
            cipher.apply_keystream(&mut buf[..chunk_len]);

            writer.write_all(&buf[..chunk_len]).map_err(|e| e.to_string())?;

            chunk_idx += 1;
            processed += chunk_len as u64;
            let elapsed = start.elapsed().as_secs_f64().max(0.0001);
            on_progress((processed as f32 / total_size as f32).min(1.0), (processed as f64 / 1048576.0) / elapsed);
        }

        writer.flush().map_err(|e| e.to_string())?;
        buf.zeroize();
        enc_key.zeroize();
        mac_key.zeroize();
        let elapsed = start.elapsed().as_secs_f64().max(0.0001);
        Ok(((processed as f64 / 1048576.0) / elapsed, elapsed))
    }
}

mod ctk_stream_impl {
    use super::*;
    use aes_gcm::aead::AeadInPlace;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};

    const CTK_MAGIC: &[u8; 4] = b"CTK9";

    fn derive_chunk_key(master_session_key: &[u8; 32], chunk_idx: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(master_session_key);
        hasher.update(b"ARANEA_CTK_CHUNK_SUBKEY_V1");
        hasher.update(&chunk_idx.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn encrypt(
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String> {
        let mut session_key = blake3::derive_key("ARANEA_CTK_STREAM_SESSION_V95", key);
        let prefix = nonce_prefix_from_key("ARANEA_CTK_NONCE_PREFIX", &session_key);

        let src = File::open(input).map_err(|e| format!("Ouverture source : {}", e))?;
        let total_size = src.metadata().map(|m| m.len()).unwrap_or(1).max(1);
        let mut reader = BufReader::with_capacity(CRYPTO_CHUNK_SIZE, src);

        let dst = File::create(output).map_err(|e| format!("Création conteneur CTK : {}", e))?;
        let mut writer = BufWriter::with_capacity(CRYPTO_CHUNK_SIZE, dst);
        writer.write_all(CTK_MAGIC).map_err(|e| e.to_string())?;

        let mut buf = vec![0u8; CRYPTO_CHUNK_SIZE];
        let mut chunk_idx: u64 = 0;
        let mut processed: u64 = 0;
        let start = Instant::now();

        loop {
            if cancel.load(Ordering::Relaxed) {
                buf.zeroize();
                session_key.zeroize();
                return Err("Annulé par l'utilisateur".to_string());
            }
            let n = reader.read(&mut buf).map_err(|e| format!("Lecture : {}", e))?;
            if n == 0 {
                break;
            }

            let mut subkey = derive_chunk_key(&session_key, chunk_idx);
            let cipher = Aes256Gcm::new_from_slice(&subkey)
                .map_err(|e| format!("Erreur subkey CTK : {:?}", e))?;
            let nonce_bytes = chunk_nonce(&prefix, chunk_idx);
            let mut aad = [0u8; 12];
            aad[0..4].copy_from_slice(CTK_MAGIC);
            aad[4..12].copy_from_slice(&chunk_idx.to_le_bytes());

            let tag = cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut buf[..n])
                .map_err(|_| "Erreur chiffrement CTK Stream".to_string())?;
            subkey.zeroize();

            writer.write_all(&(n as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            writer.write_all(tag.as_slice()).map_err(|e| e.to_string())?;
            writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;

            chunk_idx += 1;
            processed += n as u64;
            let elapsed = start.elapsed().as_secs_f64().max(0.0001);
            on_progress(processed as f32 / total_size as f32, (processed as f64 / 1048576.0) / elapsed);
        }

        writer.flush().map_err(|e| e.to_string())?;
        buf.zeroize();
        session_key.zeroize();
        let elapsed = start.elapsed().as_secs_f64().max(0.0001);
        Ok(((processed as f64 / 1048576.0) / elapsed, elapsed))
    }

    pub fn decrypt(
        input: &Path,
        output: &Path,
        key: &[u8; 32],
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(f32, f64),
    ) -> Result<(f64, f64), String> {
        let mut session_key = blake3::derive_key("ARANEA_CTK_STREAM_SESSION_V95", key);
        let prefix = nonce_prefix_from_key("ARANEA_CTK_NONCE_PREFIX", &session_key);

        let src = File::open(input).map_err(|e| format!("Ouverture conteneur CTK : {}", e))?;
        let total_size = src.metadata().map(|m| m.len()).unwrap_or(1).max(1);
        let mut reader = BufReader::with_capacity(CRYPTO_CHUNK_SIZE, src);

        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).map_err(|e| e.to_string())?;
        if &magic != CTK_MAGIC {
            session_key.zeroize();
            return Err("En-tête CTK invalide".to_string());
        }

        let dst = File::create(output).map_err(|e| format!("Création .dec : {}", e))?;
        let mut writer = BufWriter::with_capacity(CRYPTO_CHUNK_SIZE, dst);

        let mut buf = vec![0u8; CRYPTO_CHUNK_SIZE];
        let mut len_buf = [0u8; 4];
        let mut tag_buf = [0u8; 16];
        let mut chunk_idx: u64 = 0;
        let mut processed: u64 = 0;
        let start = Instant::now();

        loop {
            if cancel.load(Ordering::Relaxed) {
                buf.zeroize();
                session_key.zeroize();
                return Err("Annulé par l'utilisateur".to_string());
            }
            match reader.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    session_key.zeroize();
                    return Err(format!("Lecture taille bloc CTK : {}", e));
                }
            }

            let chunk_len = u32::from_le_bytes(len_buf) as usize;
            if chunk_len > buf.len() {
                buf.resize(chunk_len, 0);
            }
            reader.read_exact(&mut tag_buf).map_err(|e| e.to_string())?;
            reader.read_exact(&mut buf[..chunk_len]).map_err(|e| e.to_string())?;

            let mut subkey = derive_chunk_key(&session_key, chunk_idx);
            let cipher = Aes256Gcm::new_from_slice(&subkey)
                .map_err(|e| format!("Erreur subkey CTK : {:?}", e))?;
            let nonce_bytes = chunk_nonce(&prefix, chunk_idx);
            let mut aad = [0u8; 12];
            aad[0..4].copy_from_slice(CTK_MAGIC);
            aad[4..12].copy_from_slice(&chunk_idx.to_le_bytes());

            cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    &aad,
                    &mut buf[..chunk_len],
                    Tag::from_slice(&tag_buf),
                )
                .map_err(|_| "Échec authentification CTK Stream".to_string())?;
            subkey.zeroize();

            writer.write_all(&buf[..chunk_len]).map_err(|e| e.to_string())?;

            chunk_idx += 1;
            processed += chunk_len as u64;
            let elapsed = start.elapsed().as_secs_f64().max(0.0001);
            on_progress((processed as f32 / total_size as f32).min(1.0), (processed as f64 / 1048576.0) / elapsed);
        }

        writer.flush().map_err(|e| e.to_string())?;
        buf.zeroize();
        session_key.zeroize();
        let elapsed = start.elapsed().as_secs_f64().max(0.0001);
        Ok(((processed as f64 / 1048576.0) / elapsed, elapsed))
    }
}

impl CipherEngine for Aes256GcmEngine {
    fn name(&self) -> &'static str {
        "AES-256-GCM"
    }
    fn encrypt_file(&self, i: &Path, o: &Path, k: &[u8; 32], c: &AtomicBool, p: &mut dyn FnMut(f32, f64)) -> Result<(f64, f64), String> {
        aes_impl::encrypt(i, o, k, c, p)
    }
    fn decrypt_file(&self, i: &Path, o: &Path, k: &[u8; 32], c: &AtomicBool, p: &mut dyn FnMut(f32, f64)) -> Result<(f64, f64), String> {
        aes_impl::decrypt(i, o, k, c, p)
    }
}

impl CipherEngine for Aes256CtrHmacEngine {
    fn name(&self) -> &'static str {
        "AES-256-CTR + HMAC-SHA256"
    }
    fn encrypt_file(&self, i: &Path, o: &Path, k: &[u8; 32], c: &AtomicBool, p: &mut dyn FnMut(f32, f64)) -> Result<(f64, f64), String> {
        aes_ctr_hmac_impl::encrypt(i, o, k, c, p)
    }
    fn decrypt_file(&self, i: &Path, o: &Path, k: &[u8; 32], c: &AtomicBool, p: &mut dyn FnMut(f32, f64)) -> Result<(f64, f64), String> {
        aes_ctr_hmac_impl::decrypt(i, o, k, c, p)
    }
}

impl CipherEngine for CtkHybridEngine {
    fn name(&self) -> &'static str {
        "CTK Stream (KDF BLAKE3 + AES-256-GCM)"
    }
    fn encrypt_file(&self, i: &Path, o: &Path, k: &[u8; 32], c: &AtomicBool, p: &mut dyn FnMut(f32, f64)) -> Result<(f64, f64), String> {
        ctk_stream_impl::encrypt(i, o, k, c, p)
    }
    fn decrypt_file(&self, i: &Path, o: &Path, k: &[u8; 32], c: &AtomicBool, p: &mut dyn FnMut(f32, f64)) -> Result<(f64, f64), String> {
        ctk_stream_impl::decrypt(i, o, k, c, p)
    }
}
