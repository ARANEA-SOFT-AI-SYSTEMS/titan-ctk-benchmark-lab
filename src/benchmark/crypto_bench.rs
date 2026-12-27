use crate::crypto::ctk::{
    Aes256CtrHmacEngine, Aes256GcmEngine, CipherEngine, CtkHybridEngine,
};
use crate::generator::file_generator::{
    available_disk_space, generate_and_verify, DISK_SAFETY_MARGIN_BYTES,
};
use crate::models::benchmark::CryptoBenchmarkResult;
use crate::models::generator::DataMode;
use chrono::Local;
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use uuid::Uuid;
use zeroize::Zeroize;

pub struct CryptoBenchConfig {
    pub source_file: Option<PathBuf>,
    pub auto_size_mb: u64,
    pub work_dir: PathBuf,
    pub run_aes: bool,
    pub run_aes_hmac: bool,
    pub run_ctk: bool,
    pub cleanup_temp_files: bool,
}

#[derive(Default)]
pub struct CryptoWorkerState {
    pub running: bool,
    pub progress: f32,
    pub current_step: String,
    pub live_speed_mb_s: f64,
    pub logs: Vec<String>,
    pub last_batch: Vec<CryptoBenchmarkResult>,
    pub pending_results: Vec<CryptoBenchmarkResult>,
}

impl CryptoWorkerState {
    pub fn push_log(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{}] {}", ts, msg.into()));
        if self.logs.len() > 200 {
            let excess = self.logs.len() - 200;
            self.logs.drain(0..excess);
        }
    }
}

fn stream_blake3(path: &Path) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("Ouverture hash : {}", e))?;
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, f);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("Lecture hash : {}", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn spawn_crypto_benchmark(
    cfg: CryptoBenchConfig,
    state: Arc<Mutex<CryptoWorkerState>>,
    cancel: Arc<AtomicBool>,
) {
    cancel.store(false, Ordering::Relaxed);
    {
        let mut st = state.lock().unwrap();
        st.running = true;
        st.progress = 0.0;
        st.current_step = "Préparation du banc cryptographique...".to_string();
        st.live_speed_mb_s = 0.0;
        st.last_batch.clear();
    }

    thread::spawn(move || {
        if let Err(e) = fs::create_dir_all(&cfg.work_dir) {
            let mut st = state.lock().unwrap();
            st.push_log(format!("ERREUR dossier travail : {}", e));
            st.running = false;
            return;
        }

        let mut engines: Vec<Box<dyn CipherEngine>> = Vec::new();
        if cfg.run_aes {
            engines.push(Box::new(Aes256GcmEngine));
        }
        if cfg.run_aes_hmac {
            engines.push(Box::new(Aes256CtrHmacEngine));
        }
        if cfg.run_ctk {
            engines.push(Box::new(CtkHybridEngine));
        }
        if engines.is_empty() {
            let mut st = state.lock().unwrap();
            st.push_log("Aucun moteur cryptographique sélectionné.");
            st.running = false;
            return;
        }

        let mut temp_source_created = false;
        let source_path = match cfg.source_file {
            Some(p) if p.exists() => p,
            _ => {
                let bytes = cfg.auto_size_mb.max(1) * 1024 * 1024;
                let auto_path = cfg
                    .work_dir
                    .join(format!("titan_crypto_payload_{}MB.bin", cfg.auto_size_mb));

                if let Some(avail) = available_disk_space(&cfg.work_dir) {
                    let needed = bytes.saturating_mul(3).saturating_add(DISK_SAFETY_MARGIN_BYTES);
                    if avail < needed {
                        let mut st = state.lock().unwrap();
                        st.push_log(format!(
                            "BLOQUÉ : espace libre insuffisant ({:.2} Go libres, {:.2} Go requis).",
                            avail as f64 / 1073741824.0,
                            needed as f64 / 1073741824.0
                        ));
                        st.running = false;
                        return;
                    }
                }

                {
                    let mut st = state.lock().unwrap();
                    st.current_step = format!("Génération du jeu de test ({} Mo)...", cfg.auto_size_mb);
                    st.push_log(format!("Création d'un fichier de test temporaire ({} Mo)...", cfg.auto_size_mb));
                }

                if let Err(e) = generate_and_verify(&auto_path, bytes, DataMode::FastRandom, false, false, false, &cancel, |_, _, _| {}) {
                    let mut st = state.lock().unwrap();
                    st.push_log(format!("ERREUR génération source : {}", e));
                    st.running = false;
                    return;
                }
                temp_source_created = true;
                auto_path
            }
        };

        let file_size_bytes = fs::metadata(&source_path).map(|m| m.len()).unwrap_or(0);
        if file_size_bytes == 0 {
            let mut st = state.lock().unwrap();
            st.push_log("ERREUR : le fichier source est vide ou inaccessible.");
            st.running = false;
            return;
        }

        if let Some(avail) = available_disk_space(&cfg.work_dir) {
            let needed = file_size_bytes.saturating_mul(2).saturating_add(DISK_SAFETY_MARGIN_BYTES);
            if avail < needed {
                let mut st = state.lock().unwrap();
                st.push_log(format!(
                    "BLOQUÉ : espace disque insuffisant pour .enc + .dec ({:.2} Go libres, {:.2} Go requis).",
                    avail as f64 / 1073741824.0,
                    needed as f64 / 1073741824.0
                ));
                st.running = false;
                if temp_source_created {
                    let _ = fs::remove_file(&source_path);
                }
                return;
            }
        }

        let file_size_mb = file_size_bytes as f64 / 1048576.0;
        let filename = source_path.file_name().unwrap_or_default().to_string_lossy().to_string();

        {
            let mut st = state.lock().unwrap();
            st.current_step = format!("Empreinte BLAKE3 source ({})...", filename);
            st.push_log(format!("Calcul empreinte BLAKE3 sur {} ({:.1} Mo)...", filename, file_size_mb));
        }

        let source_blake3 = match stream_blake3(&source_path) {
            Ok(h) => h,
            Err(e) => {
                let mut st = state.lock().unwrap();
                st.push_log(format!("ERREUR BLAKE3 source : {}", e));
                st.running = false;
                return;
            }
        };

        let total_engines = engines.len() as f32;

        for (idx, engine) in engines.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }

            let mut ephemeral_key = [0u8; 32];
            OsRng.fill_bytes(&mut ephemeral_key);

            let safe_tag: String = engine.name().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let enc_path = cfg.work_dir.join(format!("bench_{}.enc", safe_tag));
            let dec_path = cfg.work_dir.join(format!("bench_{}.dec", safe_tag));

            {
                let mut st = state.lock().unwrap();
                st.current_step = format!("Chiffrement {}...", engine.name());
                st.push_log(format!("--- [{}] Chiffrement en cours ---", engine.name()));
            }

            let state_enc = Arc::clone(&state);
            let enc_res = engine.encrypt_file(&source_path, &enc_path, &ephemeral_key, &cancel, &mut |frac, speed| {
                if let Ok(mut st) = state_enc.lock() {
                    st.progress = (idx as f32 + frac * 0.5) / total_engines;
                    st.live_speed_mb_s = speed;
                }
            });

            let (enc_speed, enc_secs) = match enc_res {
                Ok(v) => v,
                Err(e) => {
                    ephemeral_key.zeroize();
                    let _ = fs::remove_file(&enc_path);
                    let mut st = state.lock().unwrap();
                    st.push_log(format!("ERREUR chiffrement {} : {}", engine.name(), e));
                    continue;
                }
            };

            {
                let mut st = state.lock().unwrap();
                st.current_step = format!("Déchiffrement {}...", engine.name());
                st.push_log(format!("[{}] Chiffrement : {:.1} Mo/s ({:.2} s)", engine.name(), enc_speed, enc_secs));
            }

            let state_dec = Arc::clone(&state);
            let dec_res = engine.decrypt_file(&enc_path, &dec_path, &ephemeral_key, &cancel, &mut |frac, speed| {
                if let Ok(mut st) = state_dec.lock() {
                    st.progress = (idx as f32 + 0.5 + frac * 0.5) / total_engines;
                    st.live_speed_mb_s = speed;
                }
            });

            ephemeral_key.zeroize();

            let (dec_speed, dec_secs) = match dec_res {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_file(&enc_path);
                    let _ = fs::remove_file(&dec_path);
                    let mut st = state.lock().unwrap();
                    st.push_log(format!("ERREUR déchiffrement {} : {}", engine.name(), e));
                    continue;
                }
            };

            let restored_blake3 = stream_blake3(&dec_path).unwrap_or_default();
            let roundtrip_ok = restored_blake3 == source_blake3;

            if cfg.cleanup_temp_files {
                let _ = fs::remove_file(&enc_path);
                let _ = fs::remove_file(&dec_path);
            }

            let res = CryptoBenchmarkResult {
                id: Uuid::new_v4().to_string(),
                timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                algorithm: engine.name().to_string(),
                filename: filename.clone(),
                file_size_mb,
                encrypt_speed_mb_s: enc_speed,
                decrypt_speed_mb_s: dec_speed,
                encrypt_secs: enc_secs,
                decrypt_secs: dec_secs,
                roundtrip_ok,
                source_blake3: source_blake3.clone(),
                restored_blake3,
            };

            let mut st = state.lock().unwrap();
            st.push_log(format!(
                "[{}] Déchiffrement : {:.1} Mo/s ({:.2} s) | Intégrité : {}",
                engine.name(),
                dec_speed,
                dec_secs,
                if roundtrip_ok { "100 % OK" } else { "ÉCHEC" }
            ));
            st.last_batch.push(res.clone());
            st.pending_results.push(res);
        }

        if temp_source_created && cfg.cleanup_temp_files {
            let _ = fs::remove_file(&source_path);
        }

        let mut st = state.lock().unwrap();
        st.progress = 1.0;
        st.current_step = if cancel.load(Ordering::Relaxed) {
            "Comparatif annulé".to_string()
        } else {
            "Comparatif terminé et enregistré dans SQLite".to_string()
        };
        st.running = false;
    });
}
