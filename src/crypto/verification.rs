use aes::Aes256;
use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;
type Aes256Ctr = Ctr128BE<Aes256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub primitive: String,
    pub family: String,
    pub test_case: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationSuiteResult {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub all_passed: bool,
    pub checks: Vec<VerificationCheck>,
}

impl VerificationSuiteResult {
    fn from_checks(checks: Vec<VerificationCheck>) -> Self {
        let total = checks.len();
        let passed = checks.iter().filter(|c| c.passed).count();
        let failed = total - passed;
        Self {
            total,
            passed,
            failed,
            all_passed: failed == 0,
            checks,
        }
    }
}

pub fn run_tamper_verification_suite() -> VerificationSuiteResult {
    let mut checks = Vec::new();
    checks.push(check_aes_256_gcm_tamper());
    checks.push(check_aes_256_ctr_hmac_tamper());
    checks.push(check_argon2id_tamper());
    checks.push(check_rsa_2048_tamper());
    checks.push(check_x25519_tamper());
    checks.push(check_ed25519_tamper());

    #[cfg(feature = "pqc")]
    {
        oqs::init();
        checks.extend(check_pqc_kems());
        checks.extend(check_pqc_sigs());
        checks.push(check_ml_dsa_aes_pipeline_tamper());
    }

    VerificationSuiteResult::from_checks(checks)
}

fn check_aes_256_gcm_tamper() -> VerificationCheck {
    let mut key = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut key);
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = match Aes256Gcm::new_from_slice(&key) {
        Ok(c) => c,
        Err(_) => {
            key.zeroize();
            return fail_check("AES-256-GCM", "SYM", "Init clé", "Échec init Aes256Gcm");
        }
    };
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = b"TITAN-CTK-LAB-VERIFY-V1";
    let original = b"Payload de validation negative AES-256-GCM".to_vec();
    let mut buf = original.clone();

    if cipher.encrypt_in_place(nonce, aad, &mut buf).is_err() {
        key.zeroize();
        buf.zeroize();
        return fail_check("AES-256-GCM", "SYM", "Chiffrement", "Échec encrypt_in_place");
    }

    let mut valid_buf = buf.clone();
    let ok_roundtrip = cipher.decrypt_in_place(nonce, aad, &mut valid_buf).is_ok()
        && valid_buf == original;

    let mut bad_ct = buf.clone();
    bad_ct[0] ^= 0x01;
    let rejected_ct = cipher.decrypt_in_place(nonce, aad, &mut bad_ct).is_err();

    let mut bad_tag = buf.clone();
    if let Some(last) = bad_tag.last_mut() {
        *last ^= 0x01;
    }
    let rejected_tag = cipher.decrypt_in_place(nonce, aad, &mut bad_tag).is_err();

    let mut bad_aad_buf = buf.clone();
    let rejected_aad = cipher
        .decrypt_in_place(nonce, b"TITAN-CTK-LAB-VERIFY-V2", &mut bad_aad_buf)
        .is_err();

    key.zeroize();
    buf.zeroize();
    valid_buf.zeroize();
    bad_ct.zeroize();
    bad_tag.zeroize();
    bad_aad_buf.zeroize();

    let passed = ok_roundtrip && rejected_ct && rejected_tag && rejected_aad;
    VerificationCheck {
        primitive: "AES-256-GCM".to_string(),
        family: "SYM".to_string(),
        test_case: "Roundtrip + bit-flip chiffré/tag/AAD".to_string(),
        passed,
        detail: if passed {
            "Aller-retour OK ; 3/3 altérations rejetées".to_string()
        } else {
            format!(
                "ok={} ct={} tag={} aad={}",
                ok_roundtrip, rejected_ct, rejected_tag, rejected_aad
            )
        },
    }
}

fn check_aes_256_ctr_hmac_tamper() -> VerificationCheck {
    let mut master = [0u8; 32];
    OsRng.fill_bytes(&mut master);

    let mut enc_key = blake3::derive_key("TITAN_VERIFY_CTR_ENC_V1", &master);
    let mut mac_key = blake3::derive_key("TITAN_VERIFY_CTR_MAC_V1", &master);
    let mut iv_src = blake3::derive_key("TITAN_VERIFY_CTR_IV_V1", &master);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_src[..16]);

    let original = b"Payload de validation negative AES-256-CTR + HMAC-SHA256".to_vec();
    let mut ct = original.clone();
    let mut enc = Aes256Ctr::new(&enc_key.into(), &iv.into());
    enc.apply_keystream(&mut ct);

    let mut mac = match <HmacSha256 as Mac>::new_from_slice(&mac_key) {
        Ok(m) => m,
        Err(_) => {
            master.zeroize();
            enc_key.zeroize();
            mac_key.zeroize();
            iv_src.zeroize();
            return fail_check("AES-256-CTR+HMAC-SHA256", "SYM", "Init HMAC", "Échec init");
        }
    };
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();

    let mut dec_ok = ct.clone();
    let mac_ok = <HmacSha256 as Mac>::new_from_slice(&mac_key)
        .map(|mut m| {
            m.update(&dec_ok);
            m.verify_slice(&tag).is_ok()
        })
        .unwrap_or(false);
    let mut dec = Aes256Ctr::new(&enc_key.into(), &iv.into());
    dec.apply_keystream(&mut dec_ok);
    let ok_roundtrip = mac_ok && dec_ok == original;

    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    let rejected_ct = <HmacSha256 as Mac>::new_from_slice(&mac_key)
        .map(|mut m| {
            m.update(&bad_ct);
            m.verify_slice(&tag).is_err()
        })
        .unwrap_or(false);

    let mut bad_tag = tag.to_vec();
    bad_tag[0] ^= 0x01;
    let rejected_tag = <HmacSha256 as Mac>::new_from_slice(&mac_key)
        .map(|mut m| {
            m.update(&ct);
            m.verify_slice(&bad_tag).is_err()
        })
        .unwrap_or(false);

    master.zeroize();
    enc_key.zeroize();
    mac_key.zeroize();
    iv_src.zeroize();
    iv.zeroize();
    ct.zeroize();
    dec_ok.zeroize();
    bad_ct.zeroize();
    bad_tag.zeroize();

    let passed = ok_roundtrip && rejected_ct && rejected_tag;
    VerificationCheck {
        primitive: "AES-256-CTR + HMAC-SHA256".to_string(),
        family: "SYM".to_string(),
        test_case: "Encrypt-then-MAC + bit-flip chiffré/MAC".to_string(),
        passed,
        detail: if passed {
            "Aller-retour OK ; 2/2 altérations rejetées".to_string()
        } else {
            format!("ok={} ct={} tag={}", ok_roundtrip, rejected_ct, rejected_tag)
        },
    }
}

fn check_argon2id_tamper() -> VerificationCheck {
    use argon2::{Algorithm, Argon2, Params, Version};

    let params = match Params::new(16 * 1024, 2, 1, Some(32)) {
        Ok(p) => p,
        Err(e) => return fail_check("Argon2id v1.3", "KDF", "Params", &format!("{:?}", e)),
    };
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let pw = b"TitanMasterPassphrase-2026";
    let bad_pw = b"TitanMasterPassphrase-2027";
    let salt = b"TITAN_CTK_SALT16";
    let bad_salt = b"TITAN_CTK_SALT17";

    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    let mut k_bad_pw = [0u8; 32];
    let mut k_bad_salt = [0u8; 32];

    let ok_runs = a2.hash_password_into(pw, salt, &mut k1).is_ok()
        && a2.hash_password_into(pw, salt, &mut k2).is_ok()
        && a2.hash_password_into(bad_pw, salt, &mut k_bad_pw).is_ok()
        && a2.hash_password_into(pw, bad_salt, &mut k_bad_salt).is_ok();

    let deterministic = k1 == k2;
    let diff_pw = k1 != k_bad_pw;
    let diff_salt = k1 != k_bad_salt;

    k1.zeroize();
    k2.zeroize();
    k_bad_pw.zeroize();
    k_bad_salt.zeroize();

    let passed = ok_runs && deterministic && diff_pw && diff_salt;
    VerificationCheck {
        primitive: "Argon2id v1.3".to_string(),
        family: "KDF".to_string(),
        test_case: "Déterminisme + avalanche mot de passe/sel".to_string(),
        passed,
        detail: if passed {
            "Dérivation 32o OK ; divergence sur 1 bit (pass & sel) confirmée".to_string()
        } else {
            format!(
                "runs={} det={} pw={} salt={}",
                ok_runs, deterministic, diff_pw, diff_salt
            )
        },
    }
}

fn check_rsa_2048_tamper() -> VerificationCheck {
    use rsa::pss::{BlindedSigningKey, Signature, VerifyingKey};
    use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
    use rsa::traits::PublicKeyParts;
    use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};

    let mut rng = OsRng;
    let priv_key = match RsaPrivateKey::new(&mut rng, 2048) {
        Ok(k) => k,
        Err(e) => return fail_check("RSA-2048 (OAEP+PSS)", "CLASS", "Keygen", &format!("{:?}", e)),
    };
    let pub_key = RsaPublicKey::from(&priv_key);
    let mod_bytes = pub_key.size();

    let secret = b"TITAN-CTK-32-BYTE-SESSION-SECRET";
    let ct = match pub_key.encrypt(&mut rng, Oaep::new::<Sha256>(), secret) {
        Ok(c) => c,
        Err(e) => return fail_check("RSA-2048 (OAEP+PSS)", "CLASS", "OAEP Encrypt", &format!("{:?}", e)),
    };
    let ok_oaep = priv_key
        .decrypt(Oaep::new::<Sha256>(), &ct)
        .map(|pt| pt.as_slice() == secret)
        .unwrap_or(false);

    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    let rejected_ct = priv_key.decrypt(Oaep::new::<Sha256>(), &bad_ct).is_err();

    let signing_key = BlindedSigningKey::<Sha256>::new(priv_key);
    let verifying_key = VerifyingKey::<Sha256>::new(pub_key);
    let msg = b"TITAN-CTK-LAB RSA-2048 PSS verification";
    let sig = signing_key.sign_with_rng(&mut rng, msg);
    let ok_pss = verifying_key.verify(msg, &sig).is_ok();

    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    let rejected_msg = verifying_key.verify(&bad_msg, &sig).is_err();

    let mut bad_sig_bytes = sig.to_bytes().to_vec();
    bad_sig_bytes[0] ^= 0x01;
    let rejected_sig = match Signature::try_from(bad_sig_bytes.as_slice()) {
        Err(_) => true,
        Ok(bs) => verifying_key.verify(msg, &bs).is_err(),
    };
    bad_ct.zeroize();
    bad_sig_bytes.zeroize();

    let passed = ok_oaep && rejected_ct && ok_pss && rejected_msg && rejected_sig;
    VerificationCheck {
        primitive: "RSA-2048 (OAEP+PSS)".to_string(),
        family: "CLASS".to_string(),
        test_case: "OAEP/PSS + bit-flip chiffré/msg/sig".to_string(),
        passed,
        detail: if passed {
            format!(
                "OAEP & PSS OK ; 3/3 altérations rejetées [mod={}o ct={}o]",
                mod_bytes,
                ct.len()
            )
        } else {
            format!(
                "oaep={} ct={} pss={} msg={} sig={}",
                ok_oaep, rejected_ct, ok_pss, rejected_msg, rejected_sig
            )
        },
    }
}

fn check_x25519_tamper() -> VerificationCheck {
    use x25519_dalek::{PublicKey, StaticSecret};

    let alice_sk = StaticSecret::random_from_rng(OsRng);
    let alice_pk = PublicKey::from(&alice_sk);
    let bob_sk = StaticSecret::random_from_rng(OsRng);
    let bob_pk = PublicKey::from(&bob_sk);

    let ss_a = alice_sk.diffie_hellman(&bob_pk);
    let ss_b = bob_sk.diffie_hellman(&alice_pk);
    let ok_match = ss_a.as_bytes() == ss_b.as_bytes();

    let mut bad_pk_bytes = bob_pk.to_bytes();
    bad_pk_bytes[0] ^= 0x01;
    let bad_pk = PublicKey::from(bad_pk_bytes);
    let ss_bad = alice_sk.diffie_hellman(&bad_pk);
    let rejected_pk = ss_bad.as_bytes() != ss_a.as_bytes();

    let passed = ok_match && rejected_pk;
    VerificationCheck {
        primitive: "X25519 (ECDH)".to_string(),
        family: "CLASS".to_string(),
        test_case: "Accord de clé + bit-flip clé publique".to_string(),
        passed,
        detail: if passed {
            "Secret partagé 32o OK ; divergence sur bit-flip confirmée [pk=32o]".to_string()
        } else {
            format!("match={} diff={}", ok_match, rejected_pk)
        },
    }
}

fn check_ed25519_tamper() -> VerificationCheck {
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};

    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let msg = b"TITAN-CTK-LAB Ed25519 negative verification";
    let sig = sk.sign(msg);

    let ok_valid = vk.verify(msg, &sig).is_ok();
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    let rejected_msg = vk.verify(&bad_msg, &sig).is_err();

    let mut bad_sig_bytes = sig.to_bytes();
    bad_sig_bytes[0] ^= 0x01;
    let bad_sig = Signature::from_bytes(&bad_sig_bytes);
    let rejected_sig = vk.verify(msg, &bad_sig).is_err();

    let passed = ok_valid && rejected_msg && rejected_sig;
    VerificationCheck {
        primitive: "Ed25519".to_string(),
        family: "CLASS".to_string(),
        test_case: "Verify OK + bit-flip message & signature".to_string(),
        passed,
        detail: if passed {
            "Signature OK ; 2/2 altérations rejetées [pk=32o sig=64o]".to_string()
        } else {
            format!("valid={} msg={} sig={}", ok_valid, rejected_msg, rejected_sig)
        },
    }
}

#[cfg(feature = "pqc")]
fn check_pqc_kems() -> Vec<VerificationCheck> {
    let algs = [
        (oqs::kem::Algorithm::MlKem512, "ML-KEM-512"),
        (oqs::kem::Algorithm::MlKem768, "ML-KEM-768"),
        (oqs::kem::Algorithm::MlKem1024, "ML-KEM-1024"),
        (oqs::kem::Algorithm::Hqc256, "HQC-256"),
        (oqs::kem::Algorithm::NtruPrimeSntrup761, "NTRU-Prime (sntrup761)"),
        (oqs::kem::Algorithm::FrodoKem640Aes, "FrodoKEM-640-AES"),
        (oqs::kem::Algorithm::FrodoKem976Aes, "FrodoKEM-976-AES"),
        (oqs::kem::Algorithm::FrodoKem1344Aes, "FrodoKEM-1344-AES"),
    ];

    algs.iter()
        .map(|(alg, label)| verify_single_kem(*alg, label))
        .collect()
}

#[cfg(feature = "pqc")]
fn verify_single_kem(alg: oqs::kem::Algorithm, label: &str) -> VerificationCheck {
    let kem = match oqs::kem::Kem::new(alg) {
        Ok(k) => k,
        Err(e) => return fail_check(label, "KEM", "Init liboqs", &format!("{:?}", e)),
    };
    let (pk, sk) = match kem.keypair() {
        Ok(kp) => kp,
        Err(e) => return fail_check(label, "KEM", "Keypair", &format!("{:?}", e)),
    };
    let (ct, ss_enc) = match kem.encapsulate(&pk) {
        Ok(r) => r,
        Err(e) => return fail_check(label, "KEM", "Encapsulate", &format!("{:?}", e)),
    };
    let ok_roundtrip = match kem.decapsulate(&sk, &ct) {
        Ok(ss_dec) => ss_dec.as_ref() == ss_enc.as_ref(),
        Err(_) => false,
    };

    let mut bad_ct_bytes = ct.as_ref().to_vec();
    bad_ct_bytes[0] ^= 0x01;
    let (rejected, mode) = match kem.ciphertext_from_bytes(&bad_ct_bytes) {
        None => (true, "format rejeté"),
        Some(bad_ct_ref) => match kem.decapsulate(&sk, bad_ct_ref) {
            Err(_) => (true, "rejet explicite"),
            Ok(ss_bad) => {
                let diff = ss_bad.as_ref() != ss_enc.as_ref();
                (diff, "rejet implicite FO")
            }
        },
    };
    bad_ct_bytes.zeroize();

    let passed = ok_roundtrip && rejected;
    VerificationCheck {
        primitive: label.to_string(),
        family: "KEM".to_string(),
        test_case: "Échange de clé + bit-flip ciphertext".to_string(),
        passed,
        detail: if passed {
            format!(
                "Secret identique OK ; altération détectée ({}) [pk={}o ct={}o]",
                mode,
                pk.as_ref().len(),
                ct.as_ref().len()
            )
        } else {
            format!("Échec : ok={} rejected={}", ok_roundtrip, rejected)
        },
    }
}

#[cfg(feature = "pqc")]
fn check_pqc_sigs() -> Vec<VerificationCheck> {
    let algs = [
        (oqs::sig::Algorithm::MlDsa44, "ML-DSA-44"),
        (oqs::sig::Algorithm::MlDsa65, "ML-DSA-65"),
        (oqs::sig::Algorithm::MlDsa87, "ML-DSA-87"),
        (oqs::sig::Algorithm::Falcon1024, "Falcon-1024"),
        (oqs::sig::Algorithm::SphincsSha2256fSimple, "SPHINCS+-SHA2-256f"),
    ];

    algs.iter()
        .map(|(alg, label)| verify_single_sig(*alg, label))
        .collect()
}

#[cfg(feature = "pqc")]
fn verify_single_sig(alg: oqs::sig::Algorithm, label: &str) -> VerificationCheck {
    let sig = match oqs::sig::Sig::new(alg) {
        Ok(s) => s,
        Err(e) => return fail_check(label, "SIG", "Init liboqs", &format!("{:?}", e)),
    };
    let (pk, sk) = match sig.keypair() {
        Ok(kp) => kp,
        Err(e) => return fail_check(label, "SIG", "Keypair", &format!("{:?}", e)),
    };
    let msg = b"TITAN-CTK-LAB negative signature verification message";
    let signature = match sig.sign(msg, &sk) {
        Ok(s) => s,
        Err(e) => return fail_check(label, "SIG", "Sign", &format!("{:?}", e)),
    };

    let ok_valid = sig.verify(msg, &signature, &pk).is_ok();

    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    let rejected_msg = sig.verify(&bad_msg, &signature, &pk).is_err();

    let mut bad_sig_bytes = signature.as_ref().to_vec();
    bad_sig_bytes[0] ^= 0x01;
    let rejected_sig = match sig.signature_from_bytes(&bad_sig_bytes) {
        None => true,
        Some(bad_sig_ref) => sig.verify(msg, bad_sig_ref, &pk).is_err(),
    };
    bad_sig_bytes.zeroize();

    let passed = ok_valid && rejected_msg && rejected_sig;
    VerificationCheck {
        primitive: label.to_string(),
        family: "SIG".to_string(),
        test_case: "Verify OK + bit-flip message & signature".to_string(),
        passed,
        detail: if passed {
            format!(
                "Signature OK ; 2/2 altérations rejetées [pk={}o sig={}o]",
                pk.as_ref().len(),
                signature.as_ref().len()
            )
        } else {
            format!(
                "Échec : valid={} bad_msg={} bad_sig={}",
                ok_valid, rejected_msg, rejected_sig
            )
        },
    }
}

#[cfg(feature = "pqc")]
fn check_ml_dsa_aes_pipeline_tamper() -> VerificationCheck {
    let sig = match oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa87) {
        Ok(s) => s,
        Err(e) => {
            return fail_check(
                "ML-DSA-87 + AES-256-GCM",
                "SIG+AES",
                "Init",
                &format!("{:?}", e),
            )
        }
    };
    let (pk, sk) = match sig.keypair() {
        Ok(kp) => kp,
        Err(e) => {
            return fail_check(
                "ML-DSA-87 + AES-256-GCM",
                "SIG+AES",
                "Keypair",
                &format!("{:?}", e),
            )
        }
    };

    let msg = b"TITAN-CTK-LAB pipeline Sign+Encrypt negative test";
    let signature = match sig.sign(msg, &sk) {
        Ok(s) => s,
        Err(e) => {
            return fail_check(
                "ML-DSA-87 + AES-256-GCM",
                "SIG+AES",
                "Sign",
                &format!("{:?}", e),
            )
        }
    };

    let mut aes_key = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    let mut nonce2_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut aes_key);
    OsRng.fill_bytes(&mut nonce_bytes);
    OsRng.fill_bytes(&mut nonce2_bytes);
    let cipher = match Aes256Gcm::new_from_slice(&aes_key) {
        Ok(c) => c,
        Err(_) => {
            aes_key.zeroize();
            return fail_check("ML-DSA-87 + AES-256-GCM", "SIG+AES", "Init AES", "Erreur");
        }
    };
    let nonce = Nonce::from_slice(&nonce_bytes);
    let nonce2 = Nonce::from_slice(&nonce2_bytes);
    let aad = b"TITAN-PIPELINE-V1";

    let sig_len = signature.as_ref().len() as u32;
    let mut bundle = Vec::with_capacity(4 + signature.as_ref().len() + msg.len());
    bundle.extend_from_slice(&sig_len.to_le_bytes());
    bundle.extend_from_slice(signature.as_ref());
    bundle.extend_from_slice(msg);

    let mut ct = bundle.clone();
    if cipher.encrypt_in_place(nonce, aad, &mut ct).is_err() {
        aes_key.zeroize();
        bundle.zeroize();
        ct.zeroize();
        return fail_check("ML-DSA-87 + AES-256-GCM", "SIG+AES", "Encrypt", "Erreur");
    }

    let mut dec_ok = ct.clone();
    let ok_valid = cipher.decrypt_in_place(nonce, aad, &mut dec_ok).is_ok()
        && dec_ok.len() >= 4
        && {
            let n = u32::from_le_bytes([dec_ok[0], dec_ok[1], dec_ok[2], dec_ok[3]]) as usize;
            dec_ok.len() >= 4 + n
                && sig
                    .signature_from_bytes(&dec_ok[4..4 + n])
                    .map(|sr| sig.verify(&dec_ok[4 + n..], sr, &pk).is_ok())
                    .unwrap_or(false)
        };

    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    let rejected_outer = cipher.decrypt_in_place(nonce, aad, &mut bad_ct).is_err();

    let mut forged_bundle = bundle.clone();
    forged_bundle[4] ^= 0x01;
    let enc_inner_ok = cipher
        .encrypt_in_place(nonce2, aad, &mut forged_bundle)
        .is_ok();
    let rejected_inner_sig = enc_inner_ok
        && cipher
            .decrypt_in_place(nonce2, aad, &mut forged_bundle)
            .is_ok()
        && {
            let n = u32::from_le_bytes([
                forged_bundle[0],
                forged_bundle[1],
                forged_bundle[2],
                forged_bundle[3],
            ]) as usize;
            forged_bundle.len() >= 4 + n
                && sig
                    .signature_from_bytes(&forged_bundle[4..4 + n])
                    .map(|sr| sig.verify(&forged_bundle[4 + n..], sr, &pk).is_err())
                    .unwrap_or(true)
        };

    aes_key.zeroize();
    bundle.zeroize();
    ct.zeroize();
    dec_ok.zeroize();
    bad_ct.zeroize();
    forged_bundle.zeroize();

    let passed = ok_valid && rejected_outer && rejected_inner_sig;
    VerificationCheck {
        primitive: "ML-DSA-87 + AES-256-GCM".to_string(),
        family: "SIG+AES".to_string(),
        test_case: "Pipeline + bit-flip externe & signature interne".to_string(),
        passed,
        detail: if passed {
            "Pipeline OK ; altération GCM et falsification ML-DSA rejetées".to_string()
        } else {
            format!(
                "Échec : ok={} outer={} inner={}",
                ok_valid, rejected_outer, rejected_inner_sig
            )
        },
    }
}

fn fail_check(primitive: &str, family: &str, test_case: &str, detail: &str) -> VerificationCheck {
    VerificationCheck {
        primitive: primitive.to_string(),
        family: family.to_string(),
        test_case: test_case.to_string(),
        passed: false,
        detail: detail.to_string(),
    }
}
