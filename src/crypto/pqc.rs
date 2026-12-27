use crate::models::benchmark::PqcBenchmarkResult;
use chrono::Local;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct PqcBenchConfig {
    pub iterations: usize,
    pub run_ml_kem_512: bool,
    pub run_ml_kem_768: bool,
    pub run_ml_kem_1024: bool,
    pub run_hqc_256: bool,
    pub run_ntru_sntrup761: bool,
    pub run_frodo_640: bool,
    pub run_frodo_976: bool,
    pub run_frodo_1344: bool,
    pub run_ml_dsa_44: bool,
    pub run_ml_dsa_65: bool,
    pub run_ml_dsa_87: bool,
    pub run_falcon_1024: bool,
    pub run_sphincs_sha2_256f: bool,
    pub run_sig_aes_pipeline: bool,
    pub run_sig_aes_pipeline_1mb: bool,
    pub run_rsa_2048: bool,
    pub run_rsa_3072: bool,
    pub run_rsa_4096: bool,
    pub run_x25519: bool,
    pub run_ed25519: bool,
    pub run_argon2id: bool,
}

impl PqcBenchConfig {
    pub fn dsi_profile(iterations: usize) -> Self {
        Self {
            iterations,
            run_ml_kem_512: true,
            run_ml_kem_768: true,
            run_ml_kem_1024: true,
            run_hqc_256: true,
            run_ntru_sntrup761: true,
            run_frodo_640: false,
            run_frodo_976: false,
            run_frodo_1344: true,
            run_ml_dsa_44: true,
            run_ml_dsa_65: true,
            run_ml_dsa_87: true,
            run_falcon_1024: true,
            run_sphincs_sha2_256f: true,
            run_sig_aes_pipeline: true,
            run_sig_aes_pipeline_1mb: true,
            run_rsa_2048: true,
            run_rsa_3072: true,
            run_rsa_4096: true,
            run_x25519: true,
            run_ed25519: true,
            run_argon2id: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PqcDetailedResult {
    pub result: PqcBenchmarkResult,
    pub p50_cycle_ms: f64,
    pub p95_cycle_ms: f64,
    pub p99_cycle_ms: f64,
    pub wire_bytes: usize,
    pub kb_per_1k_ops: f64,
    pub mb_per_100k_ops: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DsiComparisonRatio {
    pub category: String,
    pub pqc_algorithm: String,
    pub classical_baseline: String,
    pub pqc_cycle_p50_ms: f64,
    pub baseline_cycle_p50_ms: f64,
    pub latency_ratio_vs_baseline: f64,
    pub pqc_wire_bytes: usize,
    pub baseline_wire_bytes: usize,
    pub size_ratio_vs_baseline: f64,
}

#[derive(Default)]
pub struct PqcWorkerState {
    pub running: bool,
    pub progress: f32,
    pub current_step: String,
    pub results: Vec<PqcBenchmarkResult>,
    pub pending_results: Vec<PqcBenchmarkResult>,
    pub logs: Vec<String>,
}

impl PqcWorkerState {
    pub fn push_log(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{}] {}", ts, msg.into()));
        if self.logs.len() > 250 {
            let excess = self.logs.len() - 250;
            self.logs.drain(0..excess);
        }
    }
}

pub const fn is_pqc_enabled() -> bool {
    cfg!(feature = "pqc")
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn build_detailed(result: PqcBenchmarkResult, mut cycle_samples_ms: Vec<f64>) -> PqcDetailedResult {
    cycle_samples_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(&cycle_samples_ms, 0.50);
    let p95 = percentile(&cycle_samples_ms, 0.95);
    let p99 = percentile(&cycle_samples_ms, 0.99);
    let wire_bytes = result.pk_bytes + result.payload_bytes;
    let kb_per_1k_ops = (wire_bytes as f64 * 1_000.0) / 1024.0;
    let mb_per_100k_ops = (wire_bytes as f64 * 100_000.0) / (1024.0 * 1024.0);
    PqcDetailedResult {
        result,
        p50_cycle_ms: p50,
        p95_cycle_ms: p95,
        p99_cycle_ms: p99,
        wire_bytes,
        kb_per_1k_ops,
        mb_per_100k_ops,
    }
}

pub fn compute_dsi_ratios(items: &[PqcDetailedResult]) -> Vec<DsiComparisonRatio> {
    let find = |name: &str| items.iter().find(|r| r.result.algorithm == name);
    let pairs = [
        ("KEM vs RSA-2048", "ML-KEM-768", "RSA-2048 (OAEP)"),
        ("KEM vs RSA-2048", "ML-KEM-1024", "RSA-2048 (OAEP)"),
        ("KEM vs X25519", "ML-KEM-768", "X25519 (ECDH)"),
        ("KEM vs X25519", "ML-KEM-1024", "X25519 (ECDH)"),
        ("SIG vs Ed25519", "ML-DSA-65", "Ed25519"),
        ("SIG vs Ed25519", "ML-DSA-87", "Ed25519"),
        ("SIG vs Ed25519", "Falcon-1024", "Ed25519"),
    ];

    let mut out = Vec::new();
    for (cat, pqc_name, base_name) in pairs {
        if let (Some(p), Some(b)) = (find(pqc_name), find(base_name)) {
            if b.p50_cycle_ms > 0.0 && b.wire_bytes > 0 {
                out.push(DsiComparisonRatio {
                    category: cat.to_string(),
                    pqc_algorithm: pqc_name.to_string(),
                    classical_baseline: base_name.to_string(),
                    pqc_cycle_p50_ms: p.p50_cycle_ms,
                    baseline_cycle_p50_ms: b.p50_cycle_ms,
                    latency_ratio_vs_baseline: p.p50_cycle_ms / b.p50_cycle_ms,
                    pqc_wire_bytes: p.wire_bytes,
                    baseline_wire_bytes: b.wire_bytes,
                    size_ratio_vs_baseline: p.wire_bytes as f64 / b.wire_bytes as f64,
                });
            }
        }
    }
    out
}

fn bench_rsa_oaep(
    bits: usize,
    label: &str,
    iterations: usize,
    cancel: &AtomicBool,
) -> Result<PqcDetailedResult, String> {
    use rsa::traits::PublicKeyParts;
    use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};

    let kg_iters = match bits {
        2048 => iterations.min(5),
        3072 => iterations.min(3),
        _ => iterations.min(2),
    }
    .max(1);
    let op_iters = iterations.clamp(1, 100);

    let mut rng = OsRng;
    let mut kg_secs = 0.0_f64;
    let mut last_kp: Option<(RsaPrivateKey, RsaPublicKey)> = None;

    for _ in 0..kg_iters {
        if cancel.load(Ordering::Relaxed) {
            return Err("Annulé par l'utilisateur".to_string());
        }
        let t0 = Instant::now();
        let sk = RsaPrivateKey::new(&mut rng, bits)
            .map_err(|e| format!("Keygen {} : {:?}", label, e))?;
        let pk = RsaPublicKey::from(&sk);
        kg_secs += t0.elapsed().as_secs_f64();
        last_kp = Some((sk, pk));
    }

    let (sk, pk) = last_kp.ok_or("Échec génération RSA")?;
    let secret = [0xA5u8; 32];

    // Warm-up (1 tour non compté)
    if let Ok(wct) = pk.encrypt(&mut rng, Oaep::new::<Sha256>(), &secret) {
        let _ = sk.decrypt(Oaep::new::<Sha256>(), &wct);
    }

    let mut enc_secs = 0.0_f64;
    let mut dec_secs = 0.0_f64;
    let mut samples = Vec::with_capacity(op_iters);
    let mut ct_bytes = 0_usize;
    let mut all_ok = true;
    let mut done = 0_usize;

    for _ in 0..op_iters {
        if cancel.load(Ordering::Relaxed) {
            return Err("Annulé par l'utilisateur".to_string());
        }
        let t1 = Instant::now();
        let ct = pk
            .encrypt(&mut rng, Oaep::new::<Sha256>(), &secret)
            .map_err(|e| format!("Encrypt {} : {:?}", label, e))?;
        let d1 = t1.elapsed().as_secs_f64();

        let t2 = Instant::now();
        let mut pt = sk
            .decrypt(Oaep::new::<Sha256>(), &ct)
            .map_err(|e| format!("Decrypt {} : {:?}", label, e))?;
        let d2 = t2.elapsed().as_secs_f64();

        enc_secs += d1;
        dec_secs += d2;
        samples.push((d1 + d2) * 1000.0);
        ct_bytes = ct.len();
        if pt.as_slice() != secret.as_slice() {
            all_ok = false;
        }
        pt.zeroize();
        done += 1;
    }

    let n = done.max(1) as f64;
    let res = PqcBenchmarkResult {
        id: Uuid::new_v4().to_string(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        algorithm: label.to_string(),
        family: "CLASS-KEM".to_string(),
        iterations: done,
        keygen_ms: (kg_secs / kg_iters as f64) * 1000.0,
        op1_label: "Enc".to_string(),
        op1_ms: (enc_secs / n) * 1000.0,
        op2_label: "Dec".to_string(),
        op2_ms: (dec_secs / n) * 1000.0,
        pk_bytes: pk.size(),
        payload_bytes: ct_bytes,
        roundtrip_ok: all_ok,
    };
    Ok(build_detailed(res, samples))
}

fn bench_x25519(iterations: usize, cancel: &AtomicBool) -> Result<PqcDetailedResult, String> {
    use x25519_dalek::{PublicKey, StaticSecret};

    for _ in 0..2 {
        let a = StaticSecret::random_from_rng(OsRng);
        let b = StaticSecret::random_from_rng(OsRng);
        let _ = a.diffie_hellman(&PublicKey::from(&b));
    }

    let mut kg_secs = 0.0_f64;
    let mut op1_secs = 0.0_f64;
    let mut op2_secs = 0.0_f64;
    let mut samples = Vec::with_capacity(iterations);
    let mut all_ok = true;
    let mut done = 0_usize;

    for _ in 0..iterations {
        if cancel.load(Ordering::Relaxed) {
            return Err("Annulé par l'utilisateur".to_string());
        }
        let t0 = Instant::now();
        let a_sk = StaticSecret::random_from_rng(OsRng);
        let a_pk = PublicKey::from(&a_sk);
        let b_sk = StaticSecret::random_from_rng(OsRng);
        let b_pk = PublicKey::from(&b_sk);
        kg_secs += t0.elapsed().as_secs_f64() / 2.0;

        let t1 = Instant::now();
        let ss_a = a_sk.diffie_hellman(&b_pk);
        let d1 = t1.elapsed().as_secs_f64();

        let t2 = Instant::now();
        let ss_b = b_sk.diffie_hellman(&a_pk);
        let d2 = t2.elapsed().as_secs_f64();

        op1_secs += d1;
        op2_secs += d2;
        samples.push((d1 + d2) * 1000.0);
        if ss_a.as_bytes() != ss_b.as_bytes() {
            all_ok = false;
        }
        done += 1;
    }

    let n = done.max(1) as f64;
    let res = PqcBenchmarkResult {
        id: Uuid::new_v4().to_string(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        algorithm: "X25519 (ECDH)".to_string(),
        family: "CLASS-KEM".to_string(),
        iterations: done,
        keygen_ms: (kg_secs / n) * 1000.0,
        op1_label: "DH-A".to_string(),
        op1_ms: (op1_secs / n) * 1000.0,
        op2_label: "DH-B".to_string(),
        op2_ms: (op2_secs / n) * 1000.0,
        pk_bytes: 32,
        payload_bytes: 32,
        roundtrip_ok: all_ok,
    };
    Ok(build_detailed(res, samples))
}

fn bench_ed25519(iterations: usize, cancel: &AtomicBool) -> Result<PqcDetailedResult, String> {
    use ed25519_dalek::{Signer, SigningKey, Verifier};

    let mut msg = vec![0u8; 4096];
    OsRng.fill_bytes(&mut msg);

    for _ in 0..2 {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let s = sk.sign(&msg);
        let _ = vk.verify(&msg, &s);
    }

    let mut kg_secs = 0.0_f64;
    let mut sign_secs = 0.0_f64;
    let mut verify_secs = 0.0_f64;
    let mut samples = Vec::with_capacity(iterations);
    let mut all_ok = true;
    let mut done = 0_usize;

    for _ in 0..iterations {
        if cancel.load(Ordering::Relaxed) {
            return Err("Annulé par l'utilisateur".to_string());
        }
        let t0 = Instant::now();
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        kg_secs += t0.elapsed().as_secs_f64();

        let t1 = Instant::now();
        let sig = sk.sign(&msg);
        let d1 = t1.elapsed().as_secs_f64();

        let t2 = Instant::now();
        let ok = vk.verify(&msg, &sig).is_ok();
        let d2 = t2.elapsed().as_secs_f64();

        sign_secs += d1;
        verify_secs += d2;
        samples.push((d1 + d2) * 1000.0);
        if !ok {
            all_ok = false;
        }
        done += 1;
    }

    let n = done.max(1) as f64;
    let res = PqcBenchmarkResult {
        id: Uuid::new_v4().to_string(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        algorithm: "Ed25519".to_string(),
        family: "CLASS-SIG".to_string(),
        iterations: done,
        keygen_ms: (kg_secs / n) * 1000.0,
        op1_label: "Sign".to_string(),
        op1_ms: (sign_secs / n) * 1000.0,
        op2_label: "Verify".to_string(),
        op2_ms: (verify_secs / n) * 1000.0,
        pk_bytes: 32,
        payload_bytes: 64,
        roundtrip_ok: all_ok,
    };
    Ok(build_detailed(res, samples))
}

fn bench_argon2id(iterations: usize, cancel: &AtomicBool) -> Result<PqcDetailedResult, String> {
    use argon2::{Algorithm, Argon2, Params, Version};

    let iters = iterations.min(8).max(1);
    let params = Params::new(64 * 1024, 3, 1, Some(32))
        .map_err(|e| format!("Params Argon2id : {:?}", e))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let pw = b"TitanEnterprisePassphrase-Argon2id-2026";
    let salt = b"TITAN_KDF_SALT16";

    let mut warm = [0u8; 32];
    let _ = a2.hash_password_into(pw, salt, &mut warm);
    warm.zeroize();

    let mut d1_secs = 0.0_f64;
    let mut d2_secs = 0.0_f64;
    let mut samples = Vec::with_capacity(iters);
    let mut all_ok = true;
    let mut done = 0_usize;

    for _ in 0..iters {
        if cancel.load(Ordering::Relaxed) {
            return Err("Annulé par l'utilisateur".to_string());
        }
        let mut out1 = [0u8; 32];
        let mut out2 = [0u8; 32];

        let t1 = Instant::now();
        a2.hash_password_into(pw, salt, &mut out1)
            .map_err(|e| format!("Argon2id derive : {:?}", e))?;
        let s1 = t1.elapsed().as_secs_f64();

        let t2 = Instant::now();
        a2.hash_password_into(pw, salt, &mut out2)
            .map_err(|e| format!("Argon2id verify : {:?}", e))?;
        let s2 = t2.elapsed().as_secs_f64();

        d1_secs += s1;
        d2_secs += s2;
        samples.push((s1 + s2) * 1000.0);
        if out1 != out2 {
            all_ok = false;
        }
        out1.zeroize();
        out2.zeroize();
        done += 1;
    }

    let n = done.max(1) as f64;
    let res = PqcBenchmarkResult {
        id: Uuid::new_v4().to_string(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        algorithm: "Argon2id (64 Mo, t=3)".to_string(),
        family: "KDF".to_string(),
        iterations: done,
        keygen_ms: 0.0,
        op1_label: "Derive".to_string(),
        op1_ms: (d1_secs / n) * 1000.0,
        op2_label: "Verify".to_string(),
        op2_ms: (d2_secs / n) * 1000.0,
        pk_bytes: 16,
        payload_bytes: 32,
        roundtrip_ok: all_ok,
    };
    Ok(build_detailed(res, samples))
}

#[cfg(feature = "pqc")]
mod pqc_engine {
    use super::*;
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

    pub fn bench_kem(
        alg: oqs::kem::Algorithm,
        label: &str,
        iterations: usize,
        cancel: &AtomicBool,
    ) -> Result<PqcDetailedResult, String> {
        let kem = oqs::kem::Kem::new(alg)
            .map_err(|e| format!("Algorithme KEM {} indisponible : {:?}", label, e))?;

        // Warm-up (2 tours non comptés)
        for _ in 0..2 {
            if let Ok((pk, sk)) = kem.keypair() {
                if let Ok((ct, _)) = kem.encapsulate(&pk) {
                    let _ = kem.decapsulate(&sk, &ct);
                }
            }
        }

        let mut kg_secs = 0.0_f64;
        let mut enc_secs = 0.0_f64;
        let mut dec_secs = 0.0_f64;
        let mut samples = Vec::with_capacity(iterations);
        let mut pk_bytes = 0_usize;
        let mut ct_bytes = 0_usize;
        let mut all_ok = true;
        let mut done = 0_usize;

        for _ in 0..iterations {
            if cancel.load(Ordering::Relaxed) {
                return Err("Annulé par l'utilisateur".to_string());
            }

            let t0 = Instant::now();
            let (pk, sk) = kem.keypair().map_err(|e| format!("Keygen {} : {:?}", label, e))?;
            kg_secs += t0.elapsed().as_secs_f64();

            let t1 = Instant::now();
            let (ct, ss_enc) = kem
                .encapsulate(&pk)
                .map_err(|e| format!("Encaps {} : {:?}", label, e))?;
            let d1 = t1.elapsed().as_secs_f64();

            let t2 = Instant::now();
            let ss_dec = kem
                .decapsulate(&sk, &ct)
                .map_err(|e| format!("Decaps {} : {:?}", label, e))?;
            let d2 = t2.elapsed().as_secs_f64();

            enc_secs += d1;
            dec_secs += d2;
            samples.push((d1 + d2) * 1000.0);

            pk_bytes = pk.as_ref().len();
            ct_bytes = ct.as_ref().len();
            if ss_enc.as_ref() != ss_dec.as_ref() {
                all_ok = false;
            }
            done += 1;
        }

        let n = done.max(1) as f64;
        let res = PqcBenchmarkResult {
            id: Uuid::new_v4().to_string(),
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            algorithm: label.to_string(),
            family: "KEM".to_string(),
            iterations: done,
            keygen_ms: (kg_secs / n) * 1000.0,
            op1_label: "Encaps".to_string(),
            op1_ms: (enc_secs / n) * 1000.0,
            op2_label: "Decaps".to_string(),
            op2_ms: (dec_secs / n) * 1000.0,
            pk_bytes,
            payload_bytes: ct_bytes,
            roundtrip_ok: all_ok,
        };
        Ok(build_detailed(res, samples))
    }

    pub fn bench_sig(
        alg: oqs::sig::Algorithm,
        label: &str,
        iterations: usize,
        cancel: &AtomicBool,
    ) -> Result<PqcDetailedResult, String> {
        let sig = oqs::sig::Sig::new(alg)
            .map_err(|e| format!("Algorithme SIG {} indisponible : {:?}", label, e))?;

        let capped = if matches!(alg, oqs::sig::Algorithm::SphincsSha2256fSimple) {
            iterations.min(25)
        } else {
            iterations
        };

        let mut msg = vec![0u8; 4096];
        OsRng.fill_bytes(&mut msg);

        // Warm-up (1 tour non compté)
        if let Ok((pk, sk)) = sig.keypair() {
            if let Ok(s) = sig.sign(&msg, &sk) {
                let _ = sig.verify(&msg, &s, &pk);
            }
        }

        let mut kg_secs = 0.0_f64;
        let mut sign_secs = 0.0_f64;
        let mut verify_secs = 0.0_f64;
        let mut samples = Vec::with_capacity(capped);
        let mut pk_bytes = 0_usize;
        let mut sig_bytes = 0_usize;
        let mut all_ok = true;
        let mut done = 0_usize;

        for _ in 0..capped {
            if cancel.load(Ordering::Relaxed) {
                return Err("Annulé par l'utilisateur".to_string());
            }

            let t0 = Instant::now();
            let (pk, sk) = sig.keypair().map_err(|e| format!("Keygen {} : {:?}", label, e))?;
            kg_secs += t0.elapsed().as_secs_f64();

            let t1 = Instant::now();
            let signature = sig
                .sign(&msg, &sk)
                .map_err(|e| format!("Sign {} : {:?}", label, e))?;
            let d1 = t1.elapsed().as_secs_f64();

            let t2 = Instant::now();
            let ok = sig.verify(&msg, &signature, &pk).is_ok();
            let d2 = t2.elapsed().as_secs_f64();

            sign_secs += d1;
            verify_secs += d2;
            samples.push((d1 + d2) * 1000.0);

            pk_bytes = pk.as_ref().len();
            sig_bytes = signature.as_ref().len();
            if !ok {
                all_ok = false;
            }
            done += 1;
        }

        let n = done.max(1) as f64;
        let res = PqcBenchmarkResult {
            id: Uuid::new_v4().to_string(),
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            algorithm: label.to_string(),
            family: "SIG".to_string(),
            iterations: done,
            keygen_ms: (kg_secs / n) * 1000.0,
            op1_label: "Sign".to_string(),
            op1_ms: (sign_secs / n) * 1000.0,
            op2_label: "Verify".to_string(),
            op2_ms: (verify_secs / n) * 1000.0,
            pk_bytes,
            payload_bytes: sig_bytes,
            roundtrip_ok: all_ok,
        };
        Ok(build_detailed(res, samples))
    }

    pub fn bench_sig_aes_pipeline(
        payload_size: usize,
        label: &str,
        iterations: usize,
        cancel: &AtomicBool,
    ) -> Result<PqcDetailedResult, String> {
        let sig = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa87)
            .map_err(|e| format!("Init ML-DSA-87 impossible : {:?}", e))?;

        let mut msg = vec![0u8; payload_size];
        OsRng.fill_bytes(&mut msg);

        let mut kg_secs = 0.0_f64;
        let mut seal_secs = 0.0_f64;
        let mut open_secs = 0.0_f64;
        let mut samples = Vec::with_capacity(iterations);
        let mut pk_bytes = 0_usize;
        let mut sealed_bytes = 0_usize;
        let mut all_ok = true;
        let mut done = 0_usize;

        for _ in 0..iterations {
            if cancel.load(Ordering::Relaxed) {
                return Err("Annulé par l'utilisateur".to_string());
            }

            let t0 = Instant::now();
            let (pk, sk) = sig.keypair().map_err(|e| format!("Keygen pipeline : {:?}", e))?;
            let mut aes_key = [0u8; 32];
            let mut nonce_bytes = [0u8; 12];
            OsRng.fill_bytes(&mut aes_key);
            OsRng.fill_bytes(&mut nonce_bytes);
            kg_secs += t0.elapsed().as_secs_f64();

            // Op1 : Signature ML-DSA-87 + Surchiffrement AES-256-GCM ([len u32][sig][msg])
            let t1 = Instant::now();
            let signature = sig
                .sign(&msg, &sk)
                .map_err(|e| format!("Sign pipeline : {:?}", e))?;
            let cipher = Aes256Gcm::new_from_slice(&aes_key)
                .map_err(|_| "Init AES-256-GCM pipeline impossible".to_string())?;
            let sig_len = signature.as_ref().len() as u32;
            let mut bundle = Vec::with_capacity(4 + signature.as_ref().len() + msg.len());
            bundle.extend_from_slice(&sig_len.to_le_bytes());
            bundle.extend_from_slice(signature.as_ref());
            bundle.extend_from_slice(&msg);
            let ciphertext = cipher
                .encrypt(Nonce::from_slice(&nonce_bytes), bundle.as_slice())
                .map_err(|_| "Chiffrement AES-256-GCM pipeline échoué".to_string())?;
            let d1 = t1.elapsed().as_secs_f64();

            // Op2 : Déchiffrement AES-256-GCM + Vérification de la signature DÉCHIFFRÉE
            let t2 = Instant::now();
            let mut decrypted = cipher
                .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
                .map_err(|_| "Déchiffrement AES-256-GCM pipeline échoué".to_string())?;
            let verif_ok = if decrypted.len() >= 4 {
                let n_sig = u32::from_le_bytes([
                    decrypted[0],
                    decrypted[1],
                    decrypted[2],
                    decrypted[3],
                ]) as usize;
                if decrypted.len() == 4 + n_sig + msg.len() {
                    let dec_sig = &decrypted[4..4 + n_sig];
                    let dec_msg = &decrypted[4 + n_sig..];
                    dec_msg == msg.as_slice()
                        && sig
                            .signature_from_bytes(dec_sig)
                            .map(|sr| sig.verify(dec_msg, sr, &pk).is_ok())
                            .unwrap_or(false)
                } else {
                    false
                }
            } else {
                false
            };
            let d2 = t2.elapsed().as_secs_f64();

            seal_secs += d1;
            open_secs += d2;
            samples.push((d1 + d2) * 1000.0);
            pk_bytes = pk.as_ref().len();
            sealed_bytes = ciphertext.len();
            if !verif_ok {
                all_ok = false;
            }

            aes_key.zeroize();
            bundle.zeroize();
            decrypted.zeroize();
            done += 1;
        }

        let n = done.max(1) as f64;
        let res = PqcBenchmarkResult {
            id: Uuid::new_v4().to_string(),
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            algorithm: label.to_string(),
            family: "SIG+AES".to_string(),
            iterations: done,
            keygen_ms: (kg_secs / n) * 1000.0,
            op1_label: "Sign+AES".to_string(),
            op1_ms: (seal_secs / n) * 1000.0,
            op2_label: "Dec+Verif".to_string(),
            op2_ms: (open_secs / n) * 1000.0,
            pk_bytes,
            payload_bytes: sealed_bytes,
            roundtrip_ok: all_ok,
        };
        Ok(build_detailed(res, samples))
    }
}

enum Task {
    #[cfg(feature = "pqc")]
    Kem(oqs::kem::Algorithm, &'static str),
    #[cfg(feature = "pqc")]
    Sig(oqs::sig::Algorithm, &'static str),
    #[cfg(feature = "pqc")]
    SigAesPipeline(usize, &'static str),
    RsaOaep(usize, &'static str),
    X25519,
    Ed25519,
    Argon2id,
}

impl Task {
    fn label(&self) -> &'static str {
        match self {
            #[cfg(feature = "pqc")]
            Task::Kem(_, n) | Task::Sig(_, n) | Task::SigAesPipeline(_, n) => *n,
            Task::RsaOaep(_, n) => *n,
            Task::X25519 => "X25519 (ECDH)",
            Task::Ed25519 => "Ed25519",
            Task::Argon2id => "Argon2id (64 Mo, t=3)",
        }
    }
}

fn collect_tasks(cfg: &PqcBenchConfig) -> Vec<Task> {
    let mut tasks = Vec::new();
    #[cfg(feature = "pqc")]
    {
        if cfg.run_ml_kem_512 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::MlKem512, "ML-KEM-512"));
        }
        if cfg.run_ml_kem_768 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::MlKem768, "ML-KEM-768"));
        }
        if cfg.run_ml_kem_1024 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::MlKem1024, "ML-KEM-1024"));
        }
        if cfg.run_hqc_256 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::Hqc256, "HQC-256"));
        }
        if cfg.run_ntru_sntrup761 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::NtruPrimeSntrup761, "NTRU-Prime (sntrup761)"));
        }
        if cfg.run_frodo_640 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::FrodoKem640Aes, "FrodoKEM-640-AES"));
        }
        if cfg.run_frodo_976 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::FrodoKem976Aes, "FrodoKEM-976-AES"));
        }
        if cfg.run_frodo_1344 {
            tasks.push(Task::Kem(oqs::kem::Algorithm::FrodoKem1344Aes, "FrodoKEM-1344-AES"));
        }
        if cfg.run_ml_dsa_44 {
            tasks.push(Task::Sig(oqs::sig::Algorithm::MlDsa44, "ML-DSA-44"));
        }
        if cfg.run_ml_dsa_65 {
            tasks.push(Task::Sig(oqs::sig::Algorithm::MlDsa65, "ML-DSA-65"));
        }
        if cfg.run_ml_dsa_87 {
            tasks.push(Task::Sig(oqs::sig::Algorithm::MlDsa87, "ML-DSA-87"));
        }
        if cfg.run_falcon_1024 {
            tasks.push(Task::Sig(oqs::sig::Algorithm::Falcon1024, "Falcon-1024"));
        }
        if cfg.run_sphincs_sha2_256f {
            tasks.push(Task::Sig(oqs::sig::Algorithm::SphincsSha2256fSimple, "SPHINCS+-SHA2-256f"));
        }
        if cfg.run_sig_aes_pipeline {
            tasks.push(Task::SigAesPipeline(64 * 1024, "ML-DSA-87 + AES-256-GCM (64 Ko)"));
        }
        if cfg.run_sig_aes_pipeline_1mb {
            tasks.push(Task::SigAesPipeline(1024 * 1024, "ML-DSA-87 + AES-256-GCM (1 Mo)"));
        }
    }
    if cfg.run_rsa_2048 {
        tasks.push(Task::RsaOaep(2048, "RSA-2048 (OAEP)"));
    }
    if cfg.run_rsa_3072 {
        tasks.push(Task::RsaOaep(3072, "RSA-3072 (OAEP)"));
    }
    if cfg.run_rsa_4096 {
        tasks.push(Task::RsaOaep(4096, "RSA-4096 (OAEP)"));
    }
    if cfg.run_x25519 {
        tasks.push(Task::X25519);
    }
    if cfg.run_ed25519 {
        tasks.push(Task::Ed25519);
    }
    if cfg.run_argon2id {
        tasks.push(Task::Argon2id);
    }
    tasks
}

fn execute_task(task: &Task, iters: usize, cancel: &AtomicBool) -> Result<PqcDetailedResult, String> {
    match task {
        #[cfg(feature = "pqc")]
        Task::Kem(alg, n) => pqc_engine::bench_kem(*alg, n, iters, cancel),
        #[cfg(feature = "pqc")]
        Task::Sig(alg, n) => pqc_engine::bench_sig(*alg, n, iters, cancel),
        #[cfg(feature = "pqc")]
        Task::SigAesPipeline(sz, n) => pqc_engine::bench_sig_aes_pipeline(*sz, n, iters, cancel),
        Task::RsaOaep(bits, n) => bench_rsa_oaep(*bits, n, iters, cancel),
        Task::X25519 => bench_x25519(iters, cancel),
        Task::Ed25519 => bench_ed25519(iters, cancel),
        Task::Argon2id => bench_argon2id(iters, cancel),
    }
}

pub fn run_headless_suite(cfg: &PqcBenchConfig) -> Vec<PqcDetailedResult> {
    #[cfg(feature = "pqc")]
    oqs::init();

    let iters = cfg.iterations.clamp(1, 500);
    let cancel = AtomicBool::new(false);
    let mut detailed = Vec::new();

    for task in collect_tasks(cfg) {
        match execute_task(&task, iters, &cancel) {
            Ok(d) => detailed.push(d),
            Err(e) => eprintln!("[ERREUR {}] {}", task.label(), e),
        }
    }
    detailed
}

pub fn spawn_pqc_benchmark(
    cfg: PqcBenchConfig,
    state: Arc<Mutex<PqcWorkerState>>,
    cancel: Arc<AtomicBool>,
) {
    cancel.store(false, Ordering::Relaxed);
    {
        let mut st = state.lock().unwrap();
        st.running = true;
        st.progress = 0.0;
        st.results.clear();
        st.current_step = "Initialisation banc PQC / Classique / KDF...".to_string();
    }

    thread::spawn(move || {
        #[cfg(feature = "pqc")]
        oqs::init();

        let iters = cfg.iterations.clamp(1, 500);
        let tasks = collect_tasks(&cfg);
        let total = tasks.len().max(1) as f32;
        let mut detailed_batch = Vec::new();

        for (idx, task) in tasks.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let name = task.label();
            {
                let mut st = state.lock().unwrap();
                st.current_step = format!("Benchmark {} ({} itérations + warm-up)...", name, iters);
                st.progress = idx as f32 / total;
                st.push_log(format!("--- [{}] Démarrage ({} itérations) ---", name, iters));
            }

            let res = execute_task(task, iters, &cancel);
            let mut st = state.lock().unwrap();
            match res {
                Ok(d) => {
                    let r = &d.result;
                    st.push_log(format!(
                        "[{}] KG {:.3} ms | {} {:.3} ms | {} {:.3} ms | p50 {:.3} / p95 {:.3} / p99 {:.3} ms | PK {}o + CT/Sig {}o ({:.1} Mo/100k) | {}",
                        r.algorithm,
                        r.keygen_ms,
                        r.op1_label,
                        r.op1_ms,
                        r.op2_label,
                        r.op2_ms,
                        d.p50_cycle_ms,
                        d.p95_cycle_ms,
                        d.p99_cycle_ms,
                        r.pk_bytes,
                        r.payload_bytes,
                        d.mb_per_100k_ops,
                        if r.roundtrip_ok { "100 % OK" } else { "ÉCHEC" }
                    ));
                    st.results.push(r.clone());
                    st.pending_results.push(r.clone());
                    detailed_batch.push(d);
                }
                Err(e) => {
                    st.push_log(format!("[{}] {}", name, e));
                }
            }
        }

        let ratios = compute_dsi_ratios(&detailed_batch);
        let mut st = state.lock().unwrap();
        if !ratios.is_empty() {
            st.push_log("=== SYNTHÈSE DSI : RATIOS PQC vs CLASSIQUE (médiane p50 & volumétrie) ===");
            for r in &ratios {
                st.push_log(format!(
                    "[{}] {} vs {} -> latence x{:.2} ({:.3} vs {:.3} ms) | octets x{:.1} ({} vs {} o)",
                    r.category,
                    r.pqc_algorithm,
                    r.classical_baseline,
                    r.latency_ratio_vs_baseline,
                    r.pqc_cycle_p50_ms,
                    r.baseline_cycle_p50_ms,
                    r.size_ratio_vs_baseline,
                    r.pqc_wire_bytes,
                    r.baseline_wire_bytes
                ));
            }
        }
        st.progress = 1.0;
        st.current_step = if cancel.load(Ordering::Relaxed) {
            "Benchmark PQC / Classique annulé".to_string()
        } else {
            "Benchmark PQC / Classique / KDF terminé et enregistré dans SQLite".to_string()
        };
        st.running = false;
    });
}
