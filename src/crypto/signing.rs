use crate::crypto::hashing::{blake3_hex, sha256_hex};
use crate::i18n::tr;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSignature {
    pub algorithm: String,
    pub sha256: String,
    pub blake3: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_public_key_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_public_key_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_signature_hex: Option<String>,
}

fn canonical_signing_input(sha256: &str, blake3: &str) -> String {
    format!("TITAN-CTK-LAB-SIG-V1|sha256={}|blake3={}", sha256, blake3)
}

#[cfg(feature = "pqc")]
fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{:02x}", b);
    }
    out
}

#[cfg(feature = "pqc")]
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err("Longueur hexadécimale impaire".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| format!("Hex invalide à l'offset {}", i))?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(feature = "pqc")]
fn session_mldsa87_keypair() -> Option<&'static (Vec<u8>, Vec<u8>)> {
    use std::sync::OnceLock;
    static SESSION_KEYPAIR: OnceLock<Option<(Vec<u8>, Vec<u8>)>> = OnceLock::new();
    SESSION_KEYPAIR
        .get_or_init(|| {
            oqs::init();
            let sig = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa87).ok()?;
            let (pk, sk) = sig.keypair().ok()?;
            Some((pk.as_ref().to_vec(), sk.as_ref().to_vec()))
        })
        .as_ref()
}

#[cfg(feature = "pqc")]
fn sign_mldsa87_digest(signing_input: &[u8]) -> Option<(String, String, String)> {
    let (pk_bytes, sk_bytes) = session_mldsa87_keypair()?;
    let sig = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa87).ok()?;
    let sk_ref = sig.secret_key_from_bytes(sk_bytes)?;
    let signature = sig.sign(signing_input, sk_ref).ok()?;
    Some((
        sha256_hex(pk_bytes),
        bytes_to_hex(pk_bytes),
        bytes_to_hex(signature.as_ref()),
    ))
}

pub fn sign_payload(payload: &[u8]) -> ReportSignature {
    let sha256 = sha256_hex(payload);
    let blake3 = blake3_hex(payload);

    #[cfg(feature = "pqc")]
    {
        let input = canonical_signing_input(&sha256, &blake3);
        if let Some((pk_sha256, pk_hex, sig_hex)) = sign_mldsa87_digest(input.as_bytes()) {
            return ReportSignature {
                algorithm: tr("SHA-256 + BLAKE3 + ML-DSA-87 (clé locale de session)", "SHA-256 + BLAKE3 + ML-DSA-87 (local session key)").to_string(),
                sha256,
                blake3,
                pqc_public_key_sha256: Some(pk_sha256),
                pqc_public_key_hex: Some(pk_hex),
                pqc_signature_hex: Some(sig_hex),
            };
        }
    }

    ReportSignature {
        algorithm: tr("SHA-256 + BLAKE3 (empreinte d'intégrité)", "SHA-256 + BLAKE3 (integrity digest)").to_string(),
        sha256,
        blake3,
        pqc_public_key_sha256: None,
        pqc_public_key_hex: None,
        pqc_signature_hex: None,
    }
}

pub fn verify_detached_sig_file(target_path: &Path, sig_path: &Path) -> Result<String, String> {
    let raw = fs::read(target_path)
        .map_err(|e| format!("Lecture impossible de {} : {}", target_path.display(), e))?;
    let sig_txt = fs::read_to_string(sig_path)
        .map_err(|e| format!("Lecture impossible de {} : {}", sig_path.display(), e))?;

    let (mut exp_sha, mut exp_b3, mut pk_sha, mut pk_hex, mut sig_hex) =
        (None, None, None, None, None);

    for line in sig_txt.lines() {
        if let Some((k, v)) = line.trim().split_once(':') {
            let val = v.trim().to_string();
            match k.trim() {
                "SHA-256" | "PDF SHA-256" => exp_sha = Some(val),
                "BLAKE3" | "PDF BLAKE3" => exp_b3 = Some(val),
                "ML-DSA-87 PK-SHA256" => pk_sha = Some(val),
                "ML-DSA-87 PK-HEX" => pk_hex = Some(val),
                "ML-DSA-87 SIG-HEX" => sig_hex = Some(val),
                _ => {}
            }
        }
    }

    let actual_sha = sha256_hex(&raw);
    let actual_b3 = blake3_hex(&raw);
    let exp_sha = exp_sha.ok_or("Champ SHA-256 absent du fichier .sig.txt")?;
    let exp_b3 = exp_b3.ok_or("Champ BLAKE3 absent du fichier .sig.txt")?;

    if !actual_sha.eq_ignore_ascii_case(&exp_sha) {
        return Err(format!("ÉCHEC SHA-256 : attendu {}, obtenu {}", exp_sha, actual_sha));
    }
    if !actual_b3.eq_ignore_ascii_case(&exp_b3) {
        return Err(format!("ÉCHEC BLAKE3 : attendu {}, obtenu {}", exp_b3, actual_b3));
    }

    #[cfg(feature = "pqc")]
    if let (Some(pkh), Some(sh)) = (pk_hex, sig_hex) {
        let pk_bytes = hex_to_bytes(&pkh)?;
        let sig_bytes = hex_to_bytes(&sh)?;
        if let Some(exp_pk_h) = pk_sha {
            if !sha256_hex(&pk_bytes).eq_ignore_ascii_case(&exp_pk_h) {
                return Err("ÉCHEC : empreinte SHA-256 clé publique ML-DSA-87 incohérente".into());
            }
        }
        oqs::init();
        let verifier = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa87)
            .map_err(|e| format!("Init ML-DSA-87 impossible : {:?}", e))?;
        let pk_ref = verifier.public_key_from_bytes(&pk_bytes).ok_or("Clé publique invalide")?;
        let sig_ref = verifier.signature_from_bytes(&sig_bytes).ok_or("Signature invalide")?;
        let input = canonical_signing_input(&actual_sha, &actual_b3);
        verifier
            .verify(input.as_bytes(), sig_ref, pk_ref)
            .map_err(|_| "ÉCHEC : signature post-quantique ML-DSA-87 invalide".to_string())?;
        return Ok(format!(
            "VALIDE — SHA-256 OK, BLAKE3 OK, signature ML-DSA-87 vérifiée ({} octets).",
            raw.len()
        ));
    }

    Ok(format!(
        "VALIDE (condensats seuls) — SHA-256 OK, BLAKE3 OK ({} octets).",
        raw.len()
    ))
}
