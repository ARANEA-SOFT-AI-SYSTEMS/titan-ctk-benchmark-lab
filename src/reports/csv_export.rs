use crate::models::benchmark::BenchmarkResult;
use crate::reports::signature::sign_payload;
use chrono::Local;
use csv::Writer;
use std::fs;
use std::path::{Path, PathBuf};

pub fn export_signed_csv(
    results: &[BenchmarkResult],
    reports_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(reports_dir)?;
    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let csv_path = reports_dir.join(format!("titan_report_{}.csv", stamp));

    {
        let mut writer = Writer::from_path(&csv_path)?;
        for item in results {
            writer.serialize(item)?;
        }
        writer.flush()?;
    }

    let raw_csv = fs::read(&csv_path)?;
    let sig = sign_payload(&raw_csv);
    let sig_path = reports_dir.join(format!("titan_report_{}.csv.sig.txt", stamp));
    let mut sig_content = format!(
        "TITAN CTK BENCHMARK LAB v{} — ARANEA SOFT & AI SYSTEMS\nFile: {}\nAlgorithm: {}\nSHA-256: {}\nBLAKE3: {}\n",
        env!("CARGO_PKG_VERSION"),
        csv_path.file_name().unwrap_or_default().to_string_lossy(),
        sig.algorithm,
        sig.sha256,
        sig.blake3
    );
    if let (Some(pk_h), Some(pk_hex), Some(sig_hex)) = (
        sig.pqc_public_key_sha256,
        sig.pqc_public_key_hex,
        sig.pqc_signature_hex,
    ) {
        sig_content.push_str(&format!(
            "ML-DSA-87 PK-SHA256: {}\nML-DSA-87 PK-HEX: {}\nML-DSA-87 SIG-HEX: {}\n",
            pk_h, pk_hex, sig_hex
        ));
    }
    fs::write(sig_path, sig_content)?;
    Ok(csv_path)
}
