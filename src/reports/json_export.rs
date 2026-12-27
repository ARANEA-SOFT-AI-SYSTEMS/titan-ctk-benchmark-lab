use crate::models::benchmark::{
    BenchmarkResult, CryptoBenchmarkResult, PqcBenchmarkResult, StressBenchmarkResult,
};
use crate::reports::signature::{sign_payload, ReportSignature};
use chrono::Local;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
struct SignedJsonReport<'a> {
    product: &'static str,
    subtitle: &'static str,
    vendor: &'static str,
    exported_at: String,
    total_benchmarks: usize,
    total_crypto_benchmarks: usize,
    total_pqc_benchmarks: usize,
    total_stress_benchmarks: usize,
    data_forge_results: &'a [BenchmarkResult],
    crypto_results: &'a [CryptoBenchmarkResult],
    pqc_results: &'a [PqcBenchmarkResult],
    stress_results: &'a [StressBenchmarkResult],
    signature: ReportSignature,
}

pub fn export_signed_json(
    results: &[BenchmarkResult],
    crypto_results: &[CryptoBenchmarkResult],
    pqc_results: &[PqcBenchmarkResult],
    stress_results: &[StressBenchmarkResult],
    reports_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(reports_dir)?;
    let canonical = serde_json::to_vec(&(results, crypto_results, pqc_results, stress_results))?;
    let signature = sign_payload(&canonical);

    let report = SignedJsonReport {
        product: concat!("TITAN CTK BENCHMARK LAB v", env!("CARGO_PKG_VERSION")),
        subtitle: "Advanced Cryptographic Benchmarking & Validation Platform",
        vendor: "ARANEA SOFT & AI SYSTEMS",
        exported_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        total_benchmarks: results.len(),
        total_crypto_benchmarks: crypto_results.len(),
        total_pqc_benchmarks: pqc_results.len(),
        total_stress_benchmarks: stress_results.len(),
        data_forge_results: results,
        crypto_results,
        pqc_results,
        stress_results,
        signature,
    };

    let filename = format!("titan_report_{}.json", Local::now().format("%Y%m%d_%H%M%S"));
    let path = reports_dir.join(filename);
    fs::write(&path, serde_json::to_string_pretty(&report)?)?;
    Ok(path)
}
