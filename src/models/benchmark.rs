use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub id: String,
    pub timestamp: String,
    pub filename: String,
    pub mode: String,
    pub file_size_gb: f64,
    pub write_speed_mb_s: f64,
    pub read_speed_mb_s: f64,
    pub elapsed_secs: f64,
    pub cpu_usage: f32,
    pub ram_usage_mb: u64,
    pub sha256: Option<String>,
    pub blake3: Option<String>,
    pub integrity_ok: bool,
    pub ctk_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoBenchmarkResult {
    pub id: String,
    pub timestamp: String,
    pub algorithm: String,
    pub filename: String,
    pub file_size_mb: f64,
    pub encrypt_speed_mb_s: f64,
    pub decrypt_speed_mb_s: f64,
    pub encrypt_secs: f64,
    pub decrypt_secs: f64,
    pub roundtrip_ok: bool,
    pub source_blake3: String,
    pub restored_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcBenchmarkResult {
    pub id: String,
    pub timestamp: String,
    pub algorithm: String,
    pub family: String,
    pub iterations: usize,
    pub keygen_ms: f64,
    pub op1_label: String,
    pub op1_ms: f64,
    pub op2_label: String,
    pub op2_ms: f64,
    pub pk_bytes: usize,
    pub payload_bytes: usize,
    pub roundtrip_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StressBenchmarkResult {
    pub id: String,
    pub timestamp: String,
    pub mode: String,
    pub cipher: String,
    pub files_processed: u64,
    pub total_mb: f64,
    pub cycles_completed: u64,
    pub elapsed_secs: f64,
    pub files_per_sec: f64,
    pub throughput_mb_s: f64,
    pub avg_latency_ms: f64,
    pub max_latency_ms: f64,
    pub peak_ram_mb: f64,
    pub ram_delta_mb: f64,
    pub errors_count: u64,
    pub passed: bool,
}
