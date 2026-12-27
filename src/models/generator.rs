use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataMode {
    FastRandom,
    CryptoRandom,
    Zeroes,
}

impl DataMode {
    pub fn label(self) -> &'static str {
        match self {
            DataMode::FastRandom => "Aléatoire rapide (SplitMix64 multi-thread)",
            DataMode::CryptoRandom => "Aléatoire cryptographique (OsRng)",
            DataMode::Zeroes => "Zéros (test débit brut SSD/NVMe)",
        }
    }

    pub fn short_code(self) -> &'static str {
        match self {
            DataMode::FastRandom => "FastRandom",
            DataMode::CryptoRandom => "CryptoRandom",
            DataMode::Zeroes => "Zeroes",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeUnit {
    MB,
    GB,
}

impl SizeUnit {
    pub fn label(self) -> &'static str {
        match self {
            SizeUnit::MB => "Mo",
            SizeUnit::GB => "Go",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileJob {
    pub filename: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct GenerationConfig {
    pub output_dir: PathBuf,
    pub jobs: Vec<FileJob>,
    pub mode: DataMode,
    pub compute_sha256: bool,
    pub compute_blake3: bool,
    pub verify_read_back: bool,
}
