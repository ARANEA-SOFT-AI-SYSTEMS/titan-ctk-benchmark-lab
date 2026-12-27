use crate::models::generator::DataMode;
use rand::rngs::OsRng;
use rand::RngCore;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use sysinfo::Disks;
use zeroize::Zeroize;

pub const CHUNK_SIZE: usize = 8 * 1024 * 1024; // 8 MiB
pub const DISK_SAFETY_MARGIN_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

pub struct FileGenerationReport {
    pub write_speed_mb_s: f64,
    pub read_speed_mb_s: f64,
    pub elapsed_secs: f64,
    pub sha256: Option<String>,
    pub blake3: Option<String>,
    pub integrity_ok: bool,
    pub cancelled: bool,
}

pub fn available_disk_space(target_dir: &Path) -> Option<u64> {
    let probe = if target_dir.exists() {
        fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf())
    } else {
        target_dir
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .unwrap_or_else(|| target_dir.to_path_buf())
    };

    let disks = Disks::new_with_refreshed_list();
    let mut best: Option<(usize, u64)> = None;

    for disk in disks.list() {
        let mount = disk.mount_point();
        if probe.starts_with(mount) {
            let depth = mount.as_os_str().len();
            if best.map_or(true, |(best_depth, _)| depth > best_depth) {
                best = Some((depth, disk.available_space()));
            }
        }
    }

    best.map(|(_, bytes)| bytes)
}

fn fill_fast_random(buf: &mut [u8], base_seed: u64) {
    buf.par_chunks_mut(1024 * 1024)
        .enumerate()
        .for_each(|(idx, chunk)| {
            let mut state = base_seed
                .wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut i = 0;
            while i + 8 <= chunk.len() {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                chunk[i..i + 8].copy_from_slice(&z.to_le_bytes());
                i += 8;
            }
            if i < chunk.len() {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let tail = state.to_le_bytes();
                let rem = chunk.len() - i;
                chunk[i..].copy_from_slice(&tail[..rem]);
            }
        });
}

fn fill_crypto_random(buf: &mut [u8]) {
    buf.par_chunks_mut(1024 * 1024).for_each(|chunk| {
        let mut rng = OsRng;
        rng.fill_bytes(chunk);
    });
}

pub fn generate_and_verify<F>(
    path: &Path,
    size_bytes: u64,
    mode: DataMode,
    compute_sha256: bool,
    compute_blake3: bool,
    verify_read_back: bool,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<FileGenerationReport, String>
where
    F: FnMut(f32, f64, bool),
{
    let total_start = Instant::now();
    let file = File::create(path).map_err(|e| format!("Création fichier impossible : {}", e))?;
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, file);

    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut sha_write = if compute_sha256 {
        Some(Sha256::new())
    } else {
        None
    };
    let mut b3_write = if compute_blake3 {
        Some(blake3::Hasher::new())
    } else {
        None
    };

    let mut written: u64 = 0;
    let mut seed: u64 = OsRng.next_u64();
    let write_start = Instant::now();

    while written < size_bytes {
        if cancel.load(Ordering::Relaxed) {
            drop(writer);
            buffer.zeroize();
            let _ = fs::remove_file(path);
            return Ok(FileGenerationReport {
                write_speed_mb_s: 0.0,
                read_speed_mb_s: 0.0,
                elapsed_secs: total_start.elapsed().as_secs_f64(),
                sha256: None,
                blake3: None,
                integrity_ok: false,
                cancelled: true,
            });
        }

        let remaining = (size_bytes - written) as usize;
        let to_write = remaining.min(CHUNK_SIZE);
        let slice = &mut buffer[..to_write];

        match mode {
            DataMode::FastRandom => {
                seed = seed.wrapping_add(0xD1B5_4A32_D192_ED03);
                fill_fast_random(slice, seed);
            }
            DataMode::CryptoRandom => {
                fill_crypto_random(slice);
            }
            DataMode::Zeroes => {}
        }

        writer
            .write_all(slice)
            .map_err(|e| format!("Erreur d'écriture disque : {}", e))?;

        if let Some(h) = &mut sha_write {
            h.update(&*slice);
        }
        if let Some(h) = &mut b3_write {
            h.update(&*slice);
        }

        written += to_write as u64;
        let elapsed_w = write_start.elapsed().as_secs_f64().max(0.0001);
        let speed_mb_s = (written as f64 / (1024.0 * 1024.0)) / elapsed_w;
        let frac = if verify_read_back {
            0.5 * (written as f32 / size_bytes.max(1) as f32)
        } else {
            written as f32 / size_bytes.max(1) as f32
        };
        on_progress(frac, speed_mb_s, false);
    }

    writer
        .flush()
        .map_err(|e| format!("Erreur flush disque : {}", e))?;
    let file_inner = writer
        .into_inner()
        .map_err(|e| format!("Erreur fermeture buffer : {}", e))?;
    let _ = file_inner.sync_all();

    let write_elapsed = write_start.elapsed().as_secs_f64().max(0.0001);
    let write_speed_mb_s = (size_bytes as f64 / (1024.0 * 1024.0)) / write_elapsed;

    let sha256_hex = sha_write.map(|h| format!("{:x}", h.finalize()));
    let blake3_hex = b3_write.map(|h| h.finalize().to_hex().to_string());

    let mut read_speed_mb_s = 0.0;
    let mut integrity_ok = true;

    if verify_read_back {
        let read_file =
            File::open(path).map_err(|e| format!("Ouverture lecture impossible : {}", e))?;
        let mut reader = BufReader::with_capacity(CHUNK_SIZE, read_file);
        let mut sha_read = if compute_sha256 {
            Some(Sha256::new())
        } else {
            None
        };
        let mut b3_read = if compute_blake3 {
            Some(blake3::Hasher::new())
        } else {
            None
        };

        let mut total_read: u64 = 0;
        let read_start = Instant::now();

        loop {
            if cancel.load(Ordering::Relaxed) {
                buffer.zeroize();
                return Ok(FileGenerationReport {
                    write_speed_mb_s,
                    read_speed_mb_s: 0.0,
                    elapsed_secs: total_start.elapsed().as_secs_f64(),
                    sha256: sha256_hex,
                    blake3: blake3_hex,
                    integrity_ok: false,
                    cancelled: true,
                });
            }

            let n = reader
                .read(&mut buffer)
                .map_err(|e| format!("Erreur de lecture disque : {}", e))?;
            if n == 0 {
                break;
            }

            let slice = &buffer[..n];
            if let Some(h) = &mut sha_read {
                h.update(slice);
            }
            if let Some(h) = &mut b3_read {
                h.update(slice);
            }

            total_read += n as u64;
            let elapsed_r = read_start.elapsed().as_secs_f64().max(0.0001);
            let speed_r = (total_read as f64 / (1024.0 * 1024.0)) / elapsed_r;
            let frac = 0.5 + 0.5 * (total_read as f32 / size_bytes.max(1) as f32);
            on_progress(frac, speed_r, true);
        }

        let read_elapsed = read_start.elapsed().as_secs_f64().max(0.0001);
        read_speed_mb_s = (total_read as f64 / (1024.0 * 1024.0)) / read_elapsed;

        if total_read != size_bytes {
            integrity_ok = false;
        }
        if let (Some(expected), Some(h)) = (&sha256_hex, sha_read) {
            if format!("{:x}", h.finalize()) != *expected {
                integrity_ok = false;
            }
        }
        if let (Some(expected), Some(h)) = (&blake3_hex, b3_read) {
            if h.finalize().to_hex().to_string() != *expected {
                integrity_ok = false;
            }
        }
    }

    buffer.zeroize();

    Ok(FileGenerationReport {
        write_speed_mb_s,
        read_speed_mb_s,
        elapsed_secs: total_start.elapsed().as_secs_f64(),
        sha256: sha256_hex,
        blake3: blake3_hex,
        integrity_ok,
        cancelled: false,
    })
}
