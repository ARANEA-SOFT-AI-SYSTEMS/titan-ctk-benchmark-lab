use crate::generator::file_generator::{available_disk_space, DISK_SAFETY_MARGIN_BYTES};
use crate::models::benchmark::StressBenchmarkResult;
use chrono::Local;
use rand::rngs::OsRng;
use rand::RngCore;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{get_current_pid, ProcessesToUpdate, System};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StressMode {
    TortureFiles,
    EnduranceLoop,
}

impl StressMode {
    pub fn short_label(self) -> &'static str {
        match self {
            StressMode::TortureFiles => "Crypto Torture",
            StressMode::EnduranceLoop => "Endurance Lab",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StressCipher {
    Aes256Gcm,
    CtkHybrid,
}

impl StressCipher {
    pub fn label(self) -> &'static str {
        match self {
            StressCipher::Aes256Gcm => "AES-256-GCM",
            StressCipher::CtkHybrid => "CTK Hybrid (KDF+AES-256-GCM)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StressConfig {
    pub mode: StressMode,
    pub cipher: StressCipher,
    pub work_dir: PathBuf,
    pub file_count: usize,
    pub file_size_kb: usize,
    pub mixed_sizes: bool,
    pub parallel_workers: bool,
    pub keep_until_batch_end: bool,
    pub endurance_minutes: u64,
    pub endurance_cycle_files: usize,
    pub endurance_payload_mb: u64,
}

#[derive(Default)]
pub struct StressWorkerState {
    pub running: bool,
    pub progress: f32,
    pub status_text: String,
    pub elapsed_secs: f64,
    pub files_processed: u64,
    pub bytes_processed: u64,
    pub cycles_completed: u64,
    pub errors_count: u64,
    pub current_files_per_sec: f64,
    pub current_throughput_mb_s: f64,
    pub avg_file_latency_ms: f64,
    pub max_file_latency_ms: f64,
    pub cpu_usage_pct: f32,
    pub sys_ram_used_gb: f64,
    pub sys_ram_total_gb: f64,
    pub proc_ram_mb: f64,
    pub baseline_proc_ram_mb: Option<f64>,
    pub peak_proc_ram_mb: f64,
    pub cpu_series: Vec<[f64; 2]>,
    pub proc_ram_series: Vec<[f64; 2]>,
    pub rate_series: Vec<[f64; 2]>,
    pub logs: Vec<String>,
    pub pending_results: Vec<StressBenchmarkResult>,
}

impl StressWorkerState {
    pub fn push_log(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{}] {}", ts, msg.into()));
        if self.logs.len() > 250 {
            let excess = self.logs.len() - 250;
            self.logs.drain(0..excess);
        }
    }
}

struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fill_prng(buf: &mut [u8], mut state: u64) {
    let mut i = 0;
    while i + 8 <= buf.len() {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        buf[i..i + 8].copy_from_slice(&z.to_le_bytes());
        i += 8;
    }
    if i < buf.len() {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let tail = state.to_le_bytes();
        let rem = buf.len() - i;
        buf[i..].copy_from_slice(&tail[..rem]);
    }
}

mod cipher_ops {
    use super::StressCipher;
    use zeroize::Zeroize;

    fn aes_enc(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; 16], String> {
        use aes_gcm::aead::AeadInPlace;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| "Init AES-256-GCM impossible".to_string())?;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, data)
            .map_err(|_| "Erreur chiffrement AES-256-GCM".to_string())?;
        let mut out = [0u8; 16];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    fn aes_dec(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), String> {
        use aes_gcm::aead::AeadInPlace;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};

        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| "Init AES-256-GCM impossible".to_string())?;
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, data, Tag::from_slice(tag))
            .map_err(|_| "Échec authentification AES-256-GCM".to_string())
    }

    fn ctk_derive_subkey(master: &[u8; 32], seq: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(master);
        hasher.update(b"ARANEA_TITAN_STRESS_CTK_SUBKEY_V1");
        hasher.update(&seq.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn encrypt_buffer(
        cipher: StressCipher,
        master_key: &[u8; 32],
        seq: u64,
        data: &mut [u8],
    ) -> Result<[u8; 16], String> {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(b"TTN1");
        nonce[4..12].copy_from_slice(&seq.to_le_bytes());
        let aad = seq.to_le_bytes();

        match cipher {
            StressCipher::Aes256Gcm => aes_enc(master_key, &nonce, &aad, data),
            StressCipher::CtkHybrid => {
                let mut subkey = ctk_derive_subkey(master_key, seq);
                let res = aes_enc(&subkey, &nonce, &aad, data);
                subkey.zeroize();
                res
            }
        }
    }

    pub fn decrypt_buffer(
        cipher: StressCipher,
        master_key: &[u8; 32],
        seq: u64,
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), String> {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(b"TTN1");
        nonce[4..12].copy_from_slice(&seq.to_le_bytes());
        let aad = seq.to_le_bytes();

        match cipher {
            StressCipher::Aes256Gcm => aes_dec(master_key, &nonce, &aad, data, tag),
            StressCipher::CtkHybrid => {
                let mut subkey = ctk_derive_subkey(master_key, seq);
                let res = aes_dec(&subkey, &nonce, &aad, data, tag);
                subkey.zeroize();
                res
            }
        }
    }
}

fn torture_single_file(
    root: &Path,
    idx: usize,
    base_seed: u64,
    size_bytes: usize,
    cipher: StressCipher,
    master_key: &[u8; 32],
    keep_until_end: bool,
) -> Result<(u64, u64), String> {
    let t0 = Instant::now();
    let bucket_dir = root.join(format!("b_{:02}", idx / 500));
    let plain_path = bucket_dir.join(format!("f_{:05}.bin", idx));
    let enc_path = bucket_dir.join(format!("f_{:05}.ctk", idx));

    let mut plain = vec![0u8; size_bytes];
    fill_prng(
        &mut plain,
        base_seed.wrapping_add((idx as u64).wrapping_mul(0xD1B5_4A32_D192_ED03)),
    );
    let expected_hash = blake3::hash(&plain);

    fs::write(&plain_path, &plain).map_err(|e| format!("Écriture f_{} : {}", idx, e))?;
    let mut working = fs::read(&plain_path).map_err(|e| format!("Lecture f_{} : {}", idx, e))?;

    let tag = cipher_ops::encrypt_buffer(cipher, master_key, idx as u64, &mut working)?;
    let mut sealed = Vec::with_capacity(16 + working.len());
    sealed.extend_from_slice(&tag);
    sealed.extend_from_slice(&working);
    fs::write(&enc_path, &sealed).map_err(|e| format!("Écriture .ctk f_{} : {}", idx, e))?;

    let raw_enc = fs::read(&enc_path).map_err(|e| format!("Lecture .ctk f_{} : {}", idx, e))?;
    if raw_enc.len() < 16 {
        return Err(format!("Conteneur tronqué sur f_{}", idx));
    }
    let mut read_tag = [0u8; 16];
    read_tag.copy_from_slice(&raw_enc[..16]);
    let mut restored = raw_enc[16..].to_vec();
    cipher_ops::decrypt_buffer(cipher, master_key, idx as u64, &mut restored, &read_tag)?;

    let restored_hash = blake3::hash(&restored);
    if restored_hash != expected_hash {
        return Err(format!("CORRUPTION BLAKE3 sur f_{}", idx));
    }

    plain.zeroize();
    working.zeroize();
    restored.zeroize();

    if !keep_until_end {
        let _ = fs::remove_file(&plain_path);
        let _ = fs::remove_file(&enc_path);
    }

    let lat_us = t0.elapsed().as_micros() as u64;
    Ok((size_bytes as u64, lat_us))
}

fn run_endurance_stream_block(
    root: &Path,
    cycle: u64,
    payload_mb: u64,
    cipher: StressCipher,
    master_key: &[u8; 32],
    cancel: &AtomicBool,
    bytes_counter: &AtomicU64,
) -> Result<(), String> {
    let chunk_size = 4 * 1024 * 1024_usize;
    let total_bytes = payload_mb.max(4) * 1024 * 1024;
    let file_path = root.join(format!("endurance_cycle_{}.ctk", cycle));

    let mut plain = vec![0u8; chunk_size];
    let mut processed: u64 = 0;
    let mut seq: u64 = cycle.wrapping_mul(100_000);

    while processed < total_bytes {
        if cancel.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&file_path);
            plain.zeroize();
            return Ok(());
        }
        let step = ((total_bytes - processed) as usize).min(chunk_size);
        let slice = &mut plain[..step];
        fill_prng(slice, seq.wrapping_add(0x1234_5678_9ABC_DEF0));
        let expected = blake3::hash(slice);

        let tag = cipher_ops::encrypt_buffer(cipher, master_key, seq, slice)?;
        fs::write(&file_path, &*slice).map_err(|e| format!("Endurance write : {}", e))?;
        let mut back = fs::read(&file_path).map_err(|e| format!("Endurance read : {}", e))?;
        cipher_ops::decrypt_buffer(cipher, master_key, seq, &mut back, &tag)?;

        if blake3::hash(&back) != expected {
            let _ = fs::remove_file(&file_path);
            plain.zeroize();
            back.zeroize();
            return Err(format!("CORRUPTION Endurance au cycle {} bloc {}", cycle, seq));
        }

        back.zeroize();
        processed += step as u64;
        seq += 1;
        bytes_counter.fetch_add(step as u64, Ordering::Relaxed);
    }

    plain.zeroize();
    let _ = fs::remove_file(&file_path);
    Ok(())
}

pub fn spawn_stress_test(
    cfg: StressConfig,
    state: Arc<Mutex<StressWorkerState>>,
    cancel: Arc<AtomicBool>,
) {
    cancel.store(false, Ordering::Relaxed);

    {
        let mut st = state.lock().unwrap();
        st.running = true;
        st.progress = 0.0;
        st.status_text = "Initialisation du banc Stress Lab...".to_string();
        st.elapsed_secs = 0.0;
        st.files_processed = 0;
        st.bytes_processed = 0;
        st.cycles_completed = 0;
        st.errors_count = 0;
        st.current_files_per_sec = 0.0;
        st.current_throughput_mb_s = 0.0;
        st.avg_file_latency_ms = 0.0;
        st.max_file_latency_ms = 0.0;
        st.baseline_proc_ram_mb = None;
        st.peak_proc_ram_mb = 0.0;
        st.cpu_series.clear();
        st.proc_ram_series.clear();
        st.rate_series.clear();
    }

    thread::spawn(move || {
        if let Err(e) = fs::create_dir_all(&cfg.work_dir) {
            let mut st = state.lock().unwrap();
            st.push_log(format!("ERREUR création dossier travail : {}", e));
            st.running = false;
            return;
        }

        let estimated_peak_bytes: u64 = match cfg.mode {
            StressMode::TortureFiles => {
                if cfg.keep_until_batch_end {
                    (cfg.file_count as u64)
                        .saturating_mul(cfg.file_size_kb.max(1) as u64 * 1024)
                        .saturating_mul(2)
                } else {
                    64 * 1024 * 1024
                }
            }
            StressMode::EnduranceLoop => (cfg.endurance_payload_mb.max(16) + 64) * 1024 * 1024,
        };

        if let Some(avail) = available_disk_space(&cfg.work_dir) {
            let needed = estimated_peak_bytes.saturating_add(DISK_SAFETY_MARGIN_BYTES);
            if avail < needed {
                let mut st = state.lock().unwrap();
                st.push_log(format!(
                    "BLOQUÉ (espace disque insuffisant) : {:.2} Go disponibles, {:.2} Go requis (marge 512 Mo incluse).",
                    avail as f64 / 1073741824.0,
                    needed as f64 / 1073741824.0
                ));
                st.status_text = "Espace disque insuffisant".to_string();
                st.running = false;
                return;
            }
        }

        let sandbox_path = cfg.work_dir.join(format!(
            "titan_stress_{}",
            &Uuid::new_v4().to_string()[..8]
        ));
        if let Err(e) = fs::create_dir_all(&sandbox_path) {
            let mut st = state.lock().unwrap();
            st.push_log(format!("ERREUR création sandbox : {}", e));
            st.running = false;
            return;
        }
        let _sandbox_guard = TempDirGuard(sandbox_path.clone());

        let files_done = Arc::new(AtomicU64::new(0));
        let bytes_done = Arc::new(AtomicU64::new(0));
        let errors_done = Arc::new(AtomicU64::new(0));
        let total_lat_us = Arc::new(AtomicU64::new(0));
        let max_lat_us = Arc::new(AtomicU64::new(0));
        let monitor_alive = Arc::new(AtomicBool::new(true));
        let _monitor_guard = DropFlag(Arc::clone(&monitor_alive));

        let start_time = Instant::now();

        {
            let m_alive = Arc::clone(&monitor_alive);
            let m_state = Arc::clone(&state);
            let m_files = Arc::clone(&files_done);
            let m_bytes = Arc::clone(&bytes_done);
            let m_errs = Arc::clone(&errors_done);
            let m_tot_lat = Arc::clone(&total_lat_us);
            let m_max_lat = Arc::clone(&max_lat_us);
            let m_mode = cfg.mode;
            let m_target_files = cfg.file_count.max(1) as f32;
            let m_target_secs = (cfg.endurance_minutes.max(1) * 60) as f32;

            thread::spawn(move || {
                let mut sys = System::new_all();
                let pid = get_current_pid().ok();

                while m_alive.load(Ordering::Relaxed) {
                    sys.refresh_cpu_usage();
                    sys.refresh_memory();
                    if let Some(p) = pid {
                        sys.refresh_processes(ProcessesToUpdate::Some(&[p]), true);
                    }

                    let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
                    let f_cnt = m_files.load(Ordering::Relaxed);
                    let b_cnt = m_bytes.load(Ordering::Relaxed);
                    let e_cnt = m_errs.load(Ordering::Relaxed);
                    let lat_sum = m_tot_lat.load(Ordering::Relaxed);
                    let lat_max = m_max_lat.load(Ordering::Relaxed);

                    let cpu = sys.global_cpu_usage();
                    let sys_used_gb = sys.used_memory() as f64 / 1073741824.0;
                    let sys_tot_gb = sys.total_memory() as f64 / 1073741824.0;
                    let proc_mb = pid
                        .and_then(|p| sys.process(p))
                        .map(|pr| pr.memory() as f64 / (1024.0 * 1024.0))
                        .unwrap_or(0.0);

                    let fps = f_cnt as f64 / elapsed;
                    let mb_s = (b_cnt as f64 / (1024.0 * 1024.0)) / elapsed;
                    let avg_ms = if f_cnt > 0 {
                        (lat_sum as f64 / f_cnt as f64) / 1000.0
                    } else {
                        0.0
                    };
                    let max_ms = lat_max as f64 / 1000.0;

                    let prog = match m_mode {
                        StressMode::TortureFiles => (f_cnt as f32 / m_target_files).min(0.99),
                        StressMode::EnduranceLoop => (elapsed as f32 / m_target_secs).min(0.99),
                    };

                    if let Ok(mut st) = m_state.lock() {
                        st.elapsed_secs = elapsed;
                        st.progress = prog;
                        st.files_processed = f_cnt;
                        st.bytes_processed = b_cnt;
                        st.errors_count = e_cnt;
                        st.current_files_per_sec = fps;
                        st.current_throughput_mb_s = mb_s;
                        st.avg_file_latency_ms = avg_ms;
                        st.max_file_latency_ms = max_ms;
                        st.cpu_usage_pct = cpu;
                        st.sys_ram_used_gb = sys_used_gb;
                        st.sys_ram_total_gb = sys_tot_gb;
                        st.proc_ram_mb = proc_mb;
                        if st.baseline_proc_ram_mb.is_none() && proc_mb > 0.0 {
                            st.baseline_proc_ram_mb = Some(proc_mb);
                        }
                        if proc_mb > st.peak_proc_ram_mb {
                            st.peak_proc_ram_mb = proc_mb;
                        }

                        st.cpu_series.push([elapsed, cpu as f64]);
                        st.proc_ram_series.push([elapsed, proc_mb]);
                        let rate_val = match m_mode {
                            StressMode::TortureFiles => fps,
                            StressMode::EnduranceLoop => mb_s,
                        };
                        st.rate_series.push([elapsed, rate_val]);

                        if st.cpu_series.len() > 240 {
                            st.cpu_series.remove(0);
                        }
                        if st.proc_ram_series.len() > 240 {
                            st.proc_ram_series.remove(0);
                        }
                        if st.rate_series.len() > 240 {
                            st.rate_series.remove(0);
                        }
                    }

                    thread::sleep(Duration::from_millis(500));
                }
            });
        }

        let mut master_key = [0u8; 32];
        OsRng.fill_bytes(&mut master_key);
        let base_seed = OsRng.next_u64();
        let mut cycles_done: u64 = 0;

        match cfg.mode {
            StressMode::TortureFiles => {
                let count = cfg.file_count.max(1);
                let num_buckets = (count + 499) / 500;
                for b in 0..num_buckets {
                    let _ = fs::create_dir_all(sandbox_path.join(format!("b_{:02}", b)));
                }

                {
                    let mut st = state.lock().unwrap();
                    st.status_text = format!(
                        "Crypto Torture : {} fichiers ({}) en cours...",
                        count,
                        cfg.cipher.label()
                    );
                    st.push_log(format!(
                        "Démarrage Crypto Torture : {} fichiers | Taille : {}{} Ko | Moteur : {} | Parallèle : {}",
                        count,
                        if cfg.mixed_sizes { "Mixte 1-" } else { "" },
                        cfg.file_size_kb,
                        cfg.cipher.label(),
                        if cfg.parallel_workers { "OUI (Rayon)" } else { "NON (1 thread)" }
                    ));
                }

                let run_item = |idx: usize| {
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let sz_kb = if cfg.mixed_sizes {
                        let max_kb = cfg.file_size_kb.max(4);
                        1 + (idx.wrapping_mul(2654435761) % max_kb)
                    } else {
                        cfg.file_size_kb.max(1)
                    };
                    match torture_single_file(
                        &sandbox_path,
                        idx,
                        base_seed,
                        sz_kb * 1024,
                        cfg.cipher,
                        &master_key,
                        cfg.keep_until_batch_end,
                    ) {
                        Ok((b, lat_us)) => {
                            files_done.fetch_add(1, Ordering::Relaxed);
                            bytes_done.fetch_add(b, Ordering::Relaxed);
                            total_lat_us.fetch_add(lat_us, Ordering::Relaxed);
                            max_lat_us.fetch_max(lat_us, Ordering::Relaxed);
                        }
                        Err(err) => {
                            errors_done.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut st) = state.lock() {
                                st.push_log(format!("ERREUR : {}", err));
                            }
                        }
                    }
                };

                if cfg.parallel_workers {
                    (0..count).into_par_iter().for_each(run_item);
                } else {
                    for idx in 0..count {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        run_item(idx);
                    }
                }
            }
            StressMode::EnduranceLoop => {
                let target_duration = Duration::from_secs(cfg.endurance_minutes.max(1) * 60);
                let cycle_files = cfg.endurance_cycle_files.clamp(50, 5000);
                let num_buckets = (cycle_files + 499) / 500;
                for b in 0..num_buckets {
                    let _ = fs::create_dir_all(sandbox_path.join(format!("b_{:02}", b)));
                }

                {
                    let mut st = state.lock().unwrap();
                    st.status_text = format!(
                        "Endurance Lab ({} min) — {} en cours...",
                        cfg.endurance_minutes,
                        cfg.cipher.label()
                    );
                    st.push_log(format!(
                        "Démarrage Endurance Lab : {} min | Cycle = {} petits fichiers + bloc {} Mo | Moteur : {}",
                        cfg.endurance_minutes,
                        cycle_files,
                        cfg.endurance_payload_mb,
                        cfg.cipher.label()
                    ));
                }

                while start_time.elapsed() < target_duration && !cancel.load(Ordering::Relaxed) {
                    cycles_done += 1;
                    let cycle = cycles_done;
                    let cycle_seed =
                        base_seed.wrapping_add(cycle.wrapping_mul(0x9E37_79B9_7F4A_7C15));

                    (0..cycle_files).into_par_iter().for_each(|idx| {
                        if cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        let sz_kb = 1 + (idx.wrapping_mul(2654435761) % cfg.file_size_kb.max(4));
                        match torture_single_file(
                            &sandbox_path,
                            idx,
                            cycle_seed,
                            sz_kb * 1024,
                            cfg.cipher,
                            &master_key,
                            false,
                        ) {
                            Ok((b, lat_us)) => {
                                files_done.fetch_add(1, Ordering::Relaxed);
                                bytes_done.fetch_add(b, Ordering::Relaxed);
                                total_lat_us.fetch_add(lat_us, Ordering::Relaxed);
                                max_lat_us.fetch_max(lat_us, Ordering::Relaxed);
                            }
                            Err(err) => {
                                errors_done.fetch_add(1, Ordering::Relaxed);
                                if let Ok(mut st) = state.lock() {
                                    st.push_log(format!("ERREUR cycle {} : {}", cycle, err));
                                }
                            }
                        }
                    });

                    if cancel.load(Ordering::Relaxed) || start_time.elapsed() >= target_duration {
                        break;
                    }

                    if let Err(err) = run_endurance_stream_block(
                        &sandbox_path,
                        cycle,
                        cfg.endurance_payload_mb,
                        cfg.cipher,
                        &master_key,
                        &cancel,
                        &bytes_done,
                    ) {
                        errors_done.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut st) = state.lock() {
                            st.push_log(format!("ERREUR bloc cycle {} : {}", cycle, err));
                        }
                    }

                    if let Ok(mut st) = state.lock() {
                        st.cycles_completed = cycle;
                        let proc_ram = st.proc_ram_mb;
                        let delta_ram = st
                            .baseline_proc_ram_mb
                            .map(|b| proc_ram - b)
                            .unwrap_or(0.0);
                        let msg = format!(
                            "Cycle #{} validé | Fichiers cumulés : {} | RAM proc : {:.1} Mo (Δ {:+.1} Mo) | Erreurs : {}",
                            cycle,
                            files_done.load(Ordering::Relaxed),
                            proc_ram,
                            delta_ram,
                            errors_done.load(Ordering::Relaxed)
                        );
                        st.push_log(msg);
                    }
                }
            }
        }

        master_key.zeroize();
        monitor_alive.store(false, Ordering::Relaxed);

        let elapsed = start_time.elapsed().as_secs_f64().max(0.001);
        let f_cnt = files_done.load(Ordering::Relaxed);
        let b_cnt = bytes_done.load(Ordering::Relaxed);
        let e_cnt = errors_done.load(Ordering::Relaxed);
        let lat_sum = total_lat_us.load(Ordering::Relaxed);
        let lat_max = max_lat_us.load(Ordering::Relaxed);

        let final_fps = f_cnt as f64 / elapsed;
        let final_mb_s = (b_cnt as f64 / (1024.0 * 1024.0)) / elapsed;
        let final_avg_ms = if f_cnt > 0 {
            (lat_sum as f64 / f_cnt as f64) / 1000.0
        } else {
            0.0
        };
        let final_max_ms = lat_max as f64 / 1000.0;
        let was_cancelled = cancel.load(Ordering::Relaxed);

        let mut st = state.lock().unwrap();
        st.elapsed_secs = elapsed;
        st.files_processed = f_cnt;
        st.bytes_processed = b_cnt;
        st.cycles_completed = cycles_done;
        st.errors_count = e_cnt;
        st.current_files_per_sec = final_fps;
        st.current_throughput_mb_s = final_mb_s;
        st.avg_file_latency_ms = final_avg_ms;
        st.max_file_latency_ms = final_max_ms;

        let peak_ram = st.peak_proc_ram_mb;
        let delta_ram = st
            .baseline_proc_ram_mb
            .map(|b| st.proc_ram_mb - b)
            .unwrap_or(0.0);

        if !was_cancelled {
            st.progress = 1.0;
            let bench_record = StressBenchmarkResult {
                id: Uuid::new_v4().to_string(),
                timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                mode: cfg.mode.short_label().to_string(),
                cipher: cfg.cipher.label().to_string(),
                files_processed: f_cnt,
                total_mb: b_cnt as f64 / (1024.0 * 1024.0),
                cycles_completed: cycles_done,
                elapsed_secs: elapsed,
                files_per_sec: final_fps,
                throughput_mb_s: final_mb_s,
                avg_latency_ms: final_avg_ms,
                max_latency_ms: final_max_ms,
                peak_ram_mb: peak_ram,
                ram_delta_mb: delta_ram,
                errors_count: e_cnt,
                passed: e_cnt == 0,
            };
            st.pending_results.push(bench_record);
        }

        st.status_text = if was_cancelled {
            "Arrêté et nettoyé proprement".to_string()
        } else if e_cnt == 0 {
            "PASSED — 0 erreur, 0 corruption, enregistré dans SQLite".to_string()
        } else {
            format!("FAILED — {} erreur(s) détectée(s)", e_cnt)
        };
        let summary = format!(
            "Fin Stress Lab ({:.2} s) : {} fichiers | {:.1} fich/s | {:.1} Mo/s | Latence moy {:.2} ms (max {:.2} ms) | Erreurs : {} | Sandbox supprimée.",
            elapsed,
            f_cnt,
            final_fps,
            final_mb_s,
            final_avg_ms,
            final_max_ms,
            e_cnt
        );
        st.push_log(summary);
        st.running = false;
    });
}
