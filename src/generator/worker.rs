use crate::generator::file_generator::{
    available_disk_space, generate_and_verify, DISK_SAFETY_MARGIN_BYTES,
};
use crate::models::benchmark::BenchmarkResult;
use crate::models::generator::GenerationConfig;
use chrono::Local;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use sysinfo::System;
use uuid::Uuid;

#[derive(Default)]
pub struct WorkerState {
    pub running: bool,
    pub progress: f32,
    pub current_file: String,
    pub current_phase: String,
    pub live_write_mb_s: f64,
    pub live_read_mb_s: f64,
    pub write_series: Vec<[f64; 2]>,
    pub read_series: Vec<[f64; 2]>,
    pub logs: Vec<String>,
    pub pending_results: Vec<BenchmarkResult>,
}

impl WorkerState {
    pub fn push_log(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{}] {}", ts, msg.into()));
        if self.logs.len() > 250 {
            let excess = self.logs.len() - 250;
            self.logs.drain(0..excess);
        }
    }
}

pub fn spawn_generation(
    cfg: GenerationConfig,
    state: Arc<Mutex<WorkerState>>,
    cancel: Arc<AtomicBool>,
) {
    cancel.store(false, Ordering::Relaxed);

    {
        let mut st = state.lock().unwrap();
        st.running = true;
        st.progress = 0.0;
        st.current_file.clear();
        st.current_phase = "Initialisation...".to_string();
        st.live_write_mb_s = 0.0;
        st.live_read_mb_s = 0.0;
        st.write_series.clear();
        st.read_series.clear();
    }

    thread::spawn(move || {
        if let Err(e) = fs::create_dir_all(&cfg.output_dir) {
            let mut st = state.lock().unwrap();
            st.push_log(format!("ERREUR : impossible de créer le dossier : {}", e));
            st.running = false;
            return;
        }

        let total_needed: u64 = cfg.jobs.iter().map(|j| j.size_bytes).sum();
        if let Some(avail) = available_disk_space(&cfg.output_dir) {
            let required_with_margin = total_needed.saturating_add(DISK_SAFETY_MARGIN_BYTES);
            if avail < required_with_margin {
                let avail_gb = avail as f64 / (1024.0 * 1024.0 * 1024.0);
                let need_gb = required_with_margin as f64 / (1024.0 * 1024.0 * 1024.0);
                let mut st = state.lock().unwrap();
                st.push_log(format!(
                    "BLOQUÉ (espace disque insuffisant) : {:.2} Go disponibles, {:.2} Go requis (marge 512 Mo incluse).",
                    avail_gb, need_gb
                ));
                st.current_phase = "Espace disque insuffisant".to_string();
                st.running = false;
                return;
            }
        }

        let total_jobs = cfg.jobs.len().max(1);
        let mut sys = System::new_all();
        let mut sample_idx = 0.0_f64;

        for (idx, job) in cfg.jobs.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                let mut st = state.lock().unwrap();
                st.push_log("Génération annulée par l'utilisateur.");
                st.current_phase = "Annulé".to_string();
                st.running = false;
                return;
            }

            let full_path = cfg.output_dir.join(&job.filename);
            let size_gb = job.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0);

            {
                let mut st = state.lock().unwrap();
                st.current_file = job.filename.clone();
                st.current_phase = format!("Écriture ({}/{})", idx + 1, total_jobs);
                st.push_log(format!(
                    "Démarrage : {} ({:.2} Go — {})",
                    full_path.display(),
                    size_gb,
                    cfg.mode.short_code()
                ));
            }

            let state_cb = Arc::clone(&state);
            let res = generate_and_verify(
                &full_path,
                job.size_bytes,
                cfg.mode,
                cfg.compute_sha256,
                cfg.compute_blake3,
                cfg.verify_read_back,
                &cancel,
                |file_frac, speed_mb_s, is_read| {
                    sample_idx += 1.0;
                    if let Ok(mut st) = state_cb.lock() {
                        st.progress = (idx as f32 + file_frac) / total_jobs as f32;
                        if is_read {
                            st.current_phase = format!("Lecture & Vérif ({}/{})", idx + 1, total_jobs);
                            st.live_read_mb_s = speed_mb_s;
                            st.read_series.push([sample_idx, speed_mb_s]);
                            if st.read_series.len() > 200 {
                                st.read_series.remove(0);
                            }
                        } else {
                            st.current_phase = format!("Écriture ({}/{})", idx + 1, total_jobs);
                            st.live_write_mb_s = speed_mb_s;
                            st.write_series.push([sample_idx, speed_mb_s]);
                            if st.write_series.len() > 200 {
                                st.write_series.remove(0);
                            }
                        }
                    }
                },
            );

            match res {
                Ok(report) if report.cancelled => {
                    let mut st = state.lock().unwrap();
                    st.push_log(format!(
                        "Annulé pendant {} (fichier partiel supprimé).",
                        job.filename
                    ));
                    st.current_phase = "Annulé".to_string();
                    st.running = false;
                    return;
                }
                Ok(report) => {
                    sys.refresh_cpu_usage();
                    sys.refresh_memory();
                    let bench = BenchmarkResult {
                        id: Uuid::new_v4().to_string(),
                        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        filename: job.filename.clone(),
                        mode: cfg.mode.short_code().to_string(),
                        file_size_gb: size_gb,
                        write_speed_mb_s: report.write_speed_mb_s,
                        read_speed_mb_s: report.read_speed_mb_s,
                        elapsed_secs: report.elapsed_secs,
                        cpu_usage: sys.global_cpu_usage(),
                        ram_usage_mb: sys.used_memory() / (1024 * 1024),
                        sha256: report.sha256.clone(),
                        blake3: report.blake3.clone(),
                        integrity_ok: report.integrity_ok,
                        ctk_version: "TITAN-1.0 / CTK-9.5".to_string(),
                    };

                    let mut st = state.lock().unwrap();
                    st.push_log(format!(
                        "Terminé : {} | Écriture : {:.1} Mo/s | Lecture : {:.1} Mo/s | Intégrité : {}",
                        job.filename,
                        report.write_speed_mb_s,
                        report.read_speed_mb_s,
                        if report.integrity_ok { "OK" } else { "ECHEC" }
                    ));
                    if let Some(ref b3) = report.blake3 {
                        st.push_log(format!("  BLAKE3  : {}", b3));
                    }
                    if let Some(ref sha) = report.sha256 {
                        st.push_log(format!("  SHA-256 : {}", sha));
                    }
                    st.pending_results.push(bench);
                }
                Err(err) => {
                    let mut st = state.lock().unwrap();
                    st.push_log(format!("ERREUR sur {} : {}", job.filename, err));
                }
            }
        }

        let mut st = state.lock().unwrap();
        st.progress = 1.0;
        st.current_phase = "Terminé".to_string();
        st.running = false;
        st.push_log("Lot Data Forge terminé et enregistré dans SQLite.");
    });
}
