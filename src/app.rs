use crate::api::local_web::LocalWebController;
use crate::benchmark::crypto_bench::{
    spawn_crypto_benchmark, CryptoBenchConfig, CryptoWorkerState,
};
use crate::benchmark::stress::{
    spawn_stress_test, StressCipher, StressConfig, StressMode, StressWorkerState,
};
use crate::branding::TitanBranding;
use crate::config::AppConfig;
use crate::crypto::pqc::{
    is_pqc_enabled, spawn_pqc_benchmark, PqcBenchConfig, PqcWorkerState,
};
use crate::dashboard::home::draw_dashboard;
use crate::dashboard::metrics::SystemMetrics;
use crate::database::history::HistoryStore;
use crate::generator::file_generator::available_disk_space;
use crate::generator::worker::{spawn_generation, WorkerState};
use crate::help::{draw_help_window, HelpTab};
use crate::i18n::{current, set_and_save, tr, Lang};
use crate::models::benchmark::{
    BenchmarkResult, CryptoBenchmarkResult, PqcBenchmarkResult, StressBenchmarkResult,
};
use crate::models::generator::{DataMode, FileJob, GenerationConfig, SizeUnit};
use crate::reports::csv_export::export_signed_csv;
use crate::reports::json_export::export_signed_json;
use crate::reports::pdf_export::{export_certified_pdf, MachineSpecSnapshot};
use eframe::egui;
use egui_plot::{Bar, BarChart, Legend, Line, Plot, PlotPoints};
use rfd::FileDialog;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SPLASH_DURATION_SECS: f32 = 1.8;

#[derive(PartialEq, Eq, Clone, Copy)]
enum ActiveTab {
    Dashboard,
    DataForge,
    CryptoBench,
    StressLab,
    History,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum CryptoSubTab {
    Symmetric,
    PostQuantum,
}

fn open_file_in_os(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(path).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd")
            .args(["/C", "start", ""])
            .arg(path)
            .spawn();
    }
}

fn small_kpi_card(ui: &mut egui::Ui, label: &str, value: &str, color: egui::Color32) {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(17, 27, 46))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
        .rounding(8.0)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.set_min_width(150.0);
            ui.label(
                egui::RichText::new(label)
                    .size(11.0)
                    .color(egui::Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(2.0);
            ui.label(egui::RichText::new(value).size(17.0).strong().color(color));
        });
}

pub struct TitanApp {
    config: AppConfig,
    branding: TitanBranding,
    splash_started: Option<Instant>,
    active_tab: ActiveTab,
    crypto_sub_tab: CryptoSubTab,
    show_help: bool,
    help_tab: HelpTab,
    confirm_clear_all: bool,
    metrics: SystemMetrics,
    history_store: Option<HistoryStore>,
    results: Vec<BenchmarkResult>,
    crypto_results: Vec<CryptoBenchmarkResult>,
    pqc_results: Vec<PqcBenchmarkResult>,
    stress_results: Vec<StressBenchmarkResult>,
    status_banner: String,
    last_pdf_path: Option<PathBuf>,
    web_console: LocalWebController,

    // Data Forge
    output_dir: PathBuf,
    preset_100mb: bool,
    preset_500mb: bool,
    preset_1gb: bool,
    preset_2gb: bool,
    preset_5gb: bool,
    preset_7_5gb: bool,
    preset_10gb: bool,
    custom_enabled: bool,
    custom_size: f64,
    custom_unit: SizeUnit,
    data_mode: DataMode,
    compute_sha256: bool,
    compute_blake3: bool,
    verify_read_back: bool,
    worker_state: Arc<Mutex<WorkerState>>,
    cancel_flag: Arc<AtomicBool>,

    // Crypto Symétrique
    crypto_source_file: Option<PathBuf>,
    crypto_auto_size_mb: u64,
    crypto_run_aes: bool,
    crypto_run_aes_hmac: bool,
    crypto_run_ctk: bool,
    crypto_cleanup_temp: bool,
    crypto_worker: Arc<Mutex<CryptoWorkerState>>,
    crypto_cancel: Arc<AtomicBool>,

    // Post-Quantique (liboqs) + Référence Classique & KDF
    pqc_iterations: usize,
    pqc_ml_kem_512: bool,
    pqc_ml_kem_768: bool,
    pqc_ml_kem_1024: bool,
    pqc_hqc_256: bool,
    pqc_ntru_sntrup761: bool,
    pqc_frodo_640: bool,
    pqc_frodo_976: bool,
    pqc_frodo_1344: bool,
    pqc_ml_dsa_44: bool,
    pqc_ml_dsa_87: bool,
    pqc_ml_dsa_65: bool,
    pqc_falcon_1024: bool,
    pqc_sphincs_sha2_256f: bool,
    pqc_sig_aes_pipeline: bool,
    pqc_sig_aes_pipeline_1mb: bool,
    pqc_rsa_2048: bool,
    pqc_rsa_3072: bool,
    pqc_rsa_4096: bool,
    pqc_x25519: bool,
    pqc_ed25519: bool,
    pqc_argon2id: bool,
    pqc_worker: Arc<Mutex<PqcWorkerState>>,
    pqc_cancel: Arc<AtomicBool>,
    verify_running: Arc<AtomicBool>,
    verify_result: Arc<Mutex<Option<crate::crypto::verification::VerificationSuiteResult>>>,

    // Stress Lab & Crypto Torture
    stress_mode: StressMode,
    stress_cipher: StressCipher,
    stress_file_count: usize,
    stress_file_size_kb: usize,
    stress_mixed_sizes: bool,
    stress_parallel: bool,
    stress_keep_until_end: bool,
    stress_endurance_minutes: u64,
    stress_endurance_cycle_files: usize,
    stress_endurance_payload_mb: u64,
    stress_worker: Arc<Mutex<StressWorkerState>>,
    stress_cancel: Arc<AtomicBool>,
}

impl TitanApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_aranea_theme(&cc.egui_ctx);
        let branding = TitanBranding::load(&cc.egui_ctx);

        let config = AppConfig::default();
        let _ = std::fs::create_dir_all(&config.generated_dir);
        let _ = std::fs::create_dir_all(&config.reports_dir);
        let _ = std::fs::create_dir_all(&config.logs_dir);

        let mut status_banner = format!("{} : {}", tr("Prêt — Espace de travail", "Ready — Workspace"), config.base_dir.display());
        let (history_store, results, crypto_results, pqc_results, stress_results) =
            match HistoryStore::open(&config.db_path) {
                Ok(store) => {
                    let df = store.load_all().unwrap_or_default();
                    let cr = store.load_all_crypto().unwrap_or_default();
                    let pqc = store.load_all_pqc().unwrap_or_default();
                    let st = store.load_all_stress().unwrap_or_default();
                    (Some(store), df, cr, pqc, st)
                }
                Err(e) => {
                    status_banner = format!("{} : {}", tr("Avertissement SQLite", "SQLite Warning"), e);
                    (None, Vec::new(), Vec::new(), Vec::new(), Vec::new())
                }
            };

        let output_dir = config.generated_dir.clone();

        let worker_state = Arc::new(Mutex::new(WorkerState::default()));
        worker_state.lock().unwrap().push_log(
            format!("TITAN CTK BENCHMARK LAB v{} {}", env!("CARGO_PKG_VERSION"), tr("initialisé (zéro cloud, zéro télémétrie).", "initialized (zero cloud, zero telemetry).")),
        );

        let crypto_worker = Arc::new(Mutex::new(CryptoWorkerState::default()));
        crypto_worker.lock().unwrap().push_log(
            tr("Banc Symétrique prêt : AES-256-GCM, AES-256-CTR+HMAC-SHA256 et CTK Stream (KDF BLAKE3 + AES-256-GCM).", "Symmetric bench ready: AES-256-GCM, AES-256-CTR+HMAC-SHA256, and CTK Stream (BLAKE3 KDF + AES-256-GCM)."),
        );

        let pqc_worker = Arc::new(Mutex::new(PqcWorkerState::default()));
        if is_pqc_enabled() {
            pqc_worker.lock().unwrap().push_log(
                tr("liboqs PQC + Classique & KDF ACTIF : ML-KEM (512/768/1024), HQC-256, NTRU-Prime, FrodoKEM, ML-DSA (44/65/87), Falcon-1024, SPHINCS+, RSA, X25519, Ed25519, Argon2id.", "liboqs PQC + Classical & KDF ACTIVE: ML-KEM (512/768/1024), HQC-256, NTRU-Prime, FrodoKEM, ML-DSA (44/65/87), Falcon-1024, SPHINCS+, RSA, X25519, Ed25519, Argon2id."),
            );
        } else {
            pqc_worker.lock().unwrap().push_log(
                tr("Moteur liboqs inactif. Recompilez avec cargo build --release.", "liboqs engine inactive. Rebuild with cargo build --release."),
            );
        }

        let stress_worker = Arc::new(Mutex::new(StressWorkerState::default()));
        stress_worker.lock().unwrap().push_log(
            tr("Stress Lab & Crypto Torture prêt (1 000 à 25 000 fichiers + endurance CPU/RAM).", "Stress Lab & Crypto Torture ready (1,000 to 25,000 files + CPU/RAM endurance)."),
        );

        Self {
            config,
            branding,
            splash_started: Some(Instant::now()),
            active_tab: ActiveTab::Dashboard,
            crypto_sub_tab: CryptoSubTab::Symmetric,
            show_help: false,
            help_tab: HelpTab::Demarrage,
            confirm_clear_all: false,
            metrics: SystemMetrics::new(),
            history_store,
            results,
            crypto_results,
            pqc_results,
            stress_results,
            status_banner,
            last_pdf_path: None,
            web_console: LocalWebController::default(),
            output_dir,
            preset_100mb: true,
            preset_500mb: false,
            preset_1gb: false,
            preset_2gb: false,
            preset_5gb: false,
            preset_7_5gb: false,
            preset_10gb: false,
            custom_enabled: false,
            custom_size: 250.0,
            custom_unit: SizeUnit::MB,
            data_mode: DataMode::FastRandom,
            compute_sha256: true,
            compute_blake3: true,
            verify_read_back: true,
            worker_state,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            crypto_source_file: None,
            crypto_auto_size_mb: 256,
            crypto_run_aes: true,
            crypto_run_aes_hmac: true,
            crypto_run_ctk: true,
            crypto_cleanup_temp: true,
            crypto_worker,
            crypto_cancel: Arc::new(AtomicBool::new(false)),
            pqc_iterations: 20,
            pqc_ml_kem_512: true,
            pqc_ml_kem_768: true,
            pqc_ml_kem_1024: true,
            pqc_hqc_256: true,
            pqc_ntru_sntrup761: true,
            pqc_frodo_640: false,
            pqc_frodo_976: false,
            pqc_frodo_1344: true,
            pqc_ml_dsa_44: true,
            pqc_ml_dsa_87: true,
            pqc_ml_dsa_65: true,
            pqc_falcon_1024: true,
            pqc_sphincs_sha2_256f: true,
            pqc_sig_aes_pipeline: true,
            pqc_sig_aes_pipeline_1mb: true,
            pqc_rsa_2048: true,
            pqc_rsa_3072: true,
            pqc_rsa_4096: true,
            pqc_x25519: true,
            pqc_ed25519: true,
            pqc_argon2id: true,
            pqc_worker,
            pqc_cancel: Arc::new(AtomicBool::new(false)),
            verify_running: Arc::new(AtomicBool::new(false)),
            verify_result: Arc::new(Mutex::new(None)),
            stress_mode: StressMode::TortureFiles,
            stress_cipher: StressCipher::CtkHybrid,
            stress_file_count: 1000,
            stress_file_size_kb: 16,
            stress_mixed_sizes: true,
            stress_parallel: true,
            stress_keep_until_end: false,
            stress_endurance_minutes: 10,
            stress_endurance_cycle_files: 500,
            stress_endurance_payload_mb: 64,
            stress_worker,
            stress_cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn collect_selected_jobs(&self) -> Vec<FileJob> {
        const MB: u64 = 1024 * 1024;
        const GB: u64 = 1024 * 1024 * 1024;
        let mut jobs = Vec::new();
        if self.preset_100mb {
            jobs.push(FileJob { filename: "titan_test_100MB.bin".into(), size_bytes: 100 * MB });
        }
        if self.preset_500mb {
            jobs.push(FileJob { filename: "titan_test_500MB.bin".into(), size_bytes: 500 * MB });
        }
        if self.preset_1gb {
            jobs.push(FileJob { filename: "titan_test_1GB.bin".into(), size_bytes: GB });
        }
        if self.preset_2gb {
            jobs.push(FileJob { filename: "titan_test_2GB.bin".into(), size_bytes: 2 * GB });
        }
        if self.preset_5gb {
            jobs.push(FileJob { filename: "titan_test_5GB.bin".into(), size_bytes: 5 * GB });
        }
        if self.preset_7_5gb {
            jobs.push(FileJob { filename: "titan_test_7_5GB.bin".into(), size_bytes: (7.5 * GB as f64) as u64 });
        }
        if self.preset_10gb {
            jobs.push(FileJob { filename: "titan_test_10GB.bin".into(), size_bytes: 10 * GB });
        }
        if self.custom_enabled && self.custom_size > 0.0 {
            let bytes = match self.custom_unit {
                SizeUnit::MB => (self.custom_size * MB as f64) as u64,
                SizeUnit::GB => (self.custom_size * GB as f64) as u64,
            };
            if bytes > 0 {
                jobs.push(FileJob {
                    filename: format!("titan_custom_{:.0}{}.bin", self.custom_size, self.custom_unit.label()),
                    size_bytes: bytes,
                });
            }
        }
        jobs
    }

    fn reload_history(&mut self) {
        if let Some(ref store) = self.history_store {
            if let Ok(v) = store.load_all() {
                self.results = v;
            }
            if let Ok(v) = store.load_all_crypto() {
                self.crypto_results = v;
            }
            if let Ok(v) = store.load_all_pqc() {
                self.pqc_results = v;
            }
            if let Ok(v) = store.load_all_stress() {
                self.stress_results = v;
            }
        }
    }

    fn flush_worker_results(&mut self) {
        let new_df = std::mem::take(&mut self.worker_state.lock().unwrap().pending_results);
        if !new_df.is_empty() {
            if let Some(ref store) = self.history_store {
                for item in &new_df {
                    let _ = store.save(item);
                }
                if let Ok(all) = store.load_all() {
                    self.results = all;
                }
            } else {
                for item in new_df {
                    self.results.insert(0, item);
                }
            }
            self.status_banner = format!("{} ({} {})", tr("Data Forge enregistré", "Data Forge saved"), self.results.len(), tr("en base SQLite.", "in SQLite."));
        }

        let new_crypto = std::mem::take(&mut self.crypto_worker.lock().unwrap().pending_results);
        if !new_crypto.is_empty() {
            if let Some(ref store) = self.history_store {
                for item in &new_crypto {
                    let _ = store.save_crypto(item);
                }
                if let Ok(all) = store.load_all_crypto() {
                    self.crypto_results = all;
                }
            } else {
                for item in new_crypto {
                    self.crypto_results.insert(0, item);
                }
            }
            self.status_banner = format!("{} ({} {})", tr("Crypto Benchmark enregistré", "Crypto Benchmark saved"), self.crypto_results.len(), tr("en base SQLite.", "in SQLite."));
        }

        let new_pqc = std::mem::take(&mut self.pqc_worker.lock().unwrap().pending_results);
        if !new_pqc.is_empty() {
            if let Some(ref store) = self.history_store {
                for item in &new_pqc {
                    let _ = store.save_pqc(item);
                }
                if let Ok(all) = store.load_all_pqc() {
                    self.pqc_results = all;
                }
            } else {
                for item in new_pqc {
                    self.pqc_results.insert(0, item);
                }
            }
            self.status_banner = format!("{} ({} {})", tr("Post-Quantique / Classique enregistré", "PQC / Classical saved"), self.pqc_results.len(), tr("en base SQLite.", "in SQLite."));
        }

        let new_stress = std::mem::take(&mut self.stress_worker.lock().unwrap().pending_results);
        if !new_stress.is_empty() {
            if let Some(ref store) = self.history_store {
                for item in &new_stress {
                    let _ = store.save_stress(item);
                }
                if let Ok(all) = store.load_all_stress() {
                    self.stress_results = all;
                }
            } else {
                for item in new_stress {
                    self.stress_results.insert(0, item);
                }
            }
            self.status_banner = format!("{} ({} {})", tr("Stress Lab enregistré", "Stress Lab saved"), self.stress_results.len(), tr("en base SQLite.", "in SQLite."));
        }
    }

    fn draw_splash(&mut self, ctx: &egui::Context, elapsed_secs: f32) {
        let progress = (elapsed_secs / SPLASH_DURATION_SECS).clamp(0.0, 1.0);
        let skip = ctx.input(|i| {
            i.pointer.any_click()
                || i.key_pressed(egui::Key::Escape)
                || i.key_pressed(egui::Key::Space)
                || i.key_pressed(egui::Key::Enter)
        });
        if skip || progress >= 1.0 {
            self.splash_started = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(25));

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(egui::Color32::from_rgb(10, 14, 23)))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    let top_pad = (ui.available_height() - 420.0).max(24.0) * 0.45;
                    ui.add_space(top_pad);
                    if let Some(ref tex) = self.branding.full_logo {
                        let sized = egui::load::SizedTexture::from_handle(tex);
                        ui.add(egui::Image::new(sized).max_height(300.0).rounding(10.0));
                    }
                    ui.add_space(14.0);
                    ui.label(
                        egui::RichText::new("Advanced Cryptographic Benchmarking & Validation Platform")
                            .size(15.0)
                            .color(egui::Color32::from_rgb(203, 213, 225)),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new("© ARANEA SOFT & AI SYSTEMS — Measure. Validate. Trust.")
                            .size(12.5)
                            .color(egui::Color32::from_rgb(56, 189, 248)),
                    );
                    ui.add_space(18.0);
                    ui.add(
                        egui::ProgressBar::new(progress)
                            .desired_width(340.0)
                            .fill(egui::Color32::from_rgb(56, 189, 248)),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(tr("Cliquez pour accéder immédiatement", "Click anywhere to enter immediately"))
                            .size(11.0)
                            .color(egui::Color32::from_rgb(100, 116, 139)),
                    );
                });
            });
    }

    fn draw_data_forge(&mut self, ui: &mut egui::Ui) {
        let (running, progress, current_file, current_phase, live_w, live_r, logs) = {
            let st = self.worker_state.lock().unwrap();
            (
                st.running,
                st.progress,
                st.current_file.clone(),
                st.current_phase.clone(),
                st.live_write_mb_s,
                st.live_read_mb_s,
                st.logs.clone(),
            )
        };

        ui.heading(
            egui::RichText::new(tr("TITAN Data Forge — Générateur & Banc d'intégrité", "TITAN Data Forge — Generator & Integrity Bench"))
                .size(19.0)
                .color(egui::Color32::WHITE),
        );
        ui.add_space(8.0);

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(17, 27, 46))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
            .rounding(8.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!running, egui::Button::new(tr("Choisir le dossier de sortie", "Choose Output Directory")))
                        .clicked()
                    {
                        if let Some(dir) = FileDialog::new()
                            .set_title(tr("Choisissez le dossier de sortie TITAN", "Select TITAN Output Directory"))
                            .pick_folder()
                        {
                            self.output_dir = dir;
                        }
                    }
                    ui.label(
                        egui::RichText::new(self.output_dir.display().to_string())
                            .color(egui::Color32::from_rgb(226, 232, 240)),
                    );
                });
                if let Some(avail) = available_disk_space(&self.output_dir) {
                    let avail_gb = avail as f64 / 1073741824.0;
                    ui.label(
                        egui::RichText::new(format!(
                            "{} : {:.2} {} {}", tr("Espace libre détecté sur ce volume", "Free space detected on volume"), avail_gb, tr("Go", "GB"), tr("(garde-fou 512 Mo actif)", "(512 MB safety guard active)")
                        ))
                        .size(12.0)
                        .color(egui::Color32::from_rgb(52, 211, 153)),
                    );
                }
            });

        ui.add_space(10.0);

        ui.columns(2, |cols| {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(17, 27, 46))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(&mut cols[0], |ui| {
                    ui.label(egui::RichText::new(tr("Tailles des fichiers de test", "Test File Sizes")).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                    ui.add_space(6.0);
                    ui.add_enabled_ui(!running, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut self.preset_100mb, tr("100 Mo", "100 MB"));
                            ui.checkbox(&mut self.preset_500mb, tr("500 Mo", "500 MB"));
                            ui.checkbox(&mut self.preset_1gb, tr("1 Go", "1 GB"));
                            ui.checkbox(&mut self.preset_2gb, tr("2 Go", "2 GB"));
                            ui.checkbox(&mut self.preset_5gb, tr("5 Go", "5 GB"));
                            ui.checkbox(&mut self.preset_7_5gb, tr("7,5 Go", "7.5 GB"));
                            ui.checkbox(&mut self.preset_10gb, tr("10 Go", "10 GB"));
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.custom_enabled, tr("Taille libre :", "Custom size:"));
                            ui.add(egui::DragValue::new(&mut self.custom_size).speed(10.0).range(1.0..=100_000.0));
                            egui::ComboBox::from_label("")
                                .selected_text(match self.custom_unit { SizeUnit::MB => tr("Mo", "MB"), SizeUnit::GB => tr("Go", "GB") })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.custom_unit, SizeUnit::MB, tr("Mo", "MB"));
                                    ui.selectable_value(&mut self.custom_unit, SizeUnit::GB, tr("Go", "GB"));
                                });
                        });
                    });
                });

            egui::Frame::none()
                .fill(egui::Color32::from_rgb(17, 27, 46))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new(tr("Mode de données & Intégrité", "Data Pattern & Integrity")).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                    ui.add_space(6.0);
                    ui.add_enabled_ui(!running, |ui| {
                        ui.radio_value(&mut self.data_mode, DataMode::FastRandom, tr("Aléatoire rapide (incompressible)", "Fast Random (incompressible)"));
                        ui.radio_value(&mut self.data_mode, DataMode::CryptoRandom, tr("Aléatoire cryptographique (OsRng)", "Cryptographic Random (OsRng)"));
                        ui.radio_value(&mut self.data_mode, DataMode::Zeroes, tr("Zéros (débit brut SSD)", "Zeroes (raw SSD ceiling)"));
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.compute_blake3, "BLAKE3");
                            ui.checkbox(&mut self.compute_sha256, "SHA-256");
                            ui.checkbox(&mut self.verify_read_back, tr("Lecture & Vérif post-écriture", "Post-write Read & Verify"));
                        });
                    });
                });
        });

        ui.add_space(12.0);

        ui.horizontal(|ui| {
            let jobs = self.collect_selected_jobs();
            let total_gb: f64 = jobs.iter().map(|j| j.size_bytes).sum::<u64>() as f64 / 1073741824.0;
            if !running {
                let start_btn = egui::Button::new(
                    egui::RichText::new(format!("{} ({} {} — {:.2} {})", tr("Lancer Data Forge", "Launch Data Forge"), jobs.len(), tr("fichier(s)", "file(s)"), total_gb, tr("Go", "GB")))
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(37, 99, 235));
                if ui.add_enabled(!jobs.is_empty(), start_btn).clicked() {
                    let cfg = GenerationConfig {
                        output_dir: self.output_dir.clone(),
                        jobs,
                        mode: self.data_mode,
                        compute_sha256: self.compute_sha256,
                        compute_blake3: self.compute_blake3,
                        verify_read_back: self.verify_read_back,
                    };
                    spawn_generation(cfg, Arc::clone(&self.worker_state), Arc::clone(&self.cancel_flag));
                }
            } else {
                let stop_btn = egui::Button::new(
                    egui::RichText::new(tr("Annuler en cours", "Cancel Run")).strong().color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(220, 38, 38));
                if ui.add(stop_btn).clicked() {
                    self.cancel_flag.store(true, Ordering::Relaxed);
                }
                ui.label(
                    egui::RichText::new(format!("{} — {} | {}: {:.0} {} | {}: {:.0} {}", current_phase, current_file, tr("Écr", "W"), live_w, tr("Mo/s", "MB/s"), tr("Lect", "R"), live_r, tr("Mo/s", "MB/s")))
                        .color(egui::Color32::from_rgb(248, 250, 252)),
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!running, egui::Button::new(tr("Tout réinitialiser", "Reset All")))
                    .on_hover_text(tr("Effacer les courbes Dashboard, la progression et le journal Data Forge", "Clear Dashboard charts, progress bar, and Data Forge log"))
                    .clicked()
                {
                    let mut st = self.worker_state.lock().unwrap();
                    st.progress = 0.0;
                    st.current_file.clear();
                    st.current_phase.clear();
                    st.live_write_mb_s = 0.0;
                    st.live_read_mb_s = 0.0;
                    st.write_series.clear();
                    st.read_series.clear();
                    st.logs.clear();
                    st.push_log(tr("Banc Data Forge et courbes réinitialisés.", "Data Forge bench and charts reset."));
                    self.status_banner = tr("Banc Data Forge réinitialisé.", "Data Forge bench reset.").to_string();
                }
                if ui
                    .add_enabled(!logs.is_empty(), egui::Button::new(tr("Vider journal", "Clear Log")))
                    .clicked()
                {
                    self.worker_state.lock().unwrap().logs.clear();
                    self.status_banner = tr("Journal Data Forge vidé.", "Data Forge log cleared.").to_string();
                }
            });
        });

        ui.add_space(8.0);
        ui.add(egui::ProgressBar::new(progress).show_percentage().animate(running));
        ui.add_space(10.0);

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(9, 14, 26))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
            .rounding(8.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(egui::RichText::new(tr("Journal d'exécution temps réel", "Live Execution Log")).strong().color(egui::Color32::from_rgb(148, 163, 184)));
                ui.add_space(4.0);
                ui.push_id("titan_logs_area", |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(210.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &logs {
                                ui.monospace(line);
                            }
                        });
                });
            });
    }

    fn draw_crypto_bench(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(egui::RichText::new("TITAN Crypto Benchmark").size(19.0).color(egui::Color32::WHITE));
            ui.add_space(16.0);
            ui.selectable_value(
                &mut self.crypto_sub_tab,
                CryptoSubTab::Symmetric,
                tr("Flux Symétrique (AES-256-GCM / AES+HMAC / CTK Stream)", "Symmetric Streaming (AES-256-GCM / AES+HMAC / CTK Stream)"),
            );
            ui.selectable_value(
                &mut self.crypto_sub_tab,
                CryptoSubTab::PostQuantum,
                tr("Post-Quantique vs Classique & KDF (liboqs / RSA / ECC / Argon2id)", "Post-Quantum vs Classical & KDF (liboqs / RSA / ECC / Argon2id)"),
            );
        });
        ui.add_space(8.0);

        match self.crypto_sub_tab {
            CryptoSubTab::Symmetric => self.draw_symmetric_bench(ui),
            CryptoSubTab::PostQuantum => self.draw_pqc_bench(ui),
        }
    }

    fn draw_symmetric_bench(&mut self, ui: &mut egui::Ui) {
        let (running, progress, current_step, live_speed, last_batch, logs) = {
            let st = self.crypto_worker.lock().unwrap();
            (
                st.running,
                st.progress,
                st.current_step.clone(),
                st.live_speed_mb_s,
                st.last_batch.clone(),
                st.logs.clone(),
            )
        };

        ui.columns(2, |cols| {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(17, 27, 46))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(&mut cols[0], |ui| {
                    ui.label(egui::RichText::new(tr("Fichier cible du benchmark", "Benchmark Target File")).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                    ui.add_space(6.0);
                    ui.add_enabled_ui(!running, |ui| {
                        ui.horizontal(|ui| {
                            if ui.button(tr("Choisir un fichier existant", "Choose Existing File")).clicked() {
                                if let Some(file) = FileDialog::new()
                                    .set_title(tr("Sélectionner un fichier à chiffrer", "Select a file to encrypt"))
                                    .pick_file()
                                {
                                    self.crypto_source_file = Some(file);
                                }
                            }
                            if self.crypto_source_file.is_some() && ui.button(tr("Mode auto-généré", "Auto-generated Mode")).clicked() {
                                self.crypto_source_file = None;
                            }
                        });
                        ui.add_space(4.0);
                        if let Some(ref p) = self.crypto_source_file {
                            ui.label(egui::RichText::new(format!("{} : {}", tr("Fichier", "File"), p.display())).color(egui::Color32::from_rgb(226, 232, 240)));
                        } else {
                            ui.horizontal(|ui| {
                                ui.label(tr("Jeu de test temporaire auto-généré :", "Auto-generated temporary payload:"));
                                ui.add(egui::DragValue::new(&mut self.crypto_auto_size_mb).speed(16.0).range(16..=8192).suffix(tr(" Mo", " MB")));
                            });
                        }
                    });
                });

            egui::Frame::none()
                .fill(egui::Color32::from_rgb(17, 27, 46))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new(tr("Algorithmes symétriques (sélection individuelle)", "Symmetric Algorithms (individual selection)")).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                    ui.add_space(6.0);
                    ui.add_enabled_ui(!running, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut self.crypto_run_aes, "AES-256-GCM");
                            ui.checkbox(&mut self.crypto_run_aes_hmac, "AES-256-CTR + HMAC-SHA256");
                            ui.checkbox(&mut self.crypto_run_ctk, "CTK Stream (KDF BLAKE3 + AES-256-GCM)");
                        });
                        ui.add_space(4.0);
                        ui.checkbox(&mut self.crypto_cleanup_temp, tr("Nettoyer les fichiers temporaires (.enc/.dec) après vérif BLAKE3", "Clean up temporary files (.enc/.dec) after BLAKE3 check"));
                    });
                });
        });

        ui.add_space(10.0);

        ui.horizontal(|ui| {
            let any_selected =
                self.crypto_run_aes || self.crypto_run_aes_hmac || self.crypto_run_ctk;
            if !running {
                let btn = egui::Button::new(
                    egui::RichText::new(tr("Lancer le comparatif symétrique", "Launch Symmetric Comparison")).strong().color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(37, 99, 235));
                if ui.add_enabled(any_selected, btn).clicked() {
                    let cfg = CryptoBenchConfig {
                        source_file: self.crypto_source_file.clone(),
                        auto_size_mb: self.crypto_auto_size_mb,
                        work_dir: self.output_dir.clone(),
                        run_aes: self.crypto_run_aes,
                        run_aes_hmac: self.crypto_run_aes_hmac,
                        run_ctk: self.crypto_run_ctk,
                        cleanup_temp_files: self.crypto_cleanup_temp,
                    };
                    spawn_crypto_benchmark(cfg, Arc::clone(&self.crypto_worker), Arc::clone(&self.crypto_cancel));
                }
            } else {
                let stop_btn = egui::Button::new(
                    egui::RichText::new(tr("Arrêter le benchmark", "Stop Benchmark")).strong().color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(220, 38, 38));
                if ui.add(stop_btn).clicked() {
                    self.crypto_cancel.store(true, Ordering::Relaxed);
                }
                ui.label(format!("{} | {:.0} {}", current_step, live_speed, tr("Mo/s", "MB/s")));
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!running, egui::Button::new(tr("Effacer essai & graphe", "Clear Run & Chart")))
                    .clicked()
                {
                    let mut st = self.crypto_worker.lock().unwrap();
                    st.last_batch.clear();
                    st.logs.clear();
                    st.progress = 0.0;
                    st.live_speed_mb_s = 0.0;
                    st.current_step.clear();
                    st.push_log(tr("Affichage et journal symétrique réinitialisés.", "Symmetric display and log reset."));
                    self.status_banner = tr("Essai symétrique effacé de l'écran.", "Symmetric run cleared from screen.").to_string();
                }
                if ui
                    .add_enabled(!logs.is_empty(), egui::Button::new(tr("Vider journal", "Clear Log")))
                    .clicked()
                {
                    self.crypto_worker.lock().unwrap().logs.clear();
                }
            });
        });

        ui.add_space(6.0);
        ui.add(egui::ProgressBar::new(progress).show_percentage().animate(running));
        ui.add_space(10.0);

        if !last_batch.is_empty() {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(15, 23, 42))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(tr("Résultats comparatifs (Mo/s — plus haut = plus rapide)", "Comparison Results (MB/s — higher is faster)")).strong().color(egui::Color32::WHITE));
                    ui.add_space(6.0);

                    let mut enc_bars = Vec::new();
                    let mut dec_bars = Vec::new();
                    for (i, r) in last_batch.iter().enumerate() {
                        let x = (i as f64) * 2.0 + 1.0;
                        enc_bars.push(Bar::new(x - 0.22, r.encrypt_speed_mb_s).width(0.38).name(format!("{} ({})", r.algorithm, tr("Chiff.", "Enc."))));
                        dec_bars.push(Bar::new(x + 0.22, r.decrypt_speed_mb_s).width(0.38).name(format!("{} ({})", r.algorithm, tr("Déchiff.", "Dec."))));
                    }

                    Plot::new("titan_crypto_bar_plot")
                        .height(160.0)
                        .legend(Legend::default())
                        .y_axis_label(tr("Mo/s", "MB/s"))
                        .show(ui, |plot_ui| {
                            plot_ui.bar_chart(BarChart::new(enc_bars).color(egui::Color32::from_rgb(56, 189, 248)).name(tr("Chiffrement (Mo/s)", "Encrypt (MB/s)")));
                            plot_ui.bar_chart(BarChart::new(dec_bars).color(egui::Color32::from_rgb(52, 211, 153)).name(tr("Déchiffrement (Mo/s)", "Decrypt (MB/s)")));
                        });

                    ui.add_space(6.0);
                    egui::Grid::new("crypto_last_batch_grid").striped(true).spacing([16.0, 5.0]).show(ui, |ui| {
                        for h in [tr("Algorithme", "Algorithm"), tr("Taille", "Size"), tr("Chiffrement", "Encrypt"), tr("Déchiffrement", "Decrypt"), tr("Temps total", "Total Time"), tr("Intégrité BLAKE3", "BLAKE3 Integrity")] {
                            ui.label(egui::RichText::new(h).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                        }
                        ui.end_row();
                        for r in &last_batch {
                            ui.label(&r.algorithm);
                            ui.label(format!("{:.1} {}", r.file_size_mb, tr("Mo", "MB")));
                            ui.label(format!("{:.1} {}", r.encrypt_speed_mb_s, tr("Mo/s", "MB/s")));
                            ui.label(format!("{:.1} {}", r.decrypt_speed_mb_s, tr("Mo/s", "MB/s")));
                            ui.label(format!("{:.2} s", r.encrypt_secs + r.decrypt_secs));
                            if r.roundtrip_ok {
                                ui.label(egui::RichText::new("100 % OK").strong().color(egui::Color32::from_rgb(52, 211, 153)));
                            } else {
                                ui.label(egui::RichText::new(tr("ÉCHEC", "FAILED")).strong().color(egui::Color32::from_rgb(239, 68, 68)));
                            }
                            ui.end_row();
                        }
                    });
                });
            ui.add_space(8.0);
        }

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(9, 14, 26))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
            .rounding(8.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(egui::RichText::new(tr("Journal Crypto Benchmark", "Crypto Benchmark Log")).strong().color(egui::Color32::from_rgb(148, 163, 184)));
                ui.add_space(4.0);
                ui.push_id("titan_crypto_logs_area", |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(145.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &logs {
                                ui.monospace(line);
                            }
                        });
                });
            });
    }

    fn draw_pqc_bench(&mut self, ui: &mut egui::Ui) {
        let (running, progress, current_step, results, logs) = {
            let st = self.pqc_worker.lock().unwrap();
            (
                st.running,
                st.progress,
                st.current_step.clone(),
                st.results.clone(),
                st.logs.clone(),
            )
        };
        let enabled = is_pqc_enabled();

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(17, 27, 46))
            .stroke(egui::Stroke::new(
                1.0,
                if enabled { egui::Color32::from_rgb(16, 185, 129) } else { egui::Color32::from_rgb(217, 119, 6) },
            ))
            .rounding(8.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if enabled {
                        ui.label(egui::RichText::new(tr("MOTEUR LIBOQS ACTIF (feature pqc)", "LIBOQS ENGINE ACTIVE (pqc enabled)")).strong().color(egui::Color32::from_rgb(52, 211, 153)));
                        ui.separator();
                        ui.add_enabled_ui(!running, |ui| {
                            ui.label(tr("Itérations :", "Iterations:"));
                            ui.add(egui::DragValue::new(&mut self.pqc_iterations).speed(5.0).range(5..=500));
                            if ui.button(tr("Profil DSI", "CIO Profile")).clicked() {
                                let p = PqcBenchConfig::dsi_profile(self.pqc_iterations);
                                self.pqc_ml_kem_512 = p.run_ml_kem_512;
                                self.pqc_ml_kem_768 = p.run_ml_kem_768;
                                self.pqc_ml_kem_1024 = p.run_ml_kem_1024;
                                self.pqc_hqc_256 = p.run_hqc_256;
                                self.pqc_ntru_sntrup761 = p.run_ntru_sntrup761;
                                self.pqc_frodo_640 = p.run_frodo_640;
                                self.pqc_frodo_976 = p.run_frodo_976;
                                self.pqc_frodo_1344 = p.run_frodo_1344;
                                self.pqc_ml_dsa_44 = p.run_ml_dsa_44;
                                self.pqc_ml_dsa_65 = p.run_ml_dsa_65;
                                self.pqc_ml_dsa_87 = p.run_ml_dsa_87;
                                self.pqc_falcon_1024 = p.run_falcon_1024;
                                self.pqc_sphincs_sha2_256f = p.run_sphincs_sha2_256f;
                                self.pqc_sig_aes_pipeline = p.run_sig_aes_pipeline;
                                self.pqc_sig_aes_pipeline_1mb = p.run_sig_aes_pipeline_1mb;
                                self.pqc_rsa_2048 = p.run_rsa_2048;
                                self.pqc_rsa_3072 = p.run_rsa_3072;
                                self.pqc_rsa_4096 = p.run_rsa_4096;
                                self.pqc_x25519 = p.run_x25519;
                                self.pqc_ed25519 = p.run_ed25519;
                                self.pqc_argon2id = p.run_argon2id;
                            }
                            if ui.button(tr("Tout cocher", "Select All")).clicked() {
                                self.pqc_ml_kem_512 = true;
                                self.pqc_ml_kem_768 = true;
                                self.pqc_ml_kem_1024 = true;
                                self.pqc_hqc_256 = true;
                                self.pqc_ntru_sntrup761 = true;
                                self.pqc_frodo_640 = true;
                                self.pqc_frodo_976 = true;
                                self.pqc_frodo_1344 = true;
                                self.pqc_ml_dsa_44 = true;
                                self.pqc_ml_dsa_87 = true;
                                self.pqc_ml_dsa_65 = true;
                                self.pqc_falcon_1024 = true;
                                self.pqc_sphincs_sha2_256f = true;
                                self.pqc_sig_aes_pipeline = true;
                                self.pqc_sig_aes_pipeline_1mb = true;
                                self.pqc_rsa_2048 = true;
                                self.pqc_rsa_3072 = true;
                                self.pqc_rsa_4096 = true;
                                self.pqc_x25519 = true;
                                self.pqc_ed25519 = true;
                                self.pqc_argon2id = true;
                            }
                            if ui.button(tr("Aucun", "None")).clicked() {
                                self.pqc_ml_kem_512 = false;
                                self.pqc_ml_kem_768 = false;
                                self.pqc_ml_kem_1024 = false;
                                self.pqc_hqc_256 = false;
                                self.pqc_ntru_sntrup761 = false;
                                self.pqc_frodo_640 = false;
                                self.pqc_frodo_976 = false;
                                self.pqc_frodo_1344 = false;
                                self.pqc_ml_dsa_44 = false;
                                self.pqc_ml_dsa_87 = false;
                                self.pqc_ml_dsa_65 = false;
                                self.pqc_falcon_1024 = false;
                                self.pqc_sphincs_sha2_256f = false;
                                self.pqc_sig_aes_pipeline = false;
                                self.pqc_sig_aes_pipeline_1mb = false;
                                self.pqc_rsa_2048 = false;
                                self.pqc_rsa_3072 = false;
                                self.pqc_rsa_4096 = false;
                                self.pqc_x25519 = false;
                                self.pqc_ed25519 = false;
                                self.pqc_argon2id = false;
                            }
                        });
                    } else {
                        ui.label(egui::RichText::new(tr("FEATURE PQC NON COMPILÉE", "PQC FEATURE NOT COMPILED")).strong().color(egui::Color32::from_rgb(251, 191, 36)));
                        ui.monospace("./package_macos.sh");
                    }
                });
                ui.add_space(6.0);
                ui.add_enabled_ui(!running && enabled, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("KEM PQC :").strong().color(egui::Color32::from_rgb(56, 189, 248)));
                        ui.checkbox(&mut self.pqc_ml_kem_512, "ML-KEM-512");
                        ui.checkbox(&mut self.pqc_ml_kem_768, "ML-KEM-768");
                        ui.checkbox(&mut self.pqc_ml_kem_1024, "ML-KEM-1024");
                        ui.checkbox(&mut self.pqc_hqc_256, "HQC-256");
                        ui.checkbox(&mut self.pqc_ntru_sntrup761, "NTRU-Prime");
                        ui.checkbox(&mut self.pqc_frodo_640, "Frodo-640");
                        ui.checkbox(&mut self.pqc_frodo_976, "Frodo-976");
                        ui.checkbox(&mut self.pqc_frodo_1344, "Frodo-1344");
                    });
                    ui.add_space(3.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("SIG & Pipeline :").strong().color(egui::Color32::from_rgb(244, 114, 182)));
                        ui.checkbox(&mut self.pqc_ml_dsa_44, "ML-DSA-44");
                        ui.checkbox(&mut self.pqc_ml_dsa_65, "ML-DSA-65");
                        ui.checkbox(&mut self.pqc_ml_dsa_87, "ML-DSA-87");
                        ui.checkbox(&mut self.pqc_falcon_1024, "Falcon-1024");
                        ui.checkbox(&mut self.pqc_sphincs_sha2_256f, "SPHINCS+-256f");
                        ui.checkbox(&mut self.pqc_sig_aes_pipeline, tr("Pipeline 64 Ko", "64 KiB Pipeline"));
                        ui.checkbox(&mut self.pqc_sig_aes_pipeline_1mb, tr("Pipeline 1 Mo", "1 MiB Pipeline"));
                    });
                });
                ui.add_space(3.0);
                ui.add_enabled_ui(!running, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(tr("Baseline Classique & KDF :", "Classical Baseline & KDF:")).strong().color(egui::Color32::from_rgb(251, 191, 36)));
                        ui.checkbox(&mut self.pqc_rsa_2048, "RSA-2048");
                        ui.checkbox(&mut self.pqc_rsa_3072, "RSA-3072");
                        ui.checkbox(&mut self.pqc_rsa_4096, "RSA-4096");
                        ui.checkbox(&mut self.pqc_x25519, "X25519");
                        ui.checkbox(&mut self.pqc_ed25519, "Ed25519");
                        ui.checkbox(&mut self.pqc_argon2id, tr("Argon2id (64 Mo)", "Argon2id (64 MiB)"));
                    });
                });
            });

        ui.add_space(8.0);

        ui.horizontal(|ui| {
            let any = self.pqc_ml_kem_512
                || self.pqc_ml_kem_768
                || self.pqc_ml_kem_1024
                || self.pqc_hqc_256
                || self.pqc_ntru_sntrup761
                || self.pqc_frodo_640
                || self.pqc_frodo_976
                || self.pqc_frodo_1344
                || self.pqc_ml_dsa_44
                || self.pqc_ml_dsa_87
                || self.pqc_ml_dsa_65
                || self.pqc_falcon_1024
                || self.pqc_sphincs_sha2_256f
                || self.pqc_sig_aes_pipeline
                || self.pqc_sig_aes_pipeline_1mb
                || self.pqc_rsa_2048
                || self.pqc_rsa_3072
                || self.pqc_rsa_4096
                || self.pqc_x25519
                || self.pqc_ed25519
                || self.pqc_argon2id;

            if !running {
                let btn = egui::Button::new(
                    egui::RichText::new(tr("Lancer le banc PQC vs Classique & KDF", "Launch PQC vs Classical & KDF Bench")).strong().color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(37, 99, 235));
                if ui.add_enabled(any, btn).clicked() {
                    let cfg = PqcBenchConfig {
                        iterations: self.pqc_iterations,
                        run_ml_kem_512: self.pqc_ml_kem_512,
                        run_ml_kem_768: self.pqc_ml_kem_768,
                        run_ml_kem_1024: self.pqc_ml_kem_1024,
                        run_hqc_256: self.pqc_hqc_256,
                        run_ntru_sntrup761: self.pqc_ntru_sntrup761,
                        run_frodo_640: self.pqc_frodo_640,
                        run_frodo_976: self.pqc_frodo_976,
                        run_frodo_1344: self.pqc_frodo_1344,
                        run_ml_dsa_44: self.pqc_ml_dsa_44,
                        run_ml_dsa_87: self.pqc_ml_dsa_87,
                        run_ml_dsa_65: self.pqc_ml_dsa_65,
                        run_falcon_1024: self.pqc_falcon_1024,
                        run_sphincs_sha2_256f: self.pqc_sphincs_sha2_256f,
                        run_sig_aes_pipeline: self.pqc_sig_aes_pipeline,
                        run_sig_aes_pipeline_1mb: self.pqc_sig_aes_pipeline_1mb,
                        run_rsa_2048: self.pqc_rsa_2048,
                        run_rsa_3072: self.pqc_rsa_3072,
                        run_rsa_4096: self.pqc_rsa_4096,
                        run_x25519: self.pqc_x25519,
                        run_ed25519: self.pqc_ed25519,
                        run_argon2id: self.pqc_argon2id,
                    };
                    spawn_pqc_benchmark(cfg, Arc::clone(&self.pqc_worker), Arc::clone(&self.pqc_cancel));
                }
                let v_running = self.verify_running.load(Ordering::Relaxed);
                let v_btn = egui::Button::new(
                    egui::RichText::new(if v_running { tr("Audit Bit-Flip en cours...", "Bit-Flip Audit running...") } else { tr("Audit Négatif (20 tests Bit-Flip)", "Negative Audit (20 Bit-Flip Checks)") })
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(16, 185, 129));
                if ui.add_enabled(!v_running, v_btn).clicked() {
                    let vr = Arc::clone(&self.verify_running);
                    let vres = Arc::clone(&self.verify_result);
                    let pw = Arc::clone(&self.pqc_worker);
                    vr.store(true, Ordering::Relaxed);
                    std::thread::spawn(move || {
                        let suite = crate::crypto::verification::run_tamper_verification_suite();
                        {
                            let mut st = pw.lock().unwrap();
                            st.push_log(format!(
                                "=== AUDIT NÉGATIF BIT-FLIP : {}/{} PASSED ===",
                                suite.passed, suite.total
                            ));
                            for c in &suite.checks {
                                st.push_log(format!(
                                    "[{}] {} ({}) : {}",
                                    if c.passed { "PASS" } else { "FAIL" },
                                    c.primitive,
                                    c.family,
                                    c.detail
                                ));
                            }
                        }
                        *vres.lock().unwrap() = Some(suite);
                        vr.store(false, Ordering::Relaxed);
                    });
                }
            } else {
                let stop_btn = egui::Button::new(
                    egui::RichText::new(tr("Arrêter", "Stop")).strong().color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(220, 38, 38));
                if ui.add(stop_btn).clicked() {
                    self.pqc_cancel.store(true, Ordering::Relaxed);
                }
                ui.label(&current_step);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!running, egui::Button::new(tr("Effacer essai & graphe", "Clear Run & Chart")))
                    .clicked()
                {
                    let mut st = self.pqc_worker.lock().unwrap();
                    st.results.clear();
                    st.logs.clear();
                    st.progress = 0.0;
                    st.current_step.clear();
                    st.push_log(tr("Affichage et journal Post-Quantique réinitialisés.", "Post-Quantum display and log reset."));
                    self.status_banner = tr("Essai PQC effacé de l'écran.", "PQC run cleared from screen.").to_string();
                }
                if ui
                    .add_enabled(!logs.is_empty(), egui::Button::new(tr("Vider journal", "Clear Log")))
                    .clicked()
                {
                    self.pqc_worker.lock().unwrap().logs.clear();
                }
            });
        });

        ui.add_space(6.0);
        ui.add(egui::ProgressBar::new(progress).show_percentage().animate(running));
        if let Some(suite) = self.verify_result.lock().unwrap().clone() {
            ui.add_space(6.0);
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(15, 23, 42))
                .stroke(egui::Stroke::new(
                    1.0,
                    if suite.all_passed { egui::Color32::from_rgb(16, 185, 129) } else { egui::Color32::from_rgb(239, 68, 68) },
                ))
                .rounding(8.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "{} : {}/{} {} ({})", tr("Audit Négatif (altération 1 bit)", "Negative Audit (1-bit tamper)"),
                                suite.passed,
                                suite.total,
                                tr("contrôles validés", "checks passed"),
                                if suite.all_passed { "PASSED" } else { "FAILED" }
                            ))
                            .strong()
                            .color(if suite.all_passed { egui::Color32::from_rgb(52, 211, 153) } else { egui::Color32::from_rgb(248, 113, 113) }),
                        );
                    });
                });
        }
        ui.add_space(8.0);

        if !results.is_empty() {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(15, 23, 42))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(tr("Latences moyennes PQC / Classique / KDF (ms — plus bas = plus rapide)", "Average Latencies PQC / Classical / KDF (ms — lower is faster)")).strong().color(egui::Color32::WHITE));
                    ui.add_space(4.0);

                    let mut kg_bars = Vec::new();
                    let mut op1_bars = Vec::new();
                    let mut op2_bars = Vec::new();
                    for (i, r) in results.iter().enumerate() {
                        let x = (i as f64) * 2.5 + 1.0;
                        kg_bars.push(Bar::new(x - 0.35, r.keygen_ms).width(0.30).name(format!("{} Keygen", r.algorithm)));
                        op1_bars.push(Bar::new(x, r.op1_ms).width(0.30).name(format!("{} {}", r.algorithm, r.op1_label)));
                        op2_bars.push(Bar::new(x + 0.35, r.op2_ms).width(0.30).name(format!("{} {}", r.algorithm, r.op2_label)));
                    }

                    Plot::new("titan_pqc_bar_plot")
                        .height(145.0)
                        .legend(Legend::default())
                        .y_axis_label(tr("Latence (ms)", "Latency (ms)"))
                        .show(ui, |plot_ui| {
                            plot_ui.bar_chart(BarChart::new(kg_bars).color(egui::Color32::from_rgb(56, 189, 248)).name("Keygen (ms)"));
                            plot_ui.bar_chart(BarChart::new(op1_bars).color(egui::Color32::from_rgb(52, 211, 153)).name("Encaps / Sign (ms)"));
                            plot_ui.bar_chart(BarChart::new(op2_bars).color(egui::Color32::from_rgb(244, 114, 182)).name("Decaps / Verify (ms)"));
                        });

                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().id_salt("pqc_table_v").max_height(150.0).show(ui, |ui| {
                        egui::Grid::new("pqc_results_grid").striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
                            for h in [tr("Algorithme", "Algorithm"), tr("Famille", "Family"), "Keygen", "Op 1", "Op 2", tr("Clé Publique", "Public Key"), "CT / Sig", tr("Statut", "Status")] {
                                ui.label(egui::RichText::new(h).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                            }
                            ui.end_row();
                            for r in &results {
                                ui.label(&r.algorithm);
                                ui.label(&r.family);
                                ui.label(format!("{:.3} ms", r.keygen_ms));
                                ui.label(format!("{:.3} ms ({})", r.op1_ms, r.op1_label));
                                ui.label(format!("{:.3} ms ({})", r.op2_ms, r.op2_label));
                                ui.label(format!("{} {}", r.pk_bytes, tr("o", "B")));
                                ui.label(format!("{} {}", r.payload_bytes, tr("o", "B")));
                                if r.roundtrip_ok {
                                    ui.label(egui::RichText::new("100 % OK").strong().color(egui::Color32::from_rgb(52, 211, 153)));
                                } else {
                                    ui.label(egui::RichText::new(tr("ÉCHEC", "FAILED")).strong().color(egui::Color32::from_rgb(239, 68, 68)));
                                }
                                ui.end_row();
                            }
                        });
                    });
                });
            ui.add_space(6.0);
        }

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(9, 14, 26))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
            .rounding(8.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(egui::RichText::new(tr("Journal Post-Quantique & Classique", "Post-Quantum & Classical Log")).strong().color(egui::Color32::from_rgb(148, 163, 184)));
                ui.add_space(4.0);
                ui.push_id("titan_pqc_logs_area", |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(125.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &logs {
                                ui.monospace(line);
                            }
                        });
                });
            });
    }

    fn draw_stress_lab(&mut self, ui: &mut egui::Ui) {
        let (
            running, progress, status_text, elapsed_secs, files_processed, cycles_completed,
            errors_count, fps, mb_s, avg_ms, max_ms, cpu_pct, proc_ram_mb, baseline_ram_mb,
            peak_ram_mb, cpu_series, ram_series, rate_series, logs,
        ) = {
            let st = self.stress_worker.lock().unwrap();
            (
                st.running, st.progress, st.status_text.clone(), st.elapsed_secs,
                st.files_processed, st.cycles_completed, st.errors_count,
                st.current_files_per_sec, st.current_throughput_mb_s, st.avg_file_latency_ms,
                st.max_file_latency_ms, st.cpu_usage_pct, st.proc_ram_mb,
                st.baseline_proc_ram_mb, st.peak_proc_ram_mb, st.cpu_series.clone(),
                st.proc_ram_series.clone(), st.rate_series.clone(), st.logs.clone(),
            )
        };

        ui.horizontal(|ui| {
            ui.heading(egui::RichText::new("TITAN Stress Lab & Crypto Torture").size(19.0).color(egui::Color32::WHITE));
            ui.add_space(16.0);
            ui.add_enabled_ui(!running, |ui| {
                ui.selectable_value(&mut self.stress_mode, StressMode::TortureFiles, tr("Crypto Torture (1 000 → 10 000+ fichiers)", "Crypto Torture (1,000 → 10,000+ files)"));
                ui.selectable_value(&mut self.stress_mode, StressMode::EnduranceLoop, tr("Endurance Lab (Boucle longue durée)", "Endurance Lab (Long-duration Loop)"));
            });
        });
        ui.add_space(8.0);

        ui.columns(2, |cols| {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(17, 27, 46))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(&mut cols[0], |ui| {
                    ui.add_enabled_ui(!running, |ui| match self.stress_mode {
                        StressMode::TortureFiles => {
                            ui.label(egui::RichText::new(tr("Paramètres Crypto Torture", "Crypto Torture Parameters")).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(tr("Profils :", "Presets:"));
                                for preset in [1000usize, 2500, 5000, 10000] {
                                    if ui.selectable_label(self.stress_file_count == preset, format!("{}", preset)).clicked() {
                                        self.stress_file_count = preset;
                                    }
                                }
                            });
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.label(tr("Fichiers :", "Files:"));
                                ui.add(egui::DragValue::new(&mut self.stress_file_count).speed(100.0).range(100..=25_000));
                                ui.separator();
                                ui.label(tr("Taille :", "Size:"));
                                ui.add(egui::DragValue::new(&mut self.stress_file_size_kb).speed(4.0).range(1..=1024).suffix(tr(" Ko", " KB")));
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(&mut self.stress_mixed_sizes, tr("Tailles mixtes (1 Ko → max)", "Mixed sizes (1 KB → max)"));
                                ui.checkbox(&mut self.stress_parallel, tr("Parallèle (Rayon)", "Parallel (Rayon)"));
                            });
                            ui.checkbox(&mut self.stress_keep_until_end, tr("Conserver jusqu'à la fin (stress métadonnées SSD)", "Keep until batch end (SSD metadata stress)"));
                        }
                        StressMode::EnduranceLoop => {
                            ui.label(egui::RichText::new(tr("Paramètres Endurance Lab", "Endurance Lab Parameters")).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(tr("Durée :", "Duration:"));
                                for (lbl, mins) in [("1 min", 1u64), ("10 min", 10), ("1 h", 60), ("6 h", 360), ("24 h", 1440), (tr("7 j", "7 d"), 10080)] {
                                    if ui.selectable_label(self.stress_endurance_minutes == mins, lbl).clicked() {
                                        self.stress_endurance_minutes = mins;
                                    }
                                }
                            });
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.label(tr("Libre (min) :", "Custom (min):"));
                                ui.add(egui::DragValue::new(&mut self.stress_endurance_minutes).speed(5.0).range(1..=10_080));
                                ui.separator();
                                ui.label(tr("Fichiers/cycle :", "Files/cycle:"));
                                ui.add(egui::DragValue::new(&mut self.stress_endurance_cycle_files).speed(50.0).range(50..=5000));
                            });
                            ui.horizontal(|ui| {
                                ui.label(tr("Bloc flux continu par cycle :", "Streaming block per cycle:"));
                                ui.add(egui::DragValue::new(&mut self.stress_endurance_payload_mb).speed(16.0).range(16..=1024).suffix(tr(" Mo", " MB")));
                            });
                        }
                    });
                });

            egui::Frame::none()
                .fill(egui::Color32::from_rgb(17, 27, 46))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new(tr("Moteur cryptographique & Contrôle intégrité", "Cryptographic Engine & Integrity Check")).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                    ui.add_space(6.0);
                    ui.add_enabled_ui(!running, |ui| {
                        ui.radio_value(&mut self.stress_cipher, StressCipher::CtkHybrid, StressCipher::CtkHybrid.label());
                        ui.radio_value(&mut self.stress_cipher, StressCipher::Aes256Gcm, StressCipher::Aes256Gcm.label());
                    });
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(tr("Écriture → Lecture → Chiffrement → Déchiffrement → BLAKE3 → Nettoyage sandbox + SQLite.", "Write → Read → Encrypt → Decrypt → BLAKE3 → Sandbox Cleanup + SQLite."))
                            .size(11.5)
                            .color(egui::Color32::from_rgb(148, 163, 184)),
                    );
                });
        });

        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if !running {
                let label = match self.stress_mode {
                    StressMode::TortureFiles => format!("{} ({} {} — {})", tr("Lancer Crypto Torture", "Launch Crypto Torture"), self.stress_file_count, tr("fichiers", "files"), self.stress_cipher.label()),
                    StressMode::EnduranceLoop => format!("{} ({} min — {})", tr("Lancer Endurance Lab", "Launch Endurance Lab"), self.stress_endurance_minutes, self.stress_cipher.label()),
                };
                let start_btn = egui::Button::new(egui::RichText::new(label).strong().color(egui::Color32::WHITE))
                    .fill(egui::Color32::from_rgb(37, 99, 235));
                if ui.add(start_btn).clicked() {
                    let cfg = StressConfig {
                        mode: self.stress_mode,
                        cipher: self.stress_cipher,
                        work_dir: self.output_dir.clone(),
                        file_count: self.stress_file_count,
                        file_size_kb: self.stress_file_size_kb,
                        mixed_sizes: self.stress_mixed_sizes,
                        parallel_workers: self.stress_parallel,
                        keep_until_batch_end: self.stress_keep_until_end,
                        endurance_minutes: self.stress_endurance_minutes,
                        endurance_cycle_files: self.stress_endurance_cycle_files,
                        endurance_payload_mb: self.stress_endurance_payload_mb,
                    };
                    spawn_stress_test(cfg, Arc::clone(&self.stress_worker), Arc::clone(&self.stress_cancel));
                }
            } else {
                let stop_btn = egui::Button::new(
                    egui::RichText::new(tr("ARRÊT D'URGENCE & NETTOYAGE", "EMERGENCY STOP & CLEANUP")).strong().color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(220, 38, 38));
                if ui.add(stop_btn).clicked() {
                    self.stress_cancel.store(true, Ordering::Relaxed);
                }
            }

            ui.label(
                egui::RichText::new(if status_text.is_empty() {
                    tr("En attente", "Idle").to_string()
                } else {
                    format!("{} ({:.1} s)", status_text, elapsed_secs)
                })
                .color(if errors_count > 0 { egui::Color32::from_rgb(239, 68, 68) } else { egui::Color32::from_rgb(226, 232, 240) }),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!running, egui::Button::new(tr("Tout réinitialiser", "Reset All")))
                    .on_hover_text(tr("Remettre à zéro les compteurs, graphiques CPU/RAM et journal", "Reset counters, CPU/RAM charts, and log"))
                    .clicked()
                {
                    let mut st = self.stress_worker.lock().unwrap();
                    st.progress = 0.0;
                    st.status_text.clear();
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
                    st.logs.clear();
                    st.push_log(tr("Banc Stress Lab réinitialisé.", "Stress Lab bench reset."));
                    self.status_banner = tr("Banc Stress Lab réinitialisé.", "Stress Lab bench reset.").to_string();
                }
                if ui
                    .add_enabled(!logs.is_empty(), egui::Button::new(tr("Vider journal", "Clear Log")))
                    .clicked()
                {
                    self.stress_worker.lock().unwrap().logs.clear();
                }
            });
        });

        ui.add_space(6.0);
        ui.add(egui::ProgressBar::new(progress).show_percentage().animate(running));
        ui.add_space(8.0);

        let ram_delta = baseline_ram_mb.map(|b| proc_ram_mb - b).unwrap_or(0.0);
        ui.horizontal_wrapped(|ui| {
            small_kpi_card(
                ui,
                tr("FICHIERS TRAITÉS", "FILES PROCESSED"),
                &format!(
                    "{}{}",
                    files_processed,
                    if cycles_completed > 0 { format!(" (c.{})", cycles_completed) } else { String::new() }
                ),
                egui::Color32::from_rgb(56, 189, 248),
            );
            small_kpi_card(ui, tr("CADENCE / DÉBIT", "RATE / THROUGHPUT"), &format!("{:.0} f/s | {:.1} {}", fps, mb_s, tr("Mo/s", "MB/s")), egui::Color32::from_rgb(52, 211, 153));
            small_kpi_card(ui, tr("LATENCE FICHIER", "FILE LATENCY"), &format!("{:.2} ms (max {:.1})", avg_ms, max_ms), egui::Color32::from_rgb(248, 250, 252));
            small_kpi_card(
                ui,
                "CPU / RAM TITAN",
                &format!("{:.1}% | {:.1} {} (Δ{:+.1})", cpu_pct, proc_ram_mb, tr("Mo", "MB"), ram_delta),
                if ram_delta > 150.0 { egui::Color32::from_rgb(251, 191, 36) } else { egui::Color32::from_rgb(96, 165, 250) },
            );
            small_kpi_card(
                ui,
                tr("ERREURS / PIC RAM", "ERRORS / PEAK RAM"),
                &format!("{} err | {:.1} {}", errors_count, peak_ram_mb, tr("Mo", "MB")),
                if errors_count == 0 { egui::Color32::from_rgb(52, 211, 153) } else { egui::Color32::from_rgb(239, 68, 68) },
            );
        });

        ui.add_space(8.0);

        ui.columns(2, |cols| {
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(15, 23, 42))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(10.0)
                .show(&mut cols[0], |ui| {
                    ui.label(egui::RichText::new(tr("Suivi CPU (%) & RAM Processus TITAN (Mo)", "CPU (%) & TITAN Process RAM (MB) Monitor")).strong().color(egui::Color32::WHITE));
                    Plot::new("stress_cpu_ram_plot")
                        .height(150.0)
                        .legend(Legend::default())
                        .x_axis_label(tr("Temps (s)", "Time (s)"))
                        .show(ui, |plot_ui| {
                            if !cpu_series.is_empty() {
                                plot_ui.line(Line::new(PlotPoints::from(cpu_series)).color(egui::Color32::from_rgb(239, 68, 68)).width(2.0).name(tr("CPU Global (%)", "Global CPU (%)")));
                            }
                            if !ram_series.is_empty() {
                                plot_ui.line(Line::new(PlotPoints::from(ram_series)).color(egui::Color32::from_rgb(56, 189, 248)).width(2.0).name(tr("RAM Processus (Mo)", "Process RAM (MB)")));
                            }
                        });
                });

            egui::Frame::none()
                .fill(egui::Color32::from_rgb(15, 23, 42))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
                .rounding(8.0)
                .inner_margin(10.0)
                .show(&mut cols[1], |ui| {
                    let rate_title = match self.stress_mode {
                        StressMode::TortureFiles => tr("Cadence soutenue (fichiers / s)", "Sustained Rate (files / s)"),
                        StressMode::EnduranceLoop => tr("Débit soutenu d'endurance (Mo / s)", "Sustained Endurance Throughput (MB / s)"),
                    };
                    ui.label(egui::RichText::new(rate_title).strong().color(egui::Color32::WHITE));
                    Plot::new("stress_rate_plot")
                        .height(150.0)
                        .legend(Legend::default())
                        .x_axis_label(tr("Temps (s)", "Time (s)"))
                        .show(ui, |plot_ui| {
                            if !rate_series.is_empty() {
                                plot_ui.line(Line::new(PlotPoints::from(rate_series)).color(egui::Color32::from_rgb(52, 211, 153)).width(2.0).name(rate_title));
                            }
                        });
                });
        });

        ui.add_space(8.0);

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(9, 14, 26))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
            .rounding(8.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(egui::RichText::new(tr("Journal Stress Lab & Détection d'anomalies", "Stress Lab & Anomaly Detection Log")).strong().color(egui::Color32::from_rgb(148, 163, 184)));
                ui.add_space(4.0);
                ui.push_id("titan_stress_logs_area", |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(125.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &logs {
                                ui.monospace(line);
                            }
                        });
                });
            });
    }

    fn draw_history(&mut self, ui: &mut egui::Ui) {
        let has_any = !self.results.is_empty()
            || !self.crypto_results.is_empty()
            || !self.pqc_results.is_empty()
            || !self.stress_results.is_empty();

        ui.horizontal(|ui| {
            ui.heading(egui::RichText::new(tr("Historique SQLite & Centre de Rapports", "SQLite History & Reports Center")).size(19.0).color(egui::Color32::WHITE));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Effacement total SQLite avec double confirmation
                if self.confirm_clear_all {
                    let confirm_btn = egui::Button::new(
                        egui::RichText::new(tr("Confirmer suppression totale ?", "Confirm full wipe?")).strong().color(egui::Color32::WHITE),
                    )
                    .fill(egui::Color32::from_rgb(220, 38, 38));
                    if ui.add(confirm_btn).clicked() {
                        if let Some(ref store) = self.history_store {
                            let _ = store.clear_all();
                        }
                        self.results.clear();
                        self.crypto_results.clear();
                        self.pqc_results.clear();
                        self.stress_results.clear();
                        self.confirm_clear_all = false;
                        self.status_banner = tr("Base SQLite entièrement vidée (4 catégories).", "SQLite database completely cleared (4 categories).").to_string();
                    }
                    if ui.button(tr("Annuler", "Cancel")).clicked() {
                        self.confirm_clear_all = false;
                    }
                } else {
                    let clear_all_btn = egui::Button::new(
                        egui::RichText::new(tr("Tout effacer (SQLite)", "Clear All (SQLite)")).color(egui::Color32::from_rgb(248, 113, 113)),
                    );
                    if ui.add_enabled(has_any, clear_all_btn).clicked() {
                        self.confirm_clear_all = true;
                    }
                }

                ui.separator();

                let reports_path = self.config.reports_dir.clone();

                if let Some(ref pdf_path) = self.last_pdf_path.clone() {
                    if ui.button(egui::RichText::new(tr("Ouvrir dernier PDF", "Open Last PDF")).color(egui::Color32::from_rgb(52, 211, 153))).clicked() {
                        open_file_in_os(pdf_path);
                    }
                }

                let pdf_btn = egui::Button::new(
                    egui::RichText::new(tr("Exporter PDF scellé ML-DSA-87", "Export ML-DSA-87 Sealed PDF")).strong().color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(37, 99, 235));

                if ui.add_enabled(has_any, pdf_btn).clicked() {
                    let machine = MachineSpecSnapshot {
                        host_name: self.metrics.host_name.clone(),
                        os_label: self.metrics.os_label.clone(),
                        cpu_brand: self.metrics.cpu_brand.clone(),
                        logical_cores: self.metrics.logical_cores,
                        total_ram_mb: self.metrics.total_ram_mb,
                    };
                    match export_certified_pdf(
                        &machine,
                        &self.results,
                        &self.crypto_results,
                        &self.pqc_results,
                        &self.stress_results,
                        &reports_path,
                    ) {
                        Ok(path) => {
                            self.status_banner = format!("{} : {}", tr("PDF scellé ML-DSA-87 généré", "ML-DSA-87 sealed PDF exported"), path.display());
                            open_file_in_os(&path);
                            self.last_pdf_path = Some(path);
                        }
                        Err(e) => self.status_banner = format!("{} : {}", tr("Erreur export PDF", "PDF export error"), e),
                    }
                }

                if ui.add_enabled(!self.results.is_empty(), egui::Button::new(tr("CSV scellé", "Sealed CSV"))).clicked() {
                    match export_signed_csv(&self.results, &reports_path) {
                        Ok(path) => self.status_banner = format!("{} : {}", tr("CSV scellé exporté", "Sealed CSV exported"), path.display()),
                        Err(e) => self.status_banner = format!("{} : {}", tr("Erreur export CSV", "CSV export error"), e),
                    }
                }

                if ui.add_enabled(has_any, egui::Button::new(tr("JSON scellé", "Sealed JSON"))).clicked() {
                    match export_signed_json(
                        &self.results,
                        &self.crypto_results,
                        &self.pqc_results,
                        &self.stress_results,
                        &reports_path,
                    ) {
                        Ok(path) => self.status_banner = format!("{} : {}", tr("JSON scellé exporté", "Sealed JSON exported"), path.display()),
                        Err(e) => self.status_banner = format!("{} : {}", tr("Erreur export JSON", "JSON export error"), e),
                    }
                }
            });
        });

        ui.add_space(10.0);

        let mut del_crypto_id: Option<String> = None;
        let mut del_pqc_id: Option<String> = None;
        let mut del_stress_id: Option<String> = None;
        let mut del_df_id: Option<String> = None;
        let mut clear_crypto_cat = false;
        let mut clear_pqc_cat = false;
        let mut clear_stress_cat = false;
        let mut clear_df_cat = false;

        egui::ScrollArea::vertical().show(ui, |ui| {
            // 1. Crypto Symétrique
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} ({})", tr("1. Benchmarks Crypto Symétrique", "1. Symmetric Crypto Benchmarks"), self.crypto_results.len()))
                        .strong()
                        .color(egui::Color32::from_rgb(56, 189, 248)),
                );
                if !self.crypto_results.is_empty() && ui.small_button(tr("Vider catégorie", "Clear Category")).clicked() {
                    clear_crypto_cat = true;
                }
            });
            ui.add_space(4.0);
            if self.crypto_results.is_empty() {
                ui.label(tr("Aucun benchmark cryptographique enregistré.", "No symmetric crypto benchmark recorded."));
            } else {
                egui::ScrollArea::horizontal().id_salt("hist_crypto_h").show(ui, |ui| {
                    egui::Grid::new("crypto_history_grid").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                        for h in ["Date", tr("Algorithme", "Algorithm"), tr("Fichier", "File"), tr("Taille", "Size"), tr("Chiffrement", "Encrypt"), tr("Déchiffrement", "Decrypt"), tr("Intégrité", "Integrity"), ""] {
                            ui.label(egui::RichText::new(h).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                        }
                        ui.end_row();
                        for r in &self.crypto_results {
                            ui.label(&r.timestamp);
                            ui.label(&r.algorithm);
                            ui.label(&r.filename);
                            ui.label(format!("{:.1} {}", r.file_size_mb, tr("Mo", "MB")));
                            ui.label(format!("{:.1} {}", r.encrypt_speed_mb_s, tr("Mo/s", "MB/s")));
                            ui.label(format!("{:.1} {}", r.decrypt_speed_mb_s, tr("Mo/s", "MB/s")));
                            if r.roundtrip_ok {
                                ui.label(egui::RichText::new("PASSED").strong().color(egui::Color32::from_rgb(52, 211, 153)));
                            } else {
                                ui.label(egui::RichText::new("FAILED").strong().color(egui::Color32::from_rgb(239, 68, 68)));
                            }
                            if ui.small_button("✕").on_hover_text(tr("Supprimer cet essai", "Delete this entry")).clicked() {
                                del_crypto_id = Some(r.id.clone());
                            }
                            ui.end_row();
                        }
                    });
                });
            }

            ui.add_space(14.0);

            // 2. Post-Quantique liboqs
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} ({})", tr("2. Benchmarks PQC, Classique & KDF", "2. PQC, Classical & KDF Benchmarks"), self.pqc_results.len()))
                        .strong()
                        .color(egui::Color32::from_rgb(56, 189, 248)),
                );
                if !self.pqc_results.is_empty() && ui.small_button(tr("Vider catégorie", "Clear Category")).clicked() {
                    clear_pqc_cat = true;
                }
            });
            ui.add_space(4.0);
            if self.pqc_results.is_empty() {
                ui.label(tr("Aucun benchmark PQC / Classique enregistré.", "No PQC / Classical benchmark recorded."));
            } else {
                egui::ScrollArea::horizontal().id_salt("hist_pqc_h").show(ui, |ui| {
                    egui::Grid::new("pqc_history_grid").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                        for h in ["Date", tr("Algorithme", "Algorithm"), tr("Famille", "Family"), "Iter.", "Keygen", "Op 1", "Op 2", "PK / CT", tr("Statut", "Status"), ""] {
                            ui.label(egui::RichText::new(h).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                        }
                        ui.end_row();
                        for r in &self.pqc_results {
                            ui.label(&r.timestamp);
                            ui.label(&r.algorithm);
                            ui.label(&r.family);
                            ui.label(format!("{}", r.iterations));
                            ui.label(format!("{:.3} ms", r.keygen_ms));
                            ui.label(format!("{:.3} ms", r.op1_ms));
                            ui.label(format!("{:.3} ms", r.op2_ms));
                            ui.label(format!("{} / {} {}", r.pk_bytes, r.payload_bytes, tr("o", "B")));
                            if r.roundtrip_ok {
                                ui.label(egui::RichText::new("PASSED").strong().color(egui::Color32::from_rgb(52, 211, 153)));
                            } else {
                                ui.label(egui::RichText::new("FAILED").strong().color(egui::Color32::from_rgb(239, 68, 68)));
                            }
                            if ui.small_button("✕").on_hover_text(tr("Supprimer cet essai", "Delete this entry")).clicked() {
                                del_pqc_id = Some(r.id.clone());
                            }
                            ui.end_row();
                        }
                    });
                });
            }

            ui.add_space(14.0);

            // 3. Stress Lab & Crypto Torture
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("3. Stress Lab & Crypto Torture ({})", self.stress_results.len()))
                        .strong()
                        .color(egui::Color32::from_rgb(56, 189, 248)),
                );
                if !self.stress_results.is_empty() && ui.small_button(tr("Vider catégorie", "Clear Category")).clicked() {
                    clear_stress_cat = true;
                }
            });
            ui.add_space(4.0);
            if self.stress_results.is_empty() {
                ui.label(tr("Aucun test Stress Lab enregistré.", "No Stress Lab run recorded."));
            } else {
                egui::ScrollArea::horizontal().id_salt("hist_stress_h").show(ui, |ui| {
                    egui::Grid::new("stress_history_grid").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                        for h in ["Date", "Mode", tr("Moteur", "Engine"), tr("Fichiers", "Files"), tr("Cadence", "Rate"), tr("Débit", "Throughput"), tr("Latence moy/max", "Avg/Max Lat."), tr("Pic RAM (Δ)", "Peak RAM (Δ)"), tr("Erreurs", "Errors"), tr("Statut", "Status"), ""] {
                            ui.label(egui::RichText::new(h).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                        }
                        ui.end_row();
                        for r in &self.stress_results {
                            ui.label(&r.timestamp);
                            ui.label(&r.mode);
                            ui.label(&r.cipher);
                            ui.label(format!("{}", r.files_processed));
                            ui.label(format!("{:.0} f/s", r.files_per_sec));
                            ui.label(format!("{:.1} {}", r.throughput_mb_s, tr("Mo/s", "MB/s")));
                            ui.label(format!("{:.2} / {:.1} ms", r.avg_latency_ms, r.max_latency_ms));
                            ui.label(format!("{:.1} {} ({:+.1})", r.peak_ram_mb, tr("Mo", "MB"), r.ram_delta_mb));
                            ui.label(format!("{}", r.errors_count));
                            if r.passed {
                                ui.label(egui::RichText::new("PASSED").strong().color(egui::Color32::from_rgb(52, 211, 153)));
                            } else {
                                ui.label(egui::RichText::new("FAILED").strong().color(egui::Color32::from_rgb(239, 68, 68)));
                            }
                            if ui.small_button("✕").on_hover_text(tr("Supprimer cet essai", "Delete this entry")).clicked() {
                                del_stress_id = Some(r.id.clone());
                            }
                            ui.end_row();
                        }
                    });
                });
            }

            ui.add_space(14.0);

            // 4. Data Forge
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} ({})", tr("4. Benchmarks Data Forge — Disque & Hashing", "4. Data Forge Benchmarks — Storage & Hashing"), self.results.len()))
                        .strong()
                        .color(egui::Color32::from_rgb(56, 189, 248)),
                );
                if !self.results.is_empty() && ui.small_button(tr("Vider catégorie", "Clear Category")).clicked() {
                    clear_df_cat = true;
                }
            });
            ui.add_space(4.0);
            if self.results.is_empty() {
                ui.label(tr("Aucun résultat Data Forge stocké dans SQLite.", "No Data Forge result stored in SQLite."));
            } else {
                egui::ScrollArea::horizontal().id_salt("hist_df_h").show(ui, |ui| {
                    egui::Grid::new("history_grid").striped(true).spacing([14.0, 6.0]).show(ui, |ui| {
                        for header in ["Date", tr("Fichier", "File"), tr("Taille", "Size"), "Mode", tr("Écriture", "Write"), tr("Lecture", "Read"), tr("Durée", "Duration"), tr("Intégrité", "Integrity"), tr("BLAKE3 (aperçu)", "BLAKE3 (preview)"), ""] {
                            ui.label(egui::RichText::new(header).strong().color(egui::Color32::from_rgb(56, 189, 248)));
                        }
                        ui.end_row();
                        for r in &self.results {
                            ui.label(&r.timestamp);
                            ui.label(&r.filename);
                            ui.label(format!("{:.2} {}", r.file_size_gb, tr("Go", "GB")));
                            ui.label(&r.mode);
                            ui.label(format!("{:.1} {}", r.write_speed_mb_s, tr("Mo/s", "MB/s")));
                            ui.label(format!("{:.1} {}", r.read_speed_mb_s, tr("Mo/s", "MB/s")));
                            ui.label(format!("{:.2} s", r.elapsed_secs));
                            if r.integrity_ok {
                                ui.label(egui::RichText::new("PASSED").strong().color(egui::Color32::from_rgb(52, 211, 153)));
                            } else {
                                ui.label(egui::RichText::new("FAILED").strong().color(egui::Color32::from_rgb(239, 68, 68)));
                            }
                            let hash_preview = r
                                .blake3
                                .as_deref()
                                .or(r.sha256.as_deref())
                                .map(|h| if h.len() > 16 { format!("{}...", &h[..16]) } else { h.to_string() })
                                .unwrap_or_else(|| "-".to_string());
                            ui.monospace(hash_preview);
                            if ui.small_button("✕").on_hover_text(tr("Supprimer cet essai", "Delete this entry")).clicked() {
                                del_df_id = Some(r.id.clone());
                            }
                            ui.end_row();
                        }
                    });
                });
            }
        });

        let mut modified = false;
        if let Some(id) = del_crypto_id {
            if let Some(ref store) = self.history_store {
                let _ = store.delete_crypto(&id);
            }
            self.crypto_results.retain(|r| r.id != id);
            self.status_banner = tr("Essai Crypto Symétrique supprimé.", "Symmetric benchmark entry deleted.").to_string();
            modified = true;
        }
        if let Some(id) = del_pqc_id {
            if let Some(ref store) = self.history_store {
                let _ = store.delete_pqc(&id);
            }
            self.pqc_results.retain(|r| r.id != id);
            self.status_banner = tr("Essai Post-Quantique supprimé.", "PQC / Classical entry deleted.").to_string();
            modified = true;
        }
        if let Some(id) = del_stress_id {
            if let Some(ref store) = self.history_store {
                let _ = store.delete_stress(&id);
            }
            self.stress_results.retain(|r| r.id != id);
            self.status_banner = tr("Essai Stress Lab supprimé.", "Stress Lab entry deleted.").to_string();
            modified = true;
        }
        if let Some(id) = del_df_id {
            if let Some(ref store) = self.history_store {
                let _ = store.delete_df(&id);
            }
            self.results.retain(|r| r.id != id);
            self.status_banner = tr("Essai Data Forge supprimé.", "Data Forge entry deleted.").to_string();
            modified = true;
        }
        if clear_crypto_cat {
            if let Some(ref store) = self.history_store {
                let _ = store.clear_crypto();
            }
            self.crypto_results.clear();
            self.status_banner = tr("Catégorie Crypto Symétrique vidée.", "Symmetric category cleared.").to_string();
            modified = true;
        }
        if clear_pqc_cat {
            if let Some(ref store) = self.history_store {
                let _ = store.clear_pqc();
            }
            self.pqc_results.clear();
            self.status_banner = tr("Catégorie Post-Quantique vidée.", "PQC / Classical category cleared.").to_string();
            modified = true;
        }
        if clear_stress_cat {
            if let Some(ref store) = self.history_store {
                let _ = store.clear_stress();
            }
            self.stress_results.clear();
            self.status_banner = tr("Catégorie Stress Lab vidée.", "Stress Lab category cleared.").to_string();
            modified = true;
        }
        if clear_df_cat {
            if let Some(ref store) = self.history_store {
                let _ = store.clear_df();
            }
            self.results.clear();
            self.status_banner = tr("Catégorie Data Forge vidée.", "Data Forge category cleared.").to_string();
            modified = true;
        }
        if modified {
            self.confirm_clear_all = false;
            self.reload_history();
        }
    }
}

impl eframe::App for TitanApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(started) = self.splash_started {
            let elapsed = started.elapsed().as_secs_f32();
            if elapsed < SPLASH_DURATION_SECS {
                self.draw_splash(ctx, elapsed);
                return;
            } else {
                self.splash_started = None;
            }
        }

        if ctx.input(|i| i.key_pressed(egui::Key::F1)) {
            self.show_help = !self.show_help;
        }

        self.metrics.refresh_if_needed();
        self.flush_worker_results();

        if let Some(err) = self.web_console.last_error() {
            self.status_banner = format!("{} : {}", tr("Console Web", "Web Console"), err);
        }

        let is_running = self.worker_state.lock().unwrap().running
            || self.crypto_worker.lock().unwrap().running
            || self.pqc_worker.lock().unwrap().running
            || self.stress_worker.lock().unwrap().running;
        if is_running {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else {
            ctx.request_repaint_after(Duration::from_millis(750));
        }

        egui::TopBottomPanel::top("titan_top_bar")
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(10, 14, 23))
                    .inner_margin(egui::Margin::symmetric(16.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(ref tex) = self.branding.emblem {
                        let sized = egui::load::SizedTexture::from_handle(tex);
                        ui.add(egui::Image::new(sized).max_height(46.0).rounding(8.0));
                        ui.add_space(10.0);
                    }

                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("TITAN CTK BENCHMARK LAB")
                                    .size(20.0)
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            );
                            ui.label(
                                egui::RichText::new(if is_pqc_enabled() { concat!("v", env!("CARGO_PKG_VERSION"), " • PQC") } else { concat!("v", env!("CARGO_PKG_VERSION")) })
                                    .size(12.0)
                                    .color(egui::Color32::from_rgb(239, 68, 68)),
                            );
                        });
                        ui.label(
                            egui::RichText::new(
                                "Advanced Cryptographic Benchmarking & Validation Platform — © ARANEA SOFT & AI SYSTEMS",
                            )
                            .size(11.5)
                            .color(egui::Color32::from_rgb(148, 163, 184)),
                        );
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let help_btn = egui::Button::new(
                            egui::RichText::new(tr("? Aide", "? Help")).strong().color(egui::Color32::WHITE),
                        )
                        .fill(if self.show_help {
                            egui::Color32::from_rgb(56, 189, 248)
                        } else {
                            egui::Color32::from_rgb(30, 58, 95)
                        });
                        if ui
                            .add(help_btn)
                            .on_hover_text(tr("Ouvrir le guide d'utilisation par onglets (F1)", "Open tabbed user guide (F1)"))
                            .clicked()
                        {
                            self.show_help = !self.show_help;
                        }

                        let cur = current();
                        let lang_label = match cur {
                            Lang::Fr => "FR | EN",
                            Lang::En => "EN | FR",
                        };
                        let lang_btn = egui::Button::new(
                            egui::RichText::new(lang_label).strong().color(egui::Color32::from_rgb(56, 189, 248)),
                        )
                        .fill(egui::Color32::from_rgb(17, 27, 46));
                        if ui
                            .add(lang_btn)
                            .on_hover_text(tr("Passer l'interface en anglais (EN)", "Switch interface to French (FR)"))
                            .clicked()
                        {
                            let next = match cur {
                                Lang::Fr => Lang::En,
                                Lang::En => Lang::Fr,
                            };
                            set_and_save(next);
                            self.status_banner = tr(
                                "Langue basculée en Français (mémorisée).",
                                "Language switched to English (saved).",
                            )
                            .to_string();
                        }

                        ui.separator();

                        let prev_tab = self.active_tab;
                        ui.selectable_value(&mut self.active_tab, ActiveTab::History, tr("Historique & Rapports", "History & Reports"));
                        ui.selectable_value(&mut self.active_tab, ActiveTab::StressLab, "Stress Lab");
                        ui.selectable_value(&mut self.active_tab, ActiveTab::CryptoBench, "Crypto Benchmark");
                        ui.selectable_value(&mut self.active_tab, ActiveTab::DataForge, "Data Forge");
                        ui.selectable_value(&mut self.active_tab, ActiveTab::Dashboard, "Dashboard");
                        if prev_tab != self.active_tab {
                            self.confirm_clear_all = false;
                        }
                    });
                });
            });

        egui::TopBottomPanel::bottom("titan_status_bar")
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(10, 14, 23))
                    .inner_margin(egui::Margin::symmetric(16.0, 6.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(&self.status_banner)
                            .size(12.0)
                            .color(egui::Color32::from_rgb(148, 163, 184)),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new("Measure. Validate. Trust.")
                                .size(12.0)
                                .italics()
                                .color(egui::Color32::from_rgb(56, 189, 248)),
                        );
                        ui.separator();
                        if self.web_console.is_running() {
                            if ui
                                .button(egui::RichText::new(tr("Ouvrir 127.0.0.1:8080", "Open 127.0.0.1:8080")).size(11.5).color(egui::Color32::from_rgb(52, 211, 153)))
                                .clicked()
                            {
                                ctx.open_url(egui::OpenUrl::new_tab(self.web_console.url()));
                            }
                            if ui
                                .button(egui::RichText::new(tr("Arrêter Console Web", "Stop Web Console")).size(11.5).color(egui::Color32::from_rgb(239, 68, 68)))
                                .clicked()
                            {
                                self.web_console.stop();
                                self.status_banner = tr("Console Web locale arrêtée.", "Local Web Console stopped.").to_string();
                            }
                        } else if ui
                            .button(egui::RichText::new(tr("Activer Console Web (127.0.0.1:8080)", "Enable Web Console (127.0.0.1:8080)")).size(11.5))
                            .clicked()
                        {
                            self.web_console.start(self.config.db_path.clone());
                            self.status_banner = tr("Console Web locale active sur http://127.0.0.1:8080", "Local Web Console active on http://127.0.0.1:8080").to_string();
                        }
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(13, 21, 38))
                    .inner_margin(16.0),
            )
            .show(ctx, |ui| match self.active_tab {
                ActiveTab::Dashboard => {
                    let (w_series, r_series, live_w, live_r) = {
                        let st = self.worker_state.lock().unwrap();
                        (
                            st.write_series.clone(),
                            st.read_series.clone(),
                            st.live_write_mb_s,
                            st.live_read_mb_s,
                        )
                    };
                    draw_dashboard(
                        ui,
                        &self.metrics,
                        self.branding.full_logo.as_ref(),
                        &w_series,
                        &r_series,
                        live_w,
                        live_r,
                        &self.results,
                    );
                }
                ActiveTab::DataForge => self.draw_data_forge(ui),
                ActiveTab::CryptoBench => self.draw_crypto_bench(ui),
                ActiveTab::StressLab => self.draw_stress_lab(ui),
                ActiveTab::History => self.draw_history(ui),
            });

        if self.show_help {
            draw_help_window(ctx, &mut self.show_help, &mut self.help_tab);
        }
    }
}

fn apply_aranea_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = egui::Color32::from_rgb(13, 21, 38);
    visuals.window_fill = egui::Color32::from_rgb(17, 27, 46);
    visuals.selection.bg_fill = egui::Color32::from_rgb(37, 99, 235);
    visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(24, 37, 61);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(34, 52, 84);
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(37, 99, 235);
    ctx.set_visuals(visuals);
}
