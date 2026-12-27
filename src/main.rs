#![allow(dead_code)]

mod api;
mod app;
mod benchmark;
mod branding;
mod config;
mod crypto;
mod dashboard;
mod database;
mod generator;
mod help;
mod i18n;
mod models;
mod reports;

use app::TitanApp;
use chrono::Local;
use eframe::egui;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sysinfo::System;

#[derive(Serialize)]
struct HeadlessMachineInfo {
    hostname: String,
    os_version: String,
    arch: &'static str,
    cpu_brand: String,
    logical_cores: usize,
    total_ram_gb: f64,
}

#[derive(Serialize)]
struct HeadlessAuditReport {
    product: &'static str,
    vendor: &'static str,
    generated_at: String,
    machine: HeadlessMachineInfo,
    negative_verification: crypto::verification::VerificationSuiteResult,
    benchmarks: Vec<crypto::pqc::PqcDetailedResult>,
    dsi_ratios: Vec<crypto::pqc::DsiComparisonRatio>,
    signature: crypto::signing::ReportSignature,
}

fn run_headless_cli(args: &[String]) {
    let mut iterations: usize = 20;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--iterations" | "-n" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    iterations = v.clamp(1, 500);
                }
                i += 2;
            }
            "--out" | "-o" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }

    let mut sys = System::new_all();
    sys.refresh_all();
    let machine = HeadlessMachineInfo {
        hostname: System::host_name().unwrap_or_else(|| "unknown".to_string()),
        os_version: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string()),
        arch: std::env::consts::ARCH,
        cpu_brand: sys
            .cpus()
            .first()
            .map(|c| c.brand().to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        logical_cores: sys.cpus().len(),
        total_ram_gb: (sys.total_memory() as f64) / (1024.0 * 1024.0 * 1024.0),
    };

    println!(
        "=== TITAN CTK BENCHMARK LAB v{} — MODE HEADLESS DSI/RSSI ===",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "Machine : {} | {} ({}) | {} ({} cœurs, {:.1} Go RAM)",
        machine.hostname,
        machine.os_version,
        machine.arch,
        machine.cpu_brand,
        machine.logical_cores,
        machine.total_ram_gb
    );

    println!("[1/3] Exécution de l'audit négatif (altération 1 bit)...");
    let verify = crypto::verification::run_tamper_verification_suite();
    println!(
        "      Résultat : {}/{} contrôles validés ({})",
        verify.passed,
        verify.total,
        if verify.all_passed { "PASSED" } else { "FAILED" }
    );

    println!(
        "[2/3] Exécution du banc PQC vs Classique & KDF ({} itérations + warm-up)...",
        iterations
    );
    let cfg = crypto::pqc::PqcBenchConfig::dsi_profile(iterations);
    let benchmarks = crypto::pqc::run_headless_suite(&cfg);
    let ratios = crypto::pqc::compute_dsi_ratios(&benchmarks);

    for d in &benchmarks {
        let r = &d.result;
        println!(
            "  - {:<30} | {:<9} | KG {:>7.3} ms | {} {:>7.3} ms | {} {:>7.3} ms | p50 {:>7.3} / p95 {:>7.3} ms | {:>5} o ({:>6.1} Mo/100k)",
            r.algorithm,
            r.family,
            r.keygen_ms,
            r.op1_label,
            r.op1_ms,
            r.op2_label,
            r.op2_ms,
            d.p50_cycle_ms,
            d.p95_cycle_ms,
            d.wire_bytes,
            d.mb_per_100k_ops
        );
    }

    if !ratios.is_empty() {
        println!("\n=== SYNTHÈSE DSI : RATIOS PQC vs CLASSIQUE (p50 & octets) ===");
        for r in &ratios {
            println!(
                "  - {:<15} | {:<11} vs {:<15} -> latence x{:<5.2} | octets x{:<5.1} ({} vs {} o)",
                r.category,
                r.pqc_algorithm,
                r.classical_baseline,
                r.latency_ratio_vs_baseline,
                r.size_ratio_vs_baseline,
                r.pqc_wire_bytes,
                r.baseline_wire_bytes
            );
        }
    }

    println!("[3/3] Scellement SHA-256 + BLAKE3 + ML-DSA-87 et export...");
    let canonical = serde_json::to_vec(&(&machine, &verify, &benchmarks, &ratios))
        .expect("Sérialisation canonique impossible");
    let signature = crypto::signing::sign_payload(&canonical);

    let report = HeadlessAuditReport {
        product: concat!("TITAN CTK BENCHMARK LAB v", env!("CARGO_PKG_VERSION")),
        vendor: "ARANEA SOFT & AI SYSTEMS",
        generated_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        machine,
        negative_verification: verify,
        benchmarks,
        dsi_ratios: ratios,
        signature,
    };

    let target = out_path.unwrap_or_else(|| {
        let dir = dirs_default_reports();
        let _ = fs::create_dir_all(&dir);
        dir.join(format!(
            "titan_headless_dsi_{}.json",
            Local::now().format("%Y%m%d_%H%M%S")
        ))
    });
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }

    let json_str = serde_json::to_string_pretty(&report).expect("Export JSON impossible");
    fs::write(&target, &json_str).expect("Écriture rapport impossible");

    let file_sig = crypto::signing::sign_payload(json_str.as_bytes());
    let sig_path = PathBuf::from(format!("{}.sig.txt", target.display()));
    let mut sig_txt = format!(
        "TITAN CTK BENCHMARK LAB v{} — ARANEA SOFT & AI SYSTEMS\nFile: {}\nAlgorithm: {}\nSHA-256: {}\nBLAKE3: {}\n",
        env!("CARGO_PKG_VERSION"),
        target.file_name().unwrap_or_default().to_string_lossy(),
        file_sig.algorithm,
        file_sig.sha256,
        file_sig.blake3
    );
    if let (Some(pk_h), Some(pk_hex), Some(sig_hex)) = (
        file_sig.pqc_public_key_sha256,
        file_sig.pqc_public_key_hex,
        file_sig.pqc_signature_hex,
    ) {
        sig_txt.push_str(&format!(
            "ML-DSA-87 PK-SHA256: {}\nML-DSA-87 PK-HEX: {}\nML-DSA-87 SIG-HEX: {}\n",
            pk_h, pk_hex, sig_hex
        ));
    }
    fs::write(&sig_path, sig_txt).expect("Écriture .sig.txt impossible");

    println!("Rapport exporté : {}", target.display());
    println!("Signature PQC   : {}", sig_path.display());
    std::process::exit(if report.negative_verification.all_passed { 0 } else { 1 });
}

fn dirs_default_reports() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join("TitanCTKLab").join("reports")
}

fn maybe_run_cli() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut args: Vec<String> = Vec::new();
    let mut idx = 0;
    while idx < raw_args.len() {
        if raw_args[idx] == "--lang" && idx + 1 < raw_args.len() {
            let v = raw_args[idx + 1].to_ascii_lowercase();
            if v.starts_with("en") {
                i18n::set(i18n::Lang::En);
            } else if v.starts_with("fr") {
                i18n::set(i18n::Lang::Fr);
            }
            idx += 2;
        } else {
            args.push(raw_args[idx].clone());
            idx += 1;
        }
    }
    if args.is_empty() {
        return;
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!(
                "TITAN CTK BENCHMARK LAB v{} (pqc={})",
                env!("CARGO_PKG_VERSION"),
                crypto::pqc::is_pqc_enabled()
            );
            std::process::exit(0);
        }
        "--help" | "-h" => {
            println!(
                "TITAN CTK BENCHMARK LAB v{} — ARANEA SOFT & AI SYSTEMS\n\
                 Usage :\n\
                   TitanCTKLab                                    Lance l'interface graphique\n\
                   TitanCTKLab --headless [-n 20] [-o out.json]   Banc DSI complet sans GUI (SSH Linux/Win/Mac)\n\
                   TitanCTKLab --verify [--json]                  Auto-tests négatifs (20 tests bit-flip)\n\
                   TitanCTKLab --verify-sig <fichier> <sig.txt>   Vérifie SHA-256, BLAKE3 et ML-DSA-87\n\
                   TitanCTKLab --version                          Affiche la version et l'état PQC",
                env!("CARGO_PKG_VERSION")
            );
            std::process::exit(0);
        }
        "--headless" => run_headless_cli(&args),
        "--verify" => {
            let as_json = args.iter().any(|a| a == "--json");
            let res = crypto::verification::run_tamper_verification_suite();
            if as_json {
                match serde_json::to_string_pretty(&res) {
                    Ok(j) => println!("{}", j),
                    Err(e) => {
                        eprintln!("Erreur sérialisation JSON : {}", e);
                        std::process::exit(2);
                    }
                }
            } else {
                println!(
                    "=== TITAN CTK BENCHMARK LAB v{} — AUDIT NÉGATIF (BIT-FLIP) ===",
                    env!("CARGO_PKG_VERSION")
                );
                for c in &res.checks {
                    println!(
                        "[{}] {:<7} {:<26} | {} — {}",
                        if c.passed { "PASS" } else { "FAIL" },
                        c.family,
                        c.primitive,
                        c.test_case,
                        c.detail
                    );
                }
                println!(
                    "Résultat global : {}/{} contrôles validés ({})",
                    res.passed,
                    res.total,
                    if res.all_passed { "PASSED" } else { "FAILED" }
                );
            }
            std::process::exit(if res.all_passed { 0 } else { 1 });
        }
        "--verify-sig" => {
            if args.len() < 3 {
                eprintln!("Usage : TitanCTKLab --verify-sig <fichier> <fichier.sig.txt>");
                std::process::exit(2);
            }
            match crypto::signing::verify_detached_sig_file(
                Path::new(&args[1]),
                Path::new(&args[2]),
            ) {
                Ok(msg) => {
                    println!("{}", msg);
                    std::process::exit(0);
                }
                Err(err) => {
                    eprintln!("{}", err);
                    std::process::exit(1);
                }
            }
        }
        _ => {}
    }
}

fn main() -> eframe::Result<()> {
    i18n::init_auto();
    maybe_run_cli();

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1280.0, 820.0])
        .with_min_inner_size([980.0, 660.0]);

    if let Some(icon) = branding::load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        concat!(
            "TITAN CTK BENCHMARK LAB v",
            env!("CARGO_PKG_VERSION"),
            " — ARANEA SOFT & AI SYSTEMS"
        ),
        options,
        Box::new(|cc| Ok(Box::new(TitanApp::new(cc)))),
    )
}
