use crate::dashboard::charts::draw_throughput_chart;
use crate::dashboard::metrics::SystemMetrics;
use crate::i18n::tr;
use crate::models::benchmark::BenchmarkResult;
use eframe::egui;

fn metric_card(ui: &mut egui::Ui, title: &str, value: &str, accent: egui::Color32) {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(17, 27, 46))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
        .rounding(8.0)
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.set_min_width(185.0);
            ui.label(
                egui::RichText::new(title)
                    .size(12.0)
                    .color(egui::Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(4.0);
            ui.label(egui::RichText::new(value).size(20.0).strong().color(accent));
        });
}

pub fn draw_dashboard(
    ui: &mut egui::Ui,
    metrics: &SystemMetrics,
    full_logo: Option<&egui::TextureHandle>,
    write_series: &[[f64; 2]],
    read_series: &[[f64; 2]],
    live_write: f64,
    live_read: f64,
    results: &[BenchmarkResult],
) {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(10, 14, 23))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(30, 58, 95)))
        .rounding(10.0)
        .inner_margin(14.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(tex) = full_logo {
                    let sized = egui::load::SizedTexture::from_handle(tex);
                    ui.add(egui::Image::new(sized).max_height(105.0).rounding(6.0));
                    ui.add_space(14.0);
                }
                ui.vertical(|ui| {
                    ui.heading(
                        egui::RichText::new(tr(
                            "Tableau de bord — Poste de mesure local",
                            "Dashboard — Local Benchmark Workstation",
                        ))
                        .size(19.0)
                        .color(egui::Color32::WHITE),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "{} : {}  |  {}  |  {} {}",
                            tr("Machine", "Host"),
                            metrics.host_name,
                            metrics.os_label,
                            metrics.logical_cores,
                            tr("cœurs logiques", "logical cores")
                        ))
                        .color(egui::Color32::from_rgb(203, 213, 225)),
                    );
                    ui.label(
                        egui::RichText::new(tr(
                            "Architecture souveraine 100 % locale — zéro cloud, zéro télémétrie",
                            "100% local sovereign architecture — zero cloud, zero telemetry",
                        ))
                        .size(12.0)
                        .color(egui::Color32::from_rgb(56, 189, 248)),
                    );
                });
            });
        });

    ui.add_space(12.0);

    let gb = tr("Go", "GB");
    let mbs = tr("Mo/s", "MB/s");

    ui.horizontal_wrapped(|ui| {
        metric_card(
            ui,
            tr("CPU GLOBAL", "GLOBAL CPU"),
            &format!("{:.1} %", metrics.cpu_usage),
            egui::Color32::from_rgb(56, 189, 248),
        );
        metric_card(
            ui,
            tr("MÉMOIRE RAM", "RAM MEMORY"),
            &format!(
                "{:.1} / {:.1} {}",
                metrics.used_ram_mb as f64 / 1024.0,
                metrics.total_ram_mb as f64 / 1024.0,
                gb
            ),
            egui::Color32::from_rgb(248, 250, 252),
        );
        metric_card(
            ui,
            tr("DÉBIT ÉCRITURE", "WRITE THROUGHPUT"),
            &format!("{:.0} {}", live_write, mbs),
            egui::Color32::from_rgb(96, 165, 250),
        );
        metric_card(
            ui,
            tr("DÉBIT LECTURE", "READ THROUGHPUT"),
            &format!("{:.0} {}", live_read, mbs),
            egui::Color32::from_rgb(239, 68, 68),
        );
        metric_card(
            ui,
            tr("TESTS EN BASE SQLITE", "SQLITE STORED TESTS"),
            &format!("{}", results.len()),
            egui::Color32::from_rgb(52, 211, 153),
        );
    });

    ui.add_space(14.0);

    egui::Frame::none()
        .fill(egui::Color32::from_rgb(15, 23, 42))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
        .rounding(8.0)
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(tr(
                    "Courbe de débit temps réel (Data Forge)",
                    "Real-Time Throughput Curve (Data Forge)",
                ))
                .strong()
                .color(egui::Color32::WHITE),
            );
            ui.add_space(6.0);
            draw_throughput_chart(ui, write_series, read_series);
        });

    ui.add_space(12.0);

    if let Some(last) = results.first() {
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(17, 27, 46))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
            .rounding(8.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(tr(
                        "Dernier benchmark enregistré",
                        "Latest Recorded Benchmark",
                    ))
                    .strong()
                    .color(egui::Color32::from_rgb(56, 189, 248)),
                );
                ui.add_space(4.0);
                ui.label(format!(
                    "{}  |  {} : {} ({:.2} {})  |  Mode : {}  |  {} : {:.1} {}  |  {} : {:.1} {}  |  {} : {}",
                    last.timestamp,
                    tr("Fichier", "File"),
                    last.filename,
                    last.file_size_gb,
                    gb,
                    last.mode,
                    tr("Écriture", "Write"),
                    last.write_speed_mb_s,
                    mbs,
                    tr("Lecture", "Read"),
                    last.read_speed_mb_s,
                    mbs,
                    tr("Intégrité", "Integrity"),
                    if last.integrity_ok {
                        tr("VALIDÉE", "VALIDATED")
                    } else {
                        tr("ÉCHEC", "FAILED")
                    }
                ));
                if let Some(ref b3) = last.blake3 {
                    ui.monospace(format!("BLAKE3  : {}", b3));
                }
                if let Some(ref sha) = last.sha256 {
                    ui.monospace(format!("SHA-256 : {}", sha));
                }
            });
    } else {
        ui.label(
            egui::RichText::new(tr(
                "Aucun benchmark enregistré pour l'instant. Ouvre l'onglet Data Forge pour lancer ton premier test.",
                "No benchmark recorded yet. Open the Data Forge tab to run your first test.",
            ))
            .color(egui::Color32::from_rgb(148, 163, 184)),
        );
    }
}
