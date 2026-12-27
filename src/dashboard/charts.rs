use crate::i18n::tr;
use eframe::egui;
use egui_plot::{Legend, Line, Plot, PlotPoints};

pub fn draw_throughput_chart(
    ui: &mut egui::Ui,
    write_series: &[[f64; 2]],
    read_series: &[[f64; 2]],
) {
    Plot::new("titan_throughput_plot")
        .height(210.0)
        .legend(Legend::default())
        .y_axis_label(tr("Mo/s", "MB/s"))
        .x_axis_label(tr("Échantillons", "Samples"))
        .show(ui, |plot_ui| {
            if !write_series.is_empty() {
                let write_line = Line::new(PlotPoints::from(write_series.to_vec()))
                    .color(egui::Color32::from_rgb(59, 130, 246))
                    .width(2.2)
                    .name(tr("Écriture (Mo/s)", "Write (MB/s)"));
                plot_ui.line(write_line);
            }
            if !read_series.is_empty() {
                let read_line = Line::new(PlotPoints::from(read_series.to_vec()))
                    .color(egui::Color32::from_rgb(239, 68, 68))
                    .width(2.2)
                    .name(tr("Lecture / Vérif (Mo/s)", "Read / Verify (MB/s)"));
                plot_ui.line(read_line);
            }
        });
}
