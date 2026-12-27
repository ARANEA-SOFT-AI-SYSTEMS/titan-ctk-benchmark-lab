use crate::branding::LOGO_BYTES;
use crate::i18n::tr;
use crate::models::benchmark::{
    BenchmarkResult, CryptoBenchmarkResult, PqcBenchmarkResult, StressBenchmarkResult,
};
use crate::reports::signature::sign_payload;
use chrono::Local;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const MARGIN_X: f32 = 36.0;
const CONTENT_W: f32 = PAGE_W - 2.0 * MARGIN_X;
const MIN_Y: f32 = 62.0;

#[derive(Debug, Clone)]
pub struct MachineSpecSnapshot {
    pub host_name: String,
    pub os_label: String,
    pub cpu_brand: String,
    pub logical_cores: usize,
    pub total_ram_mb: u64,
}

#[derive(Clone, Copy)]
struct Rgb(f32, f32, f32);

impl Rgb {
    const fn from_u8(r: u8, g: u8, b: u8) -> Self {
        Self(r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0)
    }
}

const C_NAVY_DARK: Rgb = Rgb::from_u8(10, 14, 23);
const C_NAVY_MID: Rgb = Rgb::from_u8(15, 23, 42);
const C_BLUE: Rgb = Rgb::from_u8(37, 99, 235);
const C_CYAN: Rgb = Rgb::from_u8(56, 189, 248);
const C_RED: Rgb = Rgb::from_u8(220, 38, 38);
const C_GREEN: Rgb = Rgb::from_u8(16, 185, 129);
const C_AMBER: Rgb = Rgb::from_u8(217, 119, 6);
const C_WHITE: Rgb = Rgb::from_u8(255, 255, 255);
const C_ROW_ALT: Rgb = Rgb::from_u8(241, 245, 249);
const C_BOX_BG: Rgb = Rgb::from_u8(248, 250, 252);
const C_BORDER: Rgb = Rgb::from_u8(203, 213, 225);
const C_TEXT: Rgb = Rgb::from_u8(15, 23, 42);
const C_MUTED: Rgb = Rgb::from_u8(100, 116, 139);
const C_SLATE_LIGHT: Rgb = Rgb::from_u8(148, 163, 184);

struct EmbeddedJpeg {
    width: u32,
    height: u32,
    bytes: Vec<u8>,
}

fn prepare_logo_jpeg() -> Option<EmbeddedJpeg> {
    let img = image::load_from_memory(LOGO_BYTES).ok()?;
    let (w, h) = (img.width(), img.height());
    let side = ((h as f32) * 0.52).round() as u32;
    let side = side.min(w).min(h).max(1);
    let x = w.saturating_sub(side) / 2;
    let y = (((h as f32) * 0.11).round() as u32).min(h.saturating_sub(side));

    let cropped = img
        .crop_imm(x, y, side, side)
        .resize_exact(240, 240, FilterType::Lanczos3);
    let rgb = DynamicImage::ImageRgb8(cropped.to_rgb8());

    let mut cursor = Cursor::new(Vec::new());
    rgb.write_to(&mut cursor, ImageFormat::Jpeg).ok()?;

    Some(EmbeddedJpeg {
        width: 240,
        height: 240,
        bytes: cursor.into_inner(),
    })
}

fn encode_pdf_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        let code: u8 = match ch {
            '\u{0020}'..='\u{007E}' => ch as u8,
            '\u{00A0}'..='\u{00FF}' => ch as u8,
            '€' => 0x80,
            'Œ' => 0x8C,
            '‘' => 0x91,
            '’' => 0x92,
            '“' => 0x93,
            '”' => 0x94,
            '•' => 0x95,
            '–' => 0x96,
            '—' => 0x97,
            '™' => 0x99,
            'œ' => 0x9C,
            'Δ' => b'd',
            _ => b'?',
        };
        match code {
            b'\\' => out.push_str("\\\\"),
            b'(' => out.push_str("\\("),
            b')' => out.push_str("\\)"),
            0x20..=0x7E => out.push(code as char),
            _ => {
                let _ = write!(out, "\\{:03o}", code);
            }
        }
    }
    out
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else if max_chars > 3 {
        let head: String = s.chars().take(max_chars - 3).collect();
        format!("{}...", head)
    } else {
        s.chars().take(max_chars).collect()
    }
}

struct PdfBuilder {
    pages: Vec<String>,
    cursor_y: f32,
    report_id: String,
    timestamp: String,
    has_logo: bool,
}

impl PdfBuilder {
    fn new(report_id: String, timestamp: String, has_logo: bool) -> Self {
        Self {
            pages: vec![String::new()],
            cursor_y: PAGE_H,
            report_id,
            timestamp,
            has_logo,
        }
    }

    fn current_mut(&mut self) -> &mut String {
        self.pages.last_mut().unwrap()
    }

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Rgb) {
        let _ = writeln!(
            self.current_mut(),
            "{:.3} {:.3} {:.3} rg {:.2} {:.2} {:.2} {:.2} re f",
            color.0, color.1, color.2, x, y, w, h
        );
    }

    fn fill_stroke_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        fill: Rgb,
        stroke: Rgb,
        line_w: f32,
    ) {
        let _ = writeln!(
            self.current_mut(),
            "{:.2} w {:.3} {:.3} {:.3} rg {:.3} {:.3} {:.3} RG {:.2} {:.2} {:.2} {:.2} re B",
            line_w, fill.0, fill.1, fill.2, stroke.0, stroke.1, stroke.2, x, y, w, h
        );
    }

    fn draw_line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, color: Rgb, line_w: f32) {
        let _ = writeln!(
            self.current_mut(),
            "{:.2} w {:.3} {:.3} {:.3} RG {:.2} {:.2} m {:.2} {:.2} l S",
            line_w, color.0, color.1, color.2, x1, y1, x2, y2
        );
    }

    fn draw_text(&mut self, font: &str, size: f32, x: f32, y: f32, color: Rgb, text: &str) {
        let encoded = encode_pdf_string(text);
        let _ = writeln!(
            self.current_mut(),
            "BT /{} {:.1} Tf {:.3} {:.3} {:.3} rg {:.2} {:.2} Td ({}) Tj ET",
            font, size, color.0, color.1, color.2, x, y, encoded
        );
    }

    fn draw_logo(&mut self, x: f32, y: f32, w: f32, h: f32) {
        if self.has_logo {
            let _ = writeln!(
                self.current_mut(),
                "q {:.2} 0 0 {:.2} {:.2} {:.2} cm /Im1 Do Q",
                w, h, x, y
            );
        }
    }

    fn draw_cover_header(&mut self, global_status: &str, status_color: Rgb) {
        self.fill_rect(0.0, PAGE_H - 98.0, PAGE_W, 98.0, C_NAVY_DARK);
        let third = PAGE_W / 3.0;
        self.fill_rect(0.0, PAGE_H - 102.0, third, 4.0, C_BLUE);
        self.fill_rect(third, PAGE_H - 102.0, third, 4.0, C_WHITE);
        self.fill_rect(2.0 * third, PAGE_H - 102.0, third, 4.0, C_RED);

        let title_x = if self.has_logo {
            self.draw_logo(MARGIN_X, PAGE_H - 84.0, 68.0, 68.0);
            MARGIN_X + 80.0
        } else {
            MARGIN_X
        };

        self.draw_text(
            "F2",
            17.0,
            title_x,
            PAGE_H - 38.0,
            C_WHITE,
            "TITAN CTK BENCHMARK LAB",
        );
        self.draw_text("F2", 10.0, title_x + 232.0, PAGE_H - 38.0, C_RED, concat!("v", env!("CARGO_PKG_VERSION")));
        self.draw_text(
            "F1",
            9.2,
            title_x,
            PAGE_H - 55.0,
            C_CYAN,
            "Advanced Cryptographic Benchmarking & Validation Platform",
        );
        self.draw_text(
            "F1",
            8.5,
            title_x,
            PAGE_H - 70.0,
            C_SLATE_LIGHT,
            "© ARANEA SOFT & AI SYSTEMS — Measure. Validate. Trust.",
        );
        let meta = format!("{} : {}  |  {}", tr("Rapport ID", "Report ID"), &self.report_id[..8], self.timestamp);
        self.draw_text("F3", 7.5, title_x, PAGE_H - 85.0, C_SLATE_LIGHT, &meta);

        let badge_w = 104.0;
        let badge_h = 44.0;
        let badge_x = PAGE_W - MARGIN_X - badge_w;
        let badge_y = PAGE_H - 72.0;
        self.fill_stroke_rect(
            badge_x,
            badge_y,
            badge_w,
            badge_h,
            status_color,
            C_WHITE,
            1.0,
        );
        self.draw_text(
            "F1",
            7.2,
            badge_x + 15.0,
            badge_y + 30.0,
            C_WHITE,
            tr("STATUT GLOBAL", "GLOBAL STATUS"),
        );
        let status_x = if global_status.len() <= 6 {
            badge_x + 21.0
        } else {
            badge_x + 15.0
        };
        self.draw_text("F2", 14.5, status_x, badge_y + 11.0, C_WHITE, global_status);

        self.cursor_y = PAGE_H - 122.0;
    }

    fn new_continuation_page(&mut self) {
        self.pages.push(String::new());
        self.fill_rect(0.0, PAGE_H - 42.0, PAGE_W, 42.0, C_NAVY_DARK);
        self.fill_rect(0.0, PAGE_H - 44.5, PAGE_W / 3.0, 2.5, C_BLUE);
        self.fill_rect(PAGE_W / 3.0, PAGE_H - 44.5, PAGE_W / 3.0, 2.5, C_WHITE);
        self.fill_rect(2.0 * PAGE_W / 3.0, PAGE_H - 44.5, PAGE_W / 3.0, 2.5, C_RED);

        self.draw_text(
            "F2",
            10.5,
            MARGIN_X,
            PAGE_H - 26.0,
            C_WHITE,
            tr("TITAN CTK BENCHMARK LAB — Rapport de Qualification Cryptographique (suite)", "TITAN CTK BENCHMARK LAB — Cryptographic Qualification Report (cont.)"),
        );
        let right_label = format!("ID {} | {}", &self.report_id[..8], self.timestamp);
        self.draw_text(
            "F3",
            7.5,
            PAGE_W - MARGIN_X - 165.0,
            PAGE_H - 25.0,
            C_CYAN,
            &right_label,
        );
        self.cursor_y = PAGE_H - 68.0;
    }

    fn ensure_space(&mut self, needed_height: f32) {
        if self.cursor_y - needed_height < MIN_Y {
            self.new_continuation_page();
        }
    }

    fn draw_section_title(&mut self, title: &str) {
        self.ensure_space(32.0);
        self.fill_rect(MARGIN_X, self.cursor_y - 16.0, 4.0, 16.0, C_BLUE);
        self.draw_text(
            "F2",
            11.5,
            MARGIN_X + 10.0,
            self.cursor_y - 12.0,
            C_NAVY_MID,
            title,
        );
        self.draw_line(
            MARGIN_X,
            self.cursor_y - 20.0,
            PAGE_W - MARGIN_X,
            self.cursor_y - 20.0,
            C_BORDER,
            0.7,
        );
        self.cursor_y -= 30.0;
    }

    fn finish_pdf(mut self, logo: Option<&EmbeddedJpeg>) -> Vec<u8> {
        let total_pages = self.pages.len();
        for (idx, page) in self.pages.iter_mut().enumerate() {
            let _ = writeln!(
                page,
                "0.6 w {:.3} {:.3} {:.3} RG {:.2} 42.00 m {:.2} 42.00 l S",
                C_BORDER.0,
                C_BORDER.1,
                C_BORDER.2,
                MARGIN_X,
                PAGE_W - MARGIN_X
            );
            let left = encode_pdf_string(
                tr("Généré localement par TITAN CTK BENCHMARK LAB — © ARANEA SOFT & AI SYSTEMS", "Generated locally by TITAN CTK BENCHMARK LAB — © ARANEA SOFT & AI SYSTEMS"),
            );
            let right = encode_pdf_string(&format!("Page {} / {}", idx + 1, total_pages));
            let _ = writeln!(
                page,
                "BT /F1 8.0 Tf {:.3} {:.3} {:.3} rg {:.2} 28.00 Td ({}) Tj ET",
                C_MUTED.0, C_MUTED.1, C_MUTED.2, MARGIN_X, left
            );
            let _ = writeln!(
                page,
                "BT /F2 8.0 Tf {:.3} {:.3} {:.3} rg {:.2} 28.00 Td ({}) Tj ET",
                C_NAVY_MID.0,
                C_NAVY_MID.1,
                C_NAVY_MID.2,
                PAGE_W - MARGIN_X - 48.0,
                right
            );
        }

        let has_img = logo.is_some();
        let first_page_obj = if has_img { 7 } else { 6 };
        let total_objs = first_page_obj - 1 + total_pages * 2;

        let mut pdf: Vec<u8> = Vec::with_capacity(65_536);
        let mut offsets: Vec<usize> = Vec::with_capacity(total_objs);

        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        offsets.push(pdf.len());
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        offsets.push(pdf.len());
        let mut kids = String::new();
        for i in 0..total_pages {
            let page_obj_id = first_page_obj + i * 2 + 1;
            let _ = write!(kids, "{} 0 R ", page_obj_id);
        }
        let pages_obj = format!(
            "2 0 obj\n<< /Type /Pages /Kids [ {}] /Count {} >>\nendobj\n",
            kids, total_pages
        );
        pdf.extend_from_slice(pages_obj.as_bytes());

        offsets.push(pdf.len());
        pdf.extend_from_slice(
            b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
        );
        offsets.push(pdf.len());
        pdf.extend_from_slice(
            b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
        );
        offsets.push(pdf.len());
        pdf.extend_from_slice(
            b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n",
        );

        if let Some(img) = logo {
            offsets.push(pdf.len());
            let header = format!(
                "6 0 obj\n<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
                img.width,
                img.height,
                img.bytes.len()
            );
            pdf.extend_from_slice(header.as_bytes());
            pdf.extend_from_slice(&img.bytes);
            pdf.extend_from_slice(b"\nendstream\nendobj\n");
        }

        let xobj_res = if has_img {
            " /XObject << /Im1 6 0 R >>"
        } else {
            ""
        };

        for (i, content) in self.pages.iter().enumerate() {
            let stream_id = first_page_obj + i * 2;
            let page_id = stream_id + 1;
            let content_bytes = content.as_bytes();

            offsets.push(pdf.len());
            let s_hdr = format!(
                "{} 0 obj\n<< /Length {} >>\nstream\n",
                stream_id,
                content_bytes.len()
            );
            pdf.extend_from_slice(s_hdr.as_bytes());
            pdf.extend_from_slice(content_bytes);
            pdf.extend_from_slice(b"endstream\nendobj\n");

            offsets.push(pdf.len());
            let p_obj = format!(
                "{} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.0} {:.0}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >>{} >> /Contents {} 0 R >>\nendobj\n",
                page_id, PAGE_W, PAGE_H, xobj_res, stream_id
            );
            pdf.extend_from_slice(p_obj.as_bytes());
        }

        let xref_offset = pdf.len();
        let xref_hdr = format!("xref\n0 {}\n0000000000 65535 f \n", total_objs + 1);
        pdf.extend_from_slice(xref_hdr.as_bytes());
        for off in &offsets {
            let line = format!("{:010} 00000 n \n", off);
            pdf.extend_from_slice(line.as_bytes());
        }

        let trailer = format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            total_objs + 1,
            xref_offset
        );
        pdf.extend_from_slice(trailer.as_bytes());
        pdf
    }
}

pub fn export_certified_pdf(
    machine: &MachineSpecSnapshot,
    results: &[BenchmarkResult],
    crypto_results: &[CryptoBenchmarkResult],
    pqc_results: &[PqcBenchmarkResult],
    stress_results: &[StressBenchmarkResult],
    reports_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::create_dir_all(reports_dir)?;

    let report_id = Uuid::new_v4().to_string().to_uppercase();
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let file_stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();

    let total_tests =
        results.len() + crypto_results.len() + pqc_results.len() + stress_results.len();
    let all_df_ok = results.iter().all(|r| r.integrity_ok);
    let all_cr_ok = crypto_results.iter().all(|r| r.roundtrip_ok);
    let all_pqc_ok = pqc_results.iter().all(|r| r.roundtrip_ok);
    let all_stress_ok = stress_results.iter().all(|r| r.passed);

    let (global_status, status_color) = if total_tests == 0 {
        ("NO DATA", C_AMBER)
    } else if all_df_ok && all_cr_ok && all_pqc_ok && all_stress_ok {
        ("PASSED", C_GREEN)
    } else {
        ("FAILED", C_RED)
    };

    let logo = prepare_logo_jpeg();
    let mut pdf = PdfBuilder::new(report_id.clone(), timestamp.clone(), logo.is_some());

    pdf.draw_cover_header(global_status, status_color);

    // 1. Spécifications Machine
    pdf.draw_section_title(tr("1. Environnement Machine & Architecture de Test", "1. Host Environment & Test Architecture"));
    pdf.ensure_space(74.0);
    let box_h = 66.0;
    let box_y = pdf.cursor_y - box_h;
    pdf.fill_stroke_rect(MARGIN_X, box_y, CONTENT_W, box_h, C_BOX_BG, C_BORDER, 0.7);

    let col1_x = MARGIN_X + 12.0;
    let col2_x = MARGIN_X + 272.0;

    pdf.draw_text("F2", 8.5, col1_x, box_y + 49.0, C_MUTED, tr("MACHINE HÔTE :", "HOST MACHINE:"));
    pdf.draw_text(
        "F1",
        9.0,
        col1_x + 84.0,
        box_y + 49.0,
        C_TEXT,
        &truncate(&machine.host_name, 28),
    );

    pdf.draw_text("F2", 8.5, col1_x, box_y + 31.0, C_MUTED, tr("PROCESSEUR :", "PROCESSOR:"));
    pdf.draw_text(
        "F1",
        9.0,
        col1_x + 84.0,
        box_y + 31.0,
        C_TEXT,
        &truncate(
            &format!("{} ({} {})", machine.cpu_brand, machine.logical_cores, tr("cœurs", "cores")),
            30,
        ),
    );

    pdf.draw_text("F2", 8.5, col1_x, box_y + 13.0, C_MUTED, tr("ARCHITECTURE :", "ARCHITECTURE:"));
    pdf.draw_text(
        "F1",
        9.0,
        col1_x + 84.0,
        box_y + 13.0,
        C_BLUE,
        tr("100 % Local — Zéro Cloud / Zéro Télémétrie", "100% Local — Zero Cloud / Zero Telemetry"),
    );

    pdf.draw_text("F2", 8.5, col2_x, box_y + 49.0, C_MUTED, tr("SYSTÈME OS :", "OS / SYSTEM:"));
    pdf.draw_text(
        "F1",
        9.0,
        col2_x + 76.0,
        box_y + 49.0,
        C_TEXT,
        &truncate(&machine.os_label, 28),
    );

    pdf.draw_text("F2", 8.5, col2_x, box_y + 31.0, C_MUTED, tr("MÉMOIRE RAM :", "RAM MEMORY:"));
    pdf.draw_text(
        "F1",
        9.0,
        col2_x + 76.0,
        box_y + 31.0,
        C_TEXT,
        &format!("{:.1} {}", machine.total_ram_mb as f64 / 1024.0, tr("Go", "GB")),
    );

    pdf.draw_text("F2", 8.5, col2_x, box_y + 13.0, C_MUTED, tr("QUALIFICATION :", "QUALIFICATION:"));
    pdf.draw_text("F2", 9.0, col2_x + 76.0, box_y + 13.0, status_color, global_status);

    pdf.cursor_y = box_y - 14.0;

    // Cartes KPI synthèse
    pdf.ensure_space(54.0);
    let card_gap = 10.0;
    let card_w = (CONTENT_W - 3.0 * card_gap) / 4.0;
    let card_h = 44.0;
    let card_y = pdf.cursor_y - card_h;

    let kpis = [
        (tr("CRYPTO SYMÉTRIQUE", "SYMMETRIC CRYPTO"), format!("{} {}", crypto_results.len(), tr("mesure(s)", "run(s)")), C_BLUE),
        (tr("PQC / CLASSIQUE", "PQC / CLASSICAL"), format!("{} {}", pqc_results.len(), tr("mesure(s)", "run(s)")), C_GREEN),
        ("STRESS LAB", format!("{} {}", stress_results.len(), tr("campagne(s)", "run(s)")), C_RED),
        ("DATA FORGE", format!("{} {}", results.len(), tr("fichier(s)", "file(s)")), C_NAVY_MID),
    ];

    for (i, (label, val, accent)) in kpis.iter().enumerate() {
        let cx = MARGIN_X + i as f32 * (card_w + card_gap);
        pdf.fill_stroke_rect(cx, card_y, card_w, card_h, C_WHITE, C_BORDER, 0.7);
        pdf.fill_rect(cx, card_y + card_h - 3.0, card_w, 3.0, *accent);
        pdf.draw_text("F2", 7.2, cx + 8.0, card_y + 28.0, C_MUTED, label);
        pdf.draw_text("F2", 12.0, cx + 8.0, card_y + 11.0, *accent, val);
    }
    pdf.cursor_y = card_y - 20.0;

    // 2. Crypto Benchmark Symétrique
    pdf.draw_section_title(tr("2. Crypto Benchmark Symétrique (AES-256-GCM / AES-256-CTR+HMAC / CTK Stream)", "2. Symmetric Crypto Benchmark (AES-256-GCM / AES-256-CTR+HMAC / CTK Stream)"));

    if crypto_results.is_empty() {
        pdf.ensure_space(22.0);
        pdf.draw_text(
            "F1",
            9.0,
            MARGIN_X + 6.0,
            pdf.cursor_y - 12.0,
            C_MUTED,
            tr("Aucun benchmark symétrique enregistré dans la base locale.", "No symmetric benchmark recorded in local database."),
        );
        pdf.cursor_y -= 24.0;
    } else {
        pdf.ensure_space(40.0);
        let hdr_y = pdf.cursor_y - 18.0;
        pdf.fill_rect(MARGIN_X, hdr_y, CONTENT_W, 18.0, C_NAVY_MID);
        pdf.draw_text("F2", 7.8, 42.0, hdr_y + 6.0, C_WHITE, "Date");
        pdf.draw_text("F2", 7.8, 124.0, hdr_y + 6.0, C_WHITE, tr("Algorithme", "Algorithm"));
        pdf.draw_text("F2", 7.8, 252.0, hdr_y + 6.0, C_WHITE, tr("Fichier", "File"));
        pdf.draw_text("F2", 7.8, 348.0, hdr_y + 6.0, C_WHITE, tr("Taille", "Size"));
        pdf.draw_text("F2", 7.8, 398.0, hdr_y + 6.0, C_WHITE, tr("Chiff.", "Enc."));
        pdf.draw_text("F2", 7.8, 454.0, hdr_y + 6.0, C_WHITE, tr("Déchiff.", "Dec."));
        pdf.draw_text("F2", 7.8, 514.0, hdr_y + 6.0, C_WHITE, tr("Statut", "Status"));
        pdf.cursor_y = hdr_y;

        for (idx, r) in crypto_results.iter().enumerate() {
            pdf.ensure_space(18.0);
            let row_y = pdf.cursor_y - 17.0;
            if idx % 2 == 1 {
                pdf.fill_rect(MARGIN_X, row_y, CONTENT_W, 17.0, C_ROW_ALT);
            }
            pdf.draw_line(MARGIN_X, row_y, PAGE_W - MARGIN_X, row_y, C_BORDER, 0.3);

            pdf.draw_text("F1", 7.5, 42.0, row_y + 5.0, C_TEXT, &truncate(&r.timestamp, 16));
            pdf.draw_text(
                "F2",
                7.5,
                124.0,
                row_y + 5.0,
                C_NAVY_MID,
                &truncate(&r.algorithm, 28),
            );
            pdf.draw_text("F1", 7.5, 252.0, row_y + 5.0, C_TEXT, &truncate(&r.filename, 20));
            pdf.draw_text(
                "F1",
                7.5,
                348.0,
                row_y + 5.0,
                C_TEXT,
                &format!("{:.1} {}", r.file_size_mb, tr("Mo", "MB")),
            );
            pdf.draw_text(
                "F1",
                7.5,
                398.0,
                row_y + 5.0,
                C_BLUE,
                &format!("{:.1} {}", r.encrypt_speed_mb_s, tr("Mo/s", "MB/s")),
            );
            pdf.draw_text(
                "F1",
                7.5,
                454.0,
                row_y + 5.0,
                C_NAVY_MID,
                &format!("{:.1} {}", r.decrypt_speed_mb_s, tr("Mo/s", "MB/s")),
            );
            let (st_txt, st_col) = if r.roundtrip_ok {
                ("PASSED", C_GREEN)
            } else {
                ("FAILED", C_RED)
            };
            pdf.draw_text("F2", 7.8, 514.0, row_y + 5.0, st_col, st_txt);
            pdf.cursor_y = row_y;
        }

        pdf.cursor_y -= 10.0;
        pdf.ensure_space(24.0);
        pdf.draw_text(
            "F2",
            8.5,
            MARGIN_X,
            pdf.cursor_y - 10.0,
            C_NAVY_MID,
            tr("Empreintes d'intégrité aller-retour BLAKE3 (Crypto Benchmark) :", "Round-trip BLAKE3 Integrity Digests (Crypto Benchmark):"),
        );
        pdf.cursor_y -= 18.0;

        for r in crypto_results {
            pdf.ensure_space(34.0);
            let h_y = pdf.cursor_y - 30.0;
            pdf.fill_stroke_rect(MARGIN_X, h_y, CONTENT_W, 28.0, C_BOX_BG, C_BORDER, 0.4);
            let hdr = format!(
                "{} — {} ({:.1} {}) [{}]",
                r.algorithm,
                r.filename,
                r.file_size_mb,
                tr("Mo", "MB"),
                if r.roundtrip_ok { "MATCH 100 %" } else { "MISMATCH" }
            );
            pdf.draw_text(
                "F2",
                7.5,
                MARGIN_X + 8.0,
                h_y + 18.0,
                C_NAVY_MID,
                &truncate(&hdr, 85),
            );
            pdf.draw_text(
                "F3",
                6.8,
                MARGIN_X + 8.0,
                h_y + 9.0,
                C_TEXT,
                &format!("BLAKE3 SRC : {}", r.source_blake3),
            );
            pdf.draw_text(
                "F3",
                6.8,
                MARGIN_X + 8.0,
                h_y + 1.5,
                if r.roundtrip_ok { C_GREEN } else { C_RED },
                &format!("BLAKE3 DEC : {}", r.restored_blake3),
            );
            pdf.cursor_y = h_y - 4.0;
        }
        pdf.cursor_y -= 10.0;
    }

    // 3. Crypto Benchmark Post-Quantique (liboqs)
    pdf.draw_section_title(tr("3. Comparatif Post-Quantique vs Classique & KDF (liboqs / RSA / ECC / Argon2id)", "3. Post-Quantum vs Classical & KDF (liboqs / RSA / ECC / Argon2id)"));

    if pqc_results.is_empty() {
        pdf.ensure_space(22.0);
        pdf.draw_text(
            "F1",
            9.0,
            MARGIN_X + 6.0,
            pdf.cursor_y - 12.0,
            C_MUTED,
            tr("Aucun benchmark PQC / Classique enregistré dans la base locale.", "No PQC / Classical benchmark recorded in local database."),
        );
        pdf.cursor_y -= 24.0;
    } else {
        pdf.ensure_space(40.0);
        let hdr_y = pdf.cursor_y - 18.0;
        pdf.fill_rect(MARGIN_X, hdr_y, CONTENT_W, 18.0, C_NAVY_MID);
        pdf.draw_text("F2", 7.8, 42.0, hdr_y + 6.0, C_WHITE, tr("Algorithme", "Algorithm"));
        pdf.draw_text("F2", 7.8, 124.0, hdr_y + 6.0, C_WHITE, tr("Famille", "Family"));
        pdf.draw_text("F2", 7.8, 162.0, hdr_y + 6.0, C_WHITE, "Keygen");
        pdf.draw_text("F2", 7.8, 224.0, hdr_y + 6.0, C_WHITE, "Encaps / Sign");
        pdf.draw_text("F2", 7.8, 304.0, hdr_y + 6.0, C_WHITE, "Decaps / Verif");
        pdf.draw_text("F2", 7.8, 386.0, hdr_y + 6.0, C_WHITE, tr("Clé Pub.", "Pub. Key"));
        pdf.draw_text("F2", 7.8, 446.0, hdr_y + 6.0, C_WHITE, "CT / Sig");
        pdf.draw_text("F2", 7.8, 514.0, hdr_y + 6.0, C_WHITE, tr("Statut", "Status"));
        pdf.cursor_y = hdr_y;

        for (idx, r) in pqc_results.iter().enumerate() {
            pdf.ensure_space(18.0);
            let row_y = pdf.cursor_y - 17.0;
            if idx % 2 == 1 {
                pdf.fill_rect(MARGIN_X, row_y, CONTENT_W, 17.0, C_ROW_ALT);
            }
            pdf.draw_line(MARGIN_X, row_y, PAGE_W - MARGIN_X, row_y, C_BORDER, 0.3);

            pdf.draw_text("F2", 7.5, 42.0, row_y + 5.0, C_NAVY_MID, &truncate(&r.algorithm, 18));
            pdf.draw_text("F1", 7.5, 124.0, row_y + 5.0, C_TEXT, &r.family);
            pdf.draw_text("F1", 7.5, 162.0, row_y + 5.0, C_BLUE, &format!("{:.3} ms", r.keygen_ms));
            pdf.draw_text(
                "F1",
                7.5,
                224.0,
                row_y + 5.0,
                C_TEXT,
                &format!("{:.3} ms ({})", r.op1_ms, r.op1_label),
            );
            pdf.draw_text(
                "F1",
                7.5,
                304.0,
                row_y + 5.0,
                C_TEXT,
                &format!("{:.3} ms ({})", r.op2_ms, r.op2_label),
            );
            pdf.draw_text("F1", 7.5, 386.0, row_y + 5.0, C_TEXT, &format!("{} {}", r.pk_bytes, tr("o", "B")));
            pdf.draw_text("F1", 7.5, 446.0, row_y + 5.0, C_TEXT, &format!("{} {}", r.payload_bytes, tr("o", "B")));
            let (st_txt, st_col) = if r.roundtrip_ok {
                ("PASSED", C_GREEN)
            } else {
                ("FAILED", C_RED)
            };
            pdf.draw_text("F2", 7.8, 514.0, row_y + 5.0, st_col, st_txt);
            pdf.cursor_y = row_y;
        }
        pdf.cursor_y -= 14.0;
    }

    // 4. Stress Lab & Crypto Torture
    pdf.draw_section_title(tr("4. Stress Lab & Crypto Torture — Robustesse, Latence & Dérive RAM", "4. Stress Lab & Crypto Torture — Stability, Latency & RAM Drift"));

    if stress_results.is_empty() {
        pdf.ensure_space(22.0);
        pdf.draw_text(
            "F1",
            9.0,
            MARGIN_X + 6.0,
            pdf.cursor_y - 12.0,
            C_MUTED,
            tr("Aucune campagne Stress Lab enregistrée dans la base locale.", "No Stress Lab campaign recorded in local database."),
        );
        pdf.cursor_y -= 24.0;
    } else {
        pdf.ensure_space(40.0);
        let hdr_y = pdf.cursor_y - 18.0;
        pdf.fill_rect(MARGIN_X, hdr_y, CONTENT_W, 18.0, C_NAVY_MID);
        pdf.draw_text("F2", 7.6, 42.0, hdr_y + 6.0, C_WHITE, "Date");
        pdf.draw_text("F2", 7.6, 118.0, hdr_y + 6.0, C_WHITE, "Mode");
        pdf.draw_text("F2", 7.6, 188.0, hdr_y + 6.0, C_WHITE, tr("Moteur", "Engine"));
        pdf.draw_text("F2", 7.6, 274.0, hdr_y + 6.0, C_WHITE, tr("Fichiers", "Files"));
        pdf.draw_text("F2", 7.6, 326.0, hdr_y + 6.0, C_WHITE, tr("Cadence", "Rate"));
        pdf.draw_text("F2", 7.6, 384.0, hdr_y + 6.0, C_WHITE, tr("Lat. moy", "Avg Lat."));
        pdf.draw_text("F2", 7.6, 434.0, hdr_y + 6.0, C_WHITE, "dRAM");
        pdf.draw_text("F2", 7.6, 484.0, hdr_y + 6.0, C_WHITE, "Err");
        pdf.draw_text("F2", 7.6, 514.0, hdr_y + 6.0, C_WHITE, tr("Statut", "Status"));
        pdf.cursor_y = hdr_y;

        for (idx, r) in stress_results.iter().enumerate() {
            pdf.ensure_space(18.0);
            let row_y = pdf.cursor_y - 17.0;
            if idx % 2 == 1 {
                pdf.fill_rect(MARGIN_X, row_y, CONTENT_W, 17.0, C_ROW_ALT);
            }
            pdf.draw_line(MARGIN_X, row_y, PAGE_W - MARGIN_X, row_y, C_BORDER, 0.3);

            pdf.draw_text("F1", 7.3, 42.0, row_y + 5.0, C_TEXT, &truncate(&r.timestamp, 16));
            pdf.draw_text("F2", 7.3, 118.0, row_y + 5.0, C_NAVY_MID, &truncate(&r.mode, 14));
            pdf.draw_text("F1", 7.3, 188.0, row_y + 5.0, C_TEXT, &truncate(&r.cipher, 18));
            pdf.draw_text("F1", 7.3, 274.0, row_y + 5.0, C_TEXT, &format!("{}", r.files_processed));
            pdf.draw_text(
                "F1",
                7.3,
                326.0,
                row_y + 5.0,
                C_BLUE,
                &format!("{:.0} f/s", r.files_per_sec),
            );
            pdf.draw_text(
                "F1",
                7.3,
                384.0,
                row_y + 5.0,
                C_TEXT,
                &format!("{:.2} ms", r.avg_latency_ms),
            );
            pdf.draw_text(
                "F1",
                7.3,
                434.0,
                row_y + 5.0,
                C_TEXT,
                &format!("{:+.1} {}", r.ram_delta_mb, tr("Mo", "MB")),
            );
            pdf.draw_text(
                "F2",
                7.3,
                484.0,
                row_y + 5.0,
                if r.errors_count == 0 { C_GREEN } else { C_RED },
                &format!("{}", r.errors_count),
            );
            let (st_txt, st_col) = if r.passed {
                ("PASSED", C_GREEN)
            } else {
                ("FAILED", C_RED)
            };
            pdf.draw_text("F2", 7.6, 514.0, row_y + 5.0, st_col, st_txt);
            pdf.cursor_y = row_y;
        }
        pdf.cursor_y -= 14.0;
    }

    // 5. Data Forge & Empreintes SHA-256 / BLAKE3
    pdf.draw_section_title(tr("5. Résultats Data Forge — Débit Disque & Empreintes SHA-256 / BLAKE3", "5. Data Forge Results — Storage Throughput & SHA-256 / BLAKE3 Digests"));

    if results.is_empty() {
        pdf.ensure_space(22.0);
        pdf.draw_text(
            "F1",
            9.0,
            MARGIN_X + 6.0,
            pdf.cursor_y - 12.0,
            C_MUTED,
            tr("Aucun benchmark Data Forge enregistré dans la base locale.", "No Data Forge benchmark recorded in local database."),
        );
        pdf.cursor_y -= 24.0;
    } else {
        pdf.ensure_space(40.0);
        let hdr_y = pdf.cursor_y - 18.0;
        pdf.fill_rect(MARGIN_X, hdr_y, CONTENT_W, 18.0, C_NAVY_MID);
        pdf.draw_text("F2", 7.8, 42.0, hdr_y + 6.0, C_WHITE, "Date");
        pdf.draw_text("F2", 7.8, 124.0, hdr_y + 6.0, C_WHITE, tr("Fichier", "File"));
        pdf.draw_text("F2", 7.8, 240.0, hdr_y + 6.0, C_WHITE, tr("Taille", "Size"));
        pdf.draw_text("F2", 7.8, 286.0, hdr_y + 6.0, C_WHITE, "Mode");
        pdf.draw_text("F2", 7.8, 356.0, hdr_y + 6.0, C_WHITE, tr("Écriture", "Write"));
        pdf.draw_text("F2", 7.8, 420.0, hdr_y + 6.0, C_WHITE, tr("Lecture", "Read"));
        pdf.draw_text("F2", 7.8, 480.0, hdr_y + 6.0, C_WHITE, tr("Durée", "Time"));
        pdf.draw_text("F2", 7.8, 518.0, hdr_y + 6.0, C_WHITE, tr("Statut", "Status"));
        pdf.cursor_y = hdr_y;

        for (idx, r) in results.iter().enumerate() {
            pdf.ensure_space(18.0);
            let row_y = pdf.cursor_y - 17.0;
            if idx % 2 == 1 {
                pdf.fill_rect(MARGIN_X, row_y, CONTENT_W, 17.0, C_ROW_ALT);
            }
            pdf.draw_line(MARGIN_X, row_y, PAGE_W - MARGIN_X, row_y, C_BORDER, 0.3);

            pdf.draw_text("F1", 7.5, 42.0, row_y + 5.0, C_TEXT, &truncate(&r.timestamp, 16));
            pdf.draw_text("F2", 7.5, 124.0, row_y + 5.0, C_NAVY_MID, &truncate(&r.filename, 22));
            pdf.draw_text(
                "F1",
                7.5,
                240.0,
                row_y + 5.0,
                C_TEXT,
                &format!("{:.2} {}", r.file_size_gb, tr("Go", "GB")),
            );
            pdf.draw_text("F1", 7.5, 286.0, row_y + 5.0, C_TEXT, &truncate(&r.mode, 13));
            pdf.draw_text(
                "F1",
                7.5,
                356.0,
                row_y + 5.0,
                C_BLUE,
                &format!("{:.1} {}", r.write_speed_mb_s, tr("Mo/s", "MB/s")),
            );
            pdf.draw_text(
                "F1",
                7.5,
                420.0,
                row_y + 5.0,
                C_NAVY_MID,
                &format!("{:.1} {}", r.read_speed_mb_s, tr("Mo/s", "MB/s")),
            );
            pdf.draw_text(
                "F1",
                7.5,
                480.0,
                row_y + 5.0,
                C_TEXT,
                &format!("{:.2} s", r.elapsed_secs),
            );
            let (st_txt, st_col) = if r.integrity_ok {
                ("PASSED", C_GREEN)
            } else {
                ("FAILED", C_RED)
            };
            pdf.draw_text("F2", 7.8, 518.0, row_y + 5.0, st_col, st_txt);
            pdf.cursor_y = row_y;
        }

        pdf.cursor_y -= 10.0;
        pdf.ensure_space(24.0);
        pdf.draw_text(
            "F2",
            8.5,
            MARGIN_X,
            pdf.cursor_y - 10.0,
            C_NAVY_MID,
            tr("Empreintes cryptographiques complètes (BLAKE3 & SHA-256) :", "Full Cryptographic Digests (BLAKE3 & SHA-256):"),
        );
        pdf.cursor_y -= 18.0;

        for r in results {
            pdf.ensure_space(34.0);
            let h_y = pdf.cursor_y - 30.0;
            pdf.fill_stroke_rect(MARGIN_X, h_y, CONTENT_W, 28.0, C_BOX_BG, C_BORDER, 0.4);
            pdf.draw_text(
                "F2",
                7.5,
                MARGIN_X + 8.0,
                h_y + 18.0,
                C_NAVY_MID,
                &format!("{} ({:.2} {} — {})", r.filename, r.file_size_gb, tr("Go", "GB"), r.timestamp),
            );
            let b3 = r.blake3.as_deref().unwrap_or(tr("Non calculé", "Not computed"));
            let sha = r.sha256.as_deref().unwrap_or(tr("Non calculé", "Not computed"));
            pdf.draw_text(
                "F3",
                6.8,
                MARGIN_X + 8.0,
                h_y + 9.0,
                C_TEXT,
                &format!("BLAKE3  : {}", b3),
            );
            pdf.draw_text(
                "F3",
                6.8,
                MARGIN_X + 8.0,
                h_y + 1.5,
                C_TEXT,
                &format!("SHA-256 : {}", sha),
            );
            pdf.cursor_y = h_y - 4.0;
        }
        pdf.cursor_y -= 10.0;
    }

    // 6. Certification & Signature du rapport
    let canonical = serde_json::to_vec(&(
        machine.host_name.as_str(),
        results,
        crypto_results,
        pqc_results,
        stress_results,
    ))?;
    let payload_sig = sign_payload(&canonical);

    pdf.draw_section_title(tr("6. Contrôle d'Intégrité & Signature Post-Quantique Locale", "6. Integrity Verification & Local Post-Quantum Signature"));
    pdf.ensure_space(102.0);
    let sig_h = 92.0;
    let sig_y = pdf.cursor_y - sig_h;
    pdf.fill_stroke_rect(MARGIN_X, sig_y, CONTENT_W, sig_h, C_NAVY_DARK, C_BLUE, 1.0);
    pdf.draw_text(
        "F2",
        9.0,
        MARGIN_X + 12.0,
        sig_y + 74.0,
        C_CYAN,
        tr("ARANEA SOFT & AI SYSTEMS — SCELLEMENT D'INTÉGRITÉ LOCAL (ML-DSA-87)", "ARANEA SOFT & AI SYSTEMS — LOCAL INTEGRITY SEAL (ML-DSA-87)"),
    );
    pdf.draw_text(
        "F1",
        7.8,
        MARGIN_X + 12.0,
        sig_y + 59.0,
        C_WHITE,
        &format!(
            "{} : {}   |   {} : {}",
            tr("ID Rapport", "Report ID"),
            report_id,
            tr("Algorithme", "Algorithm"),
            payload_sig.algorithm
        ),
    );
    pdf.draw_text(
        "F3",
        7.2,
        MARGIN_X + 12.0,
        sig_y + 43.0,
        C_SLATE_LIGHT,
        &format!("SHA-256 PAYLOAD : {}", payload_sig.sha256),
    );
    pdf.draw_text(
        "F3",
        7.2,
        MARGIN_X + 12.0,
        sig_y + 29.0,
        C_SLATE_LIGHT,
        &format!("BLAKE3  PAYLOAD : {}", payload_sig.blake3),
    );
    pdf.draw_text(
        "F3",
        7.2,
        MARGIN_X + 12.0,
        sig_y + 15.0,
        C_SLATE_LIGHT,
        &format!(
            "ML-DSA-87 PK    : {}",
            payload_sig.pqc_public_key_sha256.as_deref().unwrap_or("N/A")
        ),
    );

    let pdf_bytes = pdf.finish_pdf(logo.as_ref());
    let pdf_path = reports_dir.join(format!("titan_audit_report_{}.pdf", file_stamp));
    fs::write(&pdf_path, &pdf_bytes)?;

    let file_sig = sign_payload(&pdf_bytes);
    let sig_path = reports_dir.join(format!("titan_audit_report_{}.pdf.sig.txt", file_stamp));
    let mut sig_txt = format!(
        "TITAN CTK BENCHMARK LAB v{} — ARANEA SOFT & AI SYSTEMS\n\
         Report ID : {}\n\
         Status    : {}\n\
         PDF File  : {}\n\
         Algorithm : {}\n\
         PDF SHA-256 : {}\n\
         PDF BLAKE3  : {}\n",
        env!("CARGO_PKG_VERSION"),
        report_id,
        global_status,
        pdf_path.file_name().unwrap_or_default().to_string_lossy(),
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
    fs::write(sig_path, sig_txt)?;

    Ok(pdf_path)
}
