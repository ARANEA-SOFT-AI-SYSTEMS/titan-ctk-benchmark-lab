use crate::database::history::HistoryStore;
use crate::i18n::{is_en, tr};
use crate::models::benchmark::{
    BenchmarkResult, CryptoBenchmarkResult, PqcBenchmarkResult, StressBenchmarkResult,
};
use axum::extract::State;
use axum::response::Html;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use sysinfo::System;
use tokio::sync::oneshot;

const BIND_ADDR: &str = "127.0.0.1:8080";

#[derive(Clone)]
struct ApiState {
    db_path: PathBuf,
}

#[derive(Serialize)]
struct StatusPayload {
    status: &'static str,
    product: &'static str,
    version: &'static str,
    vendor: &'static str,
    lang: &'static str,
    host: String,
    os: String,
    cpu_usage_pct: f32,
    ram_used_gb: f64,
    ram_total_gb: f64,
    data_forge_count: usize,
    crypto_bench_count: usize,
    pqc_bench_count: usize,
    stress_bench_count: usize,
}

#[derive(Serialize)]
struct BenchmarksPayload {
    data_forge: Vec<BenchmarkResult>,
    crypto: Vec<CryptoBenchmarkResult>,
    pqc: Vec<PqcBenchmarkResult>,
    stress: Vec<StressBenchmarkResult>,
}

pub struct LocalWebController {
    running: Arc<AtomicBool>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl Default for LocalWebController {
    fn default() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            shutdown_tx: None,
            last_error: Arc::new(Mutex::new(None)),
        }
    }
}

impl LocalWebController {
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn url(&self) -> &'static str {
        "http://127.0.0.1:8080"
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    pub fn start(&mut self, db_path: PathBuf) {
        if self.is_running() {
            return;
        }
        if let Ok(mut err) = self.last_error.lock() {
            *err = None;
        }

        let (tx, rx) = oneshot::channel::<()>();
        self.shutdown_tx = Some(tx);

        let running_flag = Arc::clone(&self.running);
        let err_slot = Arc::clone(&self.last_error);
        running_flag.store(true, Ordering::Relaxed);

        thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    if let Ok(mut slot) = err_slot.lock() {
                        *slot = Some(format!(
                            "{} : {}",
                            tr("Erreur runtime Tokio", "Tokio runtime error"),
                            e
                        ));
                    }
                    running_flag.store(false, Ordering::Relaxed);
                    return;
                }
            };

            rt.block_on(async move {
                let state = Arc::new(ApiState { db_path });
                let app = Router::new()
                    .route("/", get(dashboard_html))
                    .route("/status", get(plain_status))
                    .route("/api/status", get(api_status))
                    .route("/api/benchmarks", get(api_benchmarks))
                    .with_state(state);

                let listener = match tokio::net::TcpListener::bind(BIND_ADDR).await {
                    Ok(l) => l,
                    Err(e) => {
                        if let Ok(mut slot) = err_slot.lock() {
                            *slot = Some(format!(
                                "{} {} : {}",
                                tr("Port indisponible", "Port unavailable"),
                                BIND_ADDR,
                                e
                            ));
                        }
                        running_flag.store(false, Ordering::Relaxed);
                        return;
                    }
                };

                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;

                running_flag.store(false, Ordering::Relaxed);
            });
        });
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.running.store(false, Ordering::Relaxed);
    }
}

impl Drop for LocalWebController {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn plain_status() -> &'static str {
    "TITAN CTK BENCHMARK LAB ONLINE (127.0.0.1)"
}

async fn api_status(State(state): State<Arc<ApiState>>) -> Json<StatusPayload> {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let (df_count, cr_count, pqc_count, st_count) = match HistoryStore::open(&state.db_path) {
        Ok(store) => (
            store.load_all().map(|v| v.len()).unwrap_or(0),
            store.load_all_crypto().map(|v| v.len()).unwrap_or(0),
            store.load_all_pqc().map(|v| v.len()).unwrap_or(0),
            store.load_all_stress().map(|v| v.len()).unwrap_or(0),
        ),
        Err(_) => (0, 0, 0, 0),
    };

    let os_name = System::name().unwrap_or_else(|| "OS".to_string());
    let os_ver = System::os_version().unwrap_or_default();

    Json(StatusPayload {
        status: "ONLINE",
        product: concat!("TITAN CTK BENCHMARK LAB v", env!("CARGO_PKG_VERSION")),
        version: env!("CARGO_PKG_VERSION"),
        vendor: "ARANEA SOFT & AI SYSTEMS",
        lang: if is_en() { "en" } else { "fr" },
        host: System::host_name().unwrap_or_else(|| "Localhost".to_string()),
        os: format!("{} {}", os_name, os_ver).trim().to_string(),
        cpu_usage_pct: sys.global_cpu_usage(),
        ram_used_gb: sys.used_memory() as f64 / 1073741824.0,
        ram_total_gb: sys.total_memory() as f64 / 1073741824.0,
        data_forge_count: df_count,
        crypto_bench_count: cr_count,
        pqc_bench_count: pqc_count,
        stress_bench_count: st_count,
    })
}

async fn api_benchmarks(State(state): State<Arc<ApiState>>) -> Json<BenchmarksPayload> {
    match HistoryStore::open(&state.db_path) {
        Ok(store) => Json(BenchmarksPayload {
            data_forge: store.load_all().unwrap_or_default(),
            crypto: store.load_all_crypto().unwrap_or_default(),
            pqc: store.load_all_pqc().unwrap_or_default(),
            stress: store.load_all_stress().unwrap_or_default(),
        }),
        Err(_) => Json(BenchmarksPayload {
            data_forge: Vec::new(),
            crypto: Vec::new(),
            pqc: Vec::new(),
            stress: Vec::new(),
        }),
    }
}

async fn dashboard_html() -> Html<&'static str> {
    Html(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TITAN CTK BENCHMARK LAB — Local Web Console</title>
<style>
  :root { --bg:#0a0e17; --card:#111b2e; --border:#233454; --cyan:#38bdf8; --red:#ef4444; --green:#34d399; --text:#f1f5f9; --muted:#94a3b8; }
  * { box-sizing:border-box; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  body { margin:0; background:var(--bg); color:var(--text); padding:24px; }
  header { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; gap:12px; flex-wrap:wrap; }
  h1 { margin:0; font-size:22px; }
  .hdr-right { display:flex; align-items:center; gap:10px; }
  .badge { background:#0f2942; color:var(--cyan); border:1px solid var(--cyan); padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; }
  .lang-btn { background:#111b2e; color:#e2e8f0; border:1px solid var(--border); padding:4px 10px; border-radius:8px; font-size:12px; font-weight:700; cursor:pointer; }
  .lang-btn:hover { border-color:var(--cyan); color:var(--cyan); }
  .sub { color:var(--muted); font-size:13px; margin-top:4px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px; }
  .card .k { color:var(--muted); font-size:11px; text-transform:uppercase; }
  .card .v { font-size:20px; font-weight:700; margin-top:6px; color:var(--cyan); }
  h2 { font-size:15px; margin:18px 0 8px; color:#e2e8f0; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; font-size:13px; }
  th, td { padding:9px 11px; text-align:left; border-bottom:1px solid var(--border); }
  th { color:var(--cyan); background:#0d1526; }
  .ok { color:var(--green); font-weight:700; }
  .ko { color:var(--red); font-weight:700; }
  footer { margin-top:24px; color:var(--muted); font-size:12px; display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>TITAN CTK BENCHMARK LAB <span id="ver" style="color:var(--red);font-size:13px;">v1.1.0</span></h1>
      <div class="sub" id="subtitle">Local Web Console (127.0.0.1 only) — © ARANEA SOFT &amp; AI SYSTEMS</div>
    </div>
    <div class="hdr-right">
      <button class="lang-btn" id="lang_toggle" onclick="toggleLang()">FR | EN</button>
      <div class="badge">LOCAL-ONLY • LIVE 3s</div>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="k" data-i18n="host">Host</div><div class="v" id="host" style="font-size:14px;color:#fff;">...</div></div>
    <div class="card"><div class="k" data-i18n="cpu">Global CPU</div><div class="v" id="cpu">...</div></div>
    <div class="card"><div class="k" data-i18n="ram">RAM Memory</div><div class="v" id="ram">...</div></div>
    <div class="card"><div class="k" data-i18n="sym">Symmetric</div><div class="v" id="cr_cnt">0</div></div>
    <div class="card"><div class="k" data-i18n="pqc">PQC &amp; Classical</div><div class="v" id="pqc_cnt">0</div></div>
    <div class="card"><div class="k" data-i18n="stress">Stress Lab</div><div class="v" id="st_cnt">0</div></div>
    <div class="card"><div class="k" data-i18n="df">Data Forge</div><div class="v" id="df_cnt">0</div></div>
  </div>

  <h2 data-i18n="h_sym">Symmetric Crypto Benchmark (AES-256-GCM / AES-256-CTR+HMAC / CTK Stream)</h2>
  <table>
    <thead><tr>
      <th data-i18n="date">Date</th><th data-i18n="alg">Algorithm</th><th data-i18n="file">File</th>
      <th data-i18n="size">Size</th><th data-i18n="enc">Encrypt</th><th data-i18n="dec">Decrypt</th><th data-i18n="status">Status</th>
    </tr></thead>
    <tbody id="crypto_rows"><tr><td colspan="7" style="color:var(--muted);">...</td></tr></tbody>
  </table>

  <h2 data-i18n="h_pqc">Post-Quantum vs Classical &amp; KDF (liboqs / RSA / ECC / Argon2id)</h2>
  <table>
    <thead><tr>
      <th data-i18n="date">Date</th><th data-i18n="alg">Algorithm</th><th data-i18n="type">Family</th>
      <th>Keygen</th><th>Op1</th><th>Op2</th><th data-i18n="pk">Public Key</th><th data-i18n="status">Status</th>
    </tr></thead>
    <tbody id="pqc_rows"><tr><td colspan="8" style="color:var(--muted);">...</td></tr></tbody>
  </table>

  <h2 data-i18n="h_stress">Stress Lab &amp; Crypto Torture</h2>
  <table>
    <thead><tr>
      <th data-i18n="date">Date</th><th>Mode</th><th data-i18n="engine">Engine</th><th data-i18n="files">Files</th>
      <th data-i18n="rate">Rate</th><th data-i18n="lat">Avg Lat.</th><th>Δ RAM</th><th data-i18n="err">Errors</th><th data-i18n="status">Status</th>
    </tr></thead>
    <tbody id="stress_rows"><tr><td colspan="9" style="color:var(--muted);">...</td></tr></tbody>
  </table>

  <h2 data-i18n="h_df">Data Forge History (Storage &amp; Integrity)</h2>
  <table>
    <thead><tr>
      <th data-i18n="date">Date</th><th data-i18n="file">File</th><th data-i18n="size">Size</th>
      <th>Mode</th><th data-i18n="write">Write</th><th data-i18n="read">Read</th><th data-i18n="status">Status</th>
    </tr></thead>
    <tbody id="df_rows"><tr><td colspan="7" style="color:var(--muted);">...</td></tr></tbody>
  </table>

  <footer>
    <span>JSON Endpoints: <code>/api/status</code> • <code>/api/benchmarks</code></span>
    <span>Measure. Validate. Trust.</span>
  </footer>

<script>
const DICT = {
  fr: {
    subtitle: "Console Web Locale (127.0.0.1 uniquement) — © ARANEA SOFT & AI SYSTEMS",
    host: "Machine", cpu: "CPU Global", ram: "Mémoire RAM", sym: "Symétrique", pqc: "PQC & Classique", stress: "Stress Lab", df: "Data Forge",
    h_sym: "Crypto Benchmark Symétrique (AES-256-GCM / AES-256-CTR+HMAC / CTK Stream)",
    h_pqc: "Comparatif Post-Quantique vs Classique & KDF (liboqs / RSA / ECC / Argon2id)",
    h_stress: "Stress Lab & Crypto Torture",
    h_df: "Historique Data Forge (Disque & Intégrité)",
    date: "Date", alg: "Algorithme", file: "Fichier", size: "Taille", enc: "Chiffrement", dec: "Déchiffrement", status: "Statut",
    type: "Famille", pk: "Clé Pub.", engine: "Moteur", files: "Fichiers", rate: "Cadence", lat: "Lat. moy", err: "Erreurs",
    write: "Écriture", read: "Lecture",
    empty_sym: "Aucun test symétrique enregistré.", empty_pqc: "Aucun test PQC / Classique enregistré.",
    empty_st: "Aucune campagne Stress Lab enregistrée.", empty_df: "Aucun test Data Forge enregistré.",
    mb: "Mo", gb: "Go", mbs: "Mo/s", bytes: "o"
  },
  en: {
    subtitle: "Local Web Console (127.0.0.1 loopback only) — © ARANEA SOFT & AI SYSTEMS",
    host: "Host", cpu: "Global CPU", ram: "RAM Memory", sym: "Symmetric", pqc: "PQC & Classical", stress: "Stress Lab", df: "Data Forge",
    h_sym: "Symmetric Crypto Benchmark (AES-256-GCM / AES-256-CTR+HMAC / CTK Stream)",
    h_pqc: "Post-Quantum vs Classical & KDF (liboqs / RSA / ECC / Argon2id)",
    h_stress: "Stress Lab & Crypto Torture",
    h_df: "Data Forge History (Storage & Integrity)",
    date: "Date", alg: "Algorithm", file: "File", size: "Size", enc: "Encrypt", dec: "Decrypt", status: "Status",
    type: "Family", pk: "Public Key", engine: "Engine", files: "Files", rate: "Rate", lat: "Avg Lat.", err: "Errors",
    write: "Write", read: "Read",
    empty_sym: "No symmetric benchmark recorded.", empty_pqc: "No PQC / Classical benchmark recorded.",
    empty_st: "No Stress Lab campaign recorded.", empty_df: "No Data Forge test recorded.",
    mb: "MB", gb: "GB", mbs: "MB/s", bytes: "B"
  }
};
let curLang = null;
let manualLang = false;

function applyLang(lang) {
  curLang = lang === 'en' ? 'en' : 'fr';
  document.documentElement.lang = curLang;
  const t = DICT[curLang];
  document.getElementById('subtitle').textContent = t.subtitle;
  document.getElementById('lang_toggle').textContent = curLang === 'fr' ? 'FR (→ EN)' : 'EN (→ FR)';
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.getAttribute('data-i18n');
    if (t[k]) el.textContent = t[k];
  });
}

function toggleLang() {
  manualLang = true;
  applyLang(curLang === 'fr' ? 'en' : 'fr');
  refresh();
}

async function refresh() {
  try {
    const [st, bm] = await Promise.all([
      fetch('/api/status').then(r => r.json()),
      fetch('/api/benchmarks').then(r => r.json())
    ]);
    if (!manualLang) applyLang(st.lang || 'fr');
    const t = DICT[curLang || 'fr'];
    document.getElementById('ver').textContent = 'v' + (st.version || '1.1.0');
    document.getElementById('host').textContent = st.host + ' (' + st.os + ')';
    document.getElementById('cpu').textContent = st.cpu_usage_pct.toFixed(1) + ' %';
    document.getElementById('ram').textContent = st.ram_used_gb.toFixed(1) + ' / ' + st.ram_total_gb.toFixed(1) + ' ' + t.gb;
    document.getElementById('cr_cnt').textContent = st.crypto_bench_count;
    document.getElementById('pqc_cnt').textContent = st.pqc_bench_count;
    document.getElementById('st_cnt').textContent = st.stress_bench_count;
    document.getElementById('df_cnt').textContent = st.data_forge_count;

    document.getElementById('crypto_rows').innerHTML = bm.crypto.length ? bm.crypto.slice(0, 15).map(r => `
      <tr><td>${r.timestamp}</td><td><strong>${r.algorithm}</strong></td><td>${r.filename}</td><td>${r.file_size_mb.toFixed(1)} ${t.mb}</td><td>${r.encrypt_speed_mb_s.toFixed(1)} ${t.mbs}</td><td>${r.decrypt_speed_mb_s.toFixed(1)} ${t.mbs}</td><td class="${r.roundtrip_ok ? 'ok' : 'ko'}">${r.roundtrip_ok ? 'PASSED' : 'FAILED'}</td></tr>`
    ).join('') : `<tr><td colspan="7" style="color:var(--muted);">${t.empty_sym}</td></tr>`;

    document.getElementById('pqc_rows').innerHTML = bm.pqc.length ? bm.pqc.slice(0, 15).map(r => `
      <tr><td>${r.timestamp}</td><td><strong>${r.algorithm}</strong></td><td>${r.family}</td><td>${r.keygen_ms.toFixed(3)} ms</td><td>${r.op1_ms.toFixed(3)} ms (${r.op1_label})</td><td>${r.op2_ms.toFixed(3)} ms (${r.op2_label})</td><td>${r.pk_bytes} ${t.bytes}</td><td class="${r.roundtrip_ok ? 'ok' : 'ko'}">${r.roundtrip_ok ? 'PASSED' : 'FAILED'}</td></tr>`
    ).join('') : `<tr><td colspan="8" style="color:var(--muted);">${t.empty_pqc}</td></tr>`;

    document.getElementById('stress_rows').innerHTML = bm.stress.length ? bm.stress.slice(0, 15).map(r => `
      <tr><td>${r.timestamp}</td><td><strong>${r.mode}</strong></td><td>${r.cipher}</td><td>${r.files_processed}</td><td>${r.files_per_sec.toFixed(0)} f/s</td><td>${r.avg_latency_ms.toFixed(2)} ms</td><td>${r.ram_delta_mb >= 0 ? '+' : ''}${r.ram_delta_mb.toFixed(1)} ${t.mb}</td><td>${r.errors_count}</td><td class="${r.passed ? 'ok' : 'ko'}">${r.passed ? 'PASSED' : 'FAILED'}</td></tr>`
    ).join('') : `<tr><td colspan="9" style="color:var(--muted);">${t.empty_st}</td></tr>`;

    document.getElementById('df_rows').innerHTML = bm.data_forge.length ? bm.data_forge.slice(0, 15).map(r => `
      <tr><td>${r.timestamp}</td><td>${r.filename}</td><td>${r.file_size_gb.toFixed(2)} ${t.gb}</td><td>${r.mode}</td><td>${r.write_speed_mb_s.toFixed(1)} ${t.mbs}</td><td>${r.read_speed_mb_s.toFixed(1)} ${t.mbs}</td><td class="${r.integrity_ok ? 'ok' : 'ko'}">${r.integrity_ok ? 'PASSED' : 'FAILED'}</td></tr>`
    ).join('') : `<tr><td colspan="7" style="color:var(--muted);">${t.empty_df}</td></tr>`;
  } catch (e) { console.error(e); }
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>"#,
    )
}
