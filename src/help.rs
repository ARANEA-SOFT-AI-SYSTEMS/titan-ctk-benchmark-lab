use crate::i18n::tr;
use eframe::egui;

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum HelpTab {
    Demarrage,
    Dashboard,
    DataForge,
    CryptoPqc,
    StressLab,
    RapportsProtocole,
}

fn section_box(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(15, 23, 42))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(35, 52, 84)))
        .rounding(8.0)
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(title)
                    .size(14.5)
                    .strong()
                    .color(egui::Color32::from_rgb(56, 189, 248)),
            );
            ui.add_space(6.0);
            body(ui);
        });
    ui.add_space(10.0);
}

fn bullet(ui: &mut egui::Ui, lead: &str, text: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new(format!("• {} :", lead))
                .strong()
                .color(egui::Color32::from_rgb(241, 245, 249)),
        );
        ui.label(egui::RichText::new(text).color(egui::Color32::from_rgb(203, 213, 225)));
    });
    ui.add_space(3.0);
}

pub fn draw_help_window(ctx: &egui::Context, open: &mut bool, tab: &mut HelpTab) {
    egui::Window::new(tr(
        "Guide d'utilisation — TITAN CTK BENCHMARK LAB",
        "User Guide — TITAN CTK BENCHMARK LAB",
    ))
    .id(egui::Id::new("titan_help_window"))
    .open(open)
    .default_size([840.0, 600.0])
    .min_width(640.0)
    .min_height(440.0)
    .collapsible(false)
    .resizable(true)
    .show(ctx, |ui| {
        ui.label(
            egui::RichText::new(tr(
                "Manuel opérationnel DSI / RSSI / RSI & laboratoires partenaires — © ARANEA SOFT & AI SYSTEMS",
                "Operational Manual for CIOs, CISOs, IT Managers & Partner Labs — © ARANEA SOFT & AI SYSTEMS",
            ))
            .size(12.0)
            .color(egui::Color32::from_rgb(148, 163, 184)),
        );
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(tab, HelpTab::Demarrage, tr("1. Démarrage", "1. Getting Started"));
            ui.selectable_value(tab, HelpTab::Dashboard, tr("2. Dashboard", "2. Dashboard"));
            ui.selectable_value(tab, HelpTab::DataForge, tr("3. Data Forge", "3. Data Forge"));
            ui.selectable_value(tab, HelpTab::CryptoPqc, tr("4. Crypto & PQC", "4. Crypto & PQC"));
            ui.selectable_value(tab, HelpTab::StressLab, tr("5. Stress Lab", "5. Stress Lab"));
            ui.selectable_value(
                tab,
                HelpTab::RapportsProtocole,
                tr("6. Rapports, CLI & Protocole", "6. Reports, CLI & Protocol"),
            );
        });

        ui.separator();
        ui.add_space(6.0);

        egui::ScrollArea::vertical()
            .id_salt("titan_help_scroll")
            .show(ui, |ui| match *tab {
                HelpTab::Demarrage => {
                    section_box(
                        ui,
                        tr(
                            "À quoi sert TITAN CTK BENCHMARK LAB ?",
                            "What is TITAN CTK BENCHMARK LAB for?",
                        ),
                        |ui| {
                            ui.label(tr(
                                "TITAN est un banc de qualification matérielle et cryptographique 100 % local conçu pour les DSI, RSSI, RSI et équipes d'ingénierie. Il mesure les débits disque, compare les moteurs symétriques (AES-256-GCM, AES-256-CTR+HMAC-SHA256, CTK Stream), évalue les primitives Post-Quantiques liboqs face aux références classiques (RSA 2048/3072/4096, X25519, Ed25519, Argon2id), exécute 20 tests négatifs d'altération (bit-flip) et génère des rapports scellés localement en ML-DSA-87.",
                                "TITAN is a 100% local hardware and cryptographic qualification bench built for CIOs, CISOs, IT managers, and engineering teams. It benchmarks disk throughput, compares symmetric engines (AES-256-GCM, AES-256-CTR+HMAC-SHA256, CTK Stream), evaluates liboqs Post-Quantum primitives against classical baselines (RSA 2048/3072/4096, X25519, Ed25519, Argon2id), runs 20 negative tamper (bit-flip) checks, and exports locally ML-DSA-87 sealed reports.",
                            ));
                        },
                    );
                    section_box(
                        ui,
                        tr(
                            "Règles d'or avant une campagne de mesure",
                            "Best Practices Before Running a Campaign",
                        ),
                        |ui| {
                            bullet(
                                ui,
                                tr("100 % Local", "100% Local"),
                                tr(
                                    "Aucune donnée n'est envoyée sur Internet (zéro cloud, zéro télémétrie).",
                                    "No data ever leaves the machine (zero cloud, zero telemetry).",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Dossier de travail", "Workspace"),
                                tr(
                                    "Toutes les données (base SQLite, fichiers de test, rapports PDF/JSON/CSV et préférence de langue) sont stockées localement dans ~/TitanCTKLab/.",
                                    "All data (SQLite database, generated test files, PDF/JSON/CSV reports, and language preference) are stored locally in ~/TitanCTKLab/.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Garde-fou disque", "Disk Safety Guard"),
                                tr(
                                    "Avant chaque test, TITAN vérifie l'espace libre du disque et bloque automatiquement le lancement s'il reste moins de 512 Mo de marge.",
                                    "Before each run, TITAN checks free disk space and blocks execution if less than 512 MB of safety margin remains.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Propreté des mesures", "Clean Measurements"),
                                tr(
                                    "Fermez les applications gourmandes (vidéo, compilations, sauvegardes) avant de lancer une campagne de qualification.",
                                    "Close heavy background apps (video, builds, backups) before launching a formal qualification run.",
                                ),
                            );
                        },
                    );
                    section_box(
                        ui,
                        tr("Les 5 onglets en un coup d'œil", "The 5 Tabs at a Glance"),
                        |ui| {
                            bullet(
                                ui,
                                "Dashboard",
                                tr(
                                    "Vue globale CPU/RAM, courbe de débit en direct et dernier résultat.",
                                    "Global CPU/RAM overview, live throughput chart, and latest recorded result.",
                                ),
                            );
                            bullet(
                                ui,
                                "Data Forge",
                                tr(
                                    "Générateur de gros fichiers calibrés pour mesurer le plafond vitesse du stockage.",
                                    "Calibrated large-file generator to measure the physical storage throughput ceiling.",
                                ),
                            );
                            bullet(
                                ui,
                                "Crypto Benchmark",
                                tr(
                                    "Comparatif symétrique (AES-256-GCM / AES-256-CTR+HMAC / CTK Stream) + banc Post-Quantique vs Classique & KDF + Audit Négatif (20 tests bit-flip).",
                                    "Symmetric comparison (AES-256-GCM / AES-256-CTR+HMAC / CTK Stream) + Post-Quantum vs Classical & KDF bench + Negative Audit (20 bit-flip checks).",
                                ),
                            );
                            bullet(
                                ui,
                                "Stress Lab",
                                tr(
                                    "Rafales de 1 000 à 25 000 petits fichiers et tests d'endurance longue durée (détection de dérive RAM).",
                                    "Bursts of 1,000 to 25,000 small files and long-duration endurance loops (RAM drift detection).",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Historique & Rapports", "History & Reports"),
                                tr(
                                    "Consultation/purge SQLite et export des rapports scellés (PDF, JSON, CSV avec SHA-256 + BLAKE3 + ML-DSA-87).",
                                    "SQLite browsing/purging and export of sealed reports (PDF, JSON, CSV with SHA-256 + BLAKE3 + ML-DSA-87).",
                                ),
                            );
                        },
                    );
                }
                HelpTab::Dashboard => {
                    section_box(
                        ui,
                        tr("Rôle du Dashboard", "Dashboard Role"),
                        |ui| {
                            ui.label(tr(
                                "Le Dashboard est le cockpit de supervision du poste de mesure. Il identifie la machine (nom d'hôte, OS, cœurs logiques) et affiche en continu les ressources système.",
                                "The Dashboard is the live monitoring cockpit of your test machine. It identifies the host (hostname, OS, logical cores) and streams system resource usage.",
                            ));
                        },
                    );
                    section_box(
                        ui,
                        tr(
                            "Ce que vous observez et ce qu'il faut en tirer",
                            "What to Observe and How to Interpret It",
                        ),
                        |ui| {
                            bullet(
                                ui,
                                tr("Cartes KPI", "KPI Cards"),
                                tr(
                                    "Charge CPU globale, RAM occupée/totale, débits écriture/lecture en direct et nombre de tests stockés.",
                                    "Global CPU load, used/total RAM, live write/read throughput, and stored SQLite benchmark count.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Courbe temps réel", "Real-Time Chart"),
                                tr(
                                    "Pendant un gros test Data Forge (5 Go ou 10 Go), une chute brutale à mi-parcours indique la saturation du cache SLC du SSD. Notez ce seuil : il explique les variations des tests crypto suivants.",
                                    "During a large Data Forge test (5 GB or 10 GB), a sharp drop mid-run reveals SSD SLC cache exhaustion. Record this threshold to explain throughput shifts in subsequent crypto tests.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Dernier benchmark", "Latest Benchmark"),
                                tr(
                                    "Affiche les empreintes BLAKE3 et SHA-256 du dernier fichier validé.",
                                    "Displays the BLAKE3 and SHA-256 digests of the last validated file.",
                                ),
                            );
                        },
                    );
                }
                HelpTab::DataForge => {
                    section_box(
                        ui,
                        tr(
                            "Pourquoi commencer par Data Forge ?",
                            "Why Start with Data Forge?",
                        ),
                        |ui| {
                            ui.label(tr(
                                "Avant d'évaluer un moteur de chiffrement, il faut connaître la vitesse physique maximale du stockage. Data Forge écrit par blocs de 8 Mo (sans saturer la RAM) et vérifie l'intégrité bit à bit à la relecture.",
                                "Before benchmarking a cipher, you need the raw physical ceiling of the storage drive. Data Forge writes in 8 MB blocks (without saturating RAM) and verifies bit-for-bit integrity on read-back.",
                            ));
                        },
                    );
                    section_box(ui, tr("Pas à pas", "Step by Step"), |ui| {
                        bullet(
                            ui,
                            tr("1. Dossier de sortie", "1. Output Directory"),
                            tr(
                                "Choisissez le volume à tester et vérifiez l'espace libre affiché en vert.",
                                "Select the target volume and check the free space indicator shown in green.",
                            ),
                        );
                        bullet(
                            ui,
                            tr("2. Tailles", "2. File Sizes"),
                            tr(
                                "Cochez 100 Mo pour un essai rapide, ou 1 Go / 5 Go pour une vraie mesure de débit soutenu.",
                                "Select 100 MB for a quick smoke test, or 1 GB / 5 GB for sustained throughput measurements.",
                            ),
                        );
                        bullet(
                            ui,
                            tr("3. Mode de données", "3. Data Pattern"),
                            tr(
                                "Aléatoire rapide (recommandé : données incompressibles à pleine vitesse), Aléatoire crypto OsRng (entropie système) ou Zéros (débit brut SSD).",
                                "Fast Random (recommended: incompressible data at full speed), Crypto Random OsRng (OS entropy), or Zeros (raw SSD ceiling).",
                            ),
                        );
                        bullet(
                            ui,
                            tr("4. Intégrité", "4. Integrity"),
                            tr(
                                "Laissez BLAKE3, SHA-256 et Lecture & Vérif cochés, puis cliquez sur Lancer Data Forge.",
                                "Keep BLAKE3, SHA-256, and Read & Verify checked, then click Launch Data Forge.",
                            ),
                        );
                    });
                    section_box(
                        ui,
                        tr("Interprétation des résultats", "Interpreting Results"),
                        |ui| {
                            bullet(
                                ui,
                                tr("Plafond matériel", "Hardware Ceiling"),
                                tr(
                                    "Les débits écriture/lecture (Mo/s) donnent la limite haute que le chiffrement disque ne peut pas dépasser.",
                                    "Write and read speeds (MB/s) define the upper bound that disk-based encryption cannot exceed.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Statut OK", "OK Status"),
                                tr(
                                    "Confirme que le fichier relu sur disque a exactement les mêmes hash BLAKE3 et SHA-256 qu'à l'écriture.",
                                    "Confirms that the file read back from disk has the exact same BLAKE3 and SHA-256 digests as written.",
                                ),
                            );
                        },
                    );
                }
                HelpTab::CryptoPqc => {
                    section_box(
                        ui,
                        tr(
                            "Volet 1 — Flux Symétrique (AES-256-GCM / AES+HMAC / CTK Stream)",
                            "Part 1 — Symmetric Streaming (AES-256-GCM / AES+HMAC / CTK Stream)",
                        ),
                        |ui| {
                            bullet(
                                ui,
                                tr("Pas à pas", "Step by Step"),
                                tr(
                                    "Gardez le mode auto-généré (256 Mo ou 1024 Mo) ou sélectionnez un fichier existant, cochez les 3 moteurs, laissez le nettoyage temporaire actif et lancez.",
                                    "Keep auto-generated mode (256 MB or 1024 MB) or pick an existing file, select all 3 engines, keep temporary cleanup enabled, and launch.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Ce qu'on en tire", "Key Takeaway"),
                                tr(
                                    "Compare le débit réel (Mo/s) de CTK Stream (dérivation de sous-clé par bloc BLAKE3 + AES-256-GCM + AAD + zeroize) face à AES-256-GCM et AES-256-CTR + HMAC-SHA256. Un écart réduit prouve que la sécurité renforcée a un surcoût minimal.",
                                    "Compares real throughput (MB/s) of CTK Stream (per-chunk BLAKE3 subkey derivation + AES-256-GCM + AAD + zeroize) against plain AES-256-GCM and AES-256-CTR + HMAC-SHA256.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Intégrité 100 % OK", "100% Integrity OK"),
                                tr(
                                    "Le hash BLAKE3 du fichier déchiffré est comparé au fichier source : toute altération d'un seul bit déclenche ÉCHEC.",
                                    "The decrypted file's BLAKE3 digest is compared against the source file: any single-bit corruption triggers FAILED.",
                                ),
                            );
                        },
                    );
                    section_box(
                        ui,
                        tr(
                            "Volet 2 — Post-Quantique vs Classique & KDF + Audit Négatif",
                            "Part 2 — Post-Quantum vs Classical & KDF + Negative Audit",
                        ),
                        |ui| {
                            bullet(
                                ui,
                                tr("Couverture complète", "Full Coverage"),
                                tr(
                                    "Évalue ML-KEM-512/768/1024, HQC-256, NTRU-Prime, FrodoKEM-640/976/1344, ML-DSA-44/65/87, Falcon-1024, SPHINCS+-256f et les pipelines ML-DSA-87 + AES-256-GCM (64 Ko et 1 Mo) face aux références classiques (RSA 2048/3072/4096, X25519, Ed25519) et Argon2id (64 Mo, t=3).",
                                    "Benchmarks ML-KEM-512/768/1024, HQC-256, NTRU-Prime, FrodoKEM-640/976/1344, ML-DSA-44/65/87, Falcon-1024, SPHINCS+-256f, and ML-DSA-87 + AES-256-GCM pipelines (64 KiB & 1 MiB) against classical baselines (RSA 2048/3072/4096, X25519, Ed25519) and Argon2id (64 MiB, t=3).",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Métrologie DSI", "CIO / CISO Metrics"),
                                tr(
                                    "Inclut un warm-up non compté, les percentiles p50/p95/p99, la volumétrie en octets (Mo pour 100 000 échanges) et les ratios automatiques PQC vs Classique dans le journal.",
                                    "Includes uncounted warm-up iterations, p50/p95/p99 percentiles, wire-size projections (MB per 100k operations), and automatic PQC-vs-Classical ratios in the log.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Audit Négatif (20 tests Bit-Flip)", "Negative Audit (20 Bit-Flip Checks)"),
                                tr(
                                    "Altère volontairement 1 bit dans les chiffrés, tags GCM/HMAC, messages, signatures et ciphertexts KEM pour prouver que chaque primitive rejette toute falsification.",
                                    "Deliberately flips 1 bit in ciphertexts, GCM/HMAC tags, messages, signatures, and KEM ciphertexts to prove every primitive rejects tampering.",
                                ),
                            );
                        },
                    );
                }
                HelpTab::StressLab => {
                    section_box(
                        ui,
                        tr(
                            "Mode 1 — Crypto Torture (1 000 à 25 000 petits fichiers)",
                            "Mode 1 — Crypto Torture (1,000 to 25,000 Small Files)",
                        ),
                        |ui| {
                            bullet(
                                ui,
                                tr("Objectif", "Goal"),
                                tr(
                                    "Vérifier que le moteur ne bloque pas et ne corrompt aucun fichier face à des milliers d'entrées/sorties rapides (simulation d'un vrai dossier bureautique).",
                                    "Verify the engine neither stalls nor corrupts any file under thousands of rapid I/O operations (simulating a real enterprise workspace).",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Ce qu'on en tire", "Key Takeaway"),
                                tr(
                                    "Cadence en fichiers/s, latence moyenne et latence maximale. Le compteur d'erreurs doit impérativement rester à 0.",
                                    "Throughput in files/s, average latency, and peak latency. Error count must remain strictly 0.",
                                ),
                            );
                        },
                    );
                    section_box(
                        ui,
                        tr(
                            "Mode 2 — Endurance Lab (1 min à 7 jours)",
                            "Mode 2 — Endurance Lab (1 min to 7 days)",
                        ),
                        |ui| {
                            bullet(
                                ui,
                                tr("Objectif", "Goal"),
                                tr(
                                    "Enchaîner en continu des cycles mixtes (petits fichiers + flux continu) pour détecter les fuites mémoire ou les chutes thermiques.",
                                    "Run continuous mixed cycles (small files + streaming) to detect memory leaks or thermal throttling.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Indicateur clé Δ RAM", "Key Metric Δ RAM"),
                                tr(
                                    "Sur la courbe bleue (RAM Processus TITAN), après quelques cycles de chauffe, la ligne doit rester plate (Δ proche de 0 Mo). Une montée continue en escalier signale une fuite mémoire.",
                                    "On the blue curve (TITAN process RAM), after a few warm-up cycles, the line should stay flat (Δ near 0 MB). A staircase climb indicates a memory leak.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Sécurité", "Safety"),
                                tr(
                                    "Le bouton rouge ARRÊT D'URGENCE stoppe immédiatement la boucle et supprime toute la sandbox temporaire.",
                                    "The red EMERGENCY STOP button immediately halts the loop and removes the temporary sandbox.",
                                ),
                            );
                        },
                    );
                }
                HelpTab::RapportsProtocole => {
                    section_box(
                        ui,
                        tr(
                            "Exports scellés ML-DSA-87, CLI Serveur & Console Web",
                            "ML-DSA-87 Sealed Exports, Server CLI & Local Web Console",
                        ),
                        |ui| {
                            bullet(
                                ui,
                                tr("PDF, JSON & CSV scellés", "Sealed PDF, JSON & CSV"),
                                tr(
                                    "Chaque export inclut les empreintes SHA-256 + BLAKE3 et une signature locale post-quantique ML-DSA-87 (clé de session en RAM). Contrôlable hors-ligne via : TitanCTKLab --verify-sig <fichier> <fichier.sig.txt>.",
                                    "Every export includes SHA-256 + BLAKE3 digests plus a local post-quantum ML-DSA-87 signature (ephemeral RAM session key). Verifiable offline via: TitanCTKLab --verify-sig <file> <file.sig.txt>.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Mode CLI Serveur (SSH)", "Headless Server CLI (SSH)"),
                                tr(
                                    "Lancez « TitanCTKLab --headless -n 20 -o audit.json » (ou --verify) sur un serveur Linux/Windows/macOS sans interface graphique.",
                                    "Run 'TitanCTKLab --headless -n 20 -o audit.json' (or --verify) on headless Linux/Windows/macOS servers over SSH.",
                                ),
                            );
                            bullet(
                                ui,
                                tr("Console Web (barre du bas)", "Local Web Console (bottom bar)"),
                                tr(
                                    "Active http://127.0.0.1:8080 (strictement local, jamais exposé sur le LAN) pour le suivi en direct ou les endpoints /api/status et /api/benchmarks.",
                                    "Enables http://127.0.0.1:8080 (strictly loopback-only, never exposed on LAN) for live monitoring or /api/status and /api/benchmarks endpoints.",
                                ),
                            );
                        },
                    );
                    section_box(
                        ui,
                        tr(
                            "Protocole type d'une campagne de qualification (6 étapes)",
                            "Standard Qualification Campaign Protocol (6 Steps)",
                        ),
                        |ui| {
                            egui::Grid::new("help_protocol_grid")
                                .striped(true)
                                .spacing([12.0, 6.0])
                                .show(ui, |ui| {
                                    for h in [
                                        tr("Étape", "Step"),
                                        tr("Onglet", "Tab"),
                                        tr("Test conseillé", "Recommended Test"),
                                        tr("Critère de succès", "Pass Criteria"),
                                    ] {
                                        ui.label(
                                            egui::RichText::new(h)
                                                .strong()
                                                .color(egui::Color32::from_rgb(56, 189, 248)),
                                        );
                                    }
                                    ui.end_row();
                                    for (st, tab_name, action, ok) in [
                                        (
                                            "1",
                                            "Data Forge",
                                            tr("1 Go Aléatoire rapide + BLAKE3/SHA-256", "1 GB Fast Random + BLAKE3/SHA-256"),
                                            tr("Débit SSD relevé, PASSED", "SSD ceiling recorded, PASSED"),
                                        ),
                                        (
                                            "2",
                                            tr("Crypto (Sym.)", "Crypto (Sym.)"),
                                            tr("256 Mo ou 1 Go sur AES + AES/HMAC + CTK", "256 MB or 1 GB on AES + AES/HMAC + CTK"),
                                            tr("Ratio CTK/AES mesuré, 100 % OK", "CTK/AES ratio measured, 100% OK"),
                                        ),
                                        (
                                            "3",
                                            "Crypto (PQC)",
                                            tr("Profil DSI (20-50 itér.) + Audit Bit-Flip", "CIO Profile (20-50 iters) + Bit-Flip Audit"),
                                            tr("Ratios PQC/Classique + 20/20 PASSED", "PQC/Classical ratios + 20/20 PASSED"),
                                        ),
                                        (
                                            "4",
                                            "Stress Lab",
                                            tr("Crypto Torture 5 000 fichiers (16 Ko mixtes)", "Crypto Torture 5,000 files (16 KB mixed)"),
                                            tr("0 erreur, sandbox nettoyée", "0 errors, sandbox cleaned"),
                                        ),
                                        (
                                            "5",
                                            "Stress Lab",
                                            tr("Endurance Lab 10 min (ou 1 h en recette)", "Endurance Lab 10 min (or 1 h for UAT)"),
                                            tr("Courbe RAM plate, 0 erreur", "Flat RAM curve, 0 errors"),
                                        ),
                                        (
                                            "6",
                                            tr("Rapports", "Reports"),
                                            tr("Exporter PDF + JSON scellés ML-DSA-87", "Export ML-DSA-87 sealed PDF + JSON"),
                                            tr("Badge PASSED + vérif --verify-sig OK", "PASSED badge + --verify-sig OK"),
                                        ),
                                    ] {
                                        ui.label(st);
                                        ui.label(tab_name);
                                        ui.label(action);
                                        ui.label(ok);
                                        ui.end_row();
                                    }
                                });
                        },
                    );
                }
            });
    });
}
