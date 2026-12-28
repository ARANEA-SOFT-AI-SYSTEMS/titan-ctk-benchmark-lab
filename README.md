## Français — TITAN CTK BENCHMARK LAB v1.1.0

Plateforme autonome de benchmark et de validation cryptographique écrite en Rust (**100 % locale, zéro cloud, zéro télémétrie**) — © **ARANEA SOFT & AI SYSTEMS**.

### Nouveautés & fonctionnalités clés
- **Bilingue intégral FR / EN :** sélecteur en barre supérieure (`FR | EN`), détection automatique de la langue système, Console Web locale (`127.0.0.1:8080`), guide intégré (`F1`) et rapports PDF traduits.
- **Comparatif Post-Quantique (`liboqs`) vs Classique & KDF :** ML-KEM-512/768/1024, HQC-256, NTRU-Prime (`sntrup761`), FrodoKEM-640/976/1344-AES, ML-DSA-44/65/87, Falcon-1024, SPHINCS+-SHA2-256f, RSA-2048/3072/4096 (OAEP), X25519, Ed25519 et Argon2id v1.3 (`p50`/`p95`/`p99`, ratios DSI et volumétrie `Mo/100k`).
- **Flux symétrique & Stress Lab :** AES-256-GCM, AES-256-CTR + HMAC-SHA256, CTK Stream (KDF BLAKE3 + AES-256-GCM) avec vérification aller-retour BLAKE3 et effacement mémoire (`zeroize`).
- **Audit négatif (20 tests Bit-Flip) :** validation du rejet effectif sur altération d'un bit (`--verify` ou depuis l'interface) — **20/20 PASSED** sur macOS, Windows et Linux.
- **Rapports scellés & CLI serveur :** exports PDF, JSON et CSV scellés localement par `SHA-256 + BLAKE3 + ML-DSA-87`, vérifiables hors-ligne (`--verify-sig`), et mode `--headless`.

### Téléchargements & empreintes SHA-256
| Plateforme | Architecture | Fichier | Signature / Statut | SHA-256 |
|---|---|---|---|---|
| **macOS 12+** | Apple Silicon (M1–M4) | `TitanCTKLab-1.1.0-macOS.dmg` | Signé & Notarisé Apple (`ARANEA SOFT & AI SYSTEMS`) | `84a07de995c00486270f902cdcce871a07482d049025898d593ec3d346166a19` |
| **Windows 10 / 11** | x86_64 (x64) | `TitanCTKLab-1.1.0-Windows-x64.zip` | Binaire natif vérifié (`20/20 PASSED`) | `9af54027f02834e03bceff428b0dee3df872eada2036b9032217d11385f285d0` |
| **Linux (Ubuntu 26.04+)** | x86_64 (x64) | `TitanCTKLab-1.1.0-Linux-x64.tar.gz` | Binaire natif vérifié (`20/20 PASSED`) | `49e7d3bffe5ebb0adc089dbd60888069b6072026c094f7e42def5adb2cd61ee6` |

*(Pour les distributions Linux dotées d'une glibc plus ancienne ou d'autres architectures, la compilation native depuis les sources s'effectue via `cargo build --release`.)*

**Vérification d'intégrité :**
```bash
# macOS
shasum -a 256 -c TitanCTKLab-1.1.0-macOS.dmg.sha256

# Linux
sha256sum -c TitanCTKLab-1.1.0-Linux-x64.tar.gz.sha256
```
```powershell
# Windows (PowerShell)
(Get-FileHash TitanCTKLab-1.1.0-Windows-x64.zip -Algorithm SHA256).Hash.ToLower()
```

---

## English — TITAN CTK BENCHMARK LAB v1.1.0

Standalone cryptographic benchmarking and validation platform written in Rust (**100% local, zero cloud, zero telemetry**) — © **ARANEA SOFT & AI SYSTEMS**.

### Highlights
- **Full FR / EN localization:** top-bar language toggle (`FR | EN`), automatic OS locale detection, local Web Console (`127.0.0.1:8080`), embedded `F1` guide, and localized PDF reports.
- **Post-Quantum (`liboqs`) vs Classical & KDF:** ML-KEM-512/768/1024, HQC-256, NTRU-Prime (`sntrup761`), FrodoKEM-640/976/1344-AES, ML-DSA-44/65/87, Falcon-1024, SPHINCS+-SHA2-256f, RSA-2048/3072/4096 (OAEP), X25519, Ed25519, and Argon2id v1.3 (`p50`/`p95`/`p99`, CIO/CISO ratios, `MB/100k`).
- **Symmetric & Stress Lab:** AES-256-GCM, AES-256-CTR + HMAC-SHA256, CTK Stream (BLAKE3 KDF + AES-256-GCM) with BLAKE3 roundtrip verification and memory zeroization (`zeroize`).
- **Negative Audit (20 Bit-Flip tests):** verifies rejection on single-bit tampering (`--verify` or UI) — **20/20 PASSED** across macOS, Windows, and Linux.
- **Sealed reports & Server CLI:** PDF, JSON, and CSV exports locally sealed with `SHA-256 + BLAKE3 + ML-DSA-87`, offline verification (`--verify-sig`), and `--headless` mode.

### Downloads & SHA-256 Checksums
| Platform | Architecture | Package | Signature / Status | SHA-256 |
|---|---|---|---|---|
| **macOS 12+** | Apple Silicon (M1–M4) | `TitanCTKLab-1.1.0-macOS.dmg` | Apple Signed & Notarized (`ARANEA SOFT & AI SYSTEMS`) | `84a07de995c00486270f902cdcce871a07482d049025898d593ec3d346166a19` |
| **Windows 10 / 11** | x86_64 (x64) | `TitanCTKLab-1.1.0-Windows-x64.zip` | Verified native build (`20/20 PASSED`) | `9af54027f02834e03bceff428b0dee3df872eada2036b9032217d11385f285d0` |
| **Linux (Ubuntu 26.04+)** | x86_64 (x64) | `TitanCTKLab-1.1.0-Linux-x64.tar.gz` | Verified native build (`20/20 PASSED`) | `49e7d3bffe5ebb0adc089dbd60888069b6072026c094f7e42def5adb2cd61ee6` |

*(For Linux distributions with an older glibc or other architectures, compile natively from source via `cargo build --release`.)*

**Integrity verification:**
```bash
# macOS
shasum -a 256 -c TitanCTKLab-1.1.0-macOS.dmg.sha256

# Linux
sha256sum -c TitanCTKLab-1.1.0-Linux-x64.tar.gz.sha256
```
```powershell
# Windows (PowerShell)
(Get-FileHash TitanCTKLab-1.1.0-Windows-x64.zip -Algorithm SHA256).Hash.ToLower()
```
