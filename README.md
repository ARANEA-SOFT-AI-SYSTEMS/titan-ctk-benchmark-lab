# TITAN CTK BENCHMARK LAB v1.1.0
**Advanced Cryptographic Benchmarking & Validation Platform (FR / EN)**
© ARANEA SOFT & AI SYSTEMS — *Measure. Validate. Trust.*

## Français — Banc de qualification cryptographique DSI / RSSI / RSI
Plateforme autonome écrite en Rust (100 % locale, zéro cloud, zéro télémétrie) pour mesurer les performances, la stabilité et la résistance aux altérations des primitives symétriques, classiques, KDF et post-quantiques (`liboqs`) sur votre propre matériel.

- **Flux symétrique :** AES-256-GCM, AES-256-CTR + HMAC-SHA256, CTK Stream (KDF BLAKE3 + AES-256-GCM) avec vérification aller-retour BLAKE3 et effacement mémoire (`zeroize`).
- **Post-Quantique (`liboqs`) :** ML-KEM-512/768/1024, HQC-256, NTRU-Prime (`sntrup761`), FrodoKEM-640/976/1344-AES, ML-DSA-44/65/87, Falcon-1024, SPHINCS+-SHA2-256f, pipelines ML-DSA-87 + AES-256-GCM (64 Ko et 1 Mo).
- **Baseline Classique & KDF :** RSA-2048/3072/4096 (OAEP-SHA256), X25519 (ECDH), Ed25519, Argon2id v1.3 (64 Mo, t=3), ratios PQC vs Classique, percentiles `p50`/`p95`/`p99` et volumétrie `Mo/100k`.
- **Audit Négatif (20 tests Bit-Flip) :** vérifie le rejet effectif sur altération d'un bit (`--verify` ou bouton UI).
- **Rapports scellés & CLI serveur :** PDF, JSON et CSV scellés localement par `SHA-256 + BLAKE3 + ML-DSA-87`, vérifiables hors-ligne (`--verify-sig`), plus mode `--headless` pour serveurs Linux/Windows/macOS.

## English — CIO / CISO Cryptographic Qualification Bench
Standalone 100% local Rust platform (zero cloud, zero telemetry) to benchmark throughput, latency, memory stability, and tamper resistance across symmetric, classical, KDF, and post-quantum (`liboqs`) primitives on your own hardware.

### Build & CLI Usage
```bash
cargo build --release
./target/release/TitanCTKLab                                     # GUI (FR | EN toggle)
./target/release/TitanCTKLab --verify [--json]                   # 20 negative bit-flip checks
./target/release/TitanCTKLab --headless -n 20 -o audit.json      # Headless CIO/CISO audit + ML-DSA-87 seal
./target/release/TitanCTKLab --verify-sig audit.json audit.json.sig.txt
```
