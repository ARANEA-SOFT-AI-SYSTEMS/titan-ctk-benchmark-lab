use crate::models::benchmark::{
    BenchmarkResult, CryptoBenchmarkResult, PqcBenchmarkResult, StressBenchmarkResult,
};
use rusqlite::{params, Connection, Result};
use std::fs;
use std::path::Path;

pub fn init_database(db_path: &Path) -> Result<Connection> {
    if let Some(parent) = db_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let conn = Connection::open(db_path)?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS benchmark_results (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            filename TEXT NOT NULL,
            mode TEXT NOT NULL,
            file_size_gb REAL NOT NULL,
            write_speed_mb_s REAL NOT NULL,
            read_speed_mb_s REAL NOT NULL,
            elapsed_secs REAL NOT NULL,
            cpu_usage REAL NOT NULL,
            ram_usage_mb INTEGER NOT NULL,
            sha256 TEXT,
            blake3 TEXT,
            integrity_ok INTEGER NOT NULL,
            ctk_version TEXT NOT NULL
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS crypto_benchmarks (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            filename TEXT NOT NULL,
            file_size_mb REAL NOT NULL,
            encrypt_speed_mb_s REAL NOT NULL,
            decrypt_speed_mb_s REAL NOT NULL,
            encrypt_secs REAL NOT NULL,
            decrypt_secs REAL NOT NULL,
            roundtrip_ok INTEGER NOT NULL,
            source_blake3 TEXT NOT NULL,
            restored_blake3 TEXT NOT NULL
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS pqc_benchmarks (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            family TEXT NOT NULL,
            iterations INTEGER NOT NULL,
            keygen_ms REAL NOT NULL,
            op1_label TEXT NOT NULL,
            op1_ms REAL NOT NULL,
            op2_label TEXT NOT NULL,
            op2_ms REAL NOT NULL,
            pk_bytes INTEGER NOT NULL,
            payload_bytes INTEGER NOT NULL,
            roundtrip_ok INTEGER NOT NULL
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS stress_benchmarks (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            mode TEXT NOT NULL,
            cipher TEXT NOT NULL,
            files_processed INTEGER NOT NULL,
            total_mb REAL NOT NULL,
            cycles_completed INTEGER NOT NULL,
            elapsed_secs REAL NOT NULL,
            files_per_sec REAL NOT NULL,
            throughput_mb_s REAL NOT NULL,
            avg_latency_ms REAL NOT NULL,
            max_latency_ms REAL NOT NULL,
            peak_ram_mb REAL NOT NULL,
            ram_delta_mb REAL NOT NULL,
            errors_count INTEGER NOT NULL,
            passed INTEGER NOT NULL
        )",
        [],
    )?;

    Ok(conn)
}

pub fn insert_benchmark(conn: &Connection, res: &BenchmarkResult) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO benchmark_results (
            id, timestamp, filename, mode, file_size_gb,
            write_speed_mb_s, read_speed_mb_s, elapsed_secs,
            cpu_usage, ram_usage_mb, sha256, blake3,
            integrity_ok, ctk_version
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            res.id,
            res.timestamp,
            res.filename,
            res.mode,
            res.file_size_gb,
            res.write_speed_mb_s,
            res.read_speed_mb_s,
            res.elapsed_secs,
            res.cpu_usage,
            res.ram_usage_mb as i64,
            res.sha256,
            res.blake3,
            if res.integrity_ok { 1 } else { 0 },
            res.ctk_version,
        ],
    )?;
    Ok(())
}

pub fn fetch_all_benchmarks(conn: &Connection) -> Result<Vec<BenchmarkResult>> {
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, filename, mode, file_size_gb,
                write_speed_mb_s, read_speed_mb_s, elapsed_secs,
                cpu_usage, ram_usage_mb, sha256, blake3,
                integrity_ok, ctk_version
         FROM benchmark_results
         ORDER BY timestamp DESC",
    )?;

    let rows = stmt.query_map([], |row| {
        Ok(BenchmarkResult {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            filename: row.get(2)?,
            mode: row.get(3)?,
            file_size_gb: row.get(4)?,
            write_speed_mb_s: row.get(5)?,
            read_speed_mb_s: row.get(6)?,
            elapsed_secs: row.get(7)?,
            cpu_usage: row.get(8)?,
            ram_usage_mb: row.get::<_, i64>(9)? as u64,
            sha256: row.get(10)?,
            blake3: row.get(11)?,
            integrity_ok: row.get::<_, i64>(12)? != 0,
            ctk_version: row.get(13)?,
        })
    })?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item?);
    }
    Ok(out)
}

pub fn insert_crypto_benchmark(conn: &Connection, res: &CryptoBenchmarkResult) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO crypto_benchmarks (
            id, timestamp, algorithm, filename, file_size_mb,
            encrypt_speed_mb_s, decrypt_speed_mb_s, encrypt_secs, decrypt_secs,
            roundtrip_ok, source_blake3, restored_blake3
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            res.id,
            res.timestamp,
            res.algorithm,
            res.filename,
            res.file_size_mb,
            res.encrypt_speed_mb_s,
            res.decrypt_speed_mb_s,
            res.encrypt_secs,
            res.decrypt_secs,
            if res.roundtrip_ok { 1 } else { 0 },
            res.source_blake3,
            res.restored_blake3,
        ],
    )?;
    Ok(())
}

pub fn fetch_all_crypto_benchmarks(conn: &Connection) -> Result<Vec<CryptoBenchmarkResult>> {
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, algorithm, filename, file_size_mb,
                encrypt_speed_mb_s, decrypt_speed_mb_s, encrypt_secs, decrypt_secs,
                roundtrip_ok, source_blake3, restored_blake3
         FROM crypto_benchmarks
         ORDER BY timestamp DESC",
    )?;

    let rows = stmt.query_map([], |row| {
        Ok(CryptoBenchmarkResult {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            algorithm: row.get(2)?,
            filename: row.get(3)?,
            file_size_mb: row.get(4)?,
            encrypt_speed_mb_s: row.get(5)?,
            decrypt_speed_mb_s: row.get(6)?,
            encrypt_secs: row.get(7)?,
            decrypt_secs: row.get(8)?,
            roundtrip_ok: row.get::<_, i64>(9)? != 0,
            source_blake3: row.get(10)?,
            restored_blake3: row.get(11)?,
        })
    })?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item?);
    }
    Ok(out)
}

pub fn insert_pqc_benchmark(conn: &Connection, res: &PqcBenchmarkResult) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO pqc_benchmarks (
            id, timestamp, algorithm, family, iterations,
            keygen_ms, op1_label, op1_ms, op2_label, op2_ms,
            pk_bytes, payload_bytes, roundtrip_ok
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            res.id,
            res.timestamp,
            res.algorithm,
            res.family,
            res.iterations as i64,
            res.keygen_ms,
            res.op1_label,
            res.op1_ms,
            res.op2_label,
            res.op2_ms,
            res.pk_bytes as i64,
            res.payload_bytes as i64,
            if res.roundtrip_ok { 1 } else { 0 },
        ],
    )?;
    Ok(())
}

pub fn fetch_all_pqc_benchmarks(conn: &Connection) -> Result<Vec<PqcBenchmarkResult>> {
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, algorithm, family, iterations,
                keygen_ms, op1_label, op1_ms, op2_label, op2_ms,
                pk_bytes, payload_bytes, roundtrip_ok
         FROM pqc_benchmarks
         ORDER BY timestamp DESC",
    )?;

    let rows = stmt.query_map([], |row| {
        Ok(PqcBenchmarkResult {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            algorithm: row.get(2)?,
            family: row.get(3)?,
            iterations: row.get::<_, i64>(4)? as usize,
            keygen_ms: row.get(5)?,
            op1_label: row.get(6)?,
            op1_ms: row.get(7)?,
            op2_label: row.get(8)?,
            op2_ms: row.get(9)?,
            pk_bytes: row.get::<_, i64>(10)? as usize,
            payload_bytes: row.get::<_, i64>(11)? as usize,
            roundtrip_ok: row.get::<_, i64>(12)? != 0,
        })
    })?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item?);
    }
    Ok(out)
}

pub fn insert_stress_benchmark(conn: &Connection, res: &StressBenchmarkResult) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO stress_benchmarks (
            id, timestamp, mode, cipher, files_processed,
            total_mb, cycles_completed, elapsed_secs, files_per_sec,
            throughput_mb_s, avg_latency_ms, max_latency_ms,
            peak_ram_mb, ram_delta_mb, errors_count, passed
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            res.id,
            res.timestamp,
            res.mode,
            res.cipher,
            res.files_processed as i64,
            res.total_mb,
            res.cycles_completed as i64,
            res.elapsed_secs,
            res.files_per_sec,
            res.throughput_mb_s,
            res.avg_latency_ms,
            res.max_latency_ms,
            res.peak_ram_mb,
            res.ram_delta_mb,
            res.errors_count as i64,
            if res.passed { 1 } else { 0 },
        ],
    )?;
    Ok(())
}

pub fn fetch_all_stress_benchmarks(conn: &Connection) -> Result<Vec<StressBenchmarkResult>> {
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, mode, cipher, files_processed,
                total_mb, cycles_completed, elapsed_secs, files_per_sec,
                throughput_mb_s, avg_latency_ms, max_latency_ms,
                peak_ram_mb, ram_delta_mb, errors_count, passed
         FROM stress_benchmarks
         ORDER BY timestamp DESC",
    )?;

    let rows = stmt.query_map([], |row| {
        Ok(StressBenchmarkResult {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            mode: row.get(2)?,
            cipher: row.get(3)?,
            files_processed: row.get::<_, i64>(4)? as u64,
            total_mb: row.get(5)?,
            cycles_completed: row.get::<_, i64>(6)? as u64,
            elapsed_secs: row.get(7)?,
            files_per_sec: row.get(8)?,
            throughput_mb_s: row.get(9)?,
            avg_latency_ms: row.get(10)?,
            max_latency_ms: row.get(11)?,
            peak_ram_mb: row.get(12)?,
            ram_delta_mb: row.get(13)?,
            errors_count: row.get::<_, i64>(14)? as u64,
            passed: row.get::<_, i64>(15)? != 0,
        })
    })?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item?);
    }
    Ok(out)
}

pub fn delete_benchmark_by_id(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM benchmark_results WHERE id = ?1", rusqlite::params![id])?;
    Ok(())
}

pub fn delete_crypto_benchmark_by_id(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM crypto_benchmarks WHERE id = ?1", rusqlite::params![id])?;
    Ok(())
}

pub fn delete_pqc_benchmark_by_id(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM pqc_benchmarks WHERE id = ?1", rusqlite::params![id])?;
    Ok(())
}

pub fn delete_stress_benchmark_by_id(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM stress_benchmarks WHERE id = ?1", rusqlite::params![id])?;
    Ok(())
}

pub fn clear_benchmarks(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM benchmark_results", [])?;
    Ok(())
}

pub fn clear_crypto_benchmarks(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM crypto_benchmarks", [])?;
    Ok(())
}

pub fn clear_pqc_benchmarks(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM pqc_benchmarks", [])?;
    Ok(())
}

pub fn clear_stress_benchmarks(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM stress_benchmarks", [])?;
    Ok(())
}

pub fn clear_all_tables(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "DELETE FROM benchmark_results;
         DELETE FROM crypto_benchmarks;
         DELETE FROM pqc_benchmarks;
         DELETE FROM stress_benchmarks;
         VACUUM;",
    )?;
    Ok(())
}
