use crate::database::sqlite::{
    clear_all_tables, clear_benchmarks, clear_crypto_benchmarks, clear_pqc_benchmarks,
    clear_stress_benchmarks, delete_benchmark_by_id, delete_crypto_benchmark_by_id,
    delete_pqc_benchmark_by_id, delete_stress_benchmark_by_id, fetch_all_benchmarks,
    fetch_all_crypto_benchmarks, fetch_all_pqc_benchmarks, fetch_all_stress_benchmarks,
    init_database, insert_benchmark, insert_crypto_benchmark, insert_pqc_benchmark,
    insert_stress_benchmark,
};
use crate::models::benchmark::{
    BenchmarkResult, CryptoBenchmarkResult, PqcBenchmarkResult, StressBenchmarkResult,
};
use rusqlite::Connection;
use std::path::Path;

pub struct HistoryStore {
    conn: Connection,
}

impl HistoryStore {
    pub fn open(db_path: &Path) -> Result<Self, rusqlite::Error> {
        let conn = init_database(db_path)?;
        Ok(Self { conn })
    }

    pub fn save(&self, result: &BenchmarkResult) -> Result<(), rusqlite::Error> {
        insert_benchmark(&self.conn, result)
    }

    pub fn load_all(&self) -> Result<Vec<BenchmarkResult>, rusqlite::Error> {
        fetch_all_benchmarks(&self.conn)
    }

    pub fn delete_df(&self, id: &str) -> Result<(), rusqlite::Error> {
        delete_benchmark_by_id(&self.conn, id)
    }

    pub fn clear_df(&self) -> Result<(), rusqlite::Error> {
        clear_benchmarks(&self.conn)
    }

    pub fn save_crypto(&self, result: &CryptoBenchmarkResult) -> Result<(), rusqlite::Error> {
        insert_crypto_benchmark(&self.conn, result)
    }

    pub fn load_all_crypto(&self) -> Result<Vec<CryptoBenchmarkResult>, rusqlite::Error> {
        fetch_all_crypto_benchmarks(&self.conn)
    }

    pub fn delete_crypto(&self, id: &str) -> Result<(), rusqlite::Error> {
        delete_crypto_benchmark_by_id(&self.conn, id)
    }

    pub fn clear_crypto(&self) -> Result<(), rusqlite::Error> {
        clear_crypto_benchmarks(&self.conn)
    }

    pub fn save_pqc(&self, result: &PqcBenchmarkResult) -> Result<(), rusqlite::Error> {
        insert_pqc_benchmark(&self.conn, result)
    }

    pub fn load_all_pqc(&self) -> Result<Vec<PqcBenchmarkResult>, rusqlite::Error> {
        fetch_all_pqc_benchmarks(&self.conn)
    }

    pub fn delete_pqc(&self, id: &str) -> Result<(), rusqlite::Error> {
        delete_pqc_benchmark_by_id(&self.conn, id)
    }

    pub fn clear_pqc(&self) -> Result<(), rusqlite::Error> {
        clear_pqc_benchmarks(&self.conn)
    }

    pub fn save_stress(&self, result: &StressBenchmarkResult) -> Result<(), rusqlite::Error> {
        insert_stress_benchmark(&self.conn, result)
    }

    pub fn load_all_stress(&self) -> Result<Vec<StressBenchmarkResult>, rusqlite::Error> {
        fetch_all_stress_benchmarks(&self.conn)
    }

    pub fn delete_stress(&self, id: &str) -> Result<(), rusqlite::Error> {
        delete_stress_benchmark_by_id(&self.conn, id)
    }

    pub fn clear_stress(&self) -> Result<(), rusqlite::Error> {
        clear_stress_benchmarks(&self.conn)
    }

    pub fn clear_all(&self) -> Result<(), rusqlite::Error> {
        clear_all_tables(&self.conn)
    }
}
