use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub base_dir: PathBuf,
    pub db_path: PathBuf,
    pub reports_dir: PathBuf,
    pub generated_dir: PathBuf,
    pub logs_dir: PathBuf,
}

impl Default for AppConfig {
    fn default() -> Self {
        let base_dir = match std::env::current_dir() {
            Ok(cwd) if cwd.join("Cargo.toml").exists() => cwd,
            _ => {
                let home = std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                home.join("TitanCTKLab")
            }
        };

        Self {
            db_path: base_dir.join("database").join("titan_lab.db"),
            reports_dir: base_dir.join("reports"),
            generated_dir: base_dir.join("generated"),
            logs_dir: base_dir.join("logs"),
            base_dir,
        }
    }
}
