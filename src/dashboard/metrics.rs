use crate::i18n::tr;
use std::time::{Duration, Instant};
use sysinfo::{Disks, System};

pub struct SystemMetrics {
    sys: System,
    disks: Disks,
    last_refresh: Instant,
    pub cpu_usage: f32,
    pub used_ram_mb: u64,
    pub total_ram_mb: u64,
    pub logical_cores: usize,
    pub cpu_brand: String,
    pub os_label: String,
    pub host_name: String,
}

impl SystemMetrics {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let disks = Disks::new_with_refreshed_list();

        let os_name = System::name().unwrap_or_else(|| "OS".to_string());
        let os_ver = System::os_version().unwrap_or_default();
        let host_name = System::host_name().unwrap_or_else(|| "Localhost".to_string());
        let cpu_brand = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| tr("Processeur local", "Local CPU").to_string());

        Self {
            cpu_usage: sys.global_cpu_usage(),
            used_ram_mb: sys.used_memory() / (1024 * 1024),
            total_ram_mb: sys.total_memory() / (1024 * 1024),
            logical_cores: sys.cpus().len(),
            cpu_brand,
            os_label: format!("{} {}", os_name, os_ver).trim().to_string(),
            host_name,
            sys,
            disks,
            last_refresh: Instant::now(),
        }
    }

    pub fn refresh_if_needed(&mut self) {
        if self.last_refresh.elapsed() >= Duration::from_millis(750) {
            self.sys.refresh_cpu_usage();
            self.sys.refresh_memory();
            self.disks.refresh(true);
            self.cpu_usage = self.sys.global_cpu_usage();
            self.used_ram_mb = self.sys.used_memory() / (1024 * 1024);
            self.total_ram_mb = self.sys.total_memory() / (1024 * 1024);
            self.last_refresh = Instant::now();
        }
    }
}
