//! Native Windows system telemetry backed by `sysinfo`.
//!
//! Instead of spawning `powershell.exe` or `cmd.exe` subprocesses and parsing
//! fragile text output, this module calls native Windows APIs through the
//! `sysinfo` crate (for example `GlobalMemoryStatusEx`, `K32GetPerformanceInfo`,
//! Win32 performance counters, ToolHelp process snapshots, and filesystem/IP
//! Helper APIs).
//!
//! # Rust concepts for Python developers
//! - **Structs (`struct`)**: Typed record definitions similar to Python
//!   `@dataclass(frozen=False)` classes, compiled with zero runtime dictionary
//!   overhead and automatic JSON mapping via `#[derive(Serialize, Deserialize)]`.
//! - **`Result<T, SysmonError>`**: Explicit error propagation instead of hidden
//!   exceptions. Callers inspect `Ok(value)` or `Err(error)` (or forward errors
//!   with `?`).
//! - **`Vec<T>` and iterators (`.iter().map(...).collect()`)**: Growable typed
//!   arrays transformed lazily with iterator pipelines, roughly like Python list
//!   comprehensions without intermediate allocations.

use std::fmt;

use serde::{Deserialize, Serialize};
use sysinfo::{
    CpuRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessRefreshKind, ProcessesToUpdate,
    RefreshKind, System,
};

/// Error returned when a native system telemetry query fails.
///
/// Unlike Python exceptions, Rust returns [`Result<T, SysmonError>`] so failure
/// paths are visible in function signatures and never panic on expected OS
/// query errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysmonError {
    message: String,
}

impl SysmonError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SysmonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SysmonError {}

impl From<sysinfo::Error> for SysmonError {
    fn from(err: sysinfo::Error) -> Self {
        Self::new(err.to_string())
    }
}

/// Physical and swap memory counters in bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryStats {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: Option<u8>,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

/// CPU topology, brand string, and utilization percentages (`0.0..=100.0`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CpuStats {
    pub physical_core_count: Option<usize>,
    pub logical_core_count: usize,
    pub global_usage_percent: f32,
    pub per_core_usage_percent: Vec<f32>,
    pub brand: String,
}

/// Mounted storage volume metadata and capacity counters in bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskVolume {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub kind: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub is_removable: bool,
}

/// Network interface byte counters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkInterfaceStats {
    pub interface_name: String,
    pub received_bytes: u64,
    pub transmitted_bytes: u64,
    pub total_received_bytes: u64,
    pub total_transmitted_bytes: u64,
}

/// Operating system identity, host name, and uptime in seconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OsUptimeInfo {
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub kernel_version: Option<String>,
    pub host_name: Option<String>,
    pub uptime_seconds: u64,
}

/// Lightweight summary of a running process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessSummary {
    pub pid: u32,
    pub name: String,
    pub memory_bytes: u64,
    pub cpu_usage_percent: f32,
}

/// Aggregated snapshot of host memory, CPU, disks, network, and OS uptime.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SystemSummary {
    pub memory: MemoryStats,
    pub cpu: CpuStats,
    pub disks: Vec<DiskVolume>,
    pub network: Vec<NetworkInterfaceStats>,
    pub os_uptime: OsUptimeInfo,
}

/// Queries physical and swap memory using native Windows APIs (`GlobalMemoryStatusEx`).
pub fn get_memory_stats() -> Result<MemoryStats, SysmonError> {
    let system = System::new_with_specifics(
        RefreshKind::nothing().with_memory(MemoryRefreshKind::everything()),
    )?;
    Ok(memory_from_system(&system))
}

/// Queries CPU topology and utilization using two refreshes separated by
/// `sysinfo::MINIMUM_CPU_UPDATE_INTERVAL` (~200 ms) so CPU usage reflects a real
/// sampling delta rather than an uninitialized zero reading.
pub fn get_cpu_stats() -> Result<CpuStats, SysmonError> {
    let cpu_refresh = CpuRefreshKind::everything();
    let mut system = System::new_with_specifics(RefreshKind::nothing().with_cpu(cpu_refresh))?;
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    system.refresh_cpu_specifics(cpu_refresh);
    Ok(cpu_from_system(&system))
}

/// Lists mounted disk volumes sorted deterministically by mount point and name.
pub fn get_disk_volumes() -> Result<Vec<DiskVolume>, SysmonError> {
    let disks = Disks::new_with_refreshed_list()?;
    let mut volumes: Vec<DiskVolume> = disks
        .iter()
        .map(|disk| DiskVolume {
            name: disk.name().to_string_lossy().into_owned(),
            mount_point: disk.mount_point().to_string_lossy().into_owned(),
            file_system: disk.file_system().to_string_lossy().into_owned(),
            kind: disk.kind().to_string(),
            total_bytes: disk.total_space(),
            available_bytes: disk.available_space(),
            is_removable: disk.is_removable(),
        })
        .collect();

    volumes.sort_by(|a, b| {
        a.mount_point
            .cmp(&b.mount_point)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(volumes)
}

/// Lists network interfaces and their byte counters sorted by interface name.
pub fn get_network_stats() -> Result<Vec<NetworkInterfaceStats>, SysmonError> {
    let networks = Networks::new_with_refreshed_list()?;
    Ok(network_from_networks(&networks))
}

/// Queries OS name/version, kernel version, host name, and uptime in seconds.
pub fn get_os_uptime_info() -> Result<OsUptimeInfo, SysmonError> {
    let uptime_seconds = System::uptime()?;
    Ok(OsUptimeInfo {
        os_name: non_empty_ok(System::name()),
        os_version: non_empty_ok(System::os_version()),
        kernel_version: non_empty_ok(System::kernel_version()),
        host_name: non_empty_ok(System::host_name()),
        uptime_seconds,
    })
}

/// Lists running processes with optional case-insensitive substring filtering and
/// a hard `max_results` cap, returning `Result` on OS enumeration failure.
pub fn try_list_processes(
    name_filter: Option<&str>,
    max_results: usize,
) -> Result<Vec<ProcessSummary>, SysmonError> {
    if max_results == 0 {
        return Ok(Vec::new());
    }

    let process_refresh = ProcessRefreshKind::nothing().with_memory().with_cpu();
    let mut system =
        System::new_with_specifics(RefreshKind::nothing().with_processes(process_refresh))?;
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, process_refresh);

    let normalized_filter = name_filter
        .map(str::trim)
        .filter(|filter| !filter.is_empty())
        .map(str::to_lowercase);

    let mut processes: Vec<ProcessSummary> = system
        .processes()
        .iter()
        .filter_map(|(pid, process)| {
            let name = process.name().to_string_lossy().into_owned();
            if let Some(needle) = &normalized_filter
                && !name.to_lowercase().contains(needle)
            {
                return None;
            }

            Some(ProcessSummary {
                pid: pid.as_u32(),
                name,
                memory_bytes: process.memory(),
                cpu_usage_percent: process.cpu_usage(),
            })
        })
        .collect();

    // Sort heaviest memory consumers first, with deterministic tie-breakers.
    processes.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| b.cpu_usage_percent.total_cmp(&a.cpu_usage_percent))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    processes.truncate(max_results);
    Ok(processes)
}

/// Lists running processes bounded by `max_results`, sorted by memory usage
/// descending and filtered case-insensitively when `name_filter` is non-empty.
///
/// Returns an empty `Vec` if process enumeration fails, avoiding panics.
pub fn list_processes(name_filter: Option<&str>, max_results: usize) -> Vec<ProcessSummary> {
    try_list_processes(name_filter, max_results).unwrap_or_default()
}

/// Collects an aggregated [`SystemSummary`] across memory, CPU, disks, network,
/// and OS uptime using a single `MINIMUM_CPU_UPDATE_INTERVAL` sampling window.
pub fn get_system_summary() -> Result<SystemSummary, SysmonError> {
    let cpu_refresh = CpuRefreshKind::everything();
    let refresh = RefreshKind::nothing()
        .with_memory(MemoryRefreshKind::everything())
        .with_cpu(cpu_refresh);

    let mut system = System::new_with_specifics(refresh)?;
    let mut networks = Networks::new_with_refreshed_list()?;

    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    system.refresh_cpu_specifics(cpu_refresh);
    networks.refresh(true);

    Ok(SystemSummary {
        memory: memory_from_system(&system),
        cpu: cpu_from_system(&system),
        disks: get_disk_volumes()?,
        network: network_from_networks(&networks),
        os_uptime: get_os_uptime_info()?,
    })
}

fn memory_from_system(system: &System) -> MemoryStats {
    let total_bytes = system.total_memory();
    let available_bytes = system.available_memory();

    MemoryStats {
        total_bytes,
        available_bytes,
        used_bytes: system.used_memory(),
        used_percent: crate::used_memory_percent(total_bytes, available_bytes),
        swap_total_bytes: system.total_swap(),
        swap_used_bytes: system.used_swap(),
    }
}

fn cpu_from_system(system: &System) -> CpuStats {
    let cpus = system.cpus();
    let per_core_usage_percent: Vec<f32> = cpus.iter().map(|cpu| cpu.usage()).collect();
    let brand = cpus
        .first()
        .map(|cpu| cpu.brand().trim().to_string())
        .unwrap_or_default();

    CpuStats {
        physical_core_count: System::physical_core_count().ok(),
        logical_core_count: cpus.len(),
        global_usage_percent: system.global_cpu_usage(),
        per_core_usage_percent,
        brand,
    }
}

fn network_from_networks(networks: &Networks) -> Vec<NetworkInterfaceStats> {
    let mut stats: Vec<NetworkInterfaceStats> = networks
        .iter()
        .map(|(interface_name, data)| NetworkInterfaceStats {
            interface_name: interface_name.to_string_lossy().into_owned(),
            received_bytes: data.received(),
            transmitted_bytes: data.transmitted(),
            total_received_bytes: data.total_received(),
            total_transmitted_bytes: data.total_transmitted(),
        })
        .collect();

    stats.sort_by(|a, b| a.interface_name.cmp(&b.interface_name));
    stats
}

fn non_empty_ok(result: Result<String, sysinfo::Error>) -> Option<String> {
    result.ok().filter(|value| !value.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_stats_reports_positive_ram_and_valid_percentage() {
        let stats = get_memory_stats().expect("native memory query should succeed");
        assert!(stats.total_bytes > 0);
        assert!(stats.available_bytes <= stats.total_bytes);
        assert!(stats.used_bytes <= stats.total_bytes);

        let percent = stats
            .used_percent
            .expect("valid nonzero total RAM must produce a percentage");
        assert!(percent <= 100);
    }

    #[test]
    fn os_uptime_info_reports_os_metadata_and_uptime() {
        let info = get_os_uptime_info().expect("OS uptime query should succeed");
        assert!(info.uptime_seconds > 0);
        assert!(info.os_name.is_some());
        assert!(info.host_name.is_some());
    }

    #[test]
    fn cpu_stats_reports_nonzero_cores_and_finite_usage() {
        let cpu = get_cpu_stats().expect("native CPU query should succeed");
        assert!(cpu.logical_core_count > 0);
        assert_eq!(cpu.per_core_usage_percent.len(), cpu.logical_core_count);
        assert!(cpu.global_usage_percent.is_finite());
        assert!(!cpu.brand.is_empty());
    }

    #[test]
    fn disk_volumes_returns_nonempty_disks_with_capacity() {
        let disks = get_disk_volumes().expect("native disk query should succeed");
        assert!(!disks.is_empty());
        assert!(
            disks
                .iter()
                .any(|disk| disk.total_bytes > 0 && !disk.mount_point.is_empty())
        );
    }

    #[test]
    fn network_stats_succeeds_and_is_sorted_by_interface_name() {
        let interfaces = get_network_stats().expect("native network query should succeed");
        let is_sorted = interfaces
            .windows(2)
            .all(|pair| pair[0].interface_name <= pair[1].interface_name);
        assert!(is_sorted);
    }

    #[test]
    fn list_processes_respects_max_results_and_case_insensitive_filter() {
        assert!(list_processes(None, 0).is_empty());

        let top_five = list_processes(None, 5);
        assert!(!top_five.is_empty());
        assert!(top_five.len() <= 5);
        assert!(
            top_five
                .windows(2)
                .all(|pair| pair[0].memory_bytes >= pair[1].memory_bytes)
        );

        let sample_name = &top_five[0].name;
        let uppercase_filter = sample_name.to_uppercase();
        let filtered = list_processes(Some(&uppercase_filter), 10);
        assert!(!filtered.is_empty());
        assert!(filtered.len() <= 10);
        assert!(filtered.iter().all(|proc_info| {
            proc_info
                .name
                .to_lowercase()
                .contains(&sample_name.to_lowercase())
        }));

        let none_matching = list_processes(Some("__sentinelai_nonexistent_proc_xyz__"), 10);
        assert!(none_matching.is_empty());
    }

    #[test]
    fn system_summary_serializes_and_deserializes_with_serde_json() {
        let summary = get_system_summary().expect("system summary query should succeed");
        assert!(summary.memory.total_bytes > 0);
        assert!(summary.cpu.logical_core_count > 0);
        assert!(!summary.disks.is_empty());

        let json = serde_json::to_string(&summary).expect("SystemSummary should serialize to JSON");
        let round_tripped: SystemSummary =
            serde_json::from_str(&json).expect("SystemSummary should deserialize from JSON");
        assert_eq!(round_tripped, summary);
    }
}
