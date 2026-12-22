//! Application domain model, Activity Monitor v6.0 column definitions, and snapshots.

use crate::format::*;
use crate::tcb::identity::ProcKey;
use crate::tcb::math::ComputedMemoryStats;
use crate::tcb::view_state::{ProcLifecycle, TreeNode};
use std::collections::HashMap;
use std::sync::Arc;

pub const HISTORY_LEN: usize = 120;

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum TabKind {
    Cpu = 0,
    Memory = 1,
    Energy = 2,
    Disk = 3,
    Network = 4,
}

impl TabKind {
    pub const ALL: [TabKind; 5] = [
        TabKind::Cpu,
        TabKind::Memory,
        TabKind::Energy,
        TabKind::Disk,
        TabKind::Network,
    ];

    pub fn from_index(idx: usize) -> Self {
        match idx {
            0 => TabKind::Cpu,
            1 => TabKind::Memory,
            2 => TabKind::Energy,
            3 => TabKind::Disk,
            4 => TabKind::Network,
            _ => TabKind::Cpu,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            TabKind::Cpu => "CPU",
            TabKind::Memory => "Memory",
            TabKind::Energy => "Energy",
            TabKind::Disk => "Disk",
            TabKind::Network => "Network",
        }
    }

    /// Exact default column order from macOS 27.0 `Activity Monitor.app/Contents/Resources/Defaults.plist` (`UserColumnsPerTab v6.0`).
    pub fn default_columns(self) -> &'static [ColumnId] {
        match self {
            TabKind::Cpu => &[
                ColumnId::ProcessName,
                ColumnId::CpuPct,
                ColumnId::CpuTime,
                ColumnId::Threads,
                ColumnId::IdleWakeUps,
                ColumnId::Kind,
                ColumnId::GpuPct,
                ColumnId::GpuTime,
                ColumnId::Pid,
                ColumnId::User,
            ],
            TabKind::Memory => &[
                ColumnId::ProcessName,
                ColumnId::Memory,
                ColumnId::Threads,
                ColumnId::OpenFiles,
                ColumnId::Pid,
                ColumnId::User,
            ],
            TabKind::Energy => &[
                ColumnId::ProcessName,
                ColumnId::EnergyImpact,
                ColumnId::EnergyScore,
                ColumnId::AppNap,
                ColumnId::PreventingSleep,
                ColumnId::User,
            ],
            TabKind::Disk => &[
                ColumnId::ProcessName,
                ColumnId::BytesWritten,
                ColumnId::BytesRead,
                ColumnId::Pid,
                ColumnId::User,
            ],
            TabKind::Network => &[
                ColumnId::ProcessName,
                ColumnId::SentBytes,
                ColumnId::RcvdBytes,
                ColumnId::SentPackets,
                ColumnId::RcvdPackets,
                ColumnId::Pid,
                ColumnId::User,
            ],
        }
    }

    /// All toggleable columns relevant to this tab (defaults + optional).
    pub fn available_columns(self) -> &'static [ColumnId] {
        match self {
            TabKind::Cpu => &[
                ColumnId::ProcessName,
                ColumnId::CpuPct,
                ColumnId::CpuTime,
                ColumnId::Threads,
                ColumnId::IdleWakeUps,
                ColumnId::Kind,
                ColumnId::GpuPct,
                ColumnId::GpuTime,
                ColumnId::Pid,
                ColumnId::User,
                ColumnId::PcoreCpuPct,
                ColumnId::EcoreCpuPct,
                ColumnId::Ipc,
                ColumnId::QosTier,
                ColumnId::RunnableWait,
                ColumnId::Ppid,
                ColumnId::OpenFiles,
                ColumnId::ContextSwitches,
                ColumnId::Faults,
                ColumnId::Memory,
                ColumnId::RealMem,
            ],
            TabKind::Memory => &[
                ColumnId::ProcessName,
                ColumnId::Memory,
                ColumnId::Threads,
                ColumnId::OpenFiles,
                ColumnId::Pid,
                ColumnId::User,
                ColumnId::RealMem,
                ColumnId::WiredMem,
                ColumnId::PeakMem,
                ColumnId::NeuralMem,
                ColumnId::PageIns,
                ColumnId::Kind,
            ],
            TabKind::Energy => &[
                ColumnId::ProcessName,
                ColumnId::EnergyImpact,
                ColumnId::EnergyScore,
                ColumnId::AppNap,
                ColumnId::PreventingSleep,
                ColumnId::User,
                ColumnId::EnergyMw,
                ColumnId::PcoreEnergyMw,
                ColumnId::Pid,
                ColumnId::IdleWakeUps,
                ColumnId::GpuTime,
            ],
            TabKind::Disk => &[
                ColumnId::ProcessName,
                ColumnId::BytesWritten,
                ColumnId::BytesRead,
                ColumnId::Pid,
                ColumnId::User,
                ColumnId::DiskWriteRate,
                ColumnId::DiskReadRate,
                ColumnId::LogicalWrites,
            ],
            TabKind::Network => &[
                ColumnId::ProcessName,
                ColumnId::SentBytes,
                ColumnId::RcvdBytes,
                ColumnId::SentPackets,
                ColumnId::RcvdPackets,
                ColumnId::Pid,
                ColumnId::User,
                ColumnId::NetUploadRate,
                ColumnId::NetDownloadRate,
            ],
        }
    }

    pub fn default_sort(self) -> (ColumnId, bool) {
        match self {
            TabKind::Cpu => (ColumnId::CpuPct, false),
            TabKind::Memory => (ColumnId::Memory, false),
            TabKind::Energy => (ColumnId::EnergyScore, false),
            TabKind::Disk => (ColumnId::BytesWritten, false),
            TabKind::Network => (ColumnId::SentBytes, false),
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum DockIconMode {
    ApplicationIcon = 0,
    CpuUsage = 1,
    CpuHistory = 2,
    NetworkUsage = 3,
    DiskActivity = 4,
}

impl DockIconMode {
    pub fn from_i64(v: i64) -> Self {
        match v {
            1 => DockIconMode::CpuUsage,
            2 => DockIconMode::CpuHistory,
            3 => DockIconMode::NetworkUsage,
            4 => DockIconMode::DiskActivity,
            _ => DockIconMode::ApplicationIcon,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum UpdateInterval {
    UltraFast, // 500 ms
    VeryOften, // 1 s
    Often,     // 2 s
    Normally,  // 5 s
}

impl UpdateInterval {
    pub fn millis(self) -> u64 {
        match self {
            UpdateInterval::UltraFast => 500,
            UpdateInterval::VeryOften => 1000,
            UpdateInterval::Often => 2000,
            UpdateInterval::Normally => 5000,
        }
    }

    pub fn from_millis(ms: u64) -> Self {
        match ms {
            0..=750 => UpdateInterval::UltraFast,
            751..=1500 => UpdateInterval::VeryOften,
            1501..=3500 => UpdateInterval::Often,
            _ => UpdateInterval::Normally,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ColumnId {
    ProcessName,
    CpuPct,
    CpuTime,
    Threads,
    IdleWakeUps,
    Kind,
    GpuPct,
    GpuTime,
    Pid,
    User,
    PcoreCpuPct,
    EcoreCpuPct,
    Ipc,
    QosTier,
    RunnableWait,
    Ppid,
    OpenFiles,
    ContextSwitches,
    Faults,
    Memory,
    RealMem,
    WiredMem,
    PeakMem,
    NeuralMem,
    PageIns,
    EnergyImpact,
    EnergyScore,
    EnergyMw,
    PcoreEnergyMw,
    AppNap,
    PreventingSleep,
    BytesWritten,
    BytesRead,
    DiskWriteRate,
    DiskReadRate,
    LogicalWrites,
    SentBytes,
    RcvdBytes,
    SentPackets,
    RcvdPackets,
    NetUploadRate,
    NetDownloadRate,
}

impl ColumnId {
    pub fn id(self) -> &'static str {
        match self {
            ColumnId::ProcessName => "Command",
            ColumnId::CpuPct => "CPUUsage",
            ColumnId::CpuTime => "CPUTime",
            ColumnId::Threads => "Threads",
            ColumnId::IdleWakeUps => "IdleWakeUps",
            ColumnId::Kind => "Architecture",
            ColumnId::GpuPct => "GPUUsage",
            ColumnId::GpuTime => "GPUTime",
            ColumnId::Pid => "PID",
            ColumnId::User => "UID",
            ColumnId::PcoreCpuPct => "PCoreCPU",
            ColumnId::EcoreCpuPct => "ECoreCPU",
            ColumnId::Ipc => "IPC",
            ColumnId::QosTier => "QoSTier",
            ColumnId::RunnableWait => "SchedWait",
            ColumnId::Ppid => "PPID",
            ColumnId::OpenFiles => "OpenFiles",
            ColumnId::ContextSwitches => "CSW",
            ColumnId::Faults => "Faults",
            ColumnId::Memory => "anonymousMemory",
            ColumnId::RealMem => "RealMem",
            ColumnId::WiredMem => "WiredMem",
            ColumnId::PeakMem => "PeakMem",
            ColumnId::NeuralMem => "NeuralFootprint",
            ColumnId::PageIns => "PageIns",
            ColumnId::EnergyImpact => "PowerScore",
            ColumnId::EnergyScore => "EnergyScore",
            ColumnId::EnergyMw => "EnergyMw",
            ColumnId::PcoreEnergyMw => "PCoreEnergyMw",
            ColumnId::AppNap => "AppSleep",
            ColumnId::PreventingSleep => "powerAssertion",
            ColumnId::BytesWritten => "bytesWritten",
            ColumnId::BytesRead => "bytesRead",
            ColumnId::DiskWriteRate => "writeRate",
            ColumnId::DiskReadRate => "readRate",
            ColumnId::LogicalWrites => "logicalWrites",
            ColumnId::SentBytes => "txBytes",
            ColumnId::RcvdBytes => "rxBytes",
            ColumnId::SentPackets => "txPackets",
            ColumnId::RcvdPackets => "rxPackets",
            ColumnId::NetUploadRate => "txRate",
            ColumnId::NetDownloadRate => "rxRate",
        }
    }

    pub fn from_id(s: &str) -> Option<Self> {
        if s == "Ports" {
            return Some(ColumnId::OpenFiles);
        }
        if s == "12HRPower" {
            return Some(ColumnId::EnergyScore);
        }
        let all = [
            ColumnId::ProcessName,
            ColumnId::CpuPct,
            ColumnId::CpuTime,
            ColumnId::Threads,
            ColumnId::IdleWakeUps,
            ColumnId::Kind,
            ColumnId::GpuPct,
            ColumnId::GpuTime,
            ColumnId::Pid,
            ColumnId::User,
            ColumnId::PcoreCpuPct,
            ColumnId::EcoreCpuPct,
            ColumnId::Ipc,
            ColumnId::QosTier,
            ColumnId::RunnableWait,
            ColumnId::Ppid,
            ColumnId::OpenFiles,
            ColumnId::ContextSwitches,
            ColumnId::Faults,
            ColumnId::Memory,
            ColumnId::RealMem,
            ColumnId::WiredMem,
            ColumnId::PeakMem,
            ColumnId::NeuralMem,
            ColumnId::PageIns,
            ColumnId::EnergyImpact,
            ColumnId::EnergyScore,
            ColumnId::EnergyMw,
            ColumnId::PcoreEnergyMw,
            ColumnId::AppNap,
            ColumnId::PreventingSleep,
            ColumnId::BytesWritten,
            ColumnId::BytesRead,
            ColumnId::DiskWriteRate,
            ColumnId::DiskReadRate,
            ColumnId::LogicalWrites,
            ColumnId::SentBytes,
            ColumnId::RcvdBytes,
            ColumnId::SentPackets,
            ColumnId::RcvdPackets,
            ColumnId::NetUploadRate,
            ColumnId::NetDownloadRate,
        ];
        all.into_iter().find(|c| c.id() == s)
    }

    pub fn title(self) -> &'static str {
        match self {
            ColumnId::ProcessName => "Process Name",
            ColumnId::CpuPct => "% CPU",
            ColumnId::CpuTime => "CPU Time",
            ColumnId::Threads => "Threads",
            ColumnId::IdleWakeUps => "Idle Wake Ups",
            ColumnId::Kind => "Kind",
            ColumnId::GpuPct => "% GPU",
            ColumnId::GpuTime => "GPU Time",
            ColumnId::Pid => "PID",
            ColumnId::User => "User",
            ColumnId::PcoreCpuPct => "% P-Core",
            ColumnId::EcoreCpuPct => "% E-Core",
            ColumnId::Ipc => "IPC",
            ColumnId::QosTier => "QoS Tier",
            ColumnId::RunnableWait => "Sched Wait",
            ColumnId::Ppid => "PPID",
            ColumnId::OpenFiles => "Open Files",
            ColumnId::ContextSwitches => "Context Switches",
            ColumnId::Faults => "Faults",
            ColumnId::Memory => "Memory",
            ColumnId::RealMem => "Real Mem",
            ColumnId::WiredMem => "Wired Mem",
            ColumnId::PeakMem => "Peak Mem",
            ColumnId::NeuralMem => "Neural Footprint",
            ColumnId::PageIns => "Page Ins",
            ColumnId::EnergyImpact => "Energy Impact",
            ColumnId::EnergyScore => "Energy Score",
            ColumnId::EnergyMw => "Power (mW)",
            ColumnId::PcoreEnergyMw => "P-Core (mW)",
            ColumnId::AppNap => "App Nap",
            ColumnId::PreventingSleep => "Preventing Sleep",
            ColumnId::BytesWritten => "Bytes Written",
            ColumnId::BytesRead => "Bytes Read",
            ColumnId::DiskWriteRate => "Write/sec",
            ColumnId::DiskReadRate => "Read/sec",
            ColumnId::LogicalWrites => "SSD Writes",
            ColumnId::SentBytes => "Sent Bytes",
            ColumnId::RcvdBytes => "Rcvd Bytes",
            ColumnId::SentPackets => "Sent Packets",
            ColumnId::RcvdPackets => "Rcvd Packets",
            ColumnId::NetUploadRate => "Upload",
            ColumnId::NetDownloadRate => "Download",
        }
    }

    pub fn default_width(self) -> f64 {
        match self {
            ColumnId::ProcessName => 240.0,
            ColumnId::CpuPct
            | ColumnId::GpuPct
            | ColumnId::PcoreCpuPct
            | ColumnId::EcoreCpuPct
            | ColumnId::Ipc => 68.0,
            ColumnId::CpuTime | ColumnId::GpuTime => 86.0,
            ColumnId::Threads | ColumnId::OpenFiles | ColumnId::Pid | ColumnId::Ppid => 72.0,
            ColumnId::IdleWakeUps => 92.0,
            ColumnId::Kind | ColumnId::AppNap => 66.0,
            ColumnId::PreventingSleep => 106.0,
            ColumnId::User => 88.0,
            ColumnId::Memory
            | ColumnId::RealMem
            | ColumnId::WiredMem
            | ColumnId::PeakMem
            | ColumnId::NeuralMem
            | ColumnId::BytesWritten
            | ColumnId::BytesRead
            | ColumnId::SentBytes
            | ColumnId::RcvdBytes => 94.0,
            ColumnId::EnergyImpact | ColumnId::EnergyScore | ColumnId::EnergyMw => 96.0,
            _ => 92.0,
        }
    }

    pub fn tooltip(self) -> &'static str {
        match self {
            ColumnId::ProcessName => "Process Name",
            ColumnId::CpuPct => "Percentage of CPU capacity currently used by this process",
            ColumnId::CpuTime => "Total CPU time consumed since launch",
            ColumnId::Threads => "Number of threads in this process",
            ColumnId::IdleWakeUps => "Number of idle wake ups per second",
            ColumnId::Kind => "Architecture (Apple Silicon or Intel/Rosetta)",
            ColumnId::GpuPct => "Percentage of GPU capacity currently used by this process",
            ColumnId::GpuTime => "Accumulated GPU execution time",
            ColumnId::Pid => "Process ID",
            ColumnId::User => "Owner username",
            ColumnId::PcoreCpuPct => "Percentage of Performance-core CPU used",
            ColumnId::EcoreCpuPct => "Percentage of Efficiency-core CPU used",
            ColumnId::Ipc => "Hardware instructions retired per CPU cycle (Apple Silicon PMU)",
            ColumnId::QosTier => "Dominant Apple Silicon QoS scheduling class (UI/Initiated/Default/Utility/Bg)",
            ColumnId::RunnableWait => "Percentage of time runnable waiting for a CPU core (scheduler contention)",
            ColumnId::Ppid => "Parent Process ID",
            ColumnId::OpenFiles => "Process file descriptor table size (pbi_nfiles)",
            ColumnId::ContextSwitches => "Total context switches",
            ColumnId::Faults => "Total page faults",
            ColumnId::Memory => "Physical memory footprint",
            ColumnId::RealMem => "Real resident memory (RSIZE)",
            ColumnId::WiredMem => "Wired memory that cannot be paged out",
            ColumnId::PeakMem => "Lifetime peak physical memory footprint",
            ColumnId::NeuralMem => "Apple Neural Engine memory footprint",
            ColumnId::PageIns => "Number of page ins from storage",
            ColumnId::EnergyImpact => "Current Energy Impact. Lower is better.",
            ColumnId::EnergyScore => "Decaying activity energy estimate (12-hour time constant)",
            ColumnId::EnergyMw => "Measured hardware power draw (mW)",
            ColumnId::PcoreEnergyMw => "Measured Performance-core power draw (mW)",
            ColumnId::AppNap => "App Nap status (unavailable via public APIs)",
            ColumnId::PreventingSleep => "Whether this process is preventing system or display sleep",
            ColumnId::BytesWritten => "Total bytes written to disk",
            ColumnId::BytesRead => "Total bytes read from disk",
            ColumnId::DiskWriteRate => "Current disk write speed",
            ColumnId::DiskReadRate => "Current disk read speed",
            ColumnId::LogicalWrites => "Total logical disk bytes written (NVMe SSD wear tracking)",
            ColumnId::SentBytes => "Total network bytes sent",
            ColumnId::RcvdBytes => "Total network bytes received",
            ColumnId::SentPackets => "Total network packets sent",
            ColumnId::RcvdPackets => "Total network packets received",
            ColumnId::NetUploadRate => "Current upload speed",
            ColumnId::NetDownloadRate => "Current download speed",
        }
    }

    pub fn is_right_aligned(self) -> bool {
        !matches!(
            self,
            ColumnId::ProcessName
                | ColumnId::User
                | ColumnId::Kind
                | ColumnId::QosTier
                | ColumnId::AppNap
                | ColumnId::PreventingSleep
        )
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProcessKind {
    Apple,
    Intel,
    Unknown,
}

impl ProcessKind {
    pub fn label(self) -> &'static str {
        match self {
            ProcessKind::Apple => "Apple",
            ProcessKind::Intel => "Intel",
            ProcessKind::Unknown => NO_VALUE,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProcessRow {
    pub key: ProcKey,
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub uid: u32,
    pub start_sec: i64,
    pub start_abstime: Option<u64>,
    pub name: Arc<str>,
    pub user: Arc<str>,
    pub exe_path: Option<Arc<str>>,
    pub kind: ProcessKind,
    pub lifecycle: ProcLifecycle,
    pub is_windowed: bool,
    pub is_privileged_restricted: bool,

    // CPU & Task (None when EPERM / unavailable -> renders "--")
    pub cpu_pct: Option<f64>,
    pub pcore_cpu_pct: Option<f64>,
    pub ecore_cpu_pct: Option<f64>,
    pub ipc: Option<f64>,
    pub qos_tier: Option<&'static str>,
    pub runnable_wait_pct: Option<f64>,
    pub cpu_time_ns: Option<u64>,
    pub threads: Option<u32>,
    pub open_files: Option<u32>,
    pub idle_wakeups_per_sec: Option<f64>,
    pub faults: Option<u64>,
    pub pageins: Option<u64>,
    pub context_switches: Option<u64>,
    pub syscalls_mach: Option<u64>,
    pub syscalls_unix: Option<u64>,
    pub messages_sent: Option<u64>,
    pub messages_rcvd: Option<u64>,

    // Memory
    pub phys_footprint: Option<u64>,
    pub resident_size: Option<u64>,
    pub wired_size: Option<u64>,
    pub virtual_size: Option<u64>,
    pub peak_footprint: Option<u64>,
    pub neural_footprint: Option<u64>,

    // GPU (from isolated optional adapter)
    pub gpu_pct: Option<f64>,
    pub gpu_time_ns: Option<u64>,

    // Energy
    pub energy_impact: Option<f64>,
    pub energy_score: Option<f64>,
    pub energy_mw: Option<f64>,
    pub pcore_energy_mw: Option<f64>,
    pub app_nap: Option<bool>,
    pub preventing_sleep: bool,
    pub assertion_count: u32,

    // Disk
    pub disk_bytes_written: Option<u64>,
    pub disk_bytes_read: Option<u64>,
    pub disk_write_rate: Option<f64>,
    pub disk_read_rate: Option<f64>,
    pub logical_writes: Option<u64>,

    // Network (from isolated optional adapter)
    pub net_sent_bytes: Option<u64>,
    pub net_rcvd_bytes: Option<u64>,
    pub net_sent_packets: Option<u64>,
    pub net_rcvd_packets: Option<u64>,
    pub net_upload_rate: Option<f64>,
    pub net_download_rate: Option<f64>,
}

impl ProcessRow {
    pub fn display_name(&self) -> String {
        match self.lifecycle {
            ProcLifecycle::Zombie => format!("{} (Zombie)", self.name),
            ProcLifecycle::Terminated => format!("{} (Terminated)", self.name),
            _ => self.name.to_string(),
        }
    }

    pub fn sort_value(&self, col: ColumnId) -> f64 {
        let q1 = |opt: Option<f64>| opt.map(|v| (v * 10.0).round() / 10.0).unwrap_or(-1.0);
        match col {
            ColumnId::CpuPct => q1(self.cpu_pct),
            ColumnId::CpuTime => self.cpu_time_ns.map(|v| (v / 10_000_000) as f64).unwrap_or(-1.0),
            ColumnId::Threads => self.threads.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::IdleWakeUps => self.idle_wakeups_per_sec.map(|v| v.round()).unwrap_or(-1.0),
            ColumnId::Kind => match self.kind {
                ProcessKind::Apple => 2.0,
                ProcessKind::Intel => 1.0,
                ProcessKind::Unknown => 0.0,
            },
            ColumnId::GpuPct => q1(self.gpu_pct),
            ColumnId::GpuTime => self.gpu_time_ns.map(|v| (v / 10_000_000) as f64).unwrap_or(-1.0),
            ColumnId::Pid => self.pid as f64,
            ColumnId::Ppid => self.ppid as f64,
            ColumnId::PcoreCpuPct => q1(self.pcore_cpu_pct),
            ColumnId::EcoreCpuPct => q1(self.ecore_cpu_pct),
            ColumnId::Ipc => self.ipc.map(|v| (v * 100.0).round() / 100.0).unwrap_or(-1.0),
            ColumnId::QosTier => match self.qos_tier {
                Some("UI") => 6.0,
                Some("Initiated") => 5.0,
                Some("Default") => 4.0,
                Some("Utility") => 3.0,
                Some("Bg") => 2.0,
                Some("Legacy") => 1.0,
                _ => 0.0,
            },
            ColumnId::RunnableWait => q1(self.runnable_wait_pct),
            ColumnId::OpenFiles => self.open_files.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::ContextSwitches => self.context_switches.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::Faults => self.faults.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::Memory => self.phys_footprint.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::RealMem => self.resident_size.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::WiredMem => self.wired_size.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::PeakMem => self.peak_footprint.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::NeuralMem => self.neural_footprint.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::PageIns => self.pageins.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::EnergyImpact => q1(self.energy_impact),
            ColumnId::EnergyScore => q1(self.energy_score),
            ColumnId::EnergyMw => self.energy_mw.map(|v| v.round()).unwrap_or(-1.0),
            ColumnId::PcoreEnergyMw => self.pcore_energy_mw.map(|v| v.round()).unwrap_or(-1.0),
            ColumnId::AppNap => match self.app_nap {
                Some(true) => 2.0,
                Some(false) => 1.0,
                None => 0.0,
            },
            ColumnId::PreventingSleep => {
                if self.preventing_sleep {
                    1.0
                } else {
                    0.0
                }
            }
            ColumnId::BytesWritten => self.disk_bytes_written.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::BytesRead => self.disk_bytes_read.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::DiskWriteRate => self.disk_write_rate.unwrap_or(-1.0),
            ColumnId::DiskReadRate => self.disk_read_rate.unwrap_or(-1.0),
            ColumnId::LogicalWrites => self.logical_writes.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::SentBytes => self.net_sent_bytes.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::RcvdBytes => self.net_rcvd_bytes.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::SentPackets => self.net_sent_packets.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::RcvdPackets => self.net_rcvd_packets.map(|v| v as f64).unwrap_or(-1.0),
            ColumnId::NetUploadRate => self.net_upload_rate.unwrap_or(-1.0),
            ColumnId::NetDownloadRate => self.net_download_rate.unwrap_or(-1.0),
            ColumnId::ProcessName | ColumnId::User => 0.0,
        }
    }

    pub fn format_cell(&self, col: ColumnId) -> String {
        match col {
            ColumnId::ProcessName => self.display_name(),
            ColumnId::CpuPct => self.cpu_pct.map(format_pct).unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::CpuTime => self
                .cpu_time_ns
                .map(format_cpu_time)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::Threads => self
                .threads
                .map(|v| format_count(v as u64))
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::IdleWakeUps => self
                .idle_wakeups_per_sec
                .map(format_ops_rate)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::Kind => self.kind.label().to_string(),
            ColumnId::GpuPct => self.gpu_pct.map(format_pct).unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::GpuTime => self
                .gpu_time_ns
                .map(format_cpu_time)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::Pid => self.pid.to_string(),
            ColumnId::User => self.user.to_string(),
            ColumnId::PcoreCpuPct => self
                .pcore_cpu_pct
                .map(format_pct)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::EcoreCpuPct => self
                .ecore_cpu_pct
                .map(format_pct)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::Ipc => self
                .ipc
                .map(|v| format!("{v:.2}"))
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::QosTier => self.qos_tier.unwrap_or(NO_VALUE).to_string(),
            ColumnId::RunnableWait => self
                .runnable_wait_pct
                .map(format_pct)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::Ppid => self.ppid.to_string(),
            ColumnId::OpenFiles => self
                .open_files
                .map(|v| format_count(v as u64))
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::ContextSwitches => self
                .context_switches
                .map(format_count)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::Faults => self
                .faults
                .map(format_count)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::Memory => self
                .phys_footprint
                .map(format_bytes_mem)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::RealMem => self
                .resident_size
                .map(format_bytes_mem)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::WiredMem => self
                .wired_size
                .map(format_bytes_mem)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::PeakMem => self
                .peak_footprint
                .map(format_bytes_mem)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::NeuralMem => self
                .neural_footprint
                .map(format_bytes_mem)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::PageIns => self
                .pageins
                .map(format_count)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::EnergyImpact => self
                .energy_impact
                .map(format_energy)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::EnergyScore => self
                .energy_score
                .map(format_energy)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::EnergyMw => self
                .energy_mw
                .map(|v| format!("{v:.0}"))
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::PcoreEnergyMw => self
                .pcore_energy_mw
                .map(|v| format!("{v:.0}"))
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::AppNap => match self.app_nap {
                Some(true) => "Yes".into(),
                Some(false) => "No".into(),
                None => NO_VALUE.into(),
            },
            ColumnId::PreventingSleep => {
                if self.preventing_sleep {
                    "Yes".into()
                } else {
                    "No".into()
                }
            }
            ColumnId::BytesWritten => self
                .disk_bytes_written
                .map(format_bytes_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::BytesRead => self
                .disk_bytes_read
                .map(format_bytes_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::DiskWriteRate => self
                .disk_write_rate
                .map(format_rate_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::DiskReadRate => self
                .disk_read_rate
                .map(format_rate_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::LogicalWrites => self
                .logical_writes
                .map(format_bytes_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::SentBytes => self
                .net_sent_bytes
                .map(format_bytes_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::RcvdBytes => self
                .net_rcvd_bytes
                .map(format_bytes_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::SentPackets => self
                .net_sent_packets
                .map(format_count)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::RcvdPackets => self
                .net_rcvd_packets
                .map(format_count)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::NetUploadRate => self
                .net_upload_rate
                .map(format_rate_si)
                .unwrap_or_else(|| NO_VALUE.into()),
            ColumnId::NetDownloadRate => self
                .net_download_rate
                .map(format_rate_si)
                .unwrap_or_else(|| NO_VALUE.into()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProcessSnapshot {
    pub rows: Arc<[ProcessRow]>,
    pub idx_by_key: HashMap<ProcKey, usize>,
    pub total_threads: u64,
    pub threads_partial: bool,
    pub total_energy_impact: f64,
}

impl ProcessSnapshot {
    pub fn from_rows(
        rows: Vec<ProcessRow>,
        total_threads: u64,
        threads_partial: bool,
        total_energy_impact: f64,
    ) -> Self {
        let mut idx_by_key = HashMap::with_capacity(rows.len());
        for (i, r) in rows.iter().enumerate() {
            idx_by_key.insert(r.key, i);
        }
        Self {
            rows: Arc::from(rows),
            idx_by_key,
            total_threads,
            threads_partial,
            total_energy_impact,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PrecomputedFlatOrder {
    pub hint_hash: u64,
    pub nodes: Vec<TreeNode>,
}

#[derive(Clone, Debug)]
pub enum ProcessObservation {
    Fresh(Arc<ProcessSnapshot>),
    Stale(Arc<ProcessSnapshot>),
    Unavailable,
}

impl ProcessObservation {
    pub fn snapshot(&self) -> Option<&Arc<ProcessSnapshot>> {
        match self {
            ProcessObservation::Fresh(s) | ProcessObservation::Stale(s) => Some(s),
            ProcessObservation::Unavailable => None,
        }
    }

    pub fn rows(&self) -> &[ProcessRow] {
        match self {
            ProcessObservation::Fresh(s) | ProcessObservation::Stale(s) => &s.rows,
            ProcessObservation::Unavailable => &[],
        }
    }

    pub fn is_fresh(&self) -> bool {
        matches!(self, ProcessObservation::Fresh(_))
    }

    pub fn is_stale(&self) -> bool {
        matches!(self, ProcessObservation::Stale(_))
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, ProcessObservation::Unavailable)
    }
}

#[derive(Copy, Clone, Debug, Default)]
pub struct CoreLoadSample {
    pub system_pct: f32,
    pub user_pct: f32,
}

#[derive(Clone, Debug)]
pub struct CpuTopology {
    pub total_cores: usize,
    pub perf_cores: usize,
    pub eff_cores: usize,
    pub perf_name: String,
    pub eff_name: String,
}

#[derive(Clone, Debug)]
pub struct SystemCpuStats {
    pub system_pct: f64,
    pub user_pct: f64,
    pub idle_pct: f64,
    pub per_core: Vec<CoreLoadSample>,
    pub total_threads: Option<u64>,
    pub threads_partial: bool,
    pub total_processes: Option<usize>,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct SystemDiskStats {
    pub reads_in_ops: u64,
    pub writes_out_ops: u64,
    pub data_read_bytes: u64,
    pub data_written_bytes: u64,
    pub reads_per_sec: f64,
    pub writes_per_sec: f64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct SystemNetworkStats {
    pub packets_in: u64,
    pub packets_out: u64,
    pub data_received_bytes: u64,
    pub data_sent_bytes: u64,
    pub packets_in_per_sec: f64,
    pub packets_out_per_sec: f64,
    pub download_bytes_per_sec: f64,
    pub upload_bytes_per_sec: f64,
    pub per_proc_available: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SystemGpuStats {
    pub available: bool,
    pub model_name: String,
    pub device_util_pct: f64,
    pub renderer_util_pct: f64,
    pub tiler_util_pct: f64,
    pub in_use_memory_bytes: u64,
    pub alloc_memory_bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SystemEnergyStats {
    pub has_battery: bool,
    pub on_ac_power: bool,
    pub is_charging: bool,
    pub is_charged: bool,
    pub battery_pct: f64,
    pub time_remaining_mins: Option<i64>,
    pub time_on_current_source_secs: u64,
    pub total_energy_impact: f64,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct DualPoint {
    pub a: f32,
    pub b: f32,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct PressurePoint {
    pub ratio_pct: f32,
    pub level: u8, // 0=Normal, 1=Warning, 2=Critical
}

#[derive(Copy, Clone, Debug, Default)]
pub struct GpuPoint {
    pub device: f32,
    pub renderer: f32,
    pub tiler: f32,
}

#[derive(Clone, Debug)]
pub struct HistorySnapshot {
    pub cpu_total: Vec<CoreLoadSample>,
    pub cpu_per_core: Vec<Vec<CoreLoadSample>>,
    pub memory_pressure: Vec<PressurePoint>,
    pub energy_impact: Vec<f32>,
    pub battery_pct: Vec<f32>,
    pub disk_io: Vec<DualPoint>,
    pub disk_data: Vec<DualPoint>,
    pub net_packets: Vec<DualPoint>,
    pub net_data: Vec<DualPoint>,
    pub gpu: Vec<GpuPoint>,
    pub soc_watts: Vec<f32>,
    pub mem_bw_gbps: Vec<f32>,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct AppleSiliconStats {
    pub cpu_watts: f64,
    pub gpu_watts: f64,
    pub ane_watts: f64,
    pub dram_watts: f64,
    pub total_watts: f64,
    pub system_watts: Option<f32>,
    pub ecore_mhz: Option<u32>,
    pub ecore_max_mhz: Option<u32>,
    pub pcore_mhz: Option<u32>,
    pub pcore_max_mhz: Option<u32>,
    pub gpu_mhz: Option<u32>,
    pub gpu_max_mhz: Option<u32>,
    pub soc_die_temp_c: Option<f32>,
    pub soc_peak_temp_c: Option<f32>,
    pub ssd_temp_c: Option<f32>,
    pub battery_temp_c: Option<f32>,
    pub gpu_working_set_bytes: u64,
    pub mem_bw_total_gbps: Option<f32>,
    pub mem_bw_cpu_gbps: Option<f32>,
    pub mem_bw_gpu_gbps: Option<f32>,
    pub mem_bw_ane_gbps: Option<f32>,
    pub mem_bw_media_gbps: Option<f32>,
    pub display_hz: Option<f32>,
    pub display_nits: Option<f32>,
    pub fan_rpm: [Option<u32>; 2],
    pub fan_max_rpm: [Option<u32>; 2],
    pub gpu_throttle_events: u64,
}

#[derive(Clone, Debug)]
pub struct SystemSnapshot {
    pub sample_duration_us: u64,
    pub is_elevated: bool,
    pub my_uid: u32,
    pub topology: CpuTopology,
    pub cpu: SystemCpuStats,
    pub memory: ComputedMemoryStats,
    /// Documented non-TCB heuristic ratio in `0.0..=100.0` for plotting memory pressure.
    pub memory_pressure_ratio_pct: f64,
    pub disk: SystemDiskStats,
    pub network: SystemNetworkStats,
    pub gpu: SystemGpuStats,
    pub energy: SystemEnergyStats,
    pub soc: Option<AppleSiliconStats>,
    pub processes: ProcessObservation,
    pub precomputed_flat: Option<PrecomputedFlatOrder>,
    pub history: HistorySnapshot,
}

impl SystemSnapshot {
    pub fn process_rows(&self) -> &[ProcessRow] {
        self.processes.rows()
    }
}
