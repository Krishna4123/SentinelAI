//! Typed security contracts for SentinelAI's approval and execution pipeline.
//!
//! These structs and enums define the canonical boundary between untrusted
//! proposals (CLI, desktop UI, or local/remote AI models) and the trusted Rust
//! policy, approval, audit, filesystem, app-launch, and telemetry core. Their
//! serialized JSON shapes mirror the Python DTOs in `src/sentinelai/models.py`.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use crate::executor::AllowlistedToolId;

/// Conflict handling policy for mutating filesystem operations.
///
/// Milestone 3 enforces `FailIfExists` strictly so operations never silently
/// overwrite existing files or directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConflictPolicy {
    #[default]
    FailIfExists,
}

impl fmt::Display for ConflictPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FailIfExists => f.write_str("FailIfExists"),
        }
    }
}

/// Closed allowlist of desktop applications SentinelAI may launch directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowlistedAppId {
    #[serde(alias = "notepad")]
    Notepad,
    #[serde(alias = "calculator")]
    Calculator,
    #[serde(alias = "explorer")]
    Explorer,
}

impl AllowlistedAppId {
    /// Returns the canonical variant name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Notepad => "Notepad",
            Self::Calculator => "Calculator",
            Self::Explorer => "Explorer",
        }
    }
}

impl fmt::Display for AllowlistedAppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed allowlist of system, filesystem, undo, and application operations.
///
/// Any unknown operation name or unexpected parameter is rejected during JSON
/// deserialization (default-deny). No arbitrary shell commands, scripts, or
/// dynamic evaluation variants exist in this enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationType {
    /// Query physical and swap memory counters via native Win32 APIs.
    SystemMemoryStatus,
    /// Query CPU core topology, brand string, and live utilization.
    SystemCpuStatus,
    /// Query mounted storage volumes and capacity counters.
    SystemDiskStatus,
    /// Query network interface byte counters.
    SystemNetworkStatus,
    /// Query operating system metadata, host name, and uptime.
    SystemUptimeOsInfo,
    /// Query an aggregated snapshot of memory, CPU, disks, network, and OS uptime.
    SystemInfoSummary,
    /// List running processes with optional substring filter and hard result cap.
    ListProcesses {
        name_filter: Option<String>,
        max_results: usize,
    },
    /// List entries within a validated directory inside allowed roots.
    ListDirectory {
        path: String,
        max_entries: usize,
        include_hidden: bool,
    },
    /// Search for files under a validated root directory.
    FindFiles {
        root_path: String,
        name_pattern: Option<String>,
        extension: Option<String>,
        max_results: usize,
    },
    /// Read safe metadata for a file or directory.
    GetFileMetadata { path: String },
    /// Read bounded UTF-8 text content from a validated file.
    ReadTextFile {
        path: String,
        max_bytes: usize,
        offset: u64,
    },
    /// Create a new directory inside allowed roots without overwriting.
    CreateDirectory { path: String },
    /// Rename a file or directory within its parent directory.
    RenameItem {
        source_path: String,
        new_name: String,
        conflict_policy: ConflictPolicy,
    },
    /// Copy a file to a validated destination without overwriting.
    CopyItem {
        source_path: String,
        dest_path: String,
        conflict_policy: ConflictPolicy,
    },
    /// Move a file or directory to a validated destination without overwriting.
    MoveItem {
        source_path: String,
        dest_path: String,
        conflict_policy: ConflictPolicy,
    },
    /// Deterministically organize top-level files in a directory into category folders.
    OrganizeByCategory {
        root_path: String,
        conflict_policy: ConflictPolicy,
    },
    /// Send validated files or directories to the Windows Recycle Bin (never hard delete).
    MoveToRecycleBin { paths: Vec<String> },
    /// Execute a previously recorded reversible undo operation with fresh approval.
    UndoOperation { undo_id: String },
    /// Launch a closed-allowlist Windows application with optional validated target.
    LaunchApplication {
        app: AllowlistedAppId,
        target_path: Option<String>,
    },
    /// Execute a closed-allowlist diagnostic CLI tool directly (no shell).
    RunAllowlistedTool {
        tool: AllowlistedToolId,
        args: Vec<String>,
    },
}

impl OperationType {
    /// Returns the canonical snake_case operation identifier.
    pub fn canonical_name(&self) -> &'static str {
        match self {
            Self::SystemMemoryStatus => "get_memory_info",
            Self::SystemCpuStatus => "get_cpu_info",
            Self::SystemDiskStatus => "get_disk_info",
            Self::SystemNetworkStatus => "get_network_info",
            Self::SystemUptimeOsInfo => "get_os_uptime",
            Self::SystemInfoSummary => "get_system_summary",
            Self::ListProcesses { .. } => "list_processes",
            Self::ListDirectory { .. } => "list_directory",
            Self::FindFiles { .. } => "find_files",
            Self::GetFileMetadata { .. } => "get_file_metadata",
            Self::ReadTextFile { .. } => "read_text_file",
            Self::CreateDirectory { .. } => "create_directory",
            Self::RenameItem { .. } => "rename_item",
            Self::CopyItem { .. } => "copy_item",
            Self::MoveItem { .. } => "move_item",
            Self::OrganizeByCategory { .. } => "organize_by_category",
            Self::MoveToRecycleBin { .. } => "move_to_recycle_bin",
            Self::UndoOperation { .. } => "undo_operation",
            Self::LaunchApplication { .. } => "launch_application",
            Self::RunAllowlistedTool { .. } => "run_allowlisted_tool",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListProcessesParams {
    #[serde(default)]
    name_filter: Option<String>,
    max_results: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListDirectoryParams {
    path: String,
    #[serde(default = "default_list_dir_max_entries")]
    max_entries: usize,
    #[serde(default)]
    include_hidden: bool,
}

const fn default_list_dir_max_entries() -> usize {
    200
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindFilesParams {
    root_path: String,
    #[serde(default)]
    name_pattern: Option<String>,
    #[serde(default)]
    extension: Option<String>,
    #[serde(default = "default_find_files_max_results")]
    max_results: usize,
}

const fn default_find_files_max_results() -> usize {
    100
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathOnlyParams {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadTextFileParams {
    path: String,
    #[serde(default = "default_read_text_max_bytes")]
    max_bytes: usize,
    #[serde(default)]
    offset: u64,
}

const fn default_read_text_max_bytes() -> usize {
    65_536
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameItemParams {
    source_path: String,
    new_name: String,
    #[serde(default)]
    conflict_policy: ConflictPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SrcDstParams {
    source_path: String,
    dest_path: String,
    #[serde(default)]
    conflict_policy: ConflictPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrganizeByCategoryParams {
    root_path: String,
    #[serde(default)]
    conflict_policy: ConflictPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveToRecycleBinParams {
    paths: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UndoOperationParams {
    undo_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchApplicationParams {
    app: AllowlistedAppId,
    #[serde(default)]
    target_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunAllowlistedToolParams {
    #[serde(deserialize_with = "deserialize_allowlisted_tool_id")]
    tool: AllowlistedToolId,
    #[serde(default)]
    args: Vec<String>,
}

fn deserialize_allowlisted_tool_id<'de, D>(deserializer: D) -> Result<AllowlistedToolId, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.as_str() {
        "rustc_version" | "RustcVersion" => Ok(AllowlistedToolId::RustcVersion),
        "cargo_version" | "CargoVersion" => Ok(AllowlistedToolId::CargoVersion),
        "python_version" | "PythonVersion" => Ok(AllowlistedToolId::PythonVersion),
        "system_hostname" | "SystemHostname" => Ok(AllowlistedToolId::SystemHostname),
        "where_binary" | "WhereBinary" => Ok(AllowlistedToolId::WhereBinary),
        other => Err(de::Error::unknown_variant(
            other,
            &[
                "rustc_version",
                "cargo_version",
                "python_version",
                "system_hostname",
                "where_binary",
            ],
        )),
    }
}

impl Serialize for OperationType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("OperationType", 2)?;
        state.serialize_field("operation", self.canonical_name())?;
        match self {
            Self::SystemMemoryStatus
            | Self::SystemCpuStatus
            | Self::SystemDiskStatus
            | Self::SystemNetworkStatus
            | Self::SystemUptimeOsInfo
            | Self::SystemInfoSummary => {
                state.serialize_field("parameters", &BTreeMap::<String, String>::new())?;
            }
            Self::ListProcesses {
                name_filter,
                max_results,
            } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    name_filter: &'a Option<String>,
                    max_results: usize,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        name_filter,
                        max_results: *max_results,
                    },
                )?;
            }
            Self::ListDirectory {
                path,
                max_entries,
                include_hidden,
            } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    path: &'a str,
                    max_entries: usize,
                    include_hidden: bool,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        path,
                        max_entries: *max_entries,
                        include_hidden: *include_hidden,
                    },
                )?;
            }
            Self::FindFiles {
                root_path,
                name_pattern,
                extension,
                max_results,
            } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    root_path: &'a str,
                    name_pattern: &'a Option<String>,
                    extension: &'a Option<String>,
                    max_results: usize,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        root_path,
                        name_pattern,
                        extension,
                        max_results: *max_results,
                    },
                )?;
            }
            Self::GetFileMetadata { path } | Self::CreateDirectory { path } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    path: &'a str,
                }
                state.serialize_field("parameters", &Params { path })?;
            }
            Self::ReadTextFile {
                path,
                max_bytes,
                offset,
            } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    path: &'a str,
                    max_bytes: usize,
                    offset: u64,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        path,
                        max_bytes: *max_bytes,
                        offset: *offset,
                    },
                )?;
            }
            Self::RenameItem {
                source_path,
                new_name,
                conflict_policy,
            } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    source_path: &'a str,
                    new_name: &'a str,
                    conflict_policy: ConflictPolicy,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        source_path,
                        new_name,
                        conflict_policy: *conflict_policy,
                    },
                )?;
            }
            Self::CopyItem {
                source_path,
                dest_path,
                conflict_policy,
            }
            | Self::MoveItem {
                source_path,
                dest_path,
                conflict_policy,
            } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    source_path: &'a str,
                    dest_path: &'a str,
                    conflict_policy: ConflictPolicy,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        source_path,
                        dest_path,
                        conflict_policy: *conflict_policy,
                    },
                )?;
            }
            Self::OrganizeByCategory {
                root_path,
                conflict_policy,
            } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    root_path: &'a str,
                    conflict_policy: ConflictPolicy,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        root_path,
                        conflict_policy: *conflict_policy,
                    },
                )?;
            }
            Self::MoveToRecycleBin { paths } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    paths: &'a [String],
                }
                state.serialize_field("parameters", &Params { paths })?;
            }
            Self::UndoOperation { undo_id } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    undo_id: &'a str,
                }
                state.serialize_field("parameters", &Params { undo_id })?;
            }
            Self::LaunchApplication { app, target_path } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    app: AllowlistedAppId,
                    target_path: &'a Option<String>,
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        app: *app,
                        target_path,
                    },
                )?;
            }
            Self::RunAllowlistedTool { tool, args } => {
                #[derive(Serialize)]
                struct Params<'a> {
                    tool: &'static str,
                    args: &'a [String],
                }
                state.serialize_field(
                    "parameters",
                    &Params {
                        tool: tool.as_str(),
                        args,
                    },
                )?;
            }
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for OperationType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OperationVisitor;

        impl<'de> Visitor<'de> for OperationVisitor {
            type Value = OperationType;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "an allowlisted operation object with `operation` and optional `parameters`",
                )
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut operation: Option<String> = None;
                let mut parameters: Option<serde_json::Value> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "operation" => {
                            if operation.is_some() {
                                return Err(de::Error::duplicate_field("operation"));
                            }
                            operation = Some(map.next_value()?);
                        }
                        "parameters" => {
                            if parameters.is_some() {
                                return Err(de::Error::duplicate_field("parameters"));
                            }
                            parameters = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(
                                other,
                                &["operation", "parameters"],
                            ));
                        }
                    }
                }

                let op_name = operation.ok_or_else(|| de::Error::missing_field("operation"))?;
                let params_value =
                    parameters.unwrap_or_else(|| serde_json::Value::Object(Default::default()));

                match op_name.as_str() {
                    "get_memory_info" | "system_memory_status" => {
                        validate_empty_params::<A::Error>(params_value)?;
                        Ok(OperationType::SystemMemoryStatus)
                    }
                    "get_cpu_info" | "system_cpu_status" => {
                        validate_empty_params::<A::Error>(params_value)?;
                        Ok(OperationType::SystemCpuStatus)
                    }
                    "get_disk_info" | "system_disk_status" => {
                        validate_empty_params::<A::Error>(params_value)?;
                        Ok(OperationType::SystemDiskStatus)
                    }
                    "get_network_info" | "system_network_status" => {
                        validate_empty_params::<A::Error>(params_value)?;
                        Ok(OperationType::SystemNetworkStatus)
                    }
                    "get_os_uptime" | "system_uptime_os_info" => {
                        validate_empty_params::<A::Error>(params_value)?;
                        Ok(OperationType::SystemUptimeOsInfo)
                    }
                    "get_system_summary" | "system_info_summary" => {
                        validate_empty_params::<A::Error>(params_value)?;
                        Ok(OperationType::SystemInfoSummary)
                    }
                    "list_processes" => {
                        let parsed: ListProcessesParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::ListProcesses {
                            name_filter: parsed.name_filter,
                            max_results: parsed.max_results,
                        })
                    }
                    "list_directory" => {
                        let parsed: ListDirectoryParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::ListDirectory {
                            path: parsed.path,
                            max_entries: parsed.max_entries,
                            include_hidden: parsed.include_hidden,
                        })
                    }
                    "find_files" => {
                        let parsed: FindFilesParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::FindFiles {
                            root_path: parsed.root_path,
                            name_pattern: parsed.name_pattern,
                            extension: parsed.extension,
                            max_results: parsed.max_results,
                        })
                    }
                    "get_file_metadata" => {
                        let parsed: PathOnlyParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::GetFileMetadata { path: parsed.path })
                    }
                    "read_text_file" => {
                        let parsed: ReadTextFileParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::ReadTextFile {
                            path: parsed.path,
                            max_bytes: parsed.max_bytes,
                            offset: parsed.offset,
                        })
                    }
                    "create_directory" => {
                        let parsed: PathOnlyParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::CreateDirectory { path: parsed.path })
                    }
                    "rename_item" => {
                        let parsed: RenameItemParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::RenameItem {
                            source_path: parsed.source_path,
                            new_name: parsed.new_name,
                            conflict_policy: parsed.conflict_policy,
                        })
                    }
                    "copy_item" => {
                        let parsed: SrcDstParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::CopyItem {
                            source_path: parsed.source_path,
                            dest_path: parsed.dest_path,
                            conflict_policy: parsed.conflict_policy,
                        })
                    }
                    "move_item" => {
                        let parsed: SrcDstParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::MoveItem {
                            source_path: parsed.source_path,
                            dest_path: parsed.dest_path,
                            conflict_policy: parsed.conflict_policy,
                        })
                    }
                    "organize_by_category" => {
                        let parsed: OrganizeByCategoryParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::OrganizeByCategory {
                            root_path: parsed.root_path,
                            conflict_policy: parsed.conflict_policy,
                        })
                    }
                    "move_to_recycle_bin" => {
                        let parsed: MoveToRecycleBinParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::MoveToRecycleBin {
                            paths: parsed.paths,
                        })
                    }
                    "undo_operation" => {
                        let parsed: UndoOperationParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::UndoOperation {
                            undo_id: parsed.undo_id,
                        })
                    }
                    "launch_application" => {
                        let parsed: LaunchApplicationParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::LaunchApplication {
                            app: parsed.app,
                            target_path: parsed.target_path,
                        })
                    }
                    "run_allowlisted_tool" => {
                        let parsed: RunAllowlistedToolParams =
                            serde_json::from_value(params_value).map_err(de::Error::custom)?;
                        Ok(OperationType::RunAllowlistedTool {
                            tool: parsed.tool,
                            args: parsed.args,
                        })
                    }
                    unknown => Err(de::Error::unknown_variant(
                        unknown,
                        &[
                            "get_memory_info",
                            "get_cpu_info",
                            "get_disk_info",
                            "get_network_info",
                            "get_os_uptime",
                            "get_system_summary",
                            "list_processes",
                            "list_directory",
                            "find_files",
                            "get_file_metadata",
                            "read_text_file",
                            "create_directory",
                            "rename_item",
                            "copy_item",
                            "move_item",
                            "organize_by_category",
                            "move_to_recycle_bin",
                            "undo_operation",
                            "launch_application",
                            "run_allowlisted_tool",
                        ],
                    )),
                }
            }
        }

        deserializer.deserialize_map(OperationVisitor)
    }
}

fn validate_empty_params<E: de::Error>(value: serde_json::Value) -> Result<(), E> {
    if value.is_null() {
        return Ok(());
    }
    let _: EmptyParams = serde_json::from_value(value).map_err(de::Error::custom)?;
    Ok(())
}

/// Origin of an [`OperationRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestSource {
    UserCli,
    DesktopUi,
    ModelProposal {
        model_id: String,
        prompt_hash: String,
    },
}

/// Untrusted request submitted to SentinelAI's policy engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRequest {
    pub request_id: String,
    pub created_at_utc: String,
    pub source: RequestSource,
    pub user_intent_summary: String,
    pub operation: OperationType,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
}

const fn default_timeout_ms() -> u64 {
    5_000
}

const fn default_max_output_bytes() -> usize {
    65_536
}

/// Risk classification assigned by Rust policy templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => f.write_str("Low"),
            Self::Medium => f.write_str("Medium"),
            Self::High => f.write_str("High"),
            Self::Critical => f.write_str("Critical"),
        }
    }
}

/// Deterministic preview diff item for a planned filesystem or app mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsMutationDiff {
    pub op: String,
    pub src_canonical: String,
    pub dst_canonical: Option<String>,
    pub bytes: Option<u64>,
    pub conflict_detected: bool,
    pub reversible_via_undo: bool,
}

/// Single move item inside a batch undo record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUndoMove {
    pub current_path: String,
    pub original_path: String,
}

/// Typed inverse action stored in an [`UndoRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UndoInverseAction {
    DeleteEmptyDir {
        path: String,
    },
    RenameBack {
        current_path: String,
        original_path: String,
    },
    MoveBack {
        current_path: String,
        original_path: String,
    },
    RemoveExactHashCopy {
        copied_path: String,
        expected_sha256: String,
    },
    BatchMoveBack {
        moves: Vec<BatchUndoMove>,
    },
}

/// Lifecycle state of an [`UndoRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UndoState {
    Available,
    Applied,
    Irreversible,
}

impl fmt::Display for UndoState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Available => f.write_str("Available"),
            Self::Applied => f.write_str("Applied"),
            Self::Irreversible => f.write_str("Irreversible"),
        }
    }
}

/// Structured reversibility record emitted after a mutating filesystem operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoRecord {
    pub undo_id: String,
    pub inverse_action: UndoInverseAction,
    pub created_at_utc: String,
    pub state: UndoState,
    pub description: String,
    pub details: BTreeMap<String, String>,
}

/// Result of Rust's deterministic default-deny policy check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCheckResult {
    pub allowed: bool,
    pub denial_reason: Option<String>,
    pub policy_version: String,
    pub risk_level: RiskLevel,
    pub canonical_operation: String,
    pub resolved_arguments: BTreeMap<String, String>,
    pub canonical_targets: Vec<String>,
    pub planned_diffs: Vec<FsMutationDiff>,
    pub effective_timeout_ms: u64,
    pub effective_max_output_bytes: usize,
    pub request_digest: String,
}

/// Verbatim, Rust-generated preview presented to the user before authorization.
///
/// Field names and types match `OperationPreviewView` in `src/sentinelai/models.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationPreview {
    pub preview_id: String,
    pub request_id: String,
    pub request_digest: String,
    pub policy_allowed: bool,
    pub denial_reason: Option<String>,
    pub operation_label: String,
    pub resolved_arguments: BTreeMap<String, String>,
    pub expected_effects: Vec<String>,
    pub risks: Vec<String>,
    pub risk_level: RiskLevel,
    pub approval_nonce: Option<String>,
    pub expires_at_utc: String,
    pub canonical_targets: Vec<String>,
    pub planned_diffs: Vec<FsMutationDiff>,
}

/// Scope of a user's approval grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationScope {
    OneTimeExact,
}

/// Explicit human decision on an [`OperationPreview`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionKind {
    Approved,
    Rejected,
    Cancelled,
    Expired,
}

impl fmt::Display for DecisionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Approved => f.write_str("Approved"),
            Self::Rejected => f.write_str("Rejected"),
            Self::Cancelled => f.write_str("Cancelled"),
            Self::Expired => f.write_str("Expired"),
        }
    }
}

/// One-time authorization payload returned to Rust for revalidation.
///
/// Field names and types match `PermissionDecisionPayload` in `src/sentinelai/models.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionDecision {
    pub preview_id: String,
    pub request_digest: String,
    pub approval_nonce: String,
    pub decision: DecisionKind,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Terminal execution state for a request lifecycle.
///
/// Variants match `ExecutionStatus` in `src/sentinelai/models.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionStatus {
    Succeeded,
    Failed,
    Denied,
    RejectedOrCancelled,
    TimedOut,
    OutputTruncated,
}

impl fmt::Display for ExecutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Succeeded => f.write_str("Succeeded"),
            Self::Failed => f.write_str("Failed"),
            Self::Denied => f.write_str("Denied"),
            Self::RejectedOrCancelled => f.write_str("RejectedOrCancelled"),
            Self::TimedOut => f.write_str("TimedOut"),
            Self::OutputTruncated => f.write_str("OutputTruncated"),
        }
    }
}

/// Structured machine-readable error code for failed or blocked operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    PolicyDenied,
    ApprovalInvalidated,
    UserRejected,
    UserCancelled,
    SysmonFailed,
    PathValidationFailed,
    ConflictExists,
    NotFound,
    NotSupported,
    UndoFailed,
    AppLaunchFailed,
    IoFailed,
    OutputLimitExceeded,
    TimedOut,
    InternalError,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyDenied => f.write_str("PolicyDenied"),
            Self::ApprovalInvalidated => f.write_str("ApprovalInvalidated"),
            Self::UserRejected => f.write_str("UserRejected"),
            Self::UserCancelled => f.write_str("UserCancelled"),
            Self::SysmonFailed => f.write_str("SysmonFailed"),
            Self::PathValidationFailed => f.write_str("PathValidationFailed"),
            Self::ConflictExists => f.write_str("ConflictExists"),
            Self::NotFound => f.write_str("NotFound"),
            Self::NotSupported => f.write_str("NotSupported"),
            Self::UndoFailed => f.write_str("UndoFailed"),
            Self::AppLaunchFailed => f.write_str("AppLaunchFailed"),
            Self::IoFailed => f.write_str("IoFailed"),
            Self::OutputLimitExceeded => f.write_str("OutputLimitExceeded"),
            Self::TimedOut => f.write_str("TimedOut"),
            Self::InternalError => f.write_str("InternalError"),
        }
    }
}

/// Structured result returned by [`crate::engine::SentinelEngine::execute_with_decision`].
///
/// Field names and types match `ExecutionResultView` in `src/sentinelai/models.py`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub execution_id: String,
    pub request_id: String,
    pub preview_id: String,
    pub status: ExecutionStatus,
    pub started_at_utc: String,
    pub finished_at_utc: String,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub payload: Option<serde_json::Value>,
    pub output_truncated: bool,
    pub error_code: Option<ErrorCode>,
    pub error_message: Option<String>,
    pub undo_record: Option<UndoRecord>,
}

/// Pipeline stage recorded in the append-only audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditStage {
    PreviewRequested,
    PolicyDenied,
    ApprovalGranted,
    ApprovalRejected,
    ApprovalCancelled,
    ApprovalInvalidated,
    ExecutionStarted,
    ExecutionFinished,
}

/// Single hash-chained audit record written as one JSONL line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    pub timestamp_utc: String,
    pub stage: AuditStage,
    pub request_id: String,
    pub preview_id: Option<String>,
    pub execution_id: Option<String>,
    pub request_digest: Option<String>,
    pub operation: String,
    pub status: String,
    pub detail: Option<String>,
    pub prev_event_hash: String,
}
