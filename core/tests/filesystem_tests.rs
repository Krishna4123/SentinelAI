use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use sentinelai_core::app_launch::{launch_application, resolve_launch_command};
use sentinelai_core::contracts::{
    AllowlistedAppId, ConflictPolicy, ErrorCode, OperationRequest, OperationType, RequestSource,
    UndoInverseAction, UndoState,
};
use sentinelai_core::fs_ops::{
    build_organize_plan, compute_file_sha256, copy_item, create_directory, execute_undo,
    find_files, get_file_metadata, list_directory, move_item, move_to_recycle_bin,
    organize_by_category, read_text_file, rename_item,
};
use sentinelai_core::policy::{
    PathValidationMode, PolicyConfig, build_preview_with_config, validate_path,
};
use uuid::Uuid;

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

struct TempWorkspace {
    dir: PathBuf,
    canonical_dir: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("sentinelai_fs_test_{label}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp workspace");
        let canonical = fs::canonicalize(&dir).expect("canonicalize temp workspace");
        let stripped = canonical
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .map(PathBuf::from)
            .unwrap_or(canonical);
        Self {
            dir,
            canonical_dir: stripped,
        }
    }

    fn config(&self) -> PolicyConfig {
        PolicyConfig::with_roots(vec![self.canonical_dir.clone()])
    }

    fn path_str(&self, rel: &str) -> String {
        self.canonical_dir.join(rel).to_string_lossy().into_owned()
    }

    fn write_file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = self.canonical_dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, bytes).expect("write test file");
        path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn make_request(op: OperationType) -> OperationRequest {
    OperationRequest {
        request_id: format!("req-{}", Uuid::new_v4()),
        created_at_utc: "2026-12-15T16:15:00Z".to_owned(),
        source: RequestSource::UserCli,
        user_intent_summary: "Filesystem test".to_owned(),
        operation: op,
        timeout_ms: 5_000,
        max_output_bytes: 65_536,
    }
}

#[test]
fn read_only_operations_handle_unicode_bounds_and_binary_rejection() {
    let ws = TempWorkspace::new("readonly");
    let config = ws.config();

    let unicode_name = "résumé_日本語_2026.txt";
    let unicode_text = "Héllo 世界! SentinelAI Unicode test line.\nSecond line.";
    ws.write_file(unicode_name, unicode_text.as_bytes());
    ws.write_file("sub/nested_doc.md", b"# Notes\n");
    ws.write_file(".hidden_note.txt", b"secret-dotfile");
    ws.write_file("binary.dat", &[0x89, 0x50, 0x4E, 0x47, 0x00, 0x0D, 0x0A]);
    ws.write_file(".env.local", b"API_KEY=do_not_expose");

    // list_directory excludes dotfiles by default and includes them when requested.
    let listing_default = list_directory(&ws.path_str(""), 100, false, &config).expect("list dir");
    assert!(
        listing_default
            .entries
            .iter()
            .any(|e| e.name == unicode_name)
    );
    assert!(
        !listing_default
            .entries
            .iter()
            .any(|e| e.name == ".hidden_note.txt")
    );

    let listing_hidden = list_directory(&ws.path_str(""), 100, true, &config).expect("list hidden");
    assert!(
        listing_hidden
            .entries
            .iter()
            .any(|e| e.name == ".hidden_note.txt")
    );

    // find_files supports substring/glob and extension filters while skipping sensitive files (.env*).
    let glob_matches = find_files(&ws.path_str(""), Some("*日本語*"), Some("txt"), 50, &config)
        .expect("find unicode glob");
    assert_eq!(glob_matches.returned_count, 1);
    assert_eq!(glob_matches.matches[0].name, unicode_name);

    let md_matches =
        find_files(&ws.path_str(""), Some("nested"), Some(".md"), 50, &config).expect("find md");
    assert_eq!(md_matches.returned_count, 1);
    assert_eq!(md_matches.matches[0].name, "nested_doc.md");

    let env_matches =
        find_files(&ws.path_str(""), Some("env"), None, 50, &config).expect("find skips .env");
    assert_eq!(env_matches.returned_count, 0);

    // get_file_metadata reports exact byte length.
    let meta = get_file_metadata(&ws.path_str(unicode_name), &config).expect("get metadata");
    assert!(meta.is_file);
    assert!(!meta.is_dir);
    assert_eq!(meta.size_bytes, unicode_text.len() as u64);

    // read_text_file handles multi-byte UTF-8 boundary cleanly when max_bytes splits a codepoint.
    // "Héllo 世" -> 'é' is 2 bytes, '世' is 3 bytes at bytes 7..10. Cutting at 8 bytes backs up to 7.
    let chunk =
        read_text_file(&ws.path_str(unicode_name), 8, 0, &config).expect("bounded utf8 read");
    assert_eq!(chunk.content, "Héllo ");
    assert!(chunk.truncated);
    assert!(!chunk.eof);

    let rest = read_text_file(
        &ws.path_str(unicode_name),
        1024,
        chunk.bytes_read as u64,
        &config,
    )
    .expect("read remainder");
    assert_eq!(format!("{}{}", chunk.content, rest.content), unicode_text);
    assert!(rest.eof);

    // Binary file rejected cleanly.
    let bin_err = read_text_file(&ws.path_str("binary.dat"), 1024, 0, &config)
        .expect_err("binary file must be rejected");
    assert_eq!(bin_err.code, ErrorCode::NotSupported);

    // Oversized read_text_file rejected cleanly.
    let oversize_err = read_text_file(&ws.path_str(unicode_name), 512 * 1024, 0, &config)
        .expect_err("oversized read must fail");
    assert_eq!(oversize_err.code, ErrorCode::OutputLimitExceeded);
}

#[test]
fn junctions_are_skipped_by_find_files_and_blocked_by_operations() {
    let ws = TempWorkspace::new("junction");
    let config = ws.config();

    let real_target = ws.canonical_dir.join("real_target");
    fs::create_dir_all(&real_target).expect("create real target");
    ws.write_file("real_target/inside.txt", b"hello");

    let junction_path = ws.canonical_dir.join("link_dir");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_path.to_string_lossy(),
            &real_target.to_string_lossy(),
        ])
        .output()
        .expect("run mklink /J");
    assert!(status.status.success(), "mklink /J failed: {:?}", status);

    let listing = list_directory(&ws.path_str(""), 50, false, &config).expect("list with junction");
    let link_entry = listing
        .entries
        .iter()
        .find(|e| e.name == "link_dir")
        .expect("junction entry listed");
    assert!(link_entry.is_reparse_point);
    assert_eq!(link_entry.kind, "reparse_point");

    // find_files must skip the junction subtree and only find real_target/inside.txt once.
    let found =
        find_files(&ws.path_str(""), Some("inside"), None, 50, &config).expect("find_files");
    assert_eq!(found.returned_count, 1);
    assert!(found.skipped_reparse_entries >= 1);

    // Direct access through junction must fail validation.
    let err = read_text_file(&ws.path_str("link_dir/inside.txt"), 1024, 0, &config)
        .expect_err("reading via junction must be blocked");
    assert_eq!(err.code, ErrorCode::PathValidationFailed);
}

#[test]
fn mutations_enforce_fail_if_exists_and_preview_diffs() {
    let ws = TempWorkspace::new("conflicts");
    let config = ws.config();

    ws.write_file("alpha.txt", b"original-alpha");
    ws.write_file("beta.txt", b"original-beta");

    // create_directory succeeds once, then fails with ConflictExists.
    let created = create_directory(&ws.path_str("new_folder"), &config).expect("create dir");
    assert!(ws.canonical_dir.join("new_folder").is_dir());
    assert!(created.undo_record.is_some());

    let create_conflict =
        create_directory(&ws.path_str("new_folder"), &config).expect_err("duplicate dir conflict");
    assert_eq!(create_conflict.code, ErrorCode::ConflictExists);

    // rename_item, copy_item, move_item enforce ConflictPolicy::FailIfExists.
    let rename_conflict = rename_item(
        &ws.path_str("alpha.txt"),
        "beta.txt",
        ConflictPolicy::FailIfExists,
        &config,
    )
    .expect_err("rename conflict");
    assert_eq!(rename_conflict.code, ErrorCode::ConflictExists);
    assert_eq!(
        fs::read(ws.canonical_dir.join("beta.txt")).expect("beta intact"),
        b"original-beta"
    );

    let copy_conflict = copy_item(
        &ws.path_str("alpha.txt"),
        &ws.path_str("beta.txt"),
        ConflictPolicy::FailIfExists,
        &config,
    )
    .expect_err("copy conflict");
    assert_eq!(copy_conflict.code, ErrorCode::ConflictExists);

    let move_conflict = move_item(
        &ws.path_str("alpha.txt"),
        &ws.path_str("beta.txt"),
        ConflictPolicy::FailIfExists,
        &config,
    )
    .expect_err("move conflict");
    assert_eq!(move_conflict.code, ErrorCode::ConflictExists);

    // Preview detects conflict and refuses approval nonce.
    let req = make_request(OperationType::CopyItem {
        source_path: ws.path_str("alpha.txt"),
        dest_path: ws.path_str("beta.txt"),
        conflict_policy: ConflictPolicy::FailIfExists,
    });
    let (policy, preview) = build_preview_with_config(
        &req,
        &config,
        "prev-1".to_owned(),
        Some("nonce-1".to_owned()),
        "2026-12-15T16:20:00Z".to_owned(),
    );
    assert!(!policy.allowed);
    assert!(!preview.policy_allowed);
    assert!(preview.approval_nonce.is_none());
    assert_eq!(preview.planned_diffs.len(), 1);
    assert!(preview.planned_diffs[0].conflict_detected);
}

#[test]
fn undo_reversibility_and_sha256_mismatch_safety() {
    let ws = TempWorkspace::new("undo");
    let config = ws.config();

    // 1. CreateDirectory -> DeleteEmptyDir
    let dir_res = create_directory(&ws.path_str("empty_dir"), &config).expect("create dir");
    let dir_undo = dir_res.undo_record.expect("dir undo record");
    // Put a file inside to verify DeleteEmptyDir refuses non-empty directories.
    let blocker = ws.write_file("empty_dir/keep.txt", b"do not delete");
    let non_empty_err =
        execute_undo(&dir_undo, &config).expect_err("undo must fail on non-empty dir");
    assert_eq!(non_empty_err.code, ErrorCode::UndoFailed);
    fs::remove_file(&blocker).expect("remove blocker");
    let dir_undone = execute_undo(&dir_undo, &config).expect("undo empty dir");
    assert_eq!(dir_undone.new_state, UndoState::Applied);
    assert!(!ws.canonical_dir.join("empty_dir").exists());

    // 2. RenameItem -> RenameBack
    ws.write_file("café.txt", b"coffee notes");
    let ren_res = rename_item(
        &ws.path_str("café.txt"),
        "café_renamed.txt",
        ConflictPolicy::FailIfExists,
        &config,
    )
    .expect("rename");
    let ren_undo = ren_res.undo_record.expect("rename undo");
    execute_undo(&ren_undo, &config).expect("undo rename");
    assert!(ws.canonical_dir.join("café.txt").exists());
    assert!(!ws.canonical_dir.join("café_renamed.txt").exists());

    // 3. MoveItem -> MoveBack
    create_directory(&ws.path_str("dest_folder"), &config).expect("dest folder");
    let mv_res = move_item(
        &ws.path_str("café.txt"),
        &ws.path_str("dest_folder/café.txt"),
        ConflictPolicy::FailIfExists,
        &config,
    )
    .expect("move");
    let mv_undo = mv_res.undo_record.expect("move undo");
    execute_undo(&mv_undo, &config).expect("undo move");
    assert!(ws.canonical_dir.join("café.txt").exists());
    assert!(!ws.canonical_dir.join("dest_folder/café.txt").exists());

    // 4. CopyItem -> RemoveExactHashCopy (succeeds when hash matches, refuses when modified!)
    let cp_res = copy_item(
        &ws.path_str("café.txt"),
        &ws.path_str("café_copy.txt"),
        ConflictPolicy::FailIfExists,
        &config,
    )
    .expect("copy");
    let cp_undo = cp_res.undo_record.expect("copy undo");
    let copy_path = ws.canonical_dir.join("café_copy.txt");
    match &cp_undo.inverse_action {
        UndoInverseAction::RemoveExactHashCopy {
            expected_sha256, ..
        } => {
            assert_eq!(
                *expected_sha256,
                compute_file_sha256(&copy_path).expect("sha256")
            );
        }
        other => panic!("expected RemoveExactHashCopy, got {other:?}"),
    }

    // Mutate copied file -> undo MUST fail closed and preserve user edits.
    fs::write(&copy_path, b"user edited copy!").expect("edit copy");
    let hash_err =
        execute_undo(&cp_undo, &config).expect_err("hash mismatch must block copy removal");
    assert_eq!(hash_err.code, ErrorCode::UndoFailed);
    assert!(copy_path.exists());

    // Fresh copy without edits -> undo succeeds and removes exact duplicate.
    let cp_res_2 = copy_item(
        &ws.path_str("café.txt"),
        &ws.path_str("café_exact_copy.txt"),
        ConflictPolicy::FailIfExists,
        &config,
    )
    .expect("second copy");
    let cp_undo_2 = cp_res_2.undo_record.expect("second copy undo");
    execute_undo(&cp_undo_2, &config).expect("undo exact copy");
    assert!(!ws.canonical_dir.join("café_exact_copy.txt").exists());
}

#[test]
fn organize_by_category_deterministic_plan_toctou_and_batch_undo() {
    let ws = TempWorkspace::new("organize");
    let config = ws.config();

    ws.write_file("report.pdf", b"%PDF-1.4");
    ws.write_file("photo.png", b"png-bytes");
    ws.write_file("main.rs", b"fn main() {}");
    ws.write_file("notes.unknown", b"misc");
    ws.write_file(".gitignore", b"target/");

    let req = make_request(OperationType::OrganizeByCategory {
        root_path: ws.path_str(""),
        conflict_policy: ConflictPolicy::FailIfExists,
    });
    let (policy, preview) = build_preview_with_config(
        &req,
        &config,
        "prev-org".to_owned(),
        Some("nonce-org".to_owned()),
        "2026-12-15T16:20:00Z".to_owned(),
    );
    assert!(policy.allowed);
    assert_eq!(preview.planned_diffs.len(), 4);

    // If directory changes between preview and execution, execution must fail closed.
    let drift_file = ws.write_file("extra.txt", b"drift");
    let drift_err = organize_by_category(
        &ws.path_str(""),
        ConflictPolicy::FailIfExists,
        Some(&preview.planned_diffs),
        &config,
    )
    .expect_err("TOCTOU drift must fail closed");
    assert_eq!(drift_err.code, ErrorCode::ConflictExists);
    fs::remove_file(&drift_file).expect("remove drift file");

    // Matching plan succeeds and returns BatchMoveBack undo record.
    let live_plan = build_organize_plan(&ws.canonical_dir, &config).expect("plan");
    let org_res = organize_by_category(
        &ws.path_str(""),
        ConflictPolicy::FailIfExists,
        Some(&live_plan),
        &config,
    )
    .expect("organize");
    assert!(ws.canonical_dir.join("Documents/report.pdf").exists());
    assert!(ws.canonical_dir.join("Images/photo.png").exists());
    assert!(ws.canonical_dir.join("Code/main.rs").exists());
    assert!(ws.canonical_dir.join("Other/notes.unknown").exists());
    assert!(ws.canonical_dir.join(".gitignore").exists());

    let batch_undo = org_res.undo_record.expect("batch undo");
    execute_undo(&batch_undo, &config).expect("undo batch organize");
    assert!(ws.canonical_dir.join("report.pdf").exists());
    assert!(ws.canonical_dir.join("photo.png").exists());
    assert!(ws.canonical_dir.join("main.rs").exists());
    assert!(ws.canonical_dir.join("notes.unknown").exists());
}

#[cfg(windows)]
#[test]
fn locked_file_returns_io_failed_without_panicking() {
    let ws = TempWorkspace::new("locked");
    let config = ws.config();

    let locked_path = ws.write_file("locked.txt", b"locked content");
    let mut handle = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_path)
        .expect("open exclusive handle");
    handle.flush().expect("flush");

    let read_err = read_text_file(&ws.path_str("locked.txt"), 1024, 0, &config)
        .expect_err("locked file read must return IoFailed");
    assert_eq!(read_err.code, ErrorCode::IoFailed);

    drop(handle);
}

#[test]
fn move_to_recycle_bin_recycles_disposable_file_and_blocks_roots() {
    let ws = TempWorkspace::new("recycle");
    let config = ws.config();

    // Exact allowed root cannot be recycled.
    let root_err = move_to_recycle_bin(&[ws.path_str("")], &config)
        .expect_err("allowed root must not be recycled");
    assert_eq!(root_err.code, ErrorCode::PolicyDenied);

    // Outside allowed roots cannot be recycled.
    let outside_err =
        move_to_recycle_bin(&[r"C:\Windows\System32\notepad.exe".to_owned()], &config)
            .expect_err("outside path must be denied");
    assert_eq!(outside_err.code, ErrorCode::PathValidationFailed);

    // Unique disposable file inside temp workspace is moved to Windows Recycle Bin via `trash`.
    let unique_name = format!("sentinelai_disposable_{}.txt", Uuid::new_v4());
    let disposable_path = ws.write_file(&unique_name, b"disposable recycle test");
    let disposable_str = disposable_path.to_string_lossy().into_owned();

    let res = move_to_recycle_bin(std::slice::from_ref(&disposable_str), &config)
        .expect("move_to_recycle_bin should succeed");
    assert_eq!(res.count, 1);
    assert!(
        !disposable_path.exists(),
        "recycled file should leave source dir"
    );

    // Best-effort cleanup of our uniquely named test entry from Windows Recycle Bin.
    if let Ok(items) = trash::os_limited::list() {
        let ours: Vec<_> = items
            .into_iter()
            .filter(|item| item.name == unique_name.as_str())
            .collect();
        if !ours.is_empty() {
            let _ = trash::os_limited::purge_all(ours);
        }
    }
}

#[test]
fn app_launch_validates_closed_allowlist_and_target_paths() {
    let ws = TempWorkspace::new("applaunch");
    let config = ws.config();

    let safe_txt = ws.write_file("readme.txt", b"Hello Notepad!");
    let safe_txt_str = safe_txt.to_string_lossy().into_owned();
    let binary_exe = ws.write_file("payload.exe", b"MZ\x00\x00");
    let binary_exe_str = binary_exe.to_string_lossy().into_owned();
    let env_secret = ws.write_file(".env", b"SECRET=123");
    let env_secret_str = env_secret.to_string_lossy().into_owned();
    let sub_dir = ws.canonical_dir.join("folder");
    fs::create_dir_all(&sub_dir).expect("create subdir");
    let sub_dir_str = sub_dir.to_string_lossy().into_owned();

    // Calculator accepts no target_path.
    let calc_cmd =
        resolve_launch_command(AllowlistedAppId::Calculator, None, &config).expect("calc cmd");
    assert!(
        calc_cmd
            .executable_path
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\system32\calc.exe")
    );
    assert!(calc_cmd.arguments.is_empty());

    let calc_err =
        resolve_launch_command(AllowlistedAppId::Calculator, Some(&safe_txt_str), &config)
            .expect_err("calc must reject target_path");
    assert_eq!(calc_err.code, ErrorCode::PathValidationFailed);

    // Explorer requires an existing safe directory.
    assert!(resolve_launch_command(AllowlistedAppId::Explorer, None, &config).is_err());
    assert!(
        resolve_launch_command(AllowlistedAppId::Explorer, Some(&safe_txt_str), &config).is_err()
    );
    let exp_cmd = resolve_launch_command(AllowlistedAppId::Explorer, Some(&sub_dir_str), &config)
        .expect("explorer cmd");
    assert!(
        exp_cmd
            .executable_path
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\explorer.exe")
    );
    assert_eq!(exp_cmd.arguments.len(), 1);
    assert!(Path::new(&exp_cmd.arguments[0]).is_dir());

    // Notepad allows None or a safe text file, blocking .exe, .env, and traversal/unapproved paths.
    let np_plain =
        resolve_launch_command(AllowlistedAppId::Notepad, None, &config).expect("notepad plain");
    assert!(
        np_plain
            .executable_path
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\system32\notepad.exe")
    );
    let np_txt = resolve_launch_command(AllowlistedAppId::Notepad, Some(&safe_txt_str), &config)
        .expect("notepad safe txt");
    assert_eq!(np_txt.arguments, vec![safe_txt_str]);

    assert!(
        resolve_launch_command(AllowlistedAppId::Notepad, Some(&binary_exe_str), &config).is_err()
    );
    assert!(
        resolve_launch_command(AllowlistedAppId::Notepad, Some(&env_secret_str), &config).is_err()
    );
    assert!(
        launch_application(
            AllowlistedAppId::Notepad,
            Some(r"C:\Windows\System32\drivers\etc\hosts"),
            &config
        )
        .is_err()
    );
    assert!(
        validate_path(
            r"C:\Windows\System32\notepad.exe",
            &config,
            PathValidationMode::ExistingFile
        )
        .is_err()
    );
}
