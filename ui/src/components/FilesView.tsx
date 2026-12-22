import { useState } from "react";
import { buildOperationRequest } from "../api";
import type {
  DirectoryListing,
  FileMetadataInfo,
  FindFilesResult,
  OperationRequest,
  PolicyInfoDto,
  ReadTextFileResult,
  UndoRecord,
} from "../types";
import { formatBytes, formatShortTime } from "../utils/format";

interface FilesViewProps {
  policyInfo: PolicyInfoDto | null;
  listing: DirectoryListing | null;
  searchResults: FindFilesResult | null;
  metadataPreview: FileMetadataInfo | null;
  textPreview: ReadTextFileResult | null;
  undoRecords: UndoRecord[];
  onRefreshUndo: () => void;
  onPreviewRequest: (request: OperationRequest) => void;
}

export function FilesView({
  policyInfo,
  listing,
  searchResults,
  metadataPreview,
  textPreview,
  undoRecords,
  onRefreshUndo,
  onPreviewRequest,
}: FilesViewProps) {
  const roots = policyInfo?.allowed_roots ?? [];
  const [currentPath, setCurrentPath] = useState(roots[0] ?? "");
  const [searchPattern, setSearchPattern] = useState("");
  const [searchExt, setSearchExt] = useState("");
  const [newFolderName, setNewFolderName] = useState("");
  const [selectedPath, setSelectedPath] = useState("");
  const [renameNewName, setRenameNewName] = useState("");
  const [destPath, setDestPath] = useState("");

  const activeDir = currentPath || listing?.path || roots[0] || "";

  const previewListDir = (path: string) => {
    setCurrentPath(path);
    onPreviewRequest(
      buildOperationRequest(
        "list_directory",
        { path, max_entries: 200, include_hidden: false },
        `List directory ${path}`,
      ),
    );
  };

  const previewFindFiles = () => {
    if (!activeDir) return;
    onPreviewRequest(
      buildOperationRequest(
        "find_files",
        {
          root_path: activeDir,
          name_pattern: searchPattern.trim() || null,
          extension: searchExt.trim() || null,
          max_results: 100,
        },
        `Search files in ${activeDir}`,
      ),
    );
  };

  const previewCreateDir = () => {
    if (!activeDir || !newFolderName.trim()) return;
    const sep = activeDir.endsWith("\\") || activeDir.endsWith("/") ? "" : "\\";
    const target = `${activeDir}${sep}${newFolderName.trim()}`;
    onPreviewRequest(
      buildOperationRequest(
        "create_directory",
        { path: target },
        `Create folder ${target}`,
      ),
    );
  };

  const previewStat = (path: string) => {
    setSelectedPath(path);
    onPreviewRequest(
      buildOperationRequest(
        "get_file_metadata",
        { path },
        `Inspect metadata for ${path}`,
      ),
    );
  };

  const previewReadText = (path: string) => {
    setSelectedPath(path);
    onPreviewRequest(
      buildOperationRequest(
        "read_text_file",
        { path, max_bytes: 32768, offset: 0 },
        `Read text file ${path}`,
      ),
    );
  };

  const previewRename = () => {
    if (!selectedPath || !renameNewName.trim()) return;
    onPreviewRequest(
      buildOperationRequest(
        "rename_item",
        {
          source_path: selectedPath,
          new_name: renameNewName.trim(),
          conflict_policy: "FailIfExists",
        },
        `Rename ${selectedPath} to ${renameNewName.trim()}`,
      ),
    );
  };

  const previewCopyOrMove = (op: "copy_item" | "move_item") => {
    if (!selectedPath || !destPath.trim()) return;
    onPreviewRequest(
      buildOperationRequest(
        op,
        {
          source_path: selectedPath,
          dest_path: destPath.trim(),
          conflict_policy: "FailIfExists",
        },
        `${op === "copy_item" ? "Copy" : "Move"} ${selectedPath} -> ${destPath.trim()}`,
      ),
    );
  };

  const previewOrganize = () => {
    if (!activeDir) return;
    onPreviewRequest(
      buildOperationRequest(
        "organize_by_category",
        { root_path: activeDir, conflict_policy: "FailIfExists" },
        `Organize files by category in ${activeDir}`,
      ),
    );
  };

  const previewRecycle = (path: string) => {
    onPreviewRequest(
      buildOperationRequest(
        "move_to_recycle_bin",
        { paths: [path] },
        `Move ${path} to Windows Recycle Bin`,
      ),
    );
  };

  const previewUndo = (undoId: string) => {
    onPreviewRequest(
      buildOperationRequest(
        "undo_operation",
        { undo_id: undoId },
        `Undo operation ${undoId}`,
      ),
    );
  };

  return (
    <div className="stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">File Management</h1>
          <p className="section-subtitle">
            Bounded to Rust policy-allowed roots. Deletions use Windows Recycle
            Bin; mutations require fresh approval.
          </p>
        </div>
      </div>

      <div className="card stack">
        <div className="row">
          <span className="muted">Allowed Roots:</span>
          {roots.length === 0 ? (
            <span className="muted">None loaded</span>
          ) : (
            roots.map((root) => (
              <button
                key={root}
                type="button"
                className="btn btn-sm"
                onClick={() => previewListDir(root)}
              >
                {root}
              </button>
            ))
          )}
        </div>

        <div className="row">
          <input
            type="text"
            className="input mono"
            style={{ flex: 1, minWidth: 240 }}
            placeholder="Directory path inside allowed roots..."
            value={currentPath}
            onChange={(e) => setCurrentPath(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!activeDir}
            onClick={() => previewListDir(activeDir)}
          >
            Browse
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={!activeDir}
            onClick={previewOrganize}
          >
            Organize by Category
          </button>
        </div>

        <div className="row">
          <input
            type="text"
            className="input"
            placeholder="Search name pattern..."
            value={searchPattern}
            onChange={(e) => setSearchPattern(e.target.value)}
          />
          <input
            type="text"
            className="input"
            style={{ width: 120 }}
            placeholder="Ext (e.g. rs)"
            value={searchExt}
            onChange={(e) => setSearchExt(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-sm"
            disabled={!activeDir}
            onClick={previewFindFiles}
          >
            Find Files
          </button>

          <input
            type="text"
            className="input"
            placeholder="New folder name..."
            value={newFolderName}
            onChange={(e) => setNewFolderName(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-sm"
            disabled={!activeDir || !newFolderName.trim()}
            onClick={previewCreateDir}
          >
            Create Folder
          </button>
        </div>
      </div>

      {listing && (
        <div className="card stack">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <strong className="mono">{listing.path}</strong>
            <span className="muted">
              {listing.returned_count} entries
              {listing.truncated ? " (truncated)" : ""}
            </span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind</th>
                  <th>Size</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {listing.entries.map((entry) => (
                  <tr key={entry.canonical_path}>
                    <td className="mono">{entry.name}</td>
                    <td>{entry.kind}</td>
                    <td className="mono">{formatBytes(entry.size_bytes)}</td>
                    <td>
                      <div className="row">
                        {entry.kind === "dir" ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => previewListDir(entry.canonical_path)}
                          >
                            Open
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => previewReadText(entry.canonical_path)}
                          >
                            Read
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => previewStat(entry.canonical_path)}
                        >
                          Stat
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setSelectedPath(entry.canonical_path)}
                        >
                          Select
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => previewRecycle(entry.canonical_path)}
                        >
                          Recycle Bin
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {selectedPath && (
        <div className="card stack">
          <h3 className="card-title" style={{ margin: 0 }}>
            Selected Item Actions
          </h3>
          <div className="mono">{selectedPath}</div>
          <div className="row">
            <input
              type="text"
              className="input"
              placeholder="New filename..."
              value={renameNewName}
              onChange={(e) => setRenameNewName(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={!renameNewName.trim()}
              onClick={previewRename}
            >
              Rename
            </button>
          </div>
          <div className="row">
            <input
              type="text"
              className="input mono"
              style={{ flex: 1 }}
              placeholder="Destination canonical path..."
              value={destPath}
              onChange={(e) => setDestPath(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-sm"
              disabled={!destPath.trim()}
              onClick={() => previewCopyOrMove("copy_item")}
            >
              Copy To
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={!destPath.trim()}
              onClick={() => previewCopyOrMove("move_item")}
            >
              Move To
            </button>
          </div>
        </div>
      )}

      {searchResults && (
        <div className="card stack">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              Search Matches ({searchResults.returned_count})
            </h3>
            {searchResults.skipped_reparse_entries > 0 && (
              <span className="muted">
                Skipped {searchResults.skipped_reparse_entries} reparse points
              </span>
            )}
          </div>
          {searchResults.matches.map((m) => (
            <div
              key={m.canonical_path}
              className="row"
              style={{ justifyContent: "space-between" }}
            >
              <span className="mono">{m.canonical_path}</span>
              <div className="row">
                <span className="muted">{formatBytes(m.size_bytes)}</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => previewReadText(m.canonical_path)}
                >
                  Read
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {metadataPreview && (
        <div className="card stack">
          <h3 className="card-title" style={{ margin: 0 }}>
            File Metadata
          </h3>
          <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap" }}>
            {JSON.stringify(metadataPreview, null, 2)}
          </pre>
        </div>
      )}

      {textPreview && (
        <div className="card stack">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              Text Preview: {textPreview.path}
            </h3>
            <span className="muted">
              {textPreview.bytes_read} / {textPreview.total_size_bytes} bytes
            </span>
          </div>
          <pre
            className="mono"
            style={{
              margin: 0,
              maxHeight: 260,
              overflow: "auto",
              whiteSpace: "pre-wrap",
              background: "var(--bg-input)",
              padding: 10,
              borderRadius: 6,
            }}
          >
            {textPreview.content}
          </pre>
        </div>
      )}

      <div className="card stack">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h3 className="card-title" style={{ margin: 0 }}>
            Undo History
          </h3>
          <button type="button" className="btn btn-sm" onClick={onRefreshUndo}>
            Refresh Undo List
          </button>
        </div>
        {undoRecords.length === 0 ? (
          <div className="muted">No undo records available.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Description</th>
                  <th>State</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {undoRecords.map((rec) => (
                  <tr key={rec.undo_id}>
                    <td className="mono">{formatShortTime(rec.created_at_utc)}</td>
                    <td>{rec.description}</td>
                    <td>
                      <span
                        className={`pill ${
                          rec.state === "Available" ? "ok" : ""
                        }`}
                      >
                        {rec.state}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={rec.state !== "Available"}
                        onClick={() => previewUndo(rec.undo_id)}
                      >
                        Preview Undo
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

