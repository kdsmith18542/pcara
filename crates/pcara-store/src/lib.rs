//! Local SQLite workspace store plus content-addressed artifact directory.
//!
//! The store is an index/cache over immutable exports, not a second source of
//! truth. Published artifacts retain repository-relative paths; the workspace
//! layout follows ADR-0005 (`.pcara/workspace.db` + `.pcara/artifacts/`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pcara_export::{canonical_json_bytes, validate_export_pair, write_scan_output};
use pcara_language::{ParseCache, ParseCacheKey, ParseOutput};
use pcara_semantic::{artifact_digest, Graph, Snapshot};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const WORKSPACE_SCHEMA_VERSION: i64 = 2;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON/export error: {0}")]
    Export(#[from] pcara_export::ExportError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported workspace schema version {found} (supported: {supported})")]
    UnsupportedSchema { found: i64, supported: i64 },
    #[error("snapshot {snapshot_id} already exists with different content")]
    ImmutableConflict { snapshot_id: String },
    #[error("snapshot {0} was not found in the workspace")]
    SnapshotNotFound(String),
    #[error("workspace artifact mismatch for {digest}: {detail}")]
    ArtifactMismatch { digest: String, detail: String },
}

pub struct Workspace {
    root: PathBuf,
    db_path: PathBuf,
    artifacts_dir: PathBuf,
    connection: Connection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredRecord {
    pub snapshot_id: String,
    pub snapshot_sha256: String,
    pub graph_sha256: String,
    pub snapshot_artifact: String,
    pub graph_artifact: String,
    pub db_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub schema_version: String,
    pub profile: String,
    pub repository_root_name: String,
    pub commit_sha: Option<String>,
    pub created_at: String,
    pub completeness: String,
    pub file_count: u64,
    pub symbol_count: u64,
    pub import_count: u64,
    pub reference_count: u64,
    pub bridge_count: u64,
    pub snapshot_sha256: String,
    pub graph_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceInfo {
    pub workspace_root: String,
    pub database_path: String,
    pub artifacts_path: String,
    pub schema_version: i64,
    pub snapshot_count: usize,
    pub artifact_count: usize,
    pub total_artifact_bytes: u64,
    pub parse_cache_entries: usize,
    pub snapshots: Vec<SnapshotSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub schema_version: i64,
    pub checked_snapshots: usize,
    pub checked_artifacts: usize,
    pub checks: Vec<String>,
    pub errors: Vec<String>,
}

impl Workspace {
    /// Open or initialize `<repo_root>/.pcara`.
    pub fn at_repo(repo_root: &Path) -> Result<Self, StoreError> {
        Self::open_dir(&repo_root.join(".pcara"))
    }

    /// Open or initialize an explicit `.pcara`-layout directory containing
    /// `workspace.db` and `artifacts/`.
    pub fn open_dir(root: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(root).map_err(|source| StoreError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let db_path = root.join("workspace.db");
        let artifacts_dir = root.join("artifacts");
        fs::create_dir_all(&artifacts_dir).map_err(|source| StoreError::Io {
            path: artifacts_dir.clone(),
            source,
        })?;
        let connection = Connection::open(&db_path)?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        migrate(&connection)?;
        Ok(Self {
            root: root.to_path_buf(),
            db_path,
            artifacts_dir,
            connection,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn database_path(&self) -> &Path {
        &self.db_path
    }

    pub fn artifacts_dir(&self) -> &Path {
        &self.artifacts_dir
    }

    /// Store a scan result immutably. Artifacts are content-addressed and
    /// deduplicated; storing the same snapshot twice is idempotent.
    pub fn store_scan(
        &mut self,
        snapshot: &Snapshot,
        graph: &Graph,
    ) -> Result<StoredRecord, StoreError> {
        let snapshot_value = serde_json::to_value(snapshot)?;
        let graph_value = serde_json::to_value(graph)?;
        let pair = validate_export_pair(&snapshot_value, &graph_value)?;
        if !pair.is_valid() {
            return Err(StoreError::Export(pcara_export::ExportError::Schema(
                pair.all_errors().join("; "),
            )));
        }
        let snapshot_bytes = canonical_json_bytes(snapshot)?;
        let graph_bytes = canonical_json_bytes(graph)?;
        let snapshot_digest = artifact_digest(&snapshot_bytes);
        let graph_digest = artifact_digest(&graph_bytes);
        let snapshot_sha256 = snapshot_digest
            .strip_prefix("sha256:")
            .unwrap_or(&snapshot_digest)
            .to_string();
        let graph_sha256 = graph_digest
            .strip_prefix("sha256:")
            .unwrap_or(&graph_digest)
            .to_string();

        let existing: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT snapshot_sha256, graph_sha256 FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot.snapshot_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        if let Some((existing_snapshot, existing_graph)) = existing {
            // Snapshot identity excludes volatile timestamps, so a rescan of
            // identical inputs can have a different created_at export hash.
            // The first immutable artifacts remain authoritative.
            let snapshot_artifact: String = self
                .connection
                .query_row(
                    "SELECT digest FROM snapshot_artifacts WHERE snapshot_id = ?1 AND role = 'snapshot'",
                    params![snapshot.snapshot_id],
                    |row| row.get(0),
                )?;
            let graph_artifact: String = self.connection.query_row(
                "SELECT digest FROM snapshot_artifacts WHERE snapshot_id = ?1 AND role = 'graph'",
                params![snapshot.snapshot_id],
                |row| row.get(0),
            )?;
            return Ok(StoredRecord {
                snapshot_id: snapshot.snapshot_id.clone(),
                snapshot_sha256: existing_snapshot,
                graph_sha256: existing_graph,
                snapshot_artifact,
                graph_artifact,
                db_path: self.db_path.display().to_string(),
            });
        }

        self.write_artifact(&snapshot_digest, "application/json", &snapshot_bytes)?;
        self.write_artifact(&graph_digest, "application/json", &graph_bytes)?;

        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT OR IGNORE INTO artifacts (digest, media_type, size_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                snapshot_digest,
                "application/json",
                snapshot_bytes.len() as i64,
                now
            ],
        )?;
        transaction.execute(
            "INSERT OR IGNORE INTO artifacts (digest, media_type, size_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                graph_digest,
                "application/json",
                graph_bytes.len() as i64,
                now
            ],
        )?;
        transaction.execute(
            "INSERT INTO snapshots (
                snapshot_id, schema_version, profile, repository_root_name, commit_sha,
                created_at, completeness, file_count, symbol_count, import_count,
                reference_count, bridge_count, snapshot_sha256, graph_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                snapshot.snapshot_id,
                snapshot.schema_version,
                snapshot.profile,
                snapshot.repository.root_name,
                snapshot.repository.commit_sha,
                snapshot.created_at,
                snapshot.inventory.completeness.as_str(),
                snapshot.inventory.file_count as i64,
                snapshot.inventory.symbol_count as i64,
                snapshot.inventory.import_count as i64,
                snapshot.inventory.reference_count as i64,
                snapshot.bridges.len() as i64,
                snapshot_sha256,
                graph_sha256,
            ],
        )?;
        transaction.execute(
            "INSERT INTO snapshot_artifacts (snapshot_id, role, digest) VALUES (?1, 'snapshot', ?2)",
            params![snapshot.snapshot_id, snapshot_digest],
        )?;
        transaction.execute(
            "INSERT INTO snapshot_artifacts (snapshot_id, role, digest) VALUES (?1, 'graph', ?2)",
            params![snapshot.snapshot_id, graph_digest],
        )?;
        transaction.commit()?;

        Ok(StoredRecord {
            snapshot_id: snapshot.snapshot_id.clone(),
            snapshot_sha256,
            graph_sha256,
            snapshot_artifact: snapshot_digest,
            graph_artifact: graph_digest,
            db_path: self.db_path.display().to_string(),
        })
    }

    fn write_artifact(
        &self,
        digest: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
        if hex.len() != 64 {
            return Err(StoreError::ArtifactMismatch {
                digest: digest.to_string(),
                detail: "invalid sha256 digest".to_string(),
            });
        }
        let path = self.artifacts_dir.join("sha256").join(&hex[..2]).join(hex);
        if path.exists() {
            let existing = fs::read(&path).map_err(|source| StoreError::Io {
                path: path.clone(),
                source,
            })?;
            let actual = artifact_digest(&existing);
            if actual != digest {
                return Err(StoreError::ArtifactMismatch {
                    digest: digest.to_string(),
                    detail: format!("existing artifact has digest {actual}"),
                });
            }
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| StoreError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let temp = path.with_extension("tmp");
        fs::write(&temp, bytes).map_err(|source| StoreError::Io {
            path: temp.clone(),
            source,
        })?;
        fs::rename(&temp, &path).map_err(|source| {
            let _ = fs::remove_file(&temp);
            StoreError::Io {
                path: path.clone(),
                source,
            }
        })?;
        let _ = media_type;
        Ok(())
    }

    pub fn inspect(&self) -> Result<WorkspaceInfo, StoreError> {
        let schema_version = schema_version(&self.connection)?;
        let snapshot_count: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM snapshots", [], |row| row.get(0))?;
        let (artifact_count, total_artifact_bytes): (i64, i64) = self.connection.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM artifacts",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let parse_cache_entries: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM parse_cache", [], |row| row.get(0))?;
        let mut statement = self.connection.prepare(
            "SELECT snapshot_id, schema_version, profile, repository_root_name, commit_sha,
                    created_at, completeness, file_count, symbol_count, import_count,
                    reference_count, bridge_count, snapshot_sha256, graph_sha256
             FROM snapshots ORDER BY created_at, snapshot_id",
        )?;
        let snapshots = statement
            .query_map([], |row| {
                Ok(SnapshotSummary {
                    snapshot_id: row.get(0)?,
                    schema_version: row.get(1)?,
                    profile: row.get(2)?,
                    repository_root_name: row.get(3)?,
                    commit_sha: row.get(4)?,
                    created_at: row.get(5)?,
                    completeness: row.get(6)?,
                    file_count: row.get::<_, i64>(7)? as u64,
                    symbol_count: row.get::<_, i64>(8)? as u64,
                    import_count: row.get::<_, i64>(9)? as u64,
                    reference_count: row.get::<_, i64>(10)? as u64,
                    bridge_count: row.get::<_, i64>(11)? as u64,
                    snapshot_sha256: row.get(12)?,
                    graph_sha256: row.get(13)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(WorkspaceInfo {
            workspace_root: self.root.display().to_string(),
            database_path: self.db_path.display().to_string(),
            artifacts_path: self.artifacts_dir.display().to_string(),
            schema_version,
            snapshot_count: snapshot_count as usize,
            artifact_count: artifact_count as usize,
            total_artifact_bytes: total_artifact_bytes as u64,
            parse_cache_entries: parse_cache_entries as usize,
            snapshots,
        })
    }

    /// Clear cached parse outputs (the next scan reparses every file).
    pub fn clear_parse_cache(&mut self) -> Result<usize, StoreError> {
        let removed = self.connection.execute("DELETE FROM parse_cache", [])?;
        Ok(removed)
    }

    /// Verify schema version, artifact files and snapshot/graph consistency.
    pub fn verify(&self) -> Result<VerifyReport, StoreError> {
        let schema_version = schema_version(&self.connection)?;
        let mut checks = vec![format!(
            "schema version {schema_version} is supported ({WORKSPACE_SCHEMA_VERSION})"
        )];
        let mut errors = Vec::new();
        let mut statement = self.connection.prepare(
            "SELECT s.snapshot_id, sa.role, sa.digest
             FROM snapshot_artifacts sa
             JOIN snapshots s ON s.snapshot_id = sa.snapshot_id
             ORDER BY s.snapshot_id, sa.role",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut checked_artifacts = 0usize;
        let mut snapshot_ids = std::collections::BTreeSet::new();
        for (snapshot_id, role, digest) in rows {
            snapshot_ids.insert(snapshot_id.clone());
            checked_artifacts += 1;
            let hex = digest.strip_prefix("sha256:").unwrap_or(&digest);
            let path = self
                .artifacts_dir
                .join("sha256")
                .join(&hex[..2.min(hex.len())])
                .join(hex);
            match fs::read(&path) {
                Ok(bytes) => {
                    let actual = artifact_digest(&bytes);
                    if actual != digest {
                        errors.push(format!(
                            "{snapshot_id}/{role} artifact digest mismatch: expected {digest}, found {actual}"
                        ));
                    }
                    let recorded_size: Option<i64> = self
                        .connection
                        .query_row(
                            "SELECT size_bytes FROM artifacts WHERE digest = ?1",
                            params![digest],
                            |row| row.get(0),
                        )
                        .ok();
                    if let Some(size) = recorded_size {
                        if size as usize != bytes.len() {
                            errors.push(format!(
                                "{snapshot_id}/{role} artifact size mismatch: expected {size}, found {}",
                                bytes.len()
                            ));
                        }
                    }
                }
                Err(error) => errors.push(format!(
                    "{snapshot_id}/{role} artifact missing at {}: {error}",
                    path.display()
                )),
            }
        }
        checks.push(format!(
            "checked {checked_artifacts} artifact references across {} snapshot(s)",
            snapshot_ids.len()
        ));
        for snapshot_id in &snapshot_ids {
            let snapshot_artifact = self.snapshot_artifact(snapshot_id)?;
            let graph_artifact = self.graph_artifact(snapshot_id)?;
            let (Some(snapshot_bytes), Some(graph_bytes)) = (snapshot_artifact, graph_artifact)
            else {
                errors.push(format!(
                    "{snapshot_id} is missing snapshot or graph artifact"
                ));
                continue;
            };
            let snapshot_value: serde_json::Value = match serde_json::from_slice(&snapshot_bytes) {
                Ok(value) => value,
                Err(error) => {
                    errors.push(format!("{snapshot_id} snapshot JSON is invalid: {error}"));
                    continue;
                }
            };
            let graph_value: serde_json::Value = match serde_json::from_slice(&graph_bytes) {
                Ok(value) => value,
                Err(error) => {
                    errors.push(format!("{snapshot_id} graph JSON is invalid: {error}"));
                    continue;
                }
            };
            match validate_export_pair(&snapshot_value, &graph_value) {
                Ok(pair) => {
                    if !pair.is_valid() {
                        errors.extend(pair.all_errors());
                    }
                }
                Err(error) => errors.push(format!("{snapshot_id} validation failed: {error}")),
            }
        }
        checks.push(
            "snapshot/graph pairs validated against schemas and cross-artifact digests".to_string(),
        );
        Ok(VerifyReport {
            ok: errors.is_empty(),
            schema_version,
            checked_snapshots: snapshot_ids.len(),
            checked_artifacts,
            checks,
            errors,
        })
    }

    fn snapshot_artifact(&self, snapshot_id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.artifact_for_role(snapshot_id, "snapshot")
    }

    fn graph_artifact(&self, snapshot_id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.artifact_for_role(snapshot_id, "graph")
    }

    fn artifact_for_role(
        &self,
        snapshot_id: &str,
        role: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let digest: Option<String> = self
            .connection
            .query_row(
                "SELECT digest FROM snapshot_artifacts WHERE snapshot_id = ?1 AND role = ?2",
                params![snapshot_id, role],
                |row| row.get(0),
            )
            .ok();
        let Some(digest) = digest else {
            return Ok(None);
        };
        let hex = digest.strip_prefix("sha256:").unwrap_or(&digest);
        let path = self
            .artifacts_dir
            .join("sha256")
            .join(&hex[..2.min(hex.len())])
            .join(hex);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(StoreError::Io { path, source }),
        }
    }

    /// Export a stored snapshot/graph pair back to a normal export directory.
    pub fn export_snapshot(
        &self,
        snapshot_id: &str,
        output_dir: &Path,
        force: bool,
    ) -> Result<(PathBuf, PathBuf), StoreError> {
        let snapshot_bytes = self
            .snapshot_artifact(snapshot_id)?
            .ok_or_else(|| StoreError::SnapshotNotFound(snapshot_id.to_string()))?;
        let graph_bytes = self
            .graph_artifact(snapshot_id)?
            .ok_or_else(|| StoreError::SnapshotNotFound(snapshot_id.to_string()))?;
        let snapshot: Snapshot = serde_json::from_slice(&snapshot_bytes)?;
        let graph: Graph = serde_json::from_slice(&graph_bytes)?;
        Ok(write_scan_output(output_dir, &snapshot, &graph, force)?)
    }

    /// Create a portable backup directory containing a consistent database
    /// copy and content-addressed artifacts.
    pub fn backup(&self, destination: &Path) -> Result<(), StoreError> {
        if destination.exists() && !destination.is_dir() {
            return Err(StoreError::Io {
                path: destination.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "backup destination is not a directory",
                ),
            });
        }
        fs::create_dir_all(destination).map_err(|source| StoreError::Io {
            path: destination.to_path_buf(),
            source,
        })?;
        self.connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        let destination_db = destination.join("workspace.db");
        fs::copy(&self.db_path, &destination_db).map_err(|source| StoreError::Io {
            path: destination_db,
            source,
        })?;
        let destination_artifacts = destination.join("artifacts");
        if destination_artifacts.exists() {
            fs::remove_dir_all(&destination_artifacts).map_err(|source| StoreError::Io {
                path: destination_artifacts.clone(),
                source,
            })?;
        }
        copy_directory(&self.artifacts_dir, &destination_artifacts)?;
        Ok(())
    }
}

fn copy_directory(source: &Path, destination: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(destination).map_err(|error| StoreError::Io {
        path: destination.to_path_buf(),
        source: error,
    })?;
    for entry in fs::read_dir(source).map_err(|error| StoreError::Io {
        path: source.to_path_buf(),
        source: error,
    })? {
        let entry = entry.map_err(|error| StoreError::Io {
            path: source.to_path_buf(),
            source: error,
        })?;
        let path = entry.path();
        let target = destination.join(entry.file_name());
        if path.is_dir() {
            copy_directory(&path, &target)?;
        } else {
            fs::copy(&path, &target).map_err(|error| StoreError::Io {
                path: target,
                source: error,
            })?;
        }
    }
    Ok(())
}

fn schema_version(connection: &Connection) -> Result<i64, StoreError> {
    let version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    Ok(version)
}

fn migrate(connection: &Connection) -> Result<(), StoreError> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS artifacts (
            digest TEXT PRIMARY KEY,
            media_type TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS snapshots (
            snapshot_id TEXT PRIMARY KEY,
            schema_version TEXT NOT NULL,
            profile TEXT NOT NULL,
            repository_root_name TEXT NOT NULL,
            commit_sha TEXT,
            created_at TEXT NOT NULL,
            completeness TEXT NOT NULL,
            file_count INTEGER NOT NULL,
            symbol_count INTEGER NOT NULL,
            import_count INTEGER NOT NULL,
            reference_count INTEGER NOT NULL,
            bridge_count INTEGER NOT NULL,
            snapshot_sha256 TEXT NOT NULL,
            graph_sha256 TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS snapshot_artifacts (
            snapshot_id TEXT NOT NULL,
            role TEXT NOT NULL,
            digest TEXT NOT NULL,
            PRIMARY KEY (snapshot_id, role),
            FOREIGN KEY (snapshot_id) REFERENCES snapshots(snapshot_id) ON DELETE CASCADE,
            FOREIGN KEY (digest) REFERENCES artifacts(digest)
        );
        CREATE TABLE IF NOT EXISTS parse_cache (
            path TEXT NOT NULL,
            content_sha256 TEXT NOT NULL,
            language_id TEXT NOT NULL,
            parser_version TEXT NOT NULL,
            engine_version TEXT NOT NULL,
            payload TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (path, content_sha256, language_id, parser_version, engine_version)
        );",
    )?;
    let current = schema_version(connection)?;
    if current > WORKSPACE_SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchema {
            found: current,
            supported: WORKSPACE_SCHEMA_VERSION,
        });
    }
    if current < 1 {
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        connection.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
            params![now],
        )?;
    }
    if current < 2 {
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        connection.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?1)",
            params![now],
        )?;
    }
    Ok(())
}

impl ParseCache for Workspace {
    fn get(&mut self, key: &ParseCacheKey) -> Option<ParseOutput> {
        let payload: String = self
            .connection
            .query_row(
                "SELECT payload FROM parse_cache
                 WHERE path = ?1 AND content_sha256 = ?2 AND language_id = ?3
                   AND parser_version = ?4 AND engine_version = ?5",
                params![
                    key.path,
                    key.content_sha256,
                    key.language_id,
                    key.parser_version,
                    key.engine_version
                ],
                |row| row.get(0),
            )
            .ok()?;
        serde_json::from_str(&payload).ok()
    }

    fn put(&mut self, key: ParseCacheKey, output: &ParseOutput) {
        let Ok(payload) = serde_json::to_string(output) else {
            return;
        };
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let _ = self.connection.execute(
            "INSERT INTO parse_cache
                (path, content_sha256, language_id, parser_version, engine_version, payload, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(path, content_sha256, language_id, parser_version, engine_version)
             DO UPDATE SET payload = excluded.payload, created_at = excluded.created_at",
            params![
                key.path,
                key.content_sha256,
                key.language_id,
                key.parser_version,
                key.engine_version,
                payload,
                now
            ],
        );
    }
}

/// Group artifact references for inspection without exposing internals.
pub fn artifact_map(workspace: &Workspace) -> Result<BTreeMap<String, String>, StoreError> {
    let mut statement = workspace
        .connection
        .prepare("SELECT digest, media_type FROM artifacts ORDER BY digest")?;
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let mut map = BTreeMap::new();
    for row in rows {
        let (digest, media): (String, String) = row?;
        map.insert(digest, media);
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcara_semantic::{
        compute_exclusions_sha256, compute_file_manifest_sha256, compute_snapshot_id,
        AnalysisMetadata, FileRecord, Inventory, ParseStatus, Producer, RepositoryIdentity,
        ScanPolicy, Snapshot, SnapshotArtifacts, SCHEMA_VERSION,
    };

    fn sample() -> (Snapshot, Graph) {
        let file = FileRecord {
            file_id: pcara_semantic::stable_id("file", &["app.py"]),
            path: "app.py".to_string(),
            content_sha256: pcara_semantic::sha256_hex(b"x = 1\n"),
            size_bytes: 6,
            language: Some("python".to_string()),
            generated: Some(false),
            vendored: false,
            parse_status: ParseStatus::Parsed,
            parse_errors: vec![],
        };
        let files = vec![file];
        let policy = ScanPolicy {
            profile_id: "default".to_string(),
            exclusions_sha256: compute_exclusions_sha256(&[]),
            max_file_size_bytes: 1024,
            follow_symlinks: false,
            include_hidden: false,
            excluded_directory_names: vec![],
        };
        let languages = vec![];
        let snapshot_id = compute_snapshot_id(&files, "default", &policy, &languages);
        let manifest = compute_file_manifest_sha256(&files);
        let mut snapshot = Snapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            snapshot_id,
            producer: Producer::default(),
            repository: RepositoryIdentity {
                root_name: "fixture".to_string(),
                vcs: "none".to_string(),
                origin: None,
                commit_sha: None,
                tree_hash: None,
                dirty: None,
            },
            profile: "default".to_string(),
            policy,
            created_at: "2026-12-14T00:00:00Z".to_string(),
            inventory: Inventory::compute(&files, &[], &[], &[], &languages),
            artifacts: SnapshotArtifacts {
                graph_sha256: format!("sha256:{}", "0".repeat(64)),
                file_manifest_sha256: manifest,
            },
            analysis: AnalysisMetadata {
                engine_version: pcara_semantic::ENGINE_VERSION.to_string(),
                parser_versions: vec![],
            },
            files,
            symbols: vec![],
            imports: vec![],
            references: vec![],
            bridges: vec![],
            packages: vec![],
            languages,
            diagnostics: vec![],
            exclusions: vec![],
            limitations: vec![],
        };
        let graph = pcara_graph::build(&snapshot);
        let bytes = canonical_json_bytes(&graph).expect("serialize graph");
        snapshot.artifacts.graph_sha256 = artifact_digest(&bytes);
        (snapshot, graph)
    }

    #[test]
    fn stores_exports_and_verifies_immutably() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace = Workspace::at_repo(temp.path()).expect("open");
        let (snapshot, graph) = sample();
        let record = workspace.store_scan(&snapshot, &graph).expect("store");
        assert!(record.snapshot_artifact.starts_with("sha256:"));
        assert!(temp
            .path()
            .join(".pcara/artifacts/sha256")
            .read_dir()
            .is_ok());

        let info = workspace.inspect().expect("inspect");
        assert_eq!(info.snapshot_count, 1);
        assert_eq!(info.artifact_count, 2);
        assert_eq!(info.snapshots[0].snapshot_id, snapshot.snapshot_id);

        let report = workspace.verify().expect("verify");
        assert!(report.ok, "{:?}", report.errors);
        assert_eq!(report.checked_snapshots, 1);
        assert_eq!(report.checked_artifacts, 2);

        let again = workspace.store_scan(&snapshot, &graph).expect("idempotent");
        assert_eq!(record.snapshot_sha256, again.snapshot_sha256);
    }

    #[test]
    fn backs_up_and_exports_snapshot_without_services() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace = Workspace::at_repo(&temp.path().join("repo")).expect("open");
        let (snapshot, graph) = sample();
        workspace.store_scan(&snapshot, &graph).expect("store");
        let backup_dir = temp.path().join("backup");
        workspace.backup(&backup_dir).expect("backup");
        let backup = Workspace::open_dir(&backup_dir).expect("open backup");
        let report = backup.verify().expect("verify backup");
        assert!(report.ok, "{:?}", report.errors);

        let out = temp.path().join("export");
        let (snapshot_path, graph_path) = backup
            .export_snapshot(&snapshot.snapshot_id, &out, false)
            .expect("export");
        assert!(snapshot_path.exists());
        assert!(graph_path.exists());
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(snapshot_path).expect("read")).expect("json");
        assert_eq!(value["snapshot_id"], snapshot.snapshot_id);
    }

    #[test]
    fn detects_corrupted_artifact() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace = Workspace::at_repo(temp.path()).expect("open");
        let (snapshot, graph) = sample();
        let record = workspace.store_scan(&snapshot, &graph).expect("store");
        let hex = record
            .snapshot_artifact
            .strip_prefix("sha256:")
            .expect("digest");
        let artifact = temp
            .path()
            .join(".pcara/artifacts/sha256")
            .join(&hex[..2])
            .join(hex);
        fs::write(&artifact, b"corrupted").expect("corrupt");
        let report = workspace.verify().expect("verify");
        assert!(!report.ok);
        assert!(report.errors.iter().any(|error| error.contains("mismatch")));
    }
}
