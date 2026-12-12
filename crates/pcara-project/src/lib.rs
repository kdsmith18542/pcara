//! Repository discovery, exclusions, hashing and snapshot input identity.
//!
//! Discovery is passive: it reads files and ignore files but never executes a
//! repository script, hook or build tool. Symlinks are not followed by
//! default, and every path that discovery prunes is recorded.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ignore::WalkBuilder;
use pcara_language::{detect, LanguageDefinition};
use pcara_semantic::{
    compute_snapshot_id, sha256_hex, Diagnostic, ExcludedKind, ExcludedRegion, FileRecord,
    ParseStatus, RepositoryIdentity, Severity,
};

/// Default upper bound for a single file. Larger files are pruned and recorded.
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 2 * 1024 * 1024;

/// Directories that are never analysed. Matching is by exact lower-case name
/// and applies to any depth in the tree.
pub const DEFAULT_EXCLUDED_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".pcara",
    ".svn",
    ".venv",
    ".vscode",
    ".idea",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "env",
    "node_modules",
    "target",
    "third_party",
    "third-party",
    "vendor",
    "vendored",
    "venv",
];

#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    pub profile: String,
    pub max_file_size_bytes: u64,
    pub follow_symlinks: bool,
    pub include_hidden: bool,
    pub excluded_directory_names: Vec<String>,
    /// Absolute paths that must not be discovered. The CLI uses this to keep a
    /// scan output directory out of its own input when it lives in the
    /// repository. Paths equal to or above the repository root are ignored.
    pub excluded_absolute_paths: Vec<PathBuf>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            profile: "default".to_string(),
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            follow_symlinks: false,
            include_hidden: false,
            excluded_directory_names: DEFAULT_EXCLUDED_DIRECTORIES
                .iter()
                .map(|name| (*name).to_string())
                .collect(),
            excluded_absolute_paths: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiscoveredFile {
    /// Repository-relative POSIX path.
    pub relative_path: String,
    pub absolute_path: PathBuf,
    /// Exact bytes for supported languages; `None` for inventory-only files.
    pub content: Option<Vec<u8>>,
    pub content_sha256: String,
    pub size_bytes: u64,
    pub language: Option<&'static LanguageDefinition>,
    pub generated: Option<bool>,
    pub vendored: bool,
}

#[derive(Clone, Debug)]
pub struct DiscoveredProject {
    pub root: PathBuf,
    pub root_name: String,
    pub repository: RepositoryIdentity,
    pub files: Vec<DiscoveredFile>,
    pub exclusions: Vec<ExcludedRegion>,
    pub diagnostics: Vec<Diagnostic>,
}

impl DiscoveredProject {
    /// Build the immutable file inventory part of a snapshot. Parsing is added
    /// later by the engine; inventory-only files are marked `skipped`.
    pub fn file_records(&self) -> Vec<FileRecord> {
        self.files
            .iter()
            .map(|file| {
                let file_id = pcara_semantic::stable_id("file", &[&file.relative_path]);
                FileRecord {
                    file_id,
                    path: file.relative_path.clone(),
                    content_sha256: file.content_sha256.clone(),
                    size_bytes: file.size_bytes,
                    language: file.language.map(|language| language.id.to_string()),
                    generated: file.generated,
                    vendored: file.vendored,
                    parse_status: if file.language.is_some() {
                        ParseStatus::Parsed
                    } else {
                        ParseStatus::Skipped
                    },
                    parse_errors: Vec::new(),
                }
            })
            .collect()
    }

    pub fn snapshot_id(&self, profile: &str) -> String {
        compute_snapshot_id(&self.file_records(), profile)
    }
}

/// Discover a local directory. The returned files are sorted by path.
pub fn discover(
    path: &Path,
    config: &DiscoveryConfig,
) -> Result<DiscoveredProject, DiscoveryError> {
    let root = path
        .canonicalize()
        .map_err(|error| DiscoveryError::InvalidRoot {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
    if !root.is_dir() {
        return Err(DiscoveryError::NotADirectory(root));
    }

    let root_name = root
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| root.display().to_string());

    let exclusions = Arc::new(Mutex::new(Vec::<ExcludedRegion>::new()));
    let diagnostics = Arc::new(Mutex::new(Vec::<Diagnostic>::new()));

    let mut builder = WalkBuilder::new(&root);
    builder
        .hidden(false)
        .parents(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .follow_links(config.follow_symlinks)
        .require_git(false);

    let filter_exclusions = Arc::clone(&exclusions);
    let filter_root = root.clone();
    let excluded_names: BTreeSet<String> = config
        .excluded_directory_names
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let include_hidden = config.include_hidden;
    let follow_symlinks = config.follow_symlinks;
    let excluded_absolute_paths: Vec<PathBuf> = config
        .excluded_absolute_paths
        .iter()
        .filter(|path| path.starts_with(&root) && path.as_path() != root.as_path())
        .cloned()
        .collect();

    // Record the policy exclusion even when the directory does not exist yet,
    // so the first scan and a later forced scan produce the same snapshot.
    for path in &excluded_absolute_paths {
        if let Ok(relative) = path.strip_prefix(&root) {
            if let Some(relative) = path_to_posix(relative) {
                push_exclusion(
                    &exclusions,
                    &relative,
                    ExcludedKind::Directory,
                    "scan output path (excluded to keep snapshots reproducible)",
                );
            }
        }
    }

    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let relative = relative_path(&filter_root, entry.path());
        let name = entry.file_name().to_string_lossy();
        let lower = name.to_ascii_lowercase();
        let file_type = entry.file_type();

        if excluded_absolute_paths
            .iter()
            .any(|excluded| entry.path().starts_with(excluded))
        {
            let kind = if file_type.is_some_and(|kind| kind.is_dir()) {
                ExcludedKind::Directory
            } else {
                ExcludedKind::File
            };
            push_exclusion(
                &filter_exclusions,
                &relative,
                kind,
                "scan output path (excluded to keep snapshots reproducible)",
            );
            return false;
        }

        if !include_hidden && name.starts_with('.') {
            let kind = if file_type.is_some_and(|kind| kind.is_dir()) {
                ExcludedKind::Directory
            } else {
                ExcludedKind::File
            };
            push_exclusion(
                &filter_exclusions,
                &relative,
                kind,
                "hidden path (policy; use --include-hidden to include)",
            );
            return false;
        }

        if file_type.is_some_and(|kind| kind.is_symlink()) && !follow_symlinks {
            push_exclusion(
                &filter_exclusions,
                &relative,
                ExcludedKind::Symlink,
                "symbolic link not followed (policy; use --follow-symlinks to opt in)",
            );
            return false;
        }

        if file_type.is_some_and(|kind| kind.is_dir()) && excluded_names.contains(&lower) {
            push_exclusion(
                &filter_exclusions,
                &relative,
                ExcludedKind::Directory,
                format!("excluded directory name: {name}"),
            );
            return false;
        }

        true
    });

    let mut files = Vec::new();

    for entry in builder.build() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                push_diagnostic(
                    &diagnostics,
                    Severity::Warning,
                    "discovery.walk_error",
                    format!("failed to walk repository entry: {error}"),
                    None,
                );
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }

        let absolute_path = entry.path().to_path_buf();
        if config.follow_symlinks {
            match absolute_path.canonicalize() {
                Ok(canonical) if canonical.starts_with(&root) => {}
                Ok(_) => {
                    let relative = relative_path(&root, &absolute_path);
                    push_exclusion(
                        &exclusions,
                        &relative,
                        ExcludedKind::Symlink,
                        "symbolic link resolves outside the repository root",
                    );
                    continue;
                }
                Err(error) => {
                    push_diagnostic(
                        &diagnostics,
                        Severity::Warning,
                        "discovery.symlink_error",
                        format!("could not resolve symbolic link: {error}"),
                        Some(relative_path(&root, &absolute_path)),
                    );
                    continue;
                }
            }
        }

        let relative = match entry.path().strip_prefix(&root) {
            Ok(relative) => relative,
            Err(_) => continue,
        };
        let Some(relative) = path_to_posix(relative) else {
            push_exclusion(
                &exclusions,
                &relative_path(&root, &absolute_path),
                ExcludedKind::File,
                "path is not valid UTF-8",
            );
            continue;
        };

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                push_exclusion(
                    &exclusions,
                    &relative,
                    ExcludedKind::File,
                    format!("metadata read failed: {error}"),
                );
                continue;
            }
        };
        let size_bytes = metadata.len();
        if size_bytes > config.max_file_size_bytes {
            push_exclusion(
                &exclusions,
                &relative,
                ExcludedKind::File,
                format!(
                    "file exceeds max size ({} > {} bytes)",
                    size_bytes, config.max_file_size_bytes
                ),
            );
            continue;
        }

        let content = match fs::read(&absolute_path) {
            Ok(content) => content,
            Err(error) => {
                push_exclusion(
                    &exclusions,
                    &relative,
                    ExcludedKind::File,
                    format!("read failed: {error}"),
                );
                continue;
            }
        };
        let content_sha256 = sha256_hex(&content);
        let language = detect(&relative);
        let filename = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let generated = is_generated(&filename, &relative);

        files.push(DiscoveredFile {
            relative_path: relative,
            absolute_path,
            content: (language.is_some() || is_build_manifest(&filename)).then_some(content),
            content_sha256,
            size_bytes,
            language,
            generated: Some(generated),
            vendored: is_vendored(&filename),
        });
    }

    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let mut exclusions = take_mutex(exclusions);
    exclusions.sort_by(|a, b| {
        (a.path.as_str(), a.kind.as_str(), a.reason.as_str()).cmp(&(
            b.path.as_str(),
            b.kind.as_str(),
            b.reason.as_str(),
        ))
    });
    exclusions.dedup_by(|a, b| {
        a.path == b.path && a.kind.as_str() == b.kind.as_str() && a.reason == b.reason
    });
    let diagnostics = take_mutex(diagnostics);

    let repository = repository_identity(&root, root_name);

    Ok(DiscoveredProject {
        root,
        root_name: repository.root_name.clone(),
        repository,
        files,
        exclusions,
        diagnostics,
    })
}

fn take_mutex<T: Clone>(mutex: Arc<Mutex<Vec<T>>>) -> Vec<T> {
    match Arc::try_unwrap(mutex) {
        Ok(mutex) => mutex.into_inner().unwrap_or_default(),
        Err(mutex) => mutex.lock().map(|guard| guard.clone()).unwrap_or_default(),
    }
}

fn push_exclusion(
    exclusions: &Arc<Mutex<Vec<ExcludedRegion>>>,
    path: &str,
    kind: ExcludedKind,
    reason: impl Into<String>,
) {
    if let Ok(mut guard) = exclusions.lock() {
        guard.push(ExcludedRegion {
            path: path.to_string(),
            kind,
            reason: reason.into(),
        });
    }
}

fn push_diagnostic(
    diagnostics: &Arc<Mutex<Vec<Diagnostic>>>,
    severity: Severity,
    code: &str,
    message: impl Into<String>,
    path: Option<String>,
) {
    if let Ok(mut guard) = diagnostics.lock() {
        guard.push(Diagnostic::new(severity, code, message, path, None));
    }
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .ok()
        .and_then(path_to_posix)
        .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"))
}

fn path_to_posix(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(part.to_str()?.to_string()),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn is_generated(filename: &str, full_path: &str) -> bool {
    let lower = full_path.to_ascii_lowercase();
    let generated_dir = ["/generated/", "/gen/", "/__generated__/"]
        .iter()
        .any(|segment| lower.contains(segment));
    generated_dir
        || filename.contains(".generated.")
        || filename.ends_with("_pb2.py")
        || filename.ends_with(".pb.ts")
        || filename.ends_with(".g.ts")
}

/// Build manifests whose content the engine reads after discovery
/// (schema 0.2.0: Cargo manifests only).
pub fn is_build_manifest(lowercase_file_name: &str) -> bool {
    lowercase_file_name == "cargo.toml"
}

fn is_vendored(filename: &str) -> bool {
    filename.ends_with(".min.js") || filename.ends_with(".min.css")
}

fn repository_identity(root: &Path, root_name: String) -> RepositoryIdentity {
    match git_revision(root) {
        Some(revision) => RepositoryIdentity {
            root_name,
            vcs: "git".to_string(),
            revision: Some(revision),
            dirty: None,
        },
        None => RepositoryIdentity {
            root_name,
            vcs: "none".to_string(),
            revision: None,
            dirty: None,
        },
    }
}

/// Read a Git revision without invoking Git. Supports a normal `.git`
/// directory, a `.git` file (worktree/submodule) and packed refs. Dirty state
/// is intentionally unknown in Phase 1. Only the scan root is inspected so
/// fixtures inside a larger repository keep deterministic snapshots.
fn git_revision(root: &Path) -> Option<String> {
    git_revision_at(root)
}

fn git_revision_at(root: &Path) -> Option<String> {
    let dot_git = root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let contents = fs::read_to_string(&dot_git).ok()?;
        let target = contents.trim().strip_prefix("gitdir:")?.trim();
        let target = Path::new(target);
        if target.is_absolute() {
            target.to_path_buf()
        } else {
            root.join(target)
        }
    } else {
        return None;
    };

    let common_dir = fs::read_to_string(git_dir.join("commondir"))
        .ok()
        .map(|contents| {
            let path = Path::new(contents.trim());
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                git_dir.join(path)
            }
        })
        .unwrap_or_else(|| git_dir.clone());

    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    if let Some(reference) = head.strip_prefix("ref:") {
        let reference = reference.trim();
        for base in [&common_dir, &git_dir] {
            if let Ok(value) = fs::read_to_string(base.join(reference)) {
                return Some(value.trim().to_string());
            }
        }
        if let Ok(packed) = fs::read_to_string(common_dir.join("packed-refs")) {
            for line in packed.lines() {
                if line.starts_with('#') || line.starts_with('^') {
                    continue;
                }
                if let Some((sha, name)) = line.split_once(' ') {
                    if name.trim() == reference {
                        return Some(sha.to_string());
                    }
                }
            }
        }
        None
    } else if head.len() >= 40 && head.chars().all(|character| character.is_ascii_hexdigit()) {
        Some(head.to_string())
    } else {
        None
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("invalid repository root {path}: {message}")]
    InvalidRoot { path: PathBuf, message: String },
    #[error("repository root is not a directory: {0}")]
    NotADirectory(PathBuf),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        let mut file = fs::File::create(path).expect("create file");
        file.write_all(contents.as_bytes()).expect("write file");
    }

    #[test]
    fn discovers_supported_files_and_records_exclusions() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("pkg/module.py"), "def f():\n    pass\n");
        write(&root.join("README.md"), "# hello\n");
        write(&root.join("vendored/lib.py"), "def hidden():\n    pass\n");
        write(&root.join(".hidden.py"), "def hidden():\n    pass\n");

        let project = discover(root, &DiscoveryConfig::default()).expect("discover");
        let paths: Vec<&str> = project
            .files
            .iter()
            .map(|file| file.relative_path.as_str())
            .collect();
        assert_eq!(paths, vec!["README.md", "pkg/module.py"]);
        assert!(project
            .exclusions
            .iter()
            .any(|exclusion| exclusion.path == "vendored"));
        assert!(project
            .exclusions
            .iter()
            .any(|exclusion| exclusion.path == ".hidden.py"));
    }

    #[test]
    fn rejects_symlinks_by_default() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("real.py"), "x = 1\n");
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("real.py"), root.join("link.py")).expect("symlink");

        let project = discover(root, &DiscoveryConfig::default()).expect("discover");
        assert_eq!(project.files.len(), 1);
        #[cfg(unix)]
        assert!(project.exclusions.iter().any(
            |exclusion| exclusion.path == "link.py" && exclusion.kind == ExcludedKind::Symlink
        ));
    }

    #[test]
    fn respects_gitignore_rules_without_requiring_a_git_repository() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join(".gitignore"), "ignored/\n");
        write(&root.join("kept.py"), "x = 1\n");
        write(&root.join("ignored/skip.py"), "x = 2\n");

        let project = discover(root, &DiscoveryConfig::default()).expect("discover");
        let paths: Vec<&str> = project
            .files
            .iter()
            .map(|file| file.relative_path.as_str())
            .collect();
        assert_eq!(paths, vec!["kept.py"]);
    }

    #[test]
    fn max_size_is_enforced_and_recorded() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("large.py"), "x = 1\n".repeat(100).as_str());
        let config = DiscoveryConfig {
            max_file_size_bytes: 10,
            ..DiscoveryConfig::default()
        };
        let project = discover(root, &config).expect("discover");
        assert!(project.files.is_empty());
        assert!(
            project
                .exclusions
                .iter()
                .any(|exclusion| exclusion.path == "large.py"
                    && exclusion.reason.contains("max size"))
        );
    }

    #[test]
    fn generated_detection_uses_repository_relative_paths() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().join("generated").join("repo");
        write(&root.join("app.py"), "x = 1\n");
        write(&root.join("src/generated/api.py"), "x = 2\n");

        let project = discover(&root, &DiscoveryConfig::default()).expect("discover");
        let generated: Vec<(&str, Option<bool>)> = project
            .files
            .iter()
            .map(|file| (file.relative_path.as_str(), file.generated))
            .collect();
        assert_eq!(
            generated,
            vec![
                ("app.py", Some(false)),
                ("src/generated/api.py", Some(true))
            ]
        );
    }
}
