//! A deterministic digest of a repository's file tree.
//!
//! The worker records it in `worker-result.json` before running a command,
//! and `cryptosec audit` computes it for the tree it audits, so an attached
//! worker result can be checked against the audited source. Only `.git` is
//! left out. Symlinks are recorded by their target text and never followed.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::{io_error, CryptoSecError};

/// Version tag mixed into every tree digest, so a future change of the
/// algorithm can never collide with this one.
pub const TREE_DIGEST_VERSION: &str = "pcara-tree-v1";
/// Most entries a tree digest will read before giving up.
pub const MAX_TREE_ENTRIES: usize = 500_000;

/// SHA-256 over the sorted list of `kind digest path` lines for every entry
/// under `root`: `F` regular file (content SHA-256), `L` symlink (SHA-256 of
/// its target text), `D` directory, `O` anything else.
pub fn repository_tree_sha256(root: &Path) -> Result<String, CryptoSecError> {
    let mut lines = Vec::new();
    walk(root, "", &mut lines)?;
    lines.sort();
    let mut hasher = Sha256::new();
    hasher.update(TREE_DIGEST_VERSION.as_bytes());
    hasher.update(b"\n");
    for line in &lines {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    Ok(hex::encode(hasher.finalize()))
}

fn walk(dir: &Path, prefix: &str, lines: &mut Vec<String>) -> Result<(), CryptoSecError> {
    let entries = fs::read_dir(dir).map_err(|error| io_error(dir, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_error(dir, error))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if prefix.is_empty() && name == ".git" {
            continue;
        }
        let relative = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if lines.len() >= MAX_TREE_ENTRIES {
            return Err(CryptoSecError::Io {
                path: dir.display().to_string(),
                message: format!(
                    "repository has more than {MAX_TREE_ENTRIES} entries; its tree digest was not computed"
                ),
            });
        }
        let path = entry.path();
        let file_type = entry.file_type().map_err(|error| io_error(&path, error))?;
        if file_type.is_symlink() {
            let target = fs::read_link(&path).map_err(|error| io_error(&path, error))?;
            let digest = hex::encode(Sha256::digest(target.to_string_lossy().as_bytes()));
            lines.push(format!("L {digest} {relative}"));
        } else if file_type.is_dir() {
            lines.push(format!("D - {relative}"));
            walk(&path, &relative, lines)?;
        } else if file_type.is_file() {
            lines.push(format!("F {} {relative}", file_sha256(&path)?));
        } else {
            lines.push(format!("O - {relative}"));
        }
    }
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String, CryptoSecError> {
    let mut file = File::open(path).map_err(|error| io_error(path, error))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error(path, error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_follows_content_names_and_layout_but_not_git_or_order() {
        let a = tempfile::tempdir().expect("a");
        fs::create_dir_all(a.path().join("src")).expect("src");
        fs::write(a.path().join("src/lib.rs"), "fn main() {}").expect("lib");
        fs::write(a.path().join("Cargo.toml"), "[package]").expect("toml");
        let first = repository_tree_sha256(a.path()).expect("digest");

        // .git is ignored.
        fs::create_dir_all(a.path().join(".git")).expect("git");
        fs::write(a.path().join(".git/HEAD"), "ref").expect("head");
        assert_eq!(repository_tree_sha256(a.path()).expect("digest"), first);

        // Same tree built in another order gives the same digest.
        let b = tempfile::tempdir().expect("b");
        fs::write(b.path().join("Cargo.toml"), "[package]").expect("toml");
        fs::create_dir_all(b.path().join("src")).expect("src");
        fs::write(b.path().join("src/lib.rs"), "fn main() {}").expect("lib");
        assert_eq!(repository_tree_sha256(b.path()).expect("digest"), first);

        // A content change, a rename, a new empty directory and a symlink all change it.
        fs::write(b.path().join("src/lib.rs"), "fn main() { }").expect("edit");
        let edited = repository_tree_sha256(b.path()).expect("digest");
        assert_ne!(edited, first);
        fs::rename(b.path().join("src/lib.rs"), b.path().join("src/main.rs")).expect("rename");
        let renamed = repository_tree_sha256(b.path()).expect("digest");
        assert_ne!(renamed, edited);
        fs::create_dir_all(b.path().join("empty")).expect("empty");
        let with_dir = repository_tree_sha256(b.path()).expect("digest");
        assert_ne!(with_dir, renamed);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", b.path().join("link")).expect("link");
            assert_ne!(repository_tree_sha256(b.path()).expect("digest"), with_dir);
        }
    }
}
