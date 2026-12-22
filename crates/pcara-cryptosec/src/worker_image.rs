//! Reproducible toolchain root filesystems for the worker (ADR-0027 §5).
//!
//! `docker export` of the same pinned image gives a different tar each time:
//! Docker adds files for the container (`/.dockerenv`, `/etc/hostname`,
//! `/etc/hosts`, `/etc/resolv.conf`) and stamps them with the current time.
//! A profile pins the root filesystem by SHA-256, so that digest would differ
//! on every machine. [`normalize_rootfs`] rewrites such a tar into a canonical
//! one: entries sorted by path, every timestamp zero, owner names dropped (ids
//! kept), device nodes and Docker's container files removed, and each group
//! of hard links stored once under its first path, with the others linking
//! to it. The same image then yields the same digest anywhere.
//! It reads the tar as data only and runs nothing.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{io_error, CryptoSecError};

/// Paths Docker writes into every container; never part of the image.
const CONTAINER_FILES: [&str; 4] = [".dockerenv", "etc/hostname", "etc/hosts", "etc/resolv.conf"];
/// Most entries accepted in one root filesystem.
pub const MAX_ROOTFS_ENTRIES: usize = 1_000_000;

/// What [`normalize_rootfs`] wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedRootfs {
    /// SHA-256 of the canonical tar: the value for `image.rootfs_sha256`.
    pub sha256: String,
    pub bytes: u64,
    pub entries: u64,
    /// Entries left out (container files, device nodes, FIFOs).
    pub dropped: Vec<String>,
}

#[derive(Debug, Clone)]
enum Kind {
    Directory,
    File { offset: u64, size: u64 },
    Symlink(String),
    HardLink(String),
}

#[derive(Debug, Clone)]
struct Item {
    kind: Kind,
    mode: u32,
    uid: u64,
    gid: u64,
}

fn image_error(message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::InvalidWorkerProfile(message.into())
}

/// Canonical relative path, or `None` for the archive root itself.
fn clean_path(raw: &Path) -> Result<Option<String>, CryptoSecError> {
    let mut parts = Vec::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_str().ok_or_else(|| {
                    image_error(format!(
                        "root filesystem path {} is not UTF-8",
                        raw.display()
                    ))
                })?;
                parts.push(part.to_string());
            }
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(image_error(format!(
                    "root filesystem entry {} leaves the archive",
                    raw.display()
                )))
            }
        }
    }
    Ok((!parts.is_empty()).then(|| parts.join("/")))
}

/// Rewrite an uncompressed root filesystem tar (for example `docker export`
/// of a pinned image) into the canonical form described in the module docs.
pub fn normalize_rootfs(input: &Path, output: &Path) -> Result<NormalizedRootfs, CryptoSecError> {
    let file = File::open(input).map_err(|error| io_error(input, error))?;
    let mut archive = tar::Archive::new(file);
    let mut items: BTreeMap<String, Item> = BTreeMap::new();
    let mut dropped = Vec::new();
    let entries = archive
        .entries_with_seek()
        .map_err(|error| io_error(input, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_error(input, error))?;
        if items.len() >= MAX_ROOTFS_ENTRIES {
            return Err(image_error(format!(
                "root filesystem has more than {MAX_ROOTFS_ENTRIES} entries"
            )));
        }
        let raw_path = entry
            .path()
            .map_err(|error| io_error(input, error))?
            .into_owned();
        let Some(path) = clean_path(&raw_path)? else {
            continue;
        };
        let header = entry.header();
        let mode = header.mode().map_err(|error| io_error(input, error))? & 0o7777;
        let uid = header.uid().map_err(|error| io_error(input, error))?;
        let gid = header.gid().map_err(|error| io_error(input, error))?;
        if CONTAINER_FILES.contains(&path.as_str()) {
            dropped.push(path);
            continue;
        }
        let kind = match header.entry_type() {
            tar::EntryType::Directory => Kind::Directory,
            tar::EntryType::Regular | tar::EntryType::Continuous => Kind::File {
                offset: entry.raw_file_position(),
                size: entry.size(),
            },
            tar::EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .map_err(|error| io_error(input, error))?
                    .ok_or_else(|| image_error(format!("symlink {path} has no target")))?;
                Kind::Symlink(target.to_string_lossy().into_owned())
            }
            tar::EntryType::Link => {
                let target = entry
                    .link_name()
                    .map_err(|error| io_error(input, error))?
                    .ok_or_else(|| image_error(format!("hard link {path} has no target")))?;
                let target = clean_path(&target)?
                    .ok_or_else(|| image_error(format!("hard link {path} points at the root")))?;
                Kind::HardLink(target)
            }
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                dropped.push(path);
                continue;
            }
            other => {
                return Err(image_error(format!(
                    "root filesystem entry {path} has unsupported type {other:?}"
                )))
            }
        };
        items.insert(
            path,
            Item {
                kind,
                mode,
                uid,
                gid,
            },
        );
    }
    dropped.sort();
    dropped.dedup();

    // Hard-link groups: every path sharing a file's data is stored as a link
    // to the group's first path, which holds the data. Same image, same
    // choice, whatever order the export used.
    let mut canonical: BTreeMap<String, String> = BTreeMap::new();
    for (path, item) in &items {
        if let Kind::HardLink(target) = &item.kind {
            match items.get(target).map(|target| &target.kind) {
                Some(Kind::File { .. }) => {}
                Some(_) => {
                    return Err(image_error(format!(
                        "hard link {path} must point at a regular file"
                    )))
                }
                None => {
                    return Err(image_error(format!(
                        "hard link {path} points at missing {target}"
                    )))
                }
            }
            let first = canonical
                .entry(target.clone())
                .or_insert_with(|| target.clone());
            if path < first {
                *first = path.clone();
            }
        }
    }

    // Write the canonical tar, hashing it on the way out.
    let out_file = File::create(output).map_err(|error| io_error(output, error))?;
    let mut writer = HashingWriter {
        inner: BufWriter::new(out_file),
        hasher: Sha256::new(),
        bytes: 0,
    };
    let mut source = File::open(input).map_err(|error| io_error(input, error))?;
    {
        let mut builder = tar::Builder::new(&mut writer);
        builder.mode(tar::HeaderMode::Deterministic);
        for (path, item) in &items {
            // The data file of this path's hard-link group, if it has one.
            let group_source = match &item.kind {
                Kind::HardLink(target) => Some(target.as_str()),
                Kind::File { .. } if canonical.contains_key(path) => Some(path.as_str()),
                _ => None,
            };
            let mut header = tar::Header::new_gnu();
            header.set_mtime(0);
            header.set_uid(item.uid);
            header.set_gid(item.gid);
            header.set_mode(item.mode);
            if let Some(source_path) = group_source {
                let first = &canonical[source_path];
                let source_item = &items[source_path];
                header.set_mode(source_item.mode);
                header.set_uid(source_item.uid);
                header.set_gid(source_item.gid);
                if path != first {
                    header.set_entry_type(tar::EntryType::Link);
                    header.set_size(0);
                    builder
                        .append_link(&mut header, path, first)
                        .map_err(|error| io_error(output, error))?;
                    continue;
                }
                let Kind::File { offset, size } = source_item.kind else {
                    unreachable!("hard-link sources are regular files");
                };
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(size);
                source
                    .seek(SeekFrom::Start(offset))
                    .map_err(|error| io_error(input, error))?;
                builder
                    .append_data(&mut header, path, (&mut source).take(size))
                    .map_err(|error| io_error(output, error))?;
                continue;
            }
            let kind = &item.kind;
            match kind {
                Kind::Directory => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    builder
                        .append_data(&mut header, format!("{path}/"), io::empty())
                        .map_err(|error| io_error(output, error))?;
                }
                Kind::File { offset, size } => {
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(*size);
                    source
                        .seek(SeekFrom::Start(*offset))
                        .map_err(|error| io_error(input, error))?;
                    let reader = (&mut source).take(*size);
                    builder
                        .append_data(&mut header, path, reader)
                        .map_err(|error| io_error(output, error))?;
                }
                Kind::Symlink(target) => {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    builder
                        .append_link(&mut header, path, target)
                        .map_err(|error| io_error(output, error))?;
                }
                Kind::HardLink(_) => unreachable!("hard links resolved above"),
            }
        }
        builder.finish().map_err(|error| io_error(output, error))?;
    }
    writer
        .inner
        .flush()
        .map_err(|error| io_error(output, error))?;
    Ok(NormalizedRootfs {
        sha256: hex::encode(writer.hasher.finalize()),
        bytes: writer.bytes,
        entries: items.len() as u64,
        dropped,
    })
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.bytes += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Path, type, content, mtime and link target of one test entry.
    type TestEntry<'a> = (&'a str, tar::EntryType, &'a [u8], u64, Option<&'a str>);

    fn build(entries: &[TestEntry<'_>]) -> Vec<u8> {
        let mut bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut bytes);
            for (path, kind, data, mtime, link) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(*kind);
                header.set_mode(0o755);
                header.set_mtime(*mtime);
                header.set_uid(0);
                header.set_gid(0);
                header.set_size(data.len() as u64);
                header.set_username("someone").expect("name");
                if let Some(link) = link {
                    builder.append_link(&mut header, path, link).expect("link");
                } else {
                    builder
                        .append_data(&mut header, path, *data)
                        .expect("append");
                }
            }
            builder.finish().expect("finish");
        }
        bytes
    }

    fn normalize(bytes: &[u8]) -> Result<(NormalizedRootfs, Vec<u8>), CryptoSecError> {
        let dir = tempfile::tempdir().expect("tempdir");
        let input = dir.path().join("in.tar");
        let output = dir.path().join("out.tar");
        std::fs::write(&input, bytes).expect("write");
        let result = normalize_rootfs(&input, &output)?;
        Ok((result, std::fs::read(&output).expect("read")))
    }

    #[test]
    fn same_image_different_export_gives_the_same_digest() {
        use tar::EntryType::{Char, Directory, Link, Regular, Symlink};
        let first = build(&[
            ("./", Directory, b"", 100, None),
            ("./bin/", Directory, b"", 100, None),
            ("./bin/sh", Regular, b"shell", 100, None),
            ("./bin/ls", Link, b"", 100, Some("bin/sh")),
            ("./etc/", Directory, b"", 100, None),
            ("./etc/hostname", Regular, b"abc123", 100, None),
            ("./.dockerenv", Regular, b"", 100, None),
            ("./dev/", Directory, b"", 100, None),
            ("./dev/null", Char, b"", 100, None),
            ("./lib", Symlink, b"", 100, Some("usr/lib")),
        ]);
        // Another export: other order, times and container files.
        let second = build(&[
            ("./etc/", Directory, b"", 999, None),
            ("./etc/hostname", Regular, b"def456", 999, None),
            ("./lib", Symlink, b"", 999, Some("usr/lib")),
            ("./bin/", Directory, b"", 999, None),
            ("./bin/sh", Regular, b"shell", 999, None),
            ("./bin/ls", Link, b"", 999, Some("./bin/sh")),
            ("./dev/", Directory, b"", 999, None),
        ]);
        assert_ne!(first, second);
        let (a, a_bytes) = normalize(&first).expect("first");
        let (b, b_bytes) = normalize(&second).expect("second");
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(a_bytes, b_bytes);
        assert_eq!(a.dropped, [".dockerenv", "dev/null", "etc/hostname"]);
        assert_eq!(a.entries, 6);

        // Hard links are stored once, under the group's first path; no names or times.
        let mut archive = tar::Archive::new(a_bytes.as_slice());
        let mut seen = Vec::new();
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let header = entry.header().clone();
            assert_eq!(header.mtime().expect("mtime"), 0);
            assert_eq!(header.username().expect("name"), Some(""));
            let mut data = String::new();
            entry.read_to_string(&mut data).ok();
            let mut name = entry.path().expect("path").display().to_string();
            if header.entry_type() == tar::EntryType::Link {
                let target = entry.link_name().expect("link").expect("target");
                name = format!("{name} -> {}", target.display());
            }
            seen.push((name, data));
        }
        assert_eq!(
            seen,
            [
                ("bin/".to_string(), String::new()),
                ("bin/ls".to_string(), "shell".to_string()),
                ("bin/sh -> bin/ls".to_string(), String::new()),
                ("dev/".to_string(), String::new()),
                ("etc/".to_string(), String::new()),
                ("lib".to_string(), String::new()),
            ]
        );

        // A content change changes the digest.
        let changed = build(&[("./bin/sh", Regular, b"shell2", 0, None)]);
        let base = build(&[("./bin/sh", Regular, b"shell", 0, None)]);
        assert_ne!(
            normalize(&changed).expect("changed").0.sha256,
            normalize(&base).expect("base").0.sha256
        );
    }

    #[test]
    fn escaping_paths_are_refused() {
        let mut bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut bytes);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(1);
            header.set_mode(0o644);
            // Write the name directly: the builder itself refuses `..`.
            let name = b"../escape";
            header.as_gnu_mut().expect("gnu").name[..name.len()].copy_from_slice(name);
            header.set_cksum();
            builder.append(&header, &b"x"[..]).expect("append");
            builder.finish().expect("finish");
        }
        let error = normalize(&bytes).expect_err("refused");
        assert!(error.to_string().contains("leaves the archive"), "{error}");
    }
}
