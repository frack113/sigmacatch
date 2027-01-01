// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Files replaced by a rename: a reader never sees a partial file, and an
//! interrupted write leaves the previous file or no file at all, never a
//! truncated one.

use crate::{RepoError, Result};
use std::io::Write;
use std::path::{Path, PathBuf};

/// A file written next to the place it will take. [`StagedFile::commit`]
/// renames it over the final path; dropping an uncommitted file removes it.
pub(crate) struct StagedFile {
    final_path: PathBuf,
    temp_path: Option<PathBuf>,
    file: Option<std::fs::File>,
}

impl StagedFile {
    /// Create the temporary sibling of `final_path` (`.tmp-<pid>-<nanos>`
    /// suffix, so two writers never share a name).
    pub(crate) fn new(final_path: &Path) -> Result<Self> {
        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let name = final_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_name = format!("{name}.tmp-{}-{nanos}", std::process::id());
        let temp_path = final_path.with_file_name(temp_name);
        let file = std::fs::File::create(&temp_path)?;
        Ok(Self {
            final_path: final_path.to_path_buf(),
            temp_path: Some(temp_path),
            file: Some(file),
        })
    }

    /// Write `bytes` and flush them to the disk.
    pub(crate) fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| RepoError::State("staged file is already closed".to_string()))?;
        let failed = |e: std::io::Error| {
            RepoError::Io(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", self.final_path.display()),
            ))
        };
        file.write_all(bytes).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        Ok(())
    }

    /// Rename the temporary file over the final path.
    pub(crate) fn commit(mut self) -> Result<PathBuf> {
        let temp_path = self
            .temp_path
            .take()
            .ok_or_else(|| RepoError::State("staged file is already committed".to_string()))?;
        // Closing first, so Windows allows the rename of a no longer open file.
        self.file = None;
        match std::fs::rename(&temp_path, &self.final_path) {
            Ok(()) => Ok(self.final_path.clone()),
            Err(e) => {
                // The final file is untouched (a rename is atomic); the
                // temporary one is an abandoned write.
                let _ = std::fs::remove_file(&temp_path);
                Err(e.into())
            }
        }
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        // An uncommitted file is an abandoned partial write.
        if let Some(temp_path) = &self.temp_path {
            let _ = std::fs::remove_file(temp_path);
        }
    }
}

/// Write `bytes` to `path` through a temporary sibling and a rename.
pub(crate) fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut staged = StagedFile::new(path)?;
    staged.write_all(bytes)?;
    staged.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The content lands whole, under the final name, and no temporary file
    /// is left behind.
    #[test]
    fn replace_file_leaves_no_temporary_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state");
        std::fs::write(&path, b"old\n").unwrap();

        replace_file(&path, b"new\n").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new\n");
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, [std::ffi::OsString::from("state")]);
    }

    /// A file that is never committed removes its temporary sibling.
    #[test]
    fn an_abandoned_file_removes_its_temporary_sibling() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state");

        {
            let mut staged = StagedFile::new(&path).unwrap();
            staged.write_all(b"partial").unwrap();
        }

        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
