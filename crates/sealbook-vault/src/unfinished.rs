//! What is being written where the person chose, removed unless it is finished.
//!
//! A lock drops the work where it stands and a crash does not even do that, so
//! until it is finished it has a hidden name of its own and is noted in the
//! account's folder. The next start removes whatever is still noted.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::store::write_atomic;
use crate::VaultError;

/// In the account's folder: the paths of what is not finished.
const NOTES_FILE: &str = "unfinished.json";
const SUFFIX: &str = ".part";

pub(crate) struct Unfinished {
    path: PathBuf,
    noted_in: Option<PathBuf>,
    finished: bool,
}

impl Unfinished {
    /// Picks a path in `dir` for the caller to make a file or folder at. It is
    /// noted in the account folder `noted_in`, unless a start clears `dir` anyway.
    pub(crate) fn start(dir: &Path, noted_in: Option<&Path>) -> Result<Self, VaultError> {
        let path = dir.join(format!(".{}{SUFFIX}", Uuid::new_v4()));
        // The notes are JSON, which cannot hold a path that is not Unicode.
        let noted_in = noted_in.filter(|_| path.to_str().is_some());
        if let Some(account_dir) = noted_in {
            let mut noted = read(account_dir);
            noted.push(path.clone());
            write(account_dir, &noted)?;
        }
        Ok(Self {
            path,
            noted_in: noted_in.map(Path::to_path_buf),
            finished: false,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn finish(mut self, destination: &Path) -> io::Result<()> {
        fs::rename(&self.path, destination)?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        let settled = self.finished || remove(&self.path);
        if let (true, Some(account_dir)) = (settled, &self.noted_in) {
            // A note left behind names a path that is gone.
            let _ = keep(account_dir, |path| path != self.path);
        }
    }
}

/// Removes what the account in `account_dir` had not finished when the app last
/// stopped.
pub(crate) fn clear(account_dir: &Path) {
    // The notes are a plain file, so only a name made here is ever removed.
    let _ = keep(account_dir, |path| is_unfinished(path) && !remove(path));
}

fn is_unfinished(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix('.')?.strip_suffix(SUFFIX))
        .is_some_and(|id| Uuid::parse_str(id).is_ok())
}

/// Whether `path` is now gone. On a disk that is not connected it may not be.
fn remove(path: &Path) -> bool {
    if !path.parent().is_some_and(Path::exists) {
        return false;
    }
    let removed = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) => Err(error),
    };
    match removed {
        Ok(()) => true,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

fn read(account_dir: &Path) -> Vec<PathBuf> {
    fs::read(account_dir.join(NOTES_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn write(account_dir: &Path, noted: &[PathBuf]) -> Result<(), VaultError> {
    let bytes = serde_json::to_vec(noted).map_err(|error| VaultError::File(error.to_string()))?;
    Ok(write_atomic(&account_dir.join(NOTES_FILE), &bytes)?)
}

fn keep(account_dir: &Path, wanted: impl Fn(&Path) -> bool) -> Result<(), VaultError> {
    let noted = read(account_dir);
    let left: Vec<PathBuf> = noted.iter().filter(|path| wanted(path)).cloned().collect();
    if left.len() == noted.len() {
        return Ok(());
    }
    if left.is_empty() {
        return fs::remove_file(account_dir.join(NOTES_FILE))
            .map_err(|error| VaultError::File(error.to_string()));
    }
    write(account_dir, &left)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As a crash leaves it: nothing is dropped.
    fn abandon(dir: &Path, account_dir: &Path) -> PathBuf {
        let unfinished = Unfinished::start(dir, Some(account_dir)).unwrap();
        let path = unfinished.path().to_path_buf();
        std::mem::forget(unfinished);
        path
    }

    #[test]
    fn what_a_crash_left_is_removed_at_the_next_start() {
        let (account, chosen) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let file = abandon(chosen.path(), account.path());
        fs::write(&file, b"half").unwrap();
        let folder = abandon(chosen.path(), account.path());
        fs::create_dir_all(folder.join("media")).unwrap();
        fs::write(folder.join("media/a.jpg"), b"x").unwrap();
        let theirs = chosen.path().join("mine.txt");
        fs::write(&theirs, b"kept").unwrap();

        clear(account.path());

        let left: Vec<_> = fs::read_dir(chosen.path()).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        assert!(theirs.exists());
        assert!(!account.path().join(NOTES_FILE).exists());
    }

    #[test]
    fn finishing_or_failing_leaves_no_note() {
        let (account, chosen) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let done = Unfinished::start(chosen.path(), Some(account.path())).unwrap();
        fs::write(done.path(), b"whole").unwrap();
        let failed = Unfinished::start(chosen.path(), Some(account.path())).unwrap();
        fs::write(failed.path(), b"half").unwrap();
        assert_eq!(read(account.path()).len(), 2);

        let destination = chosen.path().join("whole.txt");
        done.finish(&destination).unwrap();
        drop(failed);

        assert!(!account.path().join(NOTES_FILE).exists());
        assert_eq!(fs::read_dir(chosen.path()).unwrap().count(), 1);
        clear(account.path());
        assert_eq!(fs::read(&destination).unwrap(), b"whole");
    }

    #[test]
    fn a_note_of_any_other_name_removes_nothing() {
        let (account, chosen) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let theirs = [".notes.part", "whole.txt", "folder"].map(|name| chosen.path().join(name));
        for path in &theirs {
            fs::write(path, b"kept").unwrap();
        }
        write(account.path(), &theirs).unwrap();

        clear(account.path());

        assert!(theirs.iter().all(|path| path.exists()));
        assert!(!account.path().join(NOTES_FILE).exists());
    }

    #[test]
    fn a_disk_that_is_not_connected_is_tried_again() {
        let (account, disk) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mount = disk.path().join("disk");
        fs::create_dir(&mount).unwrap();
        let file = abandon(&mount, account.path());
        fs::write(&file, b"half").unwrap();
        let away = disk.path().join("away");
        fs::rename(&mount, &away).unwrap();

        clear(account.path());
        assert_eq!(read(account.path()).len(), 1);

        fs::rename(&away, &mount).unwrap();
        clear(account.path());
        assert!(!file.exists());
        assert!(!account.path().join(NOTES_FILE).exists());
    }
}
