//! Marking files that came from outside the machine.

use std::path::Path;

/// Marks a file or folder from outside the machine, so macOS asks before it runs
/// a program or opens a document from one. What is in a folder is not marked with
/// it. Best effort: a volume without extended attributes just goes without.
#[cfg(target_os = "macos")]
pub fn quarantine(path: &Path) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let value = format!("0081;{stamp:x};Sealbook;");
    let _ = rustix::fs::setxattr(
        path,
        "com.apple.quarantine",
        value.as_bytes(),
        rustix::fs::XattrFlags::empty(),
    );
}

/// Marks a file from outside the machine as from the internet, so Windows asks
/// before it runs a program. Best effort: the mark is a second stream of the
/// file, which only NTFS keeps.
#[cfg(windows)]
pub fn quarantine(path: &Path) {
    if path.is_dir() {
        return;
    }
    let mut mark = path.as_os_str().to_owned();
    mark.push(":Zone.Identifier");
    let _ = std::fs::write(mark, "[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn quarantine(_path: &Path) {}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    #[test]
    fn a_marked_file_keeps_the_mark_when_written_and_renamed() {
        let dir = tempfile::tempdir().unwrap();
        let (partial, whole) = (dir.path().join("partial"), dir.path().join("whole"));
        std::fs::write(&partial, b"").unwrap();
        super::quarantine(&partial);
        std::fs::write(&partial, b"content").unwrap();
        std::fs::rename(&partial, &whole).unwrap();
        let out = std::process::Command::new("/usr/bin/xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(&whole)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).starts_with("0081;"));
    }

    #[cfg(windows)]
    #[test]
    fn a_marked_file_keeps_the_mark_when_written_and_renamed() {
        let dir = tempfile::tempdir().unwrap();
        let (partial, whole) = (dir.path().join("partial"), dir.path().join("whole"));
        std::fs::write(&partial, b"").unwrap();
        super::quarantine(&partial);
        std::fs::write(&partial, b"content").unwrap();
        std::fs::rename(&partial, &whole).unwrap();
        let mut mark = whole.clone().into_os_string();
        mark.push(":Zone.Identifier");
        assert!(std::fs::read_to_string(mark).unwrap().contains("ZoneId=3"));
        assert_eq!(std::fs::read(&whole).unwrap(), b"content");
    }
}
