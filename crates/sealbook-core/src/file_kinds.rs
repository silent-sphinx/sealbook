//! What a file is, judged by its name alone.

use crate::safe_file_name;

fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default()
}

/// What to call a file by its extension. The stored mime type is whatever the
/// uploading device said, so it is not trusted to decide anything.
pub fn file_kind_label(name: &str) -> &'static str {
    match extension(name).as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "heic" | "tiff" | "svg" | "nef" => {
            "Image"
        }
        "pdf" => "PDF",
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" => "Video",
        "mp3" | "wav" | "flac" | "m4a" | "ogg" | "aac" | "opus" | "amr" => "Audio",
        "zip" | "gz" | "tar" | "7z" | "rar" | "bz2" | "xz" | "dmg" | "iso" => "Archive",
        "doc" | "docx" | "odt" | "rtf" | "pages" => "Document",
        "xls" | "xlsx" | "ods" | "csv" | "numbers" => "Spreadsheet",
        "ppt" | "pptx" | "odp" | "key" => "Presentation",
        "txt" | "md" | "log" | "json" | "xml" | "yaml" | "yml" | "toml" | "rs" | "py" | "html"
        | "css" => "Text",
        "" => "File",
        _ => "File",
    }
}

/// Whether opening the file would run a program, or hand the system something
/// that acts on it: a settings profile, a disk image, a remote server or a
/// script. The person is asked first. Chosen by extension, never by the stored
/// mime type. Web pages are left out, as a browser keeps them contained.
pub fn file_runs_programs(name: &str) -> bool {
    matches!(
        extension(name).as_str(),
        "app"
            | "command"
            | "sh"
            | "exe"
            | "bat"
            | "cmd"
            | "msi"
            | "jar"
            | "apk"
            | "pkg"
            | "scr"
            | "com"
            | "ps1"
            | "vbs"
            | "workflow"
            | "action"
            | "terminal"
            | "appimage"
            | "run"
            | "dmg"
            | "deb"
            | "rpm"
            | "lnk"
            | "desktop"
            | "url"
            | "webloc"
            | "tool"
            | "mpkg"
            | "prefpane"
            | "fileloc"
            | "inetloc"
            | "js"
            | "jse"
            | "vbe"
            | "wsf"
            | "wsh"
            | "hta"
            | "reg"
            | "cpl"
            | "pif"
            | "msp"
            | "msix"
            | "msixbundle"
            | "appx"
            | "appxbundle"
            | "application"
            | "scf"
            | "jnlp"
            | "psm1"
            | "mobileconfig"
            | "configprofile"
            | "provisionprofile"
            | "iso"
            | "img"
            | "cdr"
            | "toast"
            | "udif"
            | "sparseimage"
            | "sparsebundle"
            | "dmgpart"
            | "vhd"
            | "vhdx"
            | "ftploc"
            | "afploc"
            | "vncloc"
            | "atloc"
            | "rdp"
            | "scpt"
            | "scptd"
            | "applescript"
            | "osax"
            | "shortcut"
            | "wflow"
            | "pyw"
            | "pyc"
            | "pyz"
            | "pyzw"
            | "xip"
            | "saver"
            | "chm"
            | "msc"
    )
}

/// `file_runs_programs` for the name the copy on disk will have, which loses trailing
/// dots and spaces and is cut when long.
pub fn file_opens_as_program(name: &str) -> bool {
    file_runs_programs(&safe_file_name(name))
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    #[uniffi::export(name = "file_kind_label")]
    pub fn file_kind_label(name: String) -> String {
        super::file_kind_label(&name).to_string()
    }

    #[uniffi::export(name = "file_runs_programs")]
    pub fn file_runs_programs(name: String) -> bool {
        super::file_runs_programs(&name)
    }

    #[uniffi::export(name = "file_opens_as_program")]
    pub fn file_opens_as_program(name: String) -> bool {
        super::file_opens_as_program(&name)
    }
}
