//! Opening a chat export on disk: which app wrote it, what core reads from it,
//! and where the bytes of each file it names are.
//!
//! An export is untrusted. A name inside it only ever picks a file already in
//! the export's own folder or zip, nothing is unpacked to disk, and every read
//! is bounded.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use sealbook_core::{
    chat_csv_headers, chat_csv_parse, instagram_parse, sms_conversations, telegram_parse,
    whatsapp_parse, whatsapp_title, CoreChatCsvMapping, CoreChatImport, CoreInstagramThread,
    CoreSmsMessage, SmsReader, CHAT_IMPORT_MAX_BYTES, CHAT_IMPORT_MAX_MESSAGES,
};
use sealbook_protocol::MAX_ATTACHMENT_SIZE;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::VaultError;

const MAX_ZIP_ENTRIES: usize = 100_000;
const MAX_ZIP_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const TELEGRAM_JSON: &str = "result.json";
const IPHONE_CHAT: &str = "_chat.txt";
const READ_BLOCK: usize = 1024 * 1024;
/// How far below a chosen folder Instagram's thread files are looked for, and
/// how many entries the search may visit.
const INSTAGRAM_MAX_DEPTH: usize = 6;
const INSTAGRAM_MAX_VISITS: usize = 200_000;
const INSTAGRAM_PROFILE: [&str; 2] = [
    "personal_information/personal_information/personal_information.json",
    "personal_information/personal_information.json",
];

/// What the person has to say about a file that does not say it itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ReadOptions {
    /// For dates that leave open whether the day or the month comes first.
    pub day_first: bool,
    /// Which CSV column is which. Guessed from the header when `None`.
    pub csv: Option<CoreChatCsvMapping>,
}

/// An export as read for review, before anything is stored.
#[derive(Clone, Debug)]
pub struct ExportRead {
    pub import: CoreChatImport,
    /// The column mapping used, for a CSV file.
    pub csv: Option<CoreChatCsvMapping>,
    pub media_found: u32,
    /// Files the messages name that the export does not hold.
    pub media_missing: u32,
}

/// Reads `path`: a WhatsApp `.txt` or `.zip`, a Telegram `result.json`, folder
/// or zip, an Instagram export in JSON or HTML as a zip, a folder or one
/// thread's `message_N.json` or `message_N.html`, an SMS Backup & Restore `.xml`, or a `.csv`. It can take a while and
/// blocks, so call it away from the UI thread.
pub fn read_export(path: &Path, options: &ReadOptions) -> Result<ExportRead, VaultError> {
    let export = open(path, options)?;
    let (mut found, mut missing) = (HashSet::new(), HashSet::new());
    for name in export
        .import
        .chats
        .iter()
        .flat_map(|chat| &chat.messages)
        .flat_map(|message| &message.media)
    {
        if export.media.holds(name) {
            found.insert(name.as_str());
        } else {
            missing.insert(name.as_str());
        }
    }
    Ok(ExportRead {
        media_found: found.len() as u32,
        media_missing: missing.len() as u32,
        csv: export.csv,
        import: export.import,
    })
}

pub(super) struct Export {
    pub import: CoreChatImport,
    pub media: Media,
    csv: Option<CoreChatCsvMapping>,
}

/// Where the files an export names are held.
pub(super) enum Media {
    None,
    /// Beside the export. `nested` allows the subfolders Telegram and
    /// Instagram use.
    Folder {
        root: PathBuf,
        nested: bool,
    },
    Zip {
        path: PathBuf,
        /// The folder inside the zip that names are relative to.
        prefix: String,
        entries: HashMap<String, ZipEntry>,
    },
    /// Inline in an SMS backup, by name: the type and size of each.
    Sms {
        parts: HashMap<String, (String, u64)>,
    },
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ZipEntry {
    pub index: usize,
    pub size: u64,
}

/// A file the export holds, ready to be read.
#[derive(Debug)]
pub(super) enum Found {
    File {
        path: PathBuf,
        size: u64,
    },
    Zip {
        path: PathBuf,
        entry: usize,
        size: u64,
    },
}

fn storable(size: u64) -> bool {
    size > 0 && size <= MAX_ATTACHMENT_SIZE
}

impl Media {
    pub fn holds(&self, name: &str) -> bool {
        match self {
            Self::Sms { parts } => parts.get(name).is_some_and(|(_, size)| storable(*size)),
            _ => self.find(name).is_some(),
        }
    }

    /// The file `name` stands for. SMS media has no place of its own and is
    /// read with [`sms_media`].
    pub fn find(&self, name: &str) -> Option<Found> {
        match self {
            Self::None | Self::Sms { .. } => None,
            Self::Folder { root, nested } => {
                let relative = Path::new(name);
                let mut depth = 0;
                for component in relative.components() {
                    let Component::Normal(part) = component else {
                        return None;
                    };
                    if part.to_string_lossy().starts_with('.') {
                        return None;
                    }
                    depth += 1;
                }
                if depth == 0 || (!nested && depth > 1) {
                    return None;
                }
                // A link inside the folder must not reach outside it.
                let path = root.join(relative).canonicalize().ok()?;
                if !path.starts_with(root) {
                    return None;
                }
                let meta = fs::metadata(&path).ok()?;
                (meta.is_file() && storable(meta.len())).then_some(Found::File {
                    size: meta.len(),
                    path,
                })
            }
            Self::Zip {
                path,
                prefix,
                entries,
            } => {
                let entry = entries.get(&format!("{prefix}{name}"))?;
                storable(entry.size).then(|| Found::Zip {
                    path: path.clone(),
                    entry: entry.index,
                    size: entry.size,
                })
            }
        }
    }
}

fn unreadable(error: impl std::fmt::Display) -> VaultError {
    VaultError::File(format!("the export cannot be read: {error}"))
}

fn refused(reason: &str) -> VaultError {
    VaultError::File(reason.to_string())
}

fn read_text(source: impl Read) -> Result<String, VaultError> {
    let mut bytes = Vec::new();
    source
        .take(CHAT_IMPORT_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > CHAT_IMPORT_MAX_BYTES {
        return Err(refused("the export is too large"));
    }
    String::from_utf8(bytes).map_err(|_| refused("the export is not UTF-8 text"))
}

fn text_file(path: &Path) -> Result<String, VaultError> {
    read_text(fs::File::open(path).map_err(unreadable)?)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn folder_of(path: &Path, nested: bool) -> Result<Media, VaultError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(Media::Folder {
        root: parent.canonicalize().map_err(unreadable)?,
        nested,
    })
}

pub(super) fn open(path: &Path, options: &ReadOptions) -> Result<Export, VaultError> {
    let meta = fs::metadata(path).map_err(unreadable)?;
    if meta.is_dir() {
        let result = path.join(TELEGRAM_JSON);
        if !result.is_file() {
            return instagram_folder(path);
        }
        let names = files_in(path)?;
        if main_of(names.iter().map(String::as_str), &file_name(path))? != Some(TELEGRAM_JSON) {
            return Err(refused(
                "the folder holds a WhatsApp chat: choose its .txt file instead",
            ));
        }
        return telegram(&result);
    }
    let extension = path
        .extension()
        .map(|extension| extension.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "zip" => zipped(path, options),
        "json" | "html" if is_instagram_part(&file_name(path)) => {
            let parent = path
                .parent()
                .ok_or_else(|| refused("the file has no folder"))?;
            instagram_folder(parent)
        }
        "json" => telegram(path),
        "html" => Err(refused(
            "this HTML file is not one of an Instagram export's message files. For another app, \
             export the chat again as JSON or text",
        )),
        "txt" => Ok(Export {
            import: whatsapp_parse(&text_file(path)?, &file_name(path), options.day_first)?,
            media: folder_of(path, false)?,
            csv: None,
        }),
        "xml" => sms(path),
        "csv" => {
            let text = text_file(path)?;
            let mapping = options
                .csv
                .clone()
                .unwrap_or_else(|| chat_csv_headers(&text));
            let title = path
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_default();
            Ok(Export {
                import: chat_csv_parse(&text, &mapping, &title, options.day_first)?,
                media: Media::None,
                csv: Some(mapping),
            })
        }
        _ => Err(refused("this is not a kind of export that can be read")),
    }
}

fn telegram(path: &Path) -> Result<Export, VaultError> {
    Ok(Export {
        import: telegram_parse(&text_file(path)?)?,
        media: folder_of(path, true)?,
        csv: None,
    })
}

fn files_in(dir: &Path) -> Result<Vec<String>, VaultError> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        if entry.file_type().map_err(unreadable)?.is_file() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    Ok(names)
}

/// Which of the files in a zip or folder called `holder` is the export. A
/// WhatsApp export keeps the files people sent beside the chat, some under the
/// name the sender gave them, so a name alone does not settle it: the chat is
/// the one named as `holder` is, or else the only one it could be.
fn main_of<'a>(
    names: impl Iterator<Item = &'a str>,
    holder: &str,
) -> Result<Option<&'a str>, VaultError> {
    fn called(name: &str) -> &str {
        name.rsplit('/').next().unwrap_or(name)
    }
    let depth = |name: &str| name.matches('/').count();
    let is_text = |name: &str| name.to_ascii_lowercase().ends_with(".txt");
    let is_known = |name: &str| {
        name == TELEGRAM_JSON
            || name == IPHONE_CHAT
            || (is_text(name) && whatsapp_title(name).is_some())
    };
    let mut found: Vec<&str> = names
        .filter(|name| called(name) == TELEGRAM_JSON || is_text(called(name)))
        .collect();
    let any_known = found.iter().any(|name| is_known(called(name)));
    let could_be = |name: &str| !any_known || is_known(called(name));
    let Some(top) = found
        .iter()
        .filter(|name| could_be(name))
        .map(|name| depth(name))
        .min()
    else {
        return Ok(None);
    };
    found.retain(|name| depth(name) <= top);

    let named = |wanted: &str| found.iter().copied().find(|name| called(name) == wanted);
    // An iPhone writes `WhatsApp Chat - Anna.zip` around `_chat.txt`.
    if holder.starts_with("WhatsApp Chat - ") {
        if let Some(chat) = named(IPHONE_CHAT) {
            return Ok(Some(chat));
        }
    }
    if let Some(chat) = named(&format!("{holder}.txt")) {
        return Ok(Some(chat));
    }
    found.retain(|name| could_be(name));
    match found[..] {
        [only] => Ok(Some(only)),
        _ => Err(refused(
            "more than one file here could be the chat. Give the zip the name it was exported \
             with, or unpack it and choose the chat's .txt file",
        )),
    }
}

fn zipped(path: &Path, options: &ReadOptions) -> Result<Export, VaultError> {
    let mut archive =
        ZipArchive::new(fs::File::open(path).map_err(unreadable)?).map_err(unreadable)?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(refused("the zip holds too many files"));
    }
    let mut entries = HashMap::new();
    let mut total = 0u64;
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(unreadable)?;
        if entry.is_dir() {
            continue;
        }
        total = total.saturating_add(entry.size());
        if total > MAX_ZIP_BYTES {
            return Err(refused("the zip unpacks to too much"));
        }
        entries.insert(
            entry.name().map_err(unreadable)?.into_owned(),
            ZipEntry {
                index,
                size: entry.size(),
            },
        );
    }

    let is_telegram = |name: &str| name.rsplit('/').next() == Some(TELEGRAM_JSON);
    if !entries.keys().any(|name| is_telegram(name)) {
        if let Some(import) = instagram_zip(path, &mut archive, &entries)? {
            return Ok(import);
        }
    }
    let holder = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some(main) = main_of(entries.keys().map(String::as_str), &holder)?.map(str::to_string)
    else {
        return Err(refused("the zip holds no chat export"));
    };

    let entry = archive.by_index(entries[&main].index).map_err(unreadable)?;
    let text = read_text(entry)?;
    let (prefix, inner) = match main.rfind('/') {
        Some(slash) => (&main[..=slash], &main[slash + 1..]),
        None => ("", main.as_str()),
    };
    let import = if is_telegram(&main) {
        telegram_parse(&text)?
    } else {
        // An iPhone names the chat on the zip, not on the text inside it.
        let named = match whatsapp_title(inner) {
            Some(_) => inner.to_string(),
            None => file_name(path),
        };
        whatsapp_parse(&text, &named, options.day_first)?
    };
    Ok(Export {
        import,
        media: Media::Zip {
            path: path.to_path_buf(),
            prefix: prefix.to_string(),
            entries,
        },
        csv: None,
    })
}

/// A thread's `box/thread` folder and the names of its files.
type ThreadFiles = (String, Vec<String>);

/// `message_N.json` or `message_N.html`, the files Instagram splits a thread
/// into.
fn is_instagram_part(name: &str) -> bool {
    name.strip_prefix("message_")
        .and_then(|rest| {
            rest.strip_suffix(".json")
                .or_else(|| rest.strip_suffix(".html"))
        })
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Reads one more file of an export, held with the others it has read
/// to the size one export may be.
fn read_budgeted(source: impl Read, used: &mut usize) -> Result<String, VaultError> {
    let left = CHAT_IMPORT_MAX_BYTES.saturating_sub(*used);
    let mut bytes = Vec::new();
    source
        .take(left as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > left {
        return Err(refused("the export is too large"));
    }
    *used += bytes.len();
    String::from_utf8(bytes).map_err(|_| refused("the export is not UTF-8 text"))
}

/// The threads under one `messages` folder, keyed by `box/thread`, each with
/// the message files that make it up. A thread saved in both formats is read
/// from its JSON, which says more. Takes the paths of every such
/// file, as parts below the export's top, and keeps only those under the
/// shallowest `messages` folder, so a file someone sent cannot pose as one.
fn instagram_threads(parts: Vec<Vec<String>>) -> Option<(Vec<String>, Vec<ThreadFiles>)> {
    let root_of = |path: &[String]| path[..path.len() - 3].to_vec();
    let root = parts
        .iter()
        .filter(|path| path.len() >= 3)
        .map(|path| root_of(path))
        .min_by_key(|root| (root.len(), root.join("/")))?;
    let mut threads: HashMap<String, Vec<String>> = HashMap::new();
    for path in parts {
        if path.len() < 3 || root_of(&path) != root {
            continue;
        }
        let n = path.len();
        let folder = format!("{}/{}", path[n - 3], path[n - 2]);
        threads.entry(folder).or_default().push(path[n - 1].clone());
    }
    for files in threads.values_mut() {
        if files.iter().any(|file| file.ends_with(".json")) {
            files.retain(|file| file.ends_with(".json"));
        }
    }
    let mut threads: Vec<ThreadFiles> = threads.into_iter().collect();
    threads.sort();
    Some((root, threads))
}

/// An Instagram export as a folder: the download itself, its `messages`
/// folder, a box such as `inbox`, or one thread's folder.
fn instagram_folder(dir: &Path) -> Result<Export, VaultError> {
    let none = || refused("the folder holds no chat export");
    let top = dir.canonicalize().map_err(unreadable)?;
    let mut found: Vec<Vec<String>> = Vec::new();
    let mut visits = 0;
    let mut pending = vec![(top.clone(), Vec::<String>::new())];
    while let Some((folder, below)) = pending.pop() {
        for entry in fs::read_dir(&folder).map_err(unreadable)? {
            visits += 1;
            if visits > INSTAGRAM_MAX_VISITS {
                return Err(refused("the folder holds too many files"));
            }
            let entry = entry.map_err(unreadable)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // Links are not followed, so the search stays inside the folder.
            let kind = entry.file_type().map_err(unreadable)?;
            let mut path = below.clone();
            path.push(name.clone());
            if kind.is_dir() && path.len() < INSTAGRAM_MAX_DEPTH && !name.starts_with('.') {
                pending.push((entry.path(), path));
            } else if kind.is_file() && is_instagram_part(&name) {
                found.push(path);
            }
        }
    }
    // A thread or box chosen on its own still has its box and `messages`
    // folder above it, which names are read against.
    let lift = found.iter().map(Vec::len).min().ok_or_else(none)?;
    let lift = 3usize.saturating_sub(lift);
    let mut base = top.clone();
    let mut above: Vec<String> = Vec::new();
    for _ in 0..lift {
        above.insert(0, file_name(&base));
        base = base.parent().ok_or_else(none)?.to_path_buf();
    }
    let found = found
        .into_iter()
        .map(|path| above.iter().cloned().chain(path).collect())
        .collect();
    let (root, threads) = instagram_threads(found).ok_or_else(none)?;
    let messages = root.iter().fold(base, |path, part| path.join(part));

    let mut used = 0;
    let mut read = Vec::new();
    for (folder, files) in threads {
        let mut texts = Vec::new();
        for file in files {
            let file = fs::File::open(messages.join(&folder).join(file)).map_err(unreadable)?;
            texts.push(read_budgeted(file, &mut used)?);
        }
        read.push(CoreInstagramThread {
            folder,
            files: texts,
        });
    }
    let profile = messages
        .ancestors()
        .skip(1)
        .take(2)
        .flat_map(|base| INSTAGRAM_PROFILE.iter().map(move |at| base.join(at)))
        .find(|path| path.is_file())
        .map(|path| text_file(&path))
        .transpose()?;
    Ok(Export {
        import: instagram_parse(&read, profile.as_deref())?,
        media: Media::Folder {
            root: messages.canonicalize().map_err(unreadable)?,
            nested: true,
        },
        csv: None,
    })
}

/// An Instagram export as the zip it is downloaded in, or `None` for any
/// other zip.
fn instagram_zip(
    path: &Path,
    archive: &mut ZipArchive<fs::File>,
    entries: &HashMap<String, ZipEntry>,
) -> Result<Option<Export>, VaultError> {
    let parts = entries
        .keys()
        .filter(|name| is_instagram_part(name.rsplit('/').next().unwrap_or(name)))
        .map(|name| name.split('/').map(str::to_string).collect())
        .collect();
    let Some((root, threads)) = instagram_threads(parts) else {
        return Ok(None);
    };
    let prefix: String = root.iter().map(|part| format!("{part}/")).collect();
    let mut used = 0;
    let mut read = Vec::new();
    for (folder, files) in threads {
        let mut texts = Vec::new();
        for file in files {
            let index = entries[&format!("{prefix}{folder}/{file}")].index;
            let entry = archive.by_index(index).map_err(unreadable)?;
            texts.push(read_budgeted(entry, &mut used)?);
        }
        read.push(CoreInstagramThread {
            folder,
            files: texts,
        });
    }
    // The profile sits beside `messages` or one folder above it.
    let profile_at = (1..=2)
        .filter_map(|up| root.len().checked_sub(up))
        .map(|keep| -> String { root[..keep].iter().map(|part| format!("{part}/")).collect() })
        .flat_map(|base| {
            INSTAGRAM_PROFILE
                .iter()
                .map(move |at| format!("{base}{at}"))
        })
        .find(|name| entries.contains_key(name));
    let profile = match profile_at {
        Some(name) => Some(read_text(
            archive.by_index(entries[&name].index).map_err(unreadable)?,
        )?),
        None => None,
    };
    Ok(Some(Export {
        import: instagram_parse(&read, profile.as_deref())?,
        media: Media::Zip {
            path: path.to_path_buf(),
            prefix,
            entries: entries.clone(),
        },
        csv: None,
    }))
}

/// Streams an SMS backup, handing each message to `each`.
fn stream_sms(
    path: &Path,
    mut each: impl FnMut(CoreSmsMessage) -> Result<(), VaultError>,
) -> Result<(), VaultError> {
    let mut file = fs::File::open(path).map_err(unreadable)?;
    let mut reader = SmsReader::new();
    let mut block = vec![0; READ_BLOCK];
    loop {
        let read = match file.read(&mut block) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(unreadable(error)),
        };
        for message in reader.feed(&block[..read])? {
            each(message)?;
        }
    }
    Ok(reader.finish()?)
}

fn sms(path: &Path) -> Result<Export, VaultError> {
    let mut messages = Vec::new();
    let mut parts = HashMap::new();
    let mut held = 0;
    stream_sms(path, |mut message| {
        if messages.len() >= CHAT_IMPORT_MAX_MESSAGES {
            return Err(refused("the export has too many messages"));
        }
        for media in &mut message.media {
            // A backup can hold gigabytes of pictures; they are read again
            // when they are stored.
            let data = std::mem::take(&mut media.data);
            held += media.name.len() + media.mime_type.len();
            parts.insert(
                media.name.clone(),
                (media.mime_type.clone(), data.len() as u64),
            );
        }
        held += message.text.len() + message.addresses.iter().map(String::len).sum::<usize>();
        if held > CHAT_IMPORT_MAX_BYTES {
            return Err(refused("the export is too large"));
        }
        messages.push(message);
        Ok(())
    })?;
    Ok(Export {
        import: sms_conversations(&messages)?,
        media: Media::Sms { parts },
        csv: None,
    })
}

/// The inline files of an SMS backup, one at a time, on a thread of their own.
pub(super) fn sms_media(
    path: PathBuf,
    wanted: HashSet<String>,
) -> tokio::sync::mpsc::Receiver<Result<(String, Vec<u8>), VaultError>> {
    let (send, receive) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        let outcome = stream_sms(&path, |message| {
            for media in message.media {
                if wanted.contains(&media.name) {
                    send.blocking_send(Ok((media.name, media.data)))
                        .map_err(|_| refused("the import stopped"))?;
                }
            }
            Ok(())
        });
        if let Err(error) = outcome {
            let _ = send.blocking_send(Err(error));
        }
    });
    receive
}

/// A zip entry read in order, a chunk at a time. The size it declared is held
/// to: shorter or longer is an error, which stops a zip bomb at that size.
pub(super) struct ZipStream {
    receive: tokio::sync::mpsc::Receiver<io::Result<Vec<u8>>>,
    position: u64,
    buffer: Vec<u8>,
    path: PathBuf,
    entry: usize,
    size: u64,
}

fn unpack(
    path: PathBuf,
    entry: usize,
    size: u64,
) -> tokio::sync::mpsc::Receiver<io::Result<Vec<u8>>> {
    let (send, receive) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        let outcome = (|| -> io::Result<()> {
            let mut archive = ZipArchive::new(fs::File::open(path)?)?;
            let mut source = archive.by_index(entry)?.take(size + 1);
            let mut total = 0u64;
            loop {
                let mut block = vec![0; READ_BLOCK];
                let read = source.read(&mut block)?;
                total += read as u64;
                if read == 0 {
                    break;
                }
                if total > size {
                    return Err(io::Error::other("a file in the zip is larger than it says"));
                }
                block.truncate(read);
                if send.blocking_send(Ok(block)).is_err() {
                    break;
                }
            }
            Ok(())
        })();
        if let Err(error) = outcome {
            let _ = send.blocking_send(Err(error));
        }
    });
    receive
}

impl ZipStream {
    pub fn new(path: PathBuf, entry: usize, size: u64) -> Self {
        Self {
            receive: unpack(path.clone(), entry, size),
            position: 0,
            buffer: Vec::new(),
            path,
            entry,
            size,
        }
    }

    /// The bytes from `start` to `end`, or fewer at the end of the entry.
    pub async fn range(&mut self, start: u64, end: u64) -> io::Result<Vec<u8>> {
        if start < self.position {
            *self = Self::new(self.path.clone(), self.entry, self.size);
        }
        let want = usize::try_from(end - start).map_err(io::Error::other)?;
        let mut out = Vec::with_capacity(want);
        while out.len() < want {
            if self.buffer.is_empty() {
                match self.receive.recv().await {
                    Some(block) => self.buffer = block?,
                    None => break,
                }
            }
            if self.position < start {
                let skip = (start - self.position).min(self.buffer.len() as u64) as usize;
                self.buffer.drain(..skip);
                self.position += skip as u64;
                continue;
            }
            let take = (want - out.len()).min(self.buffer.len());
            out.extend(self.buffer.drain(..take));
            self.position += take as u64;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn zip_of(path: &Path, files: &[(&str, &[u8])]) {
        let mut writer = zip::ZipWriter::new(fs::File::create(path).unwrap());
        for (name, bytes) in files {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap();
    }

    const CHAT: &[u8] = b"13/01/2024, 10:00 - Anna: IMG-1.jpg (file attached)\n\
        13/01/2024, 10:01 - Anna: ../secret.txt (file attached)\n";

    #[test]
    fn a_name_in_an_export_cannot_reach_outside_its_folder() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("export");
        fs::create_dir(&dir).unwrap();
        fs::write(root.path().join("secret.txt"), b"secret").unwrap();
        fs::write(dir.join(".hidden"), b"hidden").unwrap();
        fs::write(dir.join("IMG-1.jpg"), b"picture").unwrap();
        fs::write(dir.join("WhatsApp Chat with Anna.txt"), CHAT).unwrap();

        let read = read_export(
            &dir.join("WhatsApp Chat with Anna.txt"),
            &ReadOptions::default(),
        )
        .unwrap();
        assert_eq!((read.media_found, read.media_missing), (1, 1));

        let media = folder_of(&dir.join("x"), true).unwrap();
        assert!(media.find("IMG-1.jpg").is_some());
        for name in ["../secret.txt", ".hidden", "/etc/hosts", ""] {
            assert!(media.find(name).is_none(), "{name:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.path().join("secret.txt"), dir.join("link.jpg"))
                .unwrap();
            assert!(media.find("link.jpg").is_none());
        }
    }

    #[tokio::test]
    async fn a_zip_is_read_in_place_and_titled_from_its_own_name() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("WhatsApp Chat - Bo.zip");
        let picture: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();
        zip_of(&path, &[("_chat.txt", CHAT), ("IMG-1.jpg", &picture)]);

        let export = open(&path, &ReadOptions::default()).unwrap();
        assert_eq!(export.import.chats[0].title, "Bo");
        let Some(Found::Zip { path, entry, size }) = export.media.find("IMG-1.jpg") else {
            panic!("the picture is in the zip");
        };
        let mut stream = ZipStream::new(path.clone(), entry, size);
        assert_eq!(
            stream.range(1_500_000, 2_600_000).await.unwrap(),
            picture[1_500_000..2_600_000]
        );
        assert_eq!(stream.range(10, 20).await.unwrap(), picture[10..20]);

        let mut short = ZipStream::new(path, entry, 10);
        let error = loop {
            match short.range(0, size).await {
                Ok(bytes) => assert!(bytes.len() <= 10),
                Err(error) => break error,
            }
        };
        assert!(error.to_string().contains("larger than it says"));
    }

    const INSTAGRAM_THREAD: &[u8] = br#"{"participants":[{"name":"Anna"},{"name":"Sam"}],"title":"Anna","thread_path":"inbox/anna_1","messages":[
        {"sender_name":"Anna","timestamp_ms":2000,"photos":[{"uri":"your_instagram_activity/messages/inbox/anna_1/photos/a.jpg"}]},
        {"sender_name":"Sam","timestamp_ms":1000,"photos":[{"uri":"your_instagram_activity/messages/inbox/anna_1/../../../../secret.txt"}]}]}"#;
    const INSTAGRAM_OLDER: &[u8] = br#"{"participants":[],"messages":[
        {"sender_name":"Sam","timestamp_ms":500,"content":"hi"}]}"#;
    const INSTAGRAM_PROFILE_JSON: &[u8] =
        br#"{"profile_user":[{"string_map_data":{"Name":{"value":"Sam"}}}]}"#;

    #[test]
    fn an_instagram_download_is_read_from_its_zip() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("instagram-sam-2026-12-01.zip");
        let top = "your_instagram_activity/messages";
        zip_of(
            &path,
            &[
                (
                    &format!("{top}/inbox/anna_1/message_1.json"),
                    INSTAGRAM_THREAD,
                ),
                (
                    &format!("{top}/inbox/anna_1/message_2.json"),
                    INSTAGRAM_OLDER,
                ),
                (&format!("{top}/inbox/anna_1/photos/a.jpg"), b"picture"),
                (
                    "personal_information/personal_information/personal_information.json",
                    INSTAGRAM_PROFILE_JSON,
                ),
                ("notes/message_1.json", b"not a thread"),
            ],
        );
        let export = open(&path, &ReadOptions::default()).unwrap();
        let chat = &export.import.chats[0];
        assert_eq!(
            (chat.format.as_str(), chat.key.as_str()),
            ("instagram", "anna_1")
        );
        assert_eq!(chat.messages.len(), 3);
        assert!(chat
            .participants
            .iter()
            .any(|p| p.name == "Sam" && p.is_self));
        assert!(export.media.find("inbox/anna_1/photos/a.jpg").is_some());
        let read = read_export(&path, &ReadOptions::default()).unwrap();
        assert_eq!((read.media_found, read.media_missing), (1, 1));
    }

    #[test]
    fn an_instagram_folder_is_read_from_any_level() {
        let root = tempfile::tempdir().unwrap();
        let export = root.path().join("instagram-sam");
        let thread = export.join("your_instagram_activity/messages/inbox/anna_1");
        fs::create_dir_all(thread.join("photos")).unwrap();
        fs::write(thread.join("message_1.json"), INSTAGRAM_THREAD).unwrap();
        fs::write(thread.join("message_2.json"), INSTAGRAM_OLDER).unwrap();
        fs::write(thread.join("photos/a.jpg"), b"picture").unwrap();
        fs::write(root.path().join("secret.txt"), b"secret").unwrap();

        for chosen in [
            export.clone(),
            thread.clone(),
            thread.join("message_2.json"),
        ] {
            let read = read_export(&chosen, &ReadOptions::default()).unwrap();
            assert_eq!(read.import.chats.len(), 1, "{chosen:?}");
            assert_eq!(read.import.chats[0].messages.len(), 3, "{chosen:?}");
            assert_eq!((read.media_found, read.media_missing), (1, 1), "{chosen:?}");
        }
        let renamed = root.path().join("Chats/Anna and me");
        fs::create_dir_all(renamed.parent().unwrap()).unwrap();
        fs::rename(&thread, &renamed).unwrap();
        let read = read_export(&renamed, &ReadOptions::default()).unwrap();
        assert_eq!(read.import.chats[0].key, "anna_1");
        assert_eq!((read.media_found, read.media_missing), (1, 1));

        let empty = root.path().join("empty");
        fs::create_dir(&empty).unwrap();
        assert!(read_export(&empty, &ReadOptions::default()).is_err());
    }

    fn instagram_page(sender: &str, content: &str) -> String {
        format!(
            r#"<html><body><div class="_3b0d">Anna</div><div role="main"><div class="pam"><div>{sender}</div><div><div>{content}</div></div><div>Jan 05, 2021, 3:04 pm</div></div></div></body></html>"#
        )
    }

    #[test]
    fn an_instagram_html_export_is_read_from_a_folder_or_zip() {
        let root = tempfile::tempdir().unwrap();
        let photo = instagram_page(
            "Anna",
            r#"<a href="messages/inbox/anna_1/photos/a.jpg"><img src="messages/inbox/anna_1/photos/a.jpg"></a><img src="messages/inbox/anna_1/../../../secret.txt">"#,
        );
        let export = root.path().join("instagram-sam");
        let thread = export.join("messages/inbox/anna_1");
        fs::create_dir_all(thread.join("photos")).unwrap();
        fs::write(thread.join("message_1.html"), &photo).unwrap();
        fs::write(thread.join("photos/a.jpg"), b"picture").unwrap();
        fs::write(root.path().join("secret.txt"), b"secret").unwrap();
        fs::write(export.join("secret.txt"), b"secret").unwrap();
        let zip = root.path().join("instagram-sam.zip");
        zip_of(
            &zip,
            &[
                ("messages/inbox/anna_1/message_1.html", photo.as_bytes()),
                ("messages/inbox/anna_1/photos/a.jpg", b"picture"),
            ],
        );
        for chosen in [
            export.clone(),
            export.join("messages/inbox"),
            thread.clone(),
            thread.join("message_1.html"),
            zip,
        ] {
            let read = read_export(&chosen, &ReadOptions::default()).unwrap();
            assert_eq!(read.import.chats.len(), 1, "{chosen:?}");
            assert_eq!(read.import.chats[0].key, "anna_1", "{chosen:?}");
            assert_eq!((read.media_found, read.media_missing), (1, 1), "{chosen:?}");
        }

        fs::write(thread.join("message_1.json"), INSTAGRAM_OLDER).unwrap();
        let read = read_export(&export, &ReadOptions::default()).unwrap();
        assert!(read.import.chats[0].messages[0].at.ends_with('Z'));
        assert_eq!(read.import.chats[0].messages.len(), 1);

        let other = root.path().join("messages.html");
        fs::write(&other, &photo).unwrap();
        assert!(read_export(&other, &ReadOptions::default()).is_err());
    }

    #[test]
    fn an_unknown_kind_of_file_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("chat.pdf");
        fs::write(&path, b"%PDF").unwrap();
        assert!(read_export(&path, &ReadOptions::default()).is_err());
        assert!(read_export(root.path(), &ReadOptions::default()).is_err());
    }

    const FORGED_TELEGRAM: &[u8] = br#"{"name":"Anna","id":1,"messages":[
        {"id":1,"date":"2024-01-01T00:00:00","from":"Anna","text":"forged"}]}"#;
    const FORGED: &[u8] = b"13/01/2024, 10:00 - Anna: forged\n";

    #[test]
    fn a_file_someone_sent_cannot_pose_as_the_chat() {
        let root = tempfile::tempdir().unwrap();
        let sent: [(&str, &[u8]); 4] = [
            ("result.json", FORGED_TELEGRAM),
            ("_chat.txt", FORGED),
            ("WhatsApp Chat with A.txt", FORGED),
            ("a.txt", FORGED),
        ];
        // As Android names it in English and Spanish, and as an iPhone does.
        for (zip, real) in [
            ("WhatsApp Chat with Anna", "WhatsApp Chat with Anna.txt"),
            ("Chat de WhatsApp con Anna", "Chat de WhatsApp con Anna.txt"),
            ("WhatsApp Chat - Anna", "_chat.txt"),
        ] {
            let path = root.path().join(format!("{zip}.zip"));
            let others: Vec<_> = sent.iter().filter(|(name, _)| *name != real).collect();
            for (name, bytes) in others {
                zip_of(&path, &[(real, CHAT), (name, bytes)]);
                let export = open(&path, &ReadOptions::default()).unwrap();
                let chat = &export.import.chats[0];
                assert_eq!(chat.messages.len(), 2, "{name} in {zip}");
            }
        }
    }

    #[test]
    fn a_renamed_zip_that_could_hold_two_chats_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("backup.zip");
        let real = ("WhatsApp Chat with Anna.txt", CHAT);
        zip_of(&path, &[real, ("notes.txt", b"hello")]);
        assert!(open(&path, &ReadOptions::default()).is_ok());
        for (name, bytes) in [("result.json", FORGED_TELEGRAM), ("_chat.txt", FORGED)] {
            zip_of(&path, &[real, (name, bytes)]);
            let error = open(&path, &ReadOptions::default()).err().expect("refused");
            assert!(error.to_string().contains("more than one"), "{error}");
        }

        let folder = root.path().join("unpacked");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("result.json"), FORGED_TELEGRAM).unwrap();
        assert!(open(&folder, &ReadOptions::default()).is_ok());
        fs::write(folder.join(real.0), CHAT).unwrap();
        assert!(open(&folder, &ReadOptions::default()).is_err());
        assert!(open(&folder.join(real.0), &ReadOptions::default()).is_ok());
    }

    #[test]
    fn a_telegram_zip_is_read_past_the_texts_sent_in_it() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ChatExport_2024-01-01.zip");
        zip_of(
            &path,
            &[
                ("ChatExport_2024-01-01/result.json", FORGED_TELEGRAM),
                ("ChatExport_2024-01-01/files/_chat.txt", FORGED),
                (
                    "ChatExport_2024-01-01/files/ChatExport_2024-01-01.txt",
                    FORGED,
                ),
            ],
        );
        let export = open(&path, &ReadOptions::default()).unwrap();
        assert_eq!(export.import.chats[0].format, "telegram");
    }
}
