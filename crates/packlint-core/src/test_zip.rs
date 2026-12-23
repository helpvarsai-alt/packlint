//! Helpers that build small ZIP files with exact control over entry names and headers.
//!
//! Available in unit tests and through the `test-fixtures` feature, which the CLI
//! integration tests enable. The raw builder writes stored entries so tests can
//! create paths and headers that normal ZIP writers reject.

use std::fs::File;
use std::io::Write;
use std::path::Path;

use anyhow::Result;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// One stored entry for [`build_raw_zip`].
#[derive(Debug, Clone)]
pub struct RawEntry {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    /// Override the CRC32 stored in both headers. `None` computes the correct CRC32.
    pub crc32: Option<u32>,
    /// Override the uncompressed size stored in both headers.
    pub declared_uncompressed: Option<u32>,
    /// Override the name stored in the local header only.
    pub local_name: Option<Vec<u8>>,
    /// UNIX mode and DOS attribute bits. The UNIX mode is in the high 16 bits.
    pub external_attrs: u32,
    pub directory: bool,
}

impl RawEntry {
    /// A regular file with UNIX mode 0644.
    pub fn file(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            data: data.to_vec(),
            crc32: None,
            declared_uncompressed: None,
            local_name: None,
            external_attrs: 0o100644 << 16,
            directory: false,
        }
    }

    /// A raw name, for names that are not valid UTF-8.
    pub fn raw_file(name: &[u8], data: &[u8]) -> Self {
        let mut entry = Self::file("", data);
        entry.name = name.to_vec();
        entry
    }

    /// A directory entry. A trailing `/` is added when missing.
    pub fn dir(name: &str) -> Self {
        let name = if name.ends_with('/') {
            name.to_string()
        } else {
            format!("{name}/")
        };
        let mut entry = Self::file(&name, b"");
        entry.directory = true;
        entry.external_attrs = (0o040755 << 16) | 0x10;
        entry
    }

    /// A symbolic link whose data is the link target.
    pub fn symlink(name: &str, target: &str) -> Self {
        let mut entry = Self::file(name, target.as_bytes());
        entry.external_attrs = 0o120777 << 16;
        entry
    }

    /// Store a specific CRC32 in both headers.
    pub fn with_crc(mut self, crc32: u32) -> Self {
        self.crc32 = Some(crc32);
        self
    }

    /// Store a specific uncompressed size in both headers.
    pub fn with_declared_size(mut self, size: u32) -> Self {
        self.declared_uncompressed = Some(size);
        self
    }

    /// Use a different name in the local file header.
    pub fn with_local_name(mut self, name: &str) -> Self {
        self.local_name = Some(name.as_bytes().to_vec());
        self
    }

    /// Replace the external attributes (UNIX mode in the high 16 bits).
    pub fn with_external_attrs(mut self, attrs: u32) -> Self {
        self.external_attrs = attrs;
        self
    }
}

/// Build a ZIP archive from stored entries. Names, sizes, CRCs, and local
/// headers are written exactly as given, so tests can create malformed archives.
pub fn build_raw_zip(entries: &[RawEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for entry in entries {
        let offset = out.len() as u32;
        let crc = entry
            .crc32
            .unwrap_or_else(|| crc32fast::hash(&entry.data));
        let compressed_size = entry.data.len() as u32;
        let uncompressed_size = entry.declared_uncompressed.unwrap_or(compressed_size);
        let flags: u16 = if entry.name.is_ascii() { 0x0800 } else { 0 };
        let local_name = entry.local_name.as_deref().unwrap_or(&entry.name);

        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date: 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed_size.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        out.extend_from_slice(local_name);
        out.extend_from_slice(&entry.data);

        // Central directory header.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes()); // made by: UNIX
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&compressed_size.to_le_bytes());
        central.extend_from_slice(&uncompressed_size.to_le_bytes());
        central.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        central.extend_from_slice(&0u16.to_le_bytes()); // comment length
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        central.extend_from_slice(&entry.external_attrs.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(&entry.name);
    }

    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory record.
    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // central directory disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    out
}

/// Write a normal deflated ZIP archive with the given file entries.
pub fn write_zip_file(path: &Path, entries: &[(&str, &[u8])]) -> Result<()> {
    let file = File::create(path)?;
    let mut writer = ZipWriter::new(file);
    for (name, data) in entries {
        writer.start_file(
            *name,
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )?;
        writer.write_all(data)?;
    }
    writer.finish()?;
    Ok(())
}
