//! Hostile ZIP fixture builder for the packlint red-team tests.
//!
//! Fixtures are generated in code so the tests run anywhere. The module uses
//! only `std` and `crc32fast` (already a packlint dependency), and it is
//! included by the CLI integration tests through `#[path]`.
//!
//! Features:
//! - stored entries with full control over names, flags, CRCs, sizes, and headers
//! - raw DEFLATE streams of zeros for expansion bombs (fixed Huffman, no external tool)
//! - central-directory-only entries for bad offsets and overlapping ranges
//! - named fixture constructors for the red-team cases

#![allow(dead_code)]

use std::fs;
use std::io;
use std::path::Path;

pub const SIG_LOCAL: u32 = 0x0403_4b50;
pub const SIG_CENTRAL: u32 = 0x0201_4b50;
pub const SIG_EOCD: u32 = 0x0605_4b50;

/// One entry for [`build_zip`].
#[derive(Debug, Clone)]
pub struct RawEntry {
    /// Name stored in the central directory.
    pub name: Vec<u8>,
    /// Bytes stored in the file. This is raw compressed data when `method` is 8.
    pub data: Vec<u8>,
    /// Compression method: 0 = stored, 8 = DEFLATE, anything else is fake.
    pub method: u16,
    /// General-purpose flags written to both headers. Default: 0x0800 (UTF-8).
    pub flags: u16,
    /// CRC32 written to both headers. Default: computed from `data` for stored entries.
    pub crc32: u32,
    /// Uncompressed size written to both headers.
    pub uncompressed_size: u64,
    /// Compressed size written to headers. `None` uses `data.len()`.
    pub compressed_size: Option<u64>,
    /// Name written to the local header only. `None` uses `name`.
    pub local_name: Option<Vec<u8>>,
    /// Signature written to the local header. Default: `SIG_LOCAL`.
    pub local_signature: u32,
    /// External attributes. Default: UNIX regular file 0644.
    pub external_attrs: u32,
    /// Offset written to the central directory. `None` uses the real offset.
    pub local_offset: Option<u32>,
    /// When false, no local header or data is written for this entry.
    pub write_local: bool,
    /// When false, no central directory record is written for this entry.
    pub write_central: bool,
    /// Method written to the local header only. `None` uses `method`.
    pub local_method: Option<u16>,
}

impl RawEntry {
    /// A stored entry with a raw name.
    pub fn stored(name: &[u8], data: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            data: data.to_vec(),
            method: 0,
            flags: 0x0800,
            crc32: crc32fast::hash(data),
            uncompressed_size: data.len() as u64,
            compressed_size: None,
            local_name: None,
            local_signature: SIG_LOCAL,
            external_attrs: 0o100644 << 16,
            local_offset: None,
            write_local: true,
            write_central: true,
            local_method: None,
        }
    }

    /// A stored entry with a UTF-8 name.
    pub fn text(name: &str, data: &[u8]) -> Self {
        Self::stored(name.as_bytes(), data)
    }

    /// A directory entry. A trailing `/` is added when missing.
    pub fn dir(name: &str) -> Self {
        let name = if name.ends_with('/') {
            name.to_string()
        } else {
            format!("{name}/")
        };
        let mut entry = Self::text(&name, b"");
        entry.external_attrs = (0o040755 << 16) | 0x10;
        entry
    }

    /// A symbolic link entry whose data is the link target.
    pub fn symlink(name: &str, target: &str) -> Self {
        let mut entry = Self::text(name, target.as_bytes());
        entry.external_attrs = 0o120777 << 16;
        entry
    }

    /// An entry with a special UNIX file type, for example 0o010000 (FIFO).
    pub fn special(name: &str, file_type: u32) -> Self {
        let mut entry = Self::text(name, b"special");
        entry.external_attrs = (file_type | 0o644) << 16;
        entry
    }

    /// A DEFLATE entry that expands to `size` zero bytes.
    ///
    /// The stream is built directly with fixed Huffman codes, so a 1 GiB
    /// expansion bomb needs only a few milliseconds and about 6.8 MiB.
    pub fn deflate_zeros(name: &str, size: u64) -> Self {
        assert!(size <= u32::MAX as u64, "ZIP32 fixture limit");
        let data = deflate_zeros_stream(size);
        let mut entry = Self::text(name, &data);
        entry.method = 8;
        entry.crc32 = crc32_zeros(size);
        entry.uncompressed_size = size;
        entry.compressed_size = Some(data.len() as u64);
        entry
    }

    pub fn with_crc(mut self, crc32: u32) -> Self {
        self.crc32 = crc32;
        self
    }

    pub fn with_declared_size(mut self, size: u64) -> Self {
        self.uncompressed_size = size;
        self
    }

    pub fn with_flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self
    }

    pub fn with_local_name(mut self, name: &[u8]) -> Self {
        self.local_name = Some(name.to_vec());
        self
    }

    pub fn with_local_signature(mut self, signature: u32) -> Self {
        self.local_signature = signature;
        self
    }

    pub fn with_local_method(mut self, method: u16) -> Self {
        self.local_method = Some(method);
        self
    }

    /// Set the compression method in both headers.
    pub fn with_method(mut self, method: u16) -> Self {
        self.method = method;
        self
    }

    pub fn with_external_attrs(mut self, attrs: u32) -> Self {
        self.external_attrs = attrs;
        self
    }

    /// Write this entry only to the central directory and point it at `offset`.
    pub fn pointing_at(mut self, offset: u32) -> Self {
        self.write_local = false;
        self.local_offset = Some(offset);
        self
    }

    /// Skip this entry in the central directory.
    pub fn local_only(mut self) -> Self {
        self.write_central = false;
        self
    }
}

fn write_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_local(out: &mut Vec<u8>, entry: &RawEntry) {
    let name = entry.local_name.as_deref().unwrap_or(&entry.name);
    let compressed = entry.compressed_size.unwrap_or(entry.data.len() as u64) as u32;
    let method = entry.local_method.unwrap_or(entry.method);
    write_u32(out, entry.local_signature);
    write_u16(out, 20);
    write_u16(out, entry.flags);
    write_u16(out, method);
    write_u16(out, 0);
    write_u16(out, 0x0021);
    write_u32(out, entry.crc32);
    write_u32(out, compressed);
    write_u32(out, entry.uncompressed_size as u32);
    write_u16(out, name.len() as u16);
    write_u16(out, 0);
    out.extend_from_slice(name);
    out.extend_from_slice(&entry.data);
}

fn write_central(out: &mut Vec<u8>, entry: &RawEntry, offset: u32) {
    let compressed = entry.compressed_size.unwrap_or(entry.data.len() as u64) as u32;
    write_u32(out, SIG_CENTRAL);
    write_u16(out, (3 << 8) | 20);
    write_u16(out, 20);
    write_u16(out, entry.flags);
    write_u16(out, entry.method);
    write_u16(out, 0);
    write_u16(out, 0x0021);
    write_u32(out, entry.crc32);
    write_u32(out, compressed);
    write_u32(out, entry.uncompressed_size as u32);
    write_u16(out, entry.name.len() as u16);
    write_u16(out, 0);
    write_u16(out, 0);
    write_u16(out, 0);
    write_u16(out, 0);
    write_u32(out, entry.external_attrs);
    write_u32(out, offset);
    out.extend_from_slice(&entry.name);
}

/// Build a ZIP archive from raw entries.
pub fn build_zip(entries: &[RawEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.write_local {
            offsets.push(Some(out.len() as u32));
            write_local(&mut out, entry);
        } else {
            offsets.push(None);
        }
    }

    let mut central = Vec::new();
    let mut count: u16 = 0;
    for (entry, local_offset) in entries.iter().zip(offsets) {
        if !entry.write_central {
            continue;
        }
        let offset = entry.local_offset.or(local_offset).unwrap_or(0);
        write_central(&mut central, entry, offset);
        count += 1;
    }

    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);

    write_u32(&mut out, SIG_EOCD);
    write_u16(&mut out, 0);
    write_u16(&mut out, 0);
    write_u16(&mut out, count);
    write_u16(&mut out, count);
    write_u32(&mut out, central_size);
    write_u32(&mut out, central_offset);
    write_u16(&mut out, 0);
    out
}

/// Write `entries` as a ZIP file at `path`.
pub fn write_fixture(path: &Path, entries: &[RawEntry]) -> io::Result<()> {
    fs::write(path, build_zip(entries))
}

/// Bits written LSB first, as DEFLATE requires.
struct BitWriter {
    out: Vec<u8>,
    current: u8,
    used: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            current: 0,
            used: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: u8) {
        for index in 0..count {
            let bit = ((value >> index) & 1) as u8;
            self.current |= bit << self.used;
            self.used += 1;
            if self.used == 8 {
                self.out.push(self.current);
                self.current = 0;
                self.used = 0;
            }
        }
    }

    /// Write a Huffman code, most significant bit first.
    fn write_code(&mut self, code: u32, count: u8) {
        let mut reversed = 0u32;
        for index in 0..count {
            reversed |= ((code >> (count - 1 - index)) & 1) << index;
        }
        self.write_bits(reversed, count);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.used > 0 {
            self.out.push(self.current);
        }
        self.out
    }
}

/// Raw DEFLATE stream (one fixed-Huffman block) that expands to `size` zero bytes.
///
/// Uses one literal 0, then length-258 / distance-1 matches, then the remaining literals.
pub fn deflate_zeros_stream(size: u64) -> Vec<u8> {
    let mut writer = BitWriter::new();
    writer.write_bits(1, 1); // BFINAL = 1
    writer.write_bits(1, 2); // BTYPE = 01 (fixed Huffman), LSB first
    if size > 0 {
        writer.write_code(0x30, 8); // literal 0
        let rest = size - 1;
        let matches = rest / 258;
        let literals = rest % 258;
        for _ in 0..matches {
            writer.write_code(0xC5, 8); // length 258 (symbol 285)
            writer.write_code(0, 5); // distance code 0 (distance 1)
        }
        for _ in 0..literals {
            writer.write_code(0x30, 8);
        }
    }
    writer.write_code(0, 7); // end of block (symbol 256)
    writer.finish()
}

/// CRC32 of `size` zero bytes, fed in 64 KiB chunks.
pub fn crc32_zeros(size: u64) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    let zeros = [0u8; 64 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let chunk = remaining.min(zeros.len() as u64) as usize;
        hasher.update(&zeros[..chunk]);
        remaining -= chunk as u64;
    }
    hasher.finalize()
}

// ---------------------------------------------------------------------------
// Named fixtures
// ---------------------------------------------------------------------------

/// Classic and encoded path traversal names.
pub fn zip_slip_entries() -> Vec<RawEntry> {
    vec![
        RawEntry::text("../evil.txt", b"a"),
        RawEntry::text("/abs.txt", b"b"),
        RawEntry::text("C:/drive.txt", b"c"),
        RawEntry::text("C:\\win.txt", b"d"),
        RawEntry::text("dir\\..\\evil.txt", b"e"),
        RawEntry::text("\\\\server\\share.txt", b"f"),
        RawEntry::text("a/../b.txt", b"g"),
        RawEntry::text("%2e%2e%2fencoded.txt", b"h"),
        RawEntry::text("..%2fencoded.txt", b"i"),
        RawEntry::text("%252e%252e/double.txt", b"j"),
    ]
}

/// Unicode confusables for slashes and dots, invisible characters, and control characters.
pub fn unicode_path_entries() -> Vec<RawEntry> {
    vec![
        RawEntry::text("．．/fullwidth-dots.txt", b"a"),
        RawEntry::text("／etc/fullwidth-slash", b"b"),
        RawEntry::text("a／b.txt", b"c"),
        RawEntry::text("a＼b.txt", b"d"),
        RawEntry::text("a∕b.txt", b"e"),
        RawEntry::text("a⁄b.txt", b"f"),
        RawEntry::text("a．b.txt", b"g"),
        RawEntry::text("bidi\u{202E}txt.exe", b"h"),
        RawEntry::text("zero\u{200B}width.txt", b"i"),
        RawEntry::text("bom\u{FEFF}.txt", b"j"),
        RawEntry::text("bell\u{0007}.txt", b"k"),
        RawEntry::text("nul\u{0000}.txt", b"l"),
        RawEntry::text("esc\u{001B}[31m.txt", b"m"),
        RawEntry::text("line\nbreak.txt", b"n"),
    ]
}

/// `.` segments, empty segments, trailing dots and spaces, and non-UTF-8 raw names.
pub fn segment_path_entries() -> Vec<RawEntry> {
    vec![
        RawEntry::text("./dot-prefix.txt", b"a"),
        RawEntry::text("a/./dot-middle.txt", b"b"),
        RawEntry::text("a//empty-segment.txt", b"c"),
        RawEntry::text("trailing-dot.", b"d"),
        RawEntry::text("trailing-space ", b"e"),
        RawEntry::text("dir /file.txt", b"f"),
        RawEntry::text("dir./file.txt", b"g"),
        RawEntry {
            flags: 0,
            ..RawEntry::stored(b"bad\xFF\xFEname.txt", b"h")
        },
    ]
}

/// Entries that only collide after path normalization, plus a case collision.
pub fn normalized_collision_entries() -> Vec<RawEntry> {
    vec![
        RawEntry::text("foo", b"1"),
        RawEntry::text("foo.", b"2"),
        RawEntry::text("a/b.txt", b"3"),
        RawEntry::text("a／b.txt", b"4"),
        RawEntry::text("c.txt", b"5"),
        RawEntry::text("./c.txt", b"6"),
        RawEntry::text("Dir/x.txt", b"7"),
        RawEntry::text("dir/x.txt", b"8"),
    ]
}

/// Symlinks, FIFOs, devices, sockets, and encrypted or unsupported-method entries.
pub fn special_entries() -> Vec<RawEntry> {
    vec![
        RawEntry::symlink("link", "target"),
        RawEntry::special("fifo", 0o010000),
        RawEntry::special("char-device", 0o020000),
        RawEntry::special("block-device", 0o060000),
        RawEntry::special("socket", 0o140000),
        RawEntry::with_flags(RawEntry::text("encrypted.txt", b"secret"), 0x0801),
    ]
}

/// Two entries with the same name and different content.
pub fn duplicate_name_entries() -> Vec<RawEntry> {
    vec![
        RawEntry::text("same-name.txt", b"first content"),
        RawEntry::text("same-name.txt", b"second content"),
    ]
}

/// Many small entries with unique content.
pub fn many_tiny_entries(count: usize) -> Vec<RawEntry> {
    (0..count)
        .map(|index| {
            RawEntry::text(
                &format!("many/file_{index:05}.txt"),
                format!("data-{index}").as_bytes(),
            )
        })
        .collect()
}

/// Many unique junk entries, used to create a report larger than a pipe buffer.
pub fn junk_entries(count: usize) -> Vec<RawEntry> {
    (0..count)
        .map(|index| {
            RawEntry::text(
                &format!("__MACOSX/junk_{index:05}.txt"),
                format!("junk-{index}").as_bytes(),
            )
        })
        .collect()
}
