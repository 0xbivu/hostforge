#![forbid(unsafe_code)]

//! Read-only inspection of explicitly selected binary artifacts.

mod disassembly;
mod mitigation;

pub mod lab;

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use ed25519_dalek::{Signature, VerifyingKey};
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};
use object::{FileKind, Object, ObjectKind, ObjectSection, ObjectSegment, ObjectSymbol};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const SCHEMA_VERSION: u32 = 1;
pub const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_TABLE_ROWS: usize = 2_048;
pub const MAX_SLICES: usize = 16;
const MAX_LABEL_BYTES: usize = 160;

#[derive(Debug)]
pub enum InspectError {
    Io(std::io::Error),
    Parse(object::Error),
    UnsupportedFormat,
    NotRegularFile,
    FileChanged,
    ResourceLimit(&'static str),
    InvalidSlice,
    InvalidSignature,
}

impl std::fmt::Display for InspectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "artifact read failed: {error}"),
            Self::Parse(error) => write!(f, "artifact parse failed: {error}"),
            Self::UnsupportedFormat => f.write_str("unsupported binary format"),
            Self::NotRegularFile => f.write_str("artifact must be an open regular file"),
            Self::FileChanged => f.write_str("artifact changed while being read"),
            Self::ResourceLimit(limit) => write!(f, "artifact exceeds the {limit} limit"),
            Self::InvalidSignature => f.write_str("detached Ed25519 signature verification failed"),
            Self::InvalidSlice => f.write_str("universal Mach-O contains an invalid slice"),
        }
    }
}

impl std::error::Error for InspectError {}

impl From<std::io::Error> for InspectError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<object::Error> for InspectError {
    fn from(value: object::Error) -> Self {
        Self::Parse(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Elf,
    Pe,
    MachO,
    UniversalMachO,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Present,
    Absent,
    Inconclusive,
    NotApplicable,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Mitigation {
    pub id: &'static str,
    pub status: Observation,
    pub source: &'static str,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StaticFinding {
    pub id: &'static str,
    pub evidence: &'static str,
    pub remediation: &'static str,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct BinaryReport {
    pub schema_version: u32,
    pub format: Format,
    pub size: usize,
    pub sha256: String,
    /// Fingerprint of the supplied public key after successful detached verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{64}$"))]
    pub verified_ed25519_key_sha256: Option<String>,
    pub images: Vec<Image>,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Image {
    pub architecture: String,
    pub bits: u8,
    pub little_endian: bool,
    pub kind: &'static str,
    pub entry: Option<u64>,
    pub file_offset: u64,
    pub size: usize,
    pub version: Option<String>,
    pub build_id: Option<String>,
    pub sections: Table<Region>,
    pub segments: Table<Region>,
    pub symbols: Table<Symbol>,
    pub imports: Table<Import>,
    pub exports: Table<Export>,
    pub mitigations: Vec<Mitigation>,
    pub findings: Vec<StaticFinding>,
    pub disassembly: Disassembly,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Table<T> {
    pub rows: Vec<T>,
    pub truncated: bool,
    pub incomplete: bool,
}

impl<T> Table<T> {
    fn collect(rows: impl IntoIterator<Item = Option<T>>) -> Self {
        let mut table = Self {
            rows: Vec::new(),
            truncated: false,
            incomplete: false,
        };
        for (index, row) in rows.into_iter().enumerate() {
            if index == MAX_TABLE_ROWS {
                table.truncated = true;
                break;
            }
            match row {
                Some(row) => table.rows.push(row),
                None => {
                    table.incomplete = true;
                    break;
                }
            }
        }
        table
    }

    fn read<I, U>(rows: Result<I, object::Error>, mut map: impl FnMut(U) -> T) -> Self
    where
        I: IntoIterator<Item = Result<U, object::Error>>,
    {
        match rows {
            Ok(rows) => Self::collect(rows.into_iter().map(|row| row.ok().map(&mut map))),
            Err(_) => Self::collect([None]),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Region {
    pub name: Option<String>,
    pub address: u64,
    pub size: u64,
    /// Offset and length relative to the image slice.
    pub file_range: Option<(u64, u64)>,
    pub writable: Option<bool>,
    pub executable: Option<bool>,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub undefined: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Import {
    pub name: Option<String>,
    pub library: Option<String>,
    pub ordinal: Option<u16>,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Export {
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub address: Option<u64>,
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "status", content = "instructions", rename_all = "snake_case")]
pub enum Disassembly {
    Disabled,
    UnsupportedArchitecture,
    NoCode,
    InvalidInstruction(Vec<Instruction>),
    Decoded(Vec<Instruction>),
}

#[derive(Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Instruction {
    pub address: u64,
    pub size: u8,
    pub text: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Comparison<'a> {
    pub schema_version: u32,
    pub identical_bytes: bool,
    pub before: ArtifactIdentity<'a>,
    pub after: ArtifactIdentity<'a>,
    /// Fields that differ in the two bounded reports.
    pub changed_fields: Vec<&'static str>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ArtifactIdentity<'a> {
    pub sha256: &'a str,
    pub images: Vec<ImageIdentity<'a>>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ImageIdentity<'a> {
    pub architecture: &'a str,
    pub version: Option<&'a str>,
    pub build_id: Option<&'a str>,
}

impl BinaryReport {
    fn identity(&self) -> ArtifactIdentity<'_> {
        ArtifactIdentity {
            sha256: &self.sha256,
            images: self
                .images
                .iter()
                .map(|image| ImageIdentity {
                    architecture: &image.architecture,
                    version: image.version.as_deref(),
                    build_id: image.build_id.as_deref(),
                })
                .collect(),
        }
    }
}

/// Inspect the caller's authorized, already-open file. Path authorization is
/// the caller's responsibility. Use immutable input for evidentiary snapshots.
pub fn inspect_file(
    mut file: File,
    max_bytes: usize,
    instructions: u16,
) -> Result<BinaryReport, InspectError> {
    let max_bytes = max_bytes.min(MAX_FILE_BYTES);
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(InspectError::NotRegularFile);
    }
    if before.len() > max_bytes as u64 {
        return Err(InspectError::ResourceLimit("input bytes"));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() > max_bytes {
        return Err(InspectError::ResourceLimit("input bytes"));
    }
    if before.len() != after.len()
        || before.len() != bytes.len() as u64
        || before.modified().ok() != after.modified().ok()
    {
        return Err(InspectError::FileChanged);
    }
    inspect_bytes(&bytes, instructions)
}

/// Verify a detached Ed25519 signature over the same snapshot used for inspection.
/// The caller must supply an independently trusted raw public key.
pub fn inspect_signed_bytes(
    bytes: &[u8],
    instructions: u16,
    public_key: &[u8],
    signature: &[u8],
) -> Result<BinaryReport, InspectError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(InspectError::ResourceLimit("input bytes"));
    }
    let key = VerifyingKey::try_from(public_key).map_err(|_| InspectError::InvalidSignature)?;
    let signature = Signature::from_slice(signature).map_err(|_| InspectError::InvalidSignature)?;
    key.verify_strict(bytes, &signature)
        .map_err(|_| InspectError::InvalidSignature)?;
    let mut report = inspect_bytes(bytes, instructions)?;
    report.verified_ed25519_key_sha256 = Some(hex(&Sha256::digest(public_key)));
    Ok(report)
}

pub fn inspect_bytes(bytes: &[u8], instructions: u16) -> Result<BinaryReport, InspectError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(InspectError::ResourceLimit("input bytes"));
    }
    let kind = FileKind::parse(bytes).map_err(|error| {
        if bytes.starts_with(b"\x7fELF")
            || bytes.starts_with(b"MZ")
            || matches!(
                bytes.get(..4),
                Some(
                    b"\xca\xfe\xba\xbe"
                        | b"\xca\xfe\xba\xbf"
                        | b"\xfe\xed\xfa\xce"
                        | b"\xfe\xed\xfa\xcf"
                        | b"\xce\xfa\xed\xfe"
                        | b"\xcf\xfa\xed\xfe"
                )
            )
        {
            InspectError::Parse(error)
        } else {
            InspectError::UnsupportedFormat
        }
    })?;
    let (format, images) = match kind {
        FileKind::Elf32 | FileKind::Elf64 => {
            (Format::Elf, vec![inspect_image(bytes, 0, instructions)?])
        }
        FileKind::Pe32 | FileKind::Pe64 => {
            (Format::Pe, vec![inspect_image(bytes, 0, instructions)?])
        }
        FileKind::MachO32 | FileKind::MachO64 => {
            (Format::MachO, vec![inspect_image(bytes, 0, instructions)?])
        }
        FileKind::MachOFat32 => (
            Format::UniversalMachO,
            inspect_slices(bytes, MachOFatFile32::parse(bytes)?.arches(), instructions)?,
        ),
        FileKind::MachOFat64 => (
            Format::UniversalMachO,
            inspect_slices(bytes, MachOFatFile64::parse(bytes)?.arches(), instructions)?,
        ),
        _ => return Err(InspectError::UnsupportedFormat),
    };
    Ok(BinaryReport {
        schema_version: SCHEMA_VERSION,
        format,
        size: bytes.len(),
        sha256: hex(&Sha256::digest(bytes)),
        verified_ed25519_key_sha256: None,
        images,
    })
}

fn inspect_slices<F: FatArch>(
    bytes: &[u8],
    arches: &[F],
    instructions: u16,
) -> Result<Vec<Image>, InspectError> {
    if arches.is_empty() {
        return Err(InspectError::InvalidSlice);
    }
    if arches.len() > MAX_SLICES {
        return Err(InspectError::ResourceLimit("universal Mach-O slice count"));
    }
    let table_end = (8 + std::mem::size_of_val(arches)) as u64;
    let mut ranges = Vec::new();
    for arch in arches {
        let (offset, size) = arch.file_range();
        let end = offset.checked_add(size).ok_or(InspectError::InvalidSlice)?;
        if offset < table_end || size == 0 || end > bytes.len() as u64 {
            return Err(InspectError::InvalidSlice);
        }
        ranges.push((offset, end));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(InspectError::InvalidSlice);
    }
    arches
        .iter()
        .map(|arch| {
            let slice = arch.data(bytes)?;
            let file = object::File::parse(slice)?;
            if file.format() != object::BinaryFormat::MachO
                || file.architecture() != arch.architecture()
            {
                return Err(InspectError::InvalidSlice);
            }
            image(file, slice, arch.file_range().0, instructions)
        })
        .collect()
}

fn inspect_image(bytes: &[u8], offset: u64, instructions: u16) -> Result<Image, InspectError> {
    image(object::File::parse(bytes)?, bytes, offset, instructions)
}

pub fn hardening_remediation(id: &str, status: Observation) -> Option<&'static str> {
    match (id, status) {
        ("writable_executable_mapping", Observation::Present) => {
            Some("Separate writable data from executable code mappings.")
        }
        ("non_executable_stack", Observation::Absent) => {
            Some("Remove the executable-stack request and rebuild with a non-executable stack.")
        }
        _ => None,
    }
}

fn image(
    file: object::File<'_>,
    bytes: &[u8],
    offset: u64,
    instructions: u16,
) -> Result<Image, InspectError> {
    let mut kind = match file.kind() {
        ObjectKind::Relocatable => "relocatable",
        ObjectKind::Executable => "executable",
        ObjectKind::Dynamic => "dynamic",
        _ => return Err(InspectError::UnsupportedFormat),
    };
    let (version, mitigations) = mitigation::inspect(&file)?;
    if kind == "dynamic"
        && mitigations.iter().any(|item| {
            item.id == "position_independent_executable" && item.status == Observation::Present
        })
    {
        kind = "executable";
    }
    let findings = mitigations
        .iter()
        .filter_map(|item| {
            hardening_remediation(item.id, item.status).map(|remediation| StaticFinding {
                id: item.id,
                evidence: item.source,
                remediation,
            })
        })
        .collect();
    let build_id = match file.format() {
        object::BinaryFormat::Elf => file
            .build_id()?
            .filter(|id| id.len() <= MAX_LABEL_BYTES)
            .map(hex),
        object::BinaryFormat::MachO => file.mach_uuid()?.map(|id| hex(&id)),
        _ => None,
    };
    let entry = entry_address(&file)?;
    Ok(Image {
        architecture: match file.architecture() {
            object::Architecture::I386 => "x86".into(),
            object::Architecture::X86_64 => "x86_64".into(),
            object::Architecture::Aarch64 => "aarch64".into(),
            architecture => format!("{architecture:?}").to_ascii_lowercase(),
        },
        bits: if file.is_64() { 64 } else { 32 },
        little_endian: file.is_little_endian(),
        kind,
        entry,
        file_offset: offset,
        size: bytes.len(),
        version,
        build_id,
        sections: Table::collect(file.sections().map(|row| {
            let (writable, executable) = mitigation::section_permissions(row.flags());
            let file_range = row.file_range();
            if file_range.is_some_and(|range| !inside_image(range, bytes.len())) {
                return None;
            }
            Some(Region {
                name: Some(label(row.name_bytes().ok()?)),
                address: row.address(),
                size: row.size(),
                file_range,
                writable,
                executable,
            })
        })),
        segments: Table::collect(file.segments().map(|row| {
            let permissions = row.permissions();
            let file_range = row.file_range();
            if !inside_image(file_range, bytes.len()) {
                return None;
            }
            Some(Region {
                name: row.name_bytes().ok()?.map(label),
                address: row.address(),
                size: row.size(),
                file_range: Some(file_range),
                writable: Some(permissions.writable()),
                executable: Some(permissions.executable()),
            })
        })),
        symbols: Table::collect(file.symbols().chain(file.dynamic_symbols()).map(|symbol| {
            Some(Symbol {
                name: label(symbol.name_bytes().ok()?),
                address: symbol.address(),
                size: symbol.size(),
                undefined: symbol.is_undefined(),
            })
        })),
        imports: Table::read(file.imports(), |import| Import {
            name: import.name().name().map(label),
            library: (!import.library().is_empty()).then(|| label(import.library())),
            ordinal: import.name().ordinal(),
        }),
        exports: Table::read(file.exports(), |export| Export {
            name: export.name().name().map(label),
            ordinal: export.name().ordinal(),
            address: match export.target() {
                object::ExportTarget::Address { address } => Some(address),
                _ => None,
            },
        }),
        mitigations,
        findings,
        disassembly: disassembly::preview(&file, entry, instructions),
    })
}

fn entry_address(file: &object::File<'_>) -> Result<Option<u64>, object::Error> {
    match file {
        object::File::MachO32(file) => macho_entry(file),
        object::File::MachO64(file) => macho_entry(file),
        object::File::Pe32(file) => Ok(pe_entry(file.nt_headers().optional_header())),
        object::File::Pe64(file) => Ok(pe_entry(file.nt_headers().optional_header())),
        _ => Ok((file.entry() != 0).then(|| file.entry())),
    }
}

fn pe_entry(header: &impl ImageOptionalHeader) -> Option<u64> {
    let rva = u64::from(header.address_of_entry_point());
    if rva == 0 {
        return None;
    }
    header.image_base().checked_add(rva)
}

fn macho_entry<M: object::read::macho::MachHeader>(
    file: &object::read::macho::MachOFile<'_, M>,
) -> Result<Option<u64>, object::Error> {
    for command in file.macho_load_commands()? {
        if let Some(main) = command?.entry_point()? {
            let offset = main.entryoff.get(file.endian());
            return Ok(file
                .segments()
                .find(|segment| matches!(segment.name_bytes(), Ok(Some(b"__TEXT"))))
                .filter(|segment| offset < segment.size().min(segment.file_range().1))
                .and_then(|segment| segment.address().checked_add(offset)));
        }
    }
    Ok((file.entry() != 0).then(|| file.entry()))
}

/// Compare build metadata and content identity without opening either artifact again.
pub fn compare<'a>(before: &'a BinaryReport, after: &'a BinaryReport) -> Comparison<'a> {
    let mut changed_fields = Vec::new();
    if before.format != after.format {
        changed_fields.push("format");
    }
    if before.size != after.size {
        changed_fields.push("size");
    }
    if before
        .images
        .iter()
        .map(|image| {
            (
                &image.architecture,
                image.bits,
                image.little_endian,
                image.kind,
                image.entry,
            )
        })
        .ne(after.images.iter().map(|image| {
            (
                &image.architecture,
                image.bits,
                image.little_endian,
                image.kind,
                image.entry,
            )
        }))
    {
        changed_fields.push("images");
    }
    if before
        .images
        .iter()
        .map(|image| (&image.version, &image.build_id))
        .ne(after
            .images
            .iter()
            .map(|image| (&image.version, &image.build_id)))
    {
        changed_fields.push("build_metadata");
    }
    if before
        .images
        .iter()
        .map(|image| (&image.sections, &image.segments))
        .ne(after
            .images
            .iter()
            .map(|image| (&image.sections, &image.segments)))
    {
        changed_fields.push("layout");
    }
    if before
        .images
        .iter()
        .map(|image| (&image.symbols, &image.imports, &image.exports))
        .ne(after
            .images
            .iter()
            .map(|image| (&image.symbols, &image.imports, &image.exports)))
    {
        changed_fields.push("linkage");
    }
    if before
        .images
        .iter()
        .map(|image| &image.mitigations)
        .ne(after.images.iter().map(|image| &image.mitigations))
    {
        changed_fields.push("mitigations");
    }
    Comparison {
        schema_version: SCHEMA_VERSION,
        identical_bytes: before.sha256 == after.sha256,
        before: before.identity(),
        after: after.identity(),
        changed_fields,
    }
}

fn inside_image((offset, size): (u64, u64), length: usize) -> bool {
    offset
        .checked_add(size)
        .is_some_and(|end| end <= length as u64)
}

fn label(bytes: &[u8]) -> String {
    let prefix = &bytes[..bytes.len().min(MAX_LABEL_BYTES)];
    let mut label: String = prefix
        .iter()
        .flat_map(|byte| byte.escape_ascii())
        .map(char::from)
        .collect();
    if bytes.len() > prefix.len() {
        label.push_str("...");
    }
    label
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").expect("writing to a String cannot fail");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{MAX_LABEL_BYTES, MAX_TABLE_ROWS, Table, label};

    #[test]
    fn artifact_labels_are_printable_and_bounded_for_all_byte_values() {
        for byte in u8::MIN..=u8::MAX {
            let input = [byte; MAX_LABEL_BYTES + 1];
            let output = label(&input);
            assert!(
                output
                    .bytes()
                    .all(|value| value == b' ' || value.is_ascii_graphic())
            );
            assert!(output.len() <= MAX_LABEL_BYTES * 4 + 3);
            assert!(output.ends_with("..."));
        }
    }

    #[test]
    fn bounded_tables_distinguish_truncation_from_parse_failure() {
        let oversized = Table::collect((0..=MAX_TABLE_ROWS).map(Some));
        assert_eq!(oversized.rows.len(), MAX_TABLE_ROWS);
        assert!(oversized.truncated);
        assert!(!oversized.incomplete);

        let partial = Table::collect([Some(1), None, Some(2)]);
        assert_eq!(partial.rows, vec![1]);
        assert!(!partial.truncated);
        assert!(partial.incomplete);
    }
}
