use authenticode::{AttributeCertificateIterator, PeTrait, authenticode_digest};
use object::elf;
use object::endian::{BigEndian, Endian, LittleEndian};
use object::macho;
use object::pe;
use object::read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader};
use object::read::macho::{CodeDirectory, MachHeader, MachOFile};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile};
use object::{Object, ObjectKind, ObjectSegment, ObjectSymbol, SectionFlags, SegmentFlags};
use sha2::digest::const_oid::AssociatedOid;
use sha2::{Digest, Sha256};

use crate::{InspectError, MAX_TABLE_ROWS, Mitigation, Observation};

pub(super) fn inspect(
    file: &object::File<'_>,
) -> Result<(Option<String>, Vec<Mitigation>), InspectError> {
    if file.kind() == ObjectKind::Relocatable {
        return Ok((None, Vec::new()));
    }
    let (version, mut mitigations) = match file {
        object::File::Elf32(elf) => (None, inspect_elf(elf)?),
        object::File::Elf64(elf) => (None, inspect_elf(elf)?),
        object::File::Pe32(pe) => inspect_pe(pe),
        object::File::Pe64(pe) => inspect_pe(pe),
        object::File::MachO32(mach) => inspect_macho(mach)?,
        object::File::MachO64(mach) => inspect_macho(mach)?,
        _ => return Err(InspectError::UnsupportedFormat),
    };
    let mut mappings = file.segments().filter(|segment| {
        segment.size() != 0
            && !matches!(segment.flags(), SegmentFlags::Elf { p_type, .. } if p_type != elf::PT_LOAD)
    });
    let writable_executable = mappings.next().map(|first| {
        std::iter::once(first)
            .chain(mappings)
            .any(|segment| segment.permissions().writable() && segment.permissions().executable())
    });
    mitigations.push(observation(
        "writable_executable_mapping",
        writable_executable,
        "mapped_segment_permissions",
    ));
    if matches!(
        file.format(),
        object::BinaryFormat::Elf | object::BinaryFormat::MachO
    ) {
        // Missing names cannot rule out compiler-generated guards in a stripped image.
        let canary_symbol = file
            .symbols()
            .chain(file.dynamic_symbols())
            .take(MAX_TABLE_ROWS)
            .any(|symbol| {
                matches!(
                    symbol.name_bytes(),
                    Ok(b"__stack_chk_fail" | b"__stack_chk_fail_local" | b"___stack_chk_fail")
                )
            });
        mitigations.push(observation(
            "stack_canary_symbol",
            canary_symbol.then_some(true),
            "symbol_table",
        ));
    }
    Ok((version, mitigations))
}

fn inspect_elf<Elf: FileHeader>(file: &ElfFile<'_, Elf>) -> Result<Vec<Mitigation>, object::Error> {
    let endian = file.endian();
    let headers = file.elf_program_headers();
    let mut stack_executable = headers
        .iter()
        .filter(|header| header.p_type(endian) == elf::PT_GNU_STACK)
        .map(|header| header.p_flags(endian).contains(elf::PF_X));
    let stack = stack_executable
        .next()
        .filter(|first| stack_executable.all(|item| item == *first));
    let interpreter = headers
        .iter()
        .any(|header| header.p_type(endian) == elf::PT_INTERP);
    let relro = headers.iter().any(|header| {
        header.p_type(endian) == elf::PT_GNU_RELRO && header.p_memsz(endian).into() != 0
    });
    let mut pie_flag = false;
    let mut bind_now = false;
    let mut dynamic = false;
    let mut ambiguous_dynamic = false;
    for header in headers
        .iter()
        .filter(|header| header.p_type(endian) == elf::PT_DYNAMIC)
    {
        if dynamic {
            ambiguous_dynamic = true;
            break;
        }
        dynamic = true;
        if let Some(entries) = header.dynamic(endian, file.data())? {
            ambiguous_dynamic = !entries
                .iter()
                .any(|item| item.d_tag(endian) == elf::DT_NULL);
            for item in entries
                .iter()
                .take_while(|item| item.d_tag(endian) != elf::DT_NULL)
            {
                let value = item.d_val(endian).into();
                match item.d_tag(endian) {
                    elf::DT_FLAGS_1 => {
                        pie_flag |= elf::DynamicFlags1(value).contains(elf::DF_1_PIE);
                        bind_now |= elf::DynamicFlags1(value).contains(elf::DF_1_NOW);
                    }
                    elf::DT_FLAGS => {
                        bind_now |= elf::DynamicFlags(value).contains(elf::DF_BIND_NOW)
                    }
                    elf::DT_BIND_NOW => bind_now = true,
                    _ => {}
                }
            }
        }
    }
    let pie = match file.elf_header().e_type(endian) {
        elf::ET_EXEC => Some(false),
        elf::ET_DYN if !ambiguous_dynamic && (pie_flag || interpreter) => Some(true),
        _ => None,
    };
    Ok(vec![
        observation(
            "position_independent_executable",
            pie,
            "elf_type_flags_and_interpreter",
        ),
        observation(
            "non_executable_stack",
            stack.map(|exec| !exec),
            "elf_gnu_stack",
        ),
        observation("relro_segment", Some(relro), "elf_gnu_relro"),
        observation(
            "immediate_binding",
            (dynamic && !ambiguous_dynamic).then_some(bind_now),
            "elf_dynamic_flags",
        ),
    ])
}

fn inspect_pe<Pe: ImageNtHeaders>(file: &PeFile<'_, Pe>) -> (Option<String>, Vec<Mitigation>) {
    let header = file.nt_headers().optional_header();
    let flags = header.dll_characteristics();
    let version = format!(
        "{}.{}",
        header.major_image_version(),
        header.minor_image_version()
    );
    let (offset, size) = file
        .data_directories()
        .iter()
        .nth(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .map(|entry| {
            (
                entry.virtual_address.get(LittleEndian),
                entry.size.get(LittleEndian),
            )
        })
        .unwrap_or_default();
    let layout = pe_certificate_table(file, offset, size);
    let mut digest = observation(
        "authenticode_image_digest_matches",
        if layout == Some(true) {
            pe_digest_matches(file, offset, size)
        } else {
            None
        },
        "pe_authenticode_sha256",
    );
    if layout == Some(false) {
        digest.status = Observation::NotApplicable;
    }
    (
        Some(version),
        vec![
            observation(
                "aslr_opt_in",
                Some(flags.contains(pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)),
                "pe_dll_characteristics",
            ),
            observation(
                "nx_compat",
                Some(flags.contains(pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT)),
                "pe_dll_characteristics",
            ),
            observation(
                "guard_cf_opt_in",
                Some(flags.contains(pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF)),
                "pe_dll_characteristics",
            ),
            observation(
                "certificate_directory_declared",
                Some(offset != 0 && size != 0),
                "pe_security_directory",
            ),
            observation(
                "certificate_table_layout",
                layout,
                "pe_attribute_certificate_entries",
            ),
            digest,
        ],
    )
}

fn pe_certificate_table<Pe: ImageNtHeaders>(
    file: &PeFile<'_, Pe>,
    offset: u32,
    size: u32,
) -> Option<bool> {
    if offset == 0 && size == 0 {
        return Some(false);
    }
    if offset == 0 || size == 0 || !offset.is_multiple_of(8) || !size.is_multiple_of(8) {
        return None;
    }
    let headers_end = file.nt_headers().optional_header().size_of_headers();
    let mapped_data_ends_after_table = file.section_table().iter().any(|section| {
        let start = section.pointer_to_raw_data.get(LittleEndian);
        let size = section.size_of_raw_data.get(LittleEndian);
        size != 0 && u64::from(start) + u64::from(size) > u64::from(offset)
    });
    if offset < headers_end || mapped_data_ends_after_table {
        return None;
    }
    let offset = offset as usize;
    let end = offset.checked_add(size as usize)?;
    let mut entries = file.data().get(offset..end)?;
    for _ in 0..MAX_TABLE_ROWS {
        let length = u32::from_le_bytes(entries.first_chunk::<4>().copied()?) as usize;
        if length <= 8 {
            return None;
        }
        let padded = length.checked_next_multiple_of(8)?;
        entries = entries.get(padded..)?;
        if entries.is_empty() {
            return Some(true);
        }
    }
    None
}

fn pe_digest_matches<Pe: ImageNtHeaders>(
    file: &PeFile<'_, Pe>,
    offset: u32,
    size: u32,
) -> Option<bool> {
    const MAX_CERTIFICATE_BYTES: u32 = 64 * 1024;
    if size > MAX_CERTIFICATE_BYTES
        || offset.checked_add(size)? as usize != file.data().len()
        || file.num_sections() > MAX_TABLE_ROWS
    {
        return None;
    }
    // Require unambiguous coverage before the terminal certificate table.
    let mut end = file.offsets().ok()?.after_header;
    for index in 1..=file.num_sections() {
        let range = file.section_data_range(index).ok()?;
        if range.is_empty() {
            continue;
        }
        if range.start != end {
            return None;
        }
        end = range.end;
    }
    let mut entries = AttributeCertificateIterator::new(file).ok()??;
    let entry = entries.next()?.ok()?;
    if entries.next().is_some() {
        return None;
    }
    let record = entry.get_authenticode_signature().ok()?;
    let algorithm = record.digest_algorithm();
    if algorithm.oid.as_bytes() != Sha256::OID.as_bytes()
        || algorithm
            .parameters
            .as_ref()
            .is_some_and(|value| !value.is_null())
        || record.digest().len() != 32
    {
        return None;
    }
    let mut digest = Sha256::new();
    authenticode_digest(file, &mut digest).ok()?;
    Some(digest.finalize().as_slice() == record.digest())
}

fn inspect_macho<Mach: MachHeader>(
    file: &MachOFile<'_, Mach>,
) -> Result<(Option<String>, Vec<Mitigation>), object::Error> {
    let endian = file.endian();
    let flags = file.macho_header().flags(endian);
    let mut signature = false;
    let mut code_directory = None;
    let mut version = None;
    for command in file.macho_load_commands()? {
        let command = command?;
        match command.cmd() {
            macho::LC_CODE_SIGNATURE => {
                let data = command.data::<macho::LinkeditDataCommand<Mach::Endian>>()?;
                signature |= data.dataoff.get(endian) != 0 && data.datasize.get(endian) != 0;
                code_directory = Some(if code_directory.is_some() {
                    None
                } else {
                    macho_code_directory(data, endian, file.data())
                });
            }
            macho::LC_ID_DYLIB => {
                let data = command.data::<macho::DylibCommand<Mach::Endian>>()?;
                let packed = data.dylib.current_version.get(endian).0;
                version = Some(format!(
                    "{}.{}.{}",
                    packed >> 16,
                    (packed >> 8) & 255,
                    packed & 255
                ));
            }
            _ => {}
        }
    }
    let mut page_hashes = observation(
        "code_signature_page_hashes_match",
        code_directory
            .flatten()
            .and_then(|dir| dir.page_hashes_match),
        "macho_primary_sha256_code_slots",
    );
    if code_directory.is_none() {
        page_hashes.status = Observation::NotApplicable;
    }
    let pie = if file.kind() == ObjectKind::Executable {
        observation(
            "position_independent_executable",
            Some(flags.contains(macho::MH_PIE)),
            "macho_header_flags",
        )
    } else {
        Mitigation {
            id: "position_independent_executable",
            status: Observation::NotApplicable,
            source: "macho_header_filetype",
        }
    };
    Ok((
        version,
        vec![
            pie,
            observation(
                "non_executable_stack_requested",
                Some(!flags.contains(macho::MH_ALLOW_STACK_EXECUTION)),
                "macho_header_flags",
            ),
            observation(
                "code_signature_declared",
                Some(signature),
                "macho_code_signature_load_command",
            ),
            observation(
                "code_signature_directory_readable",
                code_directory.map_or(Some(false), |directory| directory.map(|_| true)),
                "macho_embedded_code_directory",
            ),
            observation(
                "code_signature_ad_hoc",
                code_directory.flatten().map(|dir| dir.ad_hoc),
                "macho_code_directory_flags",
            ),
            page_hashes,
        ],
    ))
}

#[derive(Clone, Copy)]
struct SigningMetadata {
    ad_hoc: bool,
    page_hashes_match: Option<bool>,
}

fn macho_code_directory<E: Endian>(
    command: &macho::LinkeditDataCommand<E>,
    endian: E,
    file: &[u8],
) -> Option<SigningMetadata> {
    let signature = command.code_signature(endian, file).ok()?;
    if signature.index().len() > MAX_TABLE_ROWS {
        return None;
    }
    let length = signature.header().length.get(BigEndian) as usize;
    let content_start =
        std::mem::size_of::<macho::CsSuperBlob>() + std::mem::size_of_val(signature.index());
    if length < content_start || length > command.datasize.get(endian) as usize {
        return None;
    }

    let mut primary = None;
    for blob in signature.blobs() {
        let blob = blob.ok()?;
        let offset = blob.offset() as usize;
        if offset < content_start
            || blob.data().len() < std::mem::size_of::<macho::CsGenericBlob>()
            || offset.checked_add(blob.data().len())? > length
        {
            return None;
        }
        if blob.slot() == macho::CSSLOT_CODEDIRECTORY {
            if primary.is_some() {
                return None;
            }
            primary = Some(blob.code_directory().ok()??);
        }
    }
    let directory = primary?;
    let covered = file.get(..command.dataoff.get(endian) as usize)?;
    Some(SigningMetadata {
        ad_hoc: directory
            .header()
            .flags
            .get(BigEndian)
            .contains(macho::CS_ADHOC),
        page_hashes_match: macho_page_hashes_match(directory, covered),
    })
}

fn macho_page_hashes_match(directory: CodeDirectory<'_>, covered: &[u8]) -> Option<bool> {
    let header = directory.header();
    if covered.is_empty()
        || header.code_limit.get(BigEndian) as usize != covered.len()
        || directory.code_limit64().unwrap_or(0) != 0
        || directory.scatter_offset().unwrap_or(0) != 0
        || header.hash_type != macho::CS_HASHTYPE_SHA256
        || header.hash_size != 32
    {
        return None;
    }
    let page_size = match header.page_size {
        0 => covered.len(),
        12 | 14 => 1 << header.page_size,
        _ => return None,
    };
    let pages = covered.chunks(page_size);
    if pages.len() != header.n_code_slots.get(BigEndian) as usize {
        return None;
    }

    // Reject overlapping or truncated tables before reporting a digest mismatch.
    let header_size = match directory.version() {
        macho::CsVersion(0x20001) => 44,
        macho::CS_SUPPORTSSCATTER => 48,
        macho::CS_SUPPORTSTEAMID => 52,
        macho::CS_SUPPORTSCODELIMIT64 => 64,
        macho::CS_SUPPORTSEXECSEG => 88,
        macho::CS_SUPPORTSRUNTIME => 96,
        macho::CS_SUPPORTSLINKAGE => 108,
        _ => return None,
    };
    let special_bytes = header.n_special_slots.get(BigEndian).checked_mul(32)?;
    let table_start = header
        .hash_offset
        .get(BigEndian)
        .checked_sub(special_bytes)?;
    let identifier = header.ident_offset.get(BigEndian);
    if identifier < header_size
        || directory.ident().ok()?.len() >= table_start.checked_sub(identifier)? as usize
    {
        return None;
    }
    if let Some(team) = directory.team_id().ok()? {
        let offset = directory.team_offset()?;
        if offset < header_size || team.len() >= table_start.checked_sub(offset)? as usize {
            return None;
        }
    }
    directory.code_hash(pages.len() as u32 - 1).ok()?;
    for (index, page) in pages.enumerate() {
        if Sha256::digest(page).as_slice() != directory.code_hash(index as u32).ok()? {
            return Some(false);
        }
    }
    Some(true)
}

fn observation(id: &'static str, value: Option<bool>, source: &'static str) -> Mitigation {
    let status = match value {
        Some(true) => Observation::Present,
        Some(false) => Observation::Absent,
        None => Observation::Inconclusive,
    };
    Mitigation { id, status, source }
}

pub(super) fn section_permissions(flags: SectionFlags) -> (Option<bool>, Option<bool>) {
    match flags {
        SectionFlags::Elf { sh_flags, .. } => (
            Some(sh_flags.contains(elf::SHF_WRITE)),
            Some(sh_flags.contains(elf::SHF_EXECINSTR)),
        ),
        SectionFlags::Coff { characteristics } => (
            Some(characteristics.contains(pe::IMAGE_SCN_MEM_WRITE)),
            Some(characteristics.contains(pe::IMAGE_SCN_MEM_EXECUTE)),
        ),
        // Mach-O permissions are carried by the encompassing segment.
        _ => (None, None),
    }
}
