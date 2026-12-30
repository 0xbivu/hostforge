use std::io::Write;
use std::sync::atomic::AtomicBool;

use hostforge_binary::{
    Disassembly, Format, InspectError, Observation, compare, inspect_bytes, inspect_file, lab,
};

const ELF: &[u8] = include_bytes!("../src/lab/fixtures/fixture.elf");
const PE: &[u8] = include_bytes!("../src/lab/fixtures/fixture.pe");
const UNIVERSAL: &[u8] = include_bytes!("../src/lab/fixtures/fixture.universal");

#[test]
fn inspects_elf_static_pie_and_instruction_preview() {
    let report = inspect_bytes(ELF, 1).unwrap();
    assert_eq!(report.format, Format::Elf);
    let elf = &report.images[0];
    assert_eq!(elf.architecture, "x86_64");
    assert_eq!(elf.kind, "executable");
    assert_eq!(elf.build_id.as_ref().unwrap().len(), 40);
    assert!(elf.sections.rows.iter().any(|section| {
        section.name.as_deref() == Some(".text") && section.executable == Some(true)
    }));
    assert!(
        elf.segments
            .rows
            .iter()
            .any(|segment| segment.executable == Some(true))
    );
    for (id, status) in [
        ("position_independent_executable", Observation::Present),
        ("non_executable_stack", Observation::Present),
        ("relro_segment", Observation::Present),
        ("stack_canary_symbol", Observation::Inconclusive),
    ] {
        assert!(
            elf.mitigations
                .iter()
                .any(|item| item.id == id && item.status == status)
        );
    }
    let Disassembly::Decoded(rows) = &elf.disassembly else {
        panic!("expected decoded x86-64 instructions");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(Some(rows[0].address), elf.entry);
    assert_eq!(rows[0].size, 5);
}

#[test]
fn inspects_pe_export_version_mitigations_and_hash() {
    let report = inspect_bytes(PE, 0).unwrap();
    assert_eq!(report.format, Format::Pe);
    assert_eq!(report.sha256.len(), 64);
    let pe = &report.images[0];
    assert_eq!(pe.version.as_deref(), Some("1.2"));
    assert!(pe.exports.rows.iter().any(|export| {
        export.name.as_deref() == Some("hostforge_fixture") && export.address.is_some()
    }));
    assert!(pe.imports.rows.iter().any(|import| {
        import.name.as_deref() == Some("hostforge_dependency")
            && import.library.as_deref() == Some("fixture-dependency.dll")
    }));
    for (id, expected) in [
        ("aslr_opt_in", Observation::Present),
        ("nx_compat", Observation::Present),
        ("certificate_directory_declared", Observation::Absent),
    ] {
        assert!(
            pe.mitigations
                .iter()
                .any(|item| item.id == id && item.status == expected)
        );
    }
    assert_eq!(pe.disassembly, Disassembly::Disabled);
    assert!(pe.findings.is_empty());

    let decoded = inspect_bytes(PE, 2).unwrap();
    let image = &decoded.images[0];
    let Disassembly::Decoded(rows) = &image.disassembly else {
        panic!("expected decoded PE instructions");
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(Some(rows[0].address), image.entry);
}

#[test]
fn decodes_arm64_elf_and_pe_at_their_entry_points() {
    for (bytes, format) in [
        (
            include_bytes!("../src/lab/fixtures/fixture-arm64.elf").as_slice(),
            Format::Elf,
        ),
        (
            include_bytes!("../src/lab/fixtures/fixture-arm64.pe").as_slice(),
            Format::Pe,
        ),
    ] {
        let report = inspect_bytes(bytes, 2).unwrap();
        assert_eq!(report.format, format);
        let [image] = report.images.as_slice() else {
            panic!("expected one image");
        };
        assert_eq!(image.architecture, "aarch64");
        assert_eq!(image.bits, 64);
        assert!(image.little_endian);
        let Disassembly::Decoded(rows) = &image.disassembly else {
            panic!("expected ARM64 instructions");
        };
        let entry = image.entry.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].address, entry);
        assert_eq!(rows[0].text, "mov w0, #0x2a");
        assert_eq!(rows[1].address, entry + 4);
        assert_eq!(rows[1].text, "ret");
    }
}

#[test]
fn inspects_both_macho_slices_and_decodes_arm64() {
    let report = inspect_bytes(UNIVERSAL, 2).unwrap();
    assert_eq!(report.format, Format::UniversalMachO);
    assert_eq!(report.images.len(), 2);
    for image in &report.images {
        assert!(image.file_offset > 0);
        assert!(image.mitigations.iter().any(|item| {
            item.id == "code_signature_declared" && item.status == Observation::Present
        }));
        let Disassembly::Decoded(rows) = &image.disassembly else {
            panic!("expected instructions for {}", image.architecture);
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(Some(rows[0].address), image.entry);
        let start = usize::try_from(image.file_offset).unwrap();
        let thin = inspect_bytes(&UNIVERSAL[start..start + image.size], 2).unwrap();
        assert_eq!(thin.format, Format::MachO);
        assert_eq!(thin.images[0].architecture, image.architecture);
        if image.architecture == "aarch64" {
            assert_eq!(rows[0].size, 4);
            assert!(rows[1].text.starts_with("ret"));
        }
    }
}

#[test]
fn rejects_unsupported_truncated_and_overlapping_artifacts() {
    assert!(matches!(
        inspect_bytes(b"plain input", 0),
        Err(InspectError::UnsupportedFormat)
    ));
    assert!(matches!(
        inspect_bytes(&ELF[..12], 0),
        Err(InspectError::Parse(_))
    ));

    let mut overlap = UNIVERSAL.to_vec();
    let first_offset = overlap[16..20].to_vec();
    overlap[36..40].copy_from_slice(&first_offset);
    assert!(matches!(
        inspect_bytes(&overlap, 0),
        Err(InspectError::InvalidSlice)
    ));
}

#[test]
fn reads_authorized_handle_from_start_and_obeys_limit() {
    let mut artifact = tempfile::tempfile().unwrap();
    artifact.write_all(ELF).unwrap();
    let duplicate = artifact.try_clone().unwrap();
    assert!(matches!(
        inspect_file(duplicate, ELF.len() - 1, 0),
        Err(InspectError::ResourceLimit(_))
    ));
    let report = inspect_file(artifact, ELF.len(), 0).unwrap();
    assert_eq!(report, inspect_bytes(ELF, 0).unwrap());
    assert_eq!(serde_json::to_value(report).unwrap()["format"], "elf");
}

#[test]
fn distinguishes_binary_identity_and_observed_build_changes() {
    let elf = inspect_bytes(ELF, 1).unwrap();
    let repeated = inspect_bytes(ELF, 2).unwrap();
    let pe = inspect_bytes(PE, 1).unwrap();
    let identical = compare(&elf, &repeated);
    assert!(identical.identical_bytes && identical.changed_fields.is_empty());
    let different = compare(&elf, &pe);
    assert!(!different.identical_bytes);
    assert_eq!(
        different.before.images[0].build_id,
        elf.images[0].build_id.as_deref()
    );
    assert_eq!(different.after.images[0].version, Some("1.2"));
    for field in ["format", "build_metadata", "layout", "mitigations"] {
        assert!(different.changed_fields.contains(&field));
    }
}

#[test]
fn lab_is_deterministic_cancellable_and_bounded() {
    let cancel = AtomicBool::new(false);
    let first = lab::test(lab::MAX_CASES, &cancel).unwrap();
    let second = lab::test(lab::MAX_CASES, &cancel).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.status, lab::Status::Completed);
    assert_eq!(first.passed_baselines, 6);
    assert!(first.accepted_mutations > 0);
    assert!(first.rejected_mutations > 0);
    assert_eq!(
        first.accepted_mutations + first.rejected_mutations,
        lab::MAX_CASES
    );
    assert_eq!(
        lab::test(1, &AtomicBool::new(true)).unwrap().status,
        lab::Status::Cancelled
    );
    assert!(matches!(
        lab::test(lab::MAX_CASES + 1, &cancel),
        Err(InspectError::ResourceLimit(_))
    ));
}

#[test]
fn detects_executable_stack_metadata_from_synthetic_elf() {
    use object::Object;

    let parsed = object::File::parse(ELF).unwrap();
    let object::File::Elf64(elf) = parsed else {
        panic!("expected a 64-bit ELF fixture");
    };
    use object::read::elf::{FileHeader, ProgramHeader};
    let endian = elf.endian();
    let index = elf
        .elf_program_headers()
        .iter()
        .position(|header| header.p_type(endian) == object::elf::PT_GNU_STACK)
        .unwrap();
    let stride = usize::from(elf.elf_header().e_phentsize(endian));
    let table = elf.elf_header().e_phoff(endian) as usize;
    let flags_offset = table + index * stride + 4;
    let mut input = ELF.to_vec();
    input[flags_offset] |= 1;
    let result = inspect_bytes(&input, 0).unwrap();
    let image = &result.images[0];
    assert!(
        image
            .findings
            .iter()
            .any(|finding| finding.id == "non_executable_stack")
    );
    assert!(
        image.mitigations.iter().any(|item| {
            item.id == "non_executable_stack" && item.status == Observation::Absent
        })
    );
    assert_eq!(
        object::File::parse(ELF).unwrap().entry(),
        image.entry.unwrap()
    );
}

#[cfg(unix)]
#[test]
fn refuses_open_directory_handles() {
    let directory = tempfile::tempdir().unwrap();
    let handle = std::fs::File::open(directory.path()).unwrap();
    assert!(matches!(
        inspect_file(handle, 4096, 0),
        Err(InspectError::NotRegularFile)
    ));
}

#[test]
fn reports_pe32_dll_without_an_entry_point() {
    let dll = include_bytes!("../src/lab/fixtures/fixture32.pe");
    let report = inspect_bytes(dll, 2).unwrap();
    let image = &report.images[0];
    assert_eq!(report.format, Format::Pe);
    assert_eq!(image.architecture, "x86");
    assert_eq!(image.bits, 32);
    assert_eq!(image.version.as_deref(), Some("2.3"));
    assert_eq!(image.entry, None);
    assert_eq!(image.disassembly, Disassembly::NoCode);
    assert!(
        image
            .exports
            .rows
            .iter()
            .any(|symbol| symbol.name.as_deref() == Some("hostforge_fixture"))
    );
}

#[test]
fn decodes_32_bit_elf_and_macho_fixture_text() {
    for (bytes, format, has_entry) in [
        (
            include_bytes!("../src/lab/fixtures/fixture32.elf").as_slice(),
            Format::Elf,
            true,
        ),
        (
            include_bytes!("../src/lab/fixtures/fixture32.macho").as_slice(),
            Format::MachO,
            false,
        ),
    ] {
        let report = inspect_bytes(bytes, 2).unwrap();
        let image = &report.images[0];
        assert_eq!(report.format, format);
        assert_eq!(image.architecture, "x86");
        assert_eq!(image.bits, 32);
        assert_eq!(image.entry.is_some(), has_entry);
        let Disassembly::Decoded(rows) = &image.disassembly else {
            panic!("expected decoded 32-bit instructions for {format:?}");
        };
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].size, 5);
        assert_eq!(rows[1].text, "ret");
    }
}

#[test]
fn distinguishes_pe_certificate_directory_from_readable_entries() {
    let object::File::Pe64(pe) = object::File::parse(PE).unwrap() else {
        panic!("expected PE32+ fixture");
    };
    let entry = pe
        .data_directories()
        .iter()
        .nth(object::pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .unwrap();
    let directory = std::ptr::from_ref(entry) as usize - PE.as_ptr() as usize;
    let offset = PE.len().next_multiple_of(8);

    // The fixture exercises record layout with an inert payload.
    let mut data = PE.to_vec();
    data.resize(offset, 0);
    data.extend_from_slice(&[12, 0, 0, 0, 0, 2, 1, 0, b't', b'e', b's', b't', 0, 0, 0, 0]);
    data[directory..directory + 4].copy_from_slice(&(offset as u32).to_le_bytes());
    data[directory + 4..directory + 8].copy_from_slice(&16_u32.to_le_bytes());

    for (artifact, expected) in [
        (data.as_slice(), Observation::Present),
        (&data[..data.len() - 1], Observation::Inconclusive),
    ] {
        let report = inspect_bytes(artifact, 0).unwrap();
        let mitigations = &report.images[0].mitigations;
        assert!(
            mitigations
                .iter()
                .any(|item| item.id == "certificate_directory_declared"
                    && item.status == Observation::Present)
        );
        assert!(
            mitigations
                .iter()
                .any(|item| item.id == "certificate_table_layout" && item.status == expected)
        );
    }
}

#[test]
fn distinguishes_macho_signature_declaration_from_a_readable_code_directory() {
    use object::read::macho::{FatArch, MachOFatFile32};

    let fat = MachOFatFile32::parse(UNIVERSAL).unwrap();
    let thin = fat.arches()[0].data(UNIVERSAL).unwrap();
    let object::File::MachO64(mach) = object::File::parse(thin).unwrap() else {
        panic!("expected 64-bit Mach-O fixture");
    };
    let command = mach
        .macho_load_commands()
        .unwrap()
        .map(Result::unwrap)
        .find(|command| command.cmd() == object::macho::LC_CODE_SIGNATURE)
        .unwrap();
    let blob = command
        .data::<object::macho::LinkeditDataCommand<object::Endianness>>()
        .unwrap();
    let offset = blob.dataoff.get(mach.endian()) as usize;
    let mut damaged = thin.to_vec();
    damaged[offset..offset + 4].fill(0);

    for (artifact, expected) in [
        (thin, Observation::Present),
        (damaged.as_slice(), Observation::Inconclusive),
    ] {
        let report = inspect_bytes(artifact, 0).unwrap();
        let mitigations = &report.images[0].mitigations;
        assert!(mitigations.iter().any(
            |item| item.id == "code_signature_declared" && item.status == Observation::Present
        ));
        assert!(
            mitigations
                .iter()
                .any(|item| item.id == "code_signature_directory_readable"
                    && item.status == expected)
        );
        assert!(
            mitigations
                .iter()
                .any(|item| item.id == "code_signature_ad_hoc" && item.status == expected)
        );
    }
}

#[test]
fn checks_signed_pages_independently_for_each_macho_slice() {
    let baseline = inspect_bytes(UNIVERSAL, 0).unwrap();
    let status = |image: &hostforge_binary::Image| {
        image
            .mitigations
            .iter()
            .find(|item| item.id == "code_signature_page_hashes_match")
            .unwrap()
            .status
    };
    assert!(
        baseline
            .images
            .iter()
            .all(|image| status(image) == Observation::Present)
    );

    for (slice, image) in baseline.images.iter().enumerate() {
        let start = image.file_offset as usize;
        let text = image
            .sections
            .rows
            .iter()
            .find(|s| s.name.as_deref() == Some("__text"))
            .unwrap();
        let mut changed = UNIVERSAL.to_vec();
        changed[start + text.file_range.unwrap().0 as usize] ^= 1;
        let report = inspect_bytes(&changed, 0).unwrap();
        assert_eq!(status(&report.images[slice]), Observation::Absent);
        assert_eq!(status(&report.images[1 - slice]), Observation::Present);
        assert!(
            compare(&baseline, &report)
                .changed_fields
                .contains(&"mitigations")
        );
    }

    // A minimal 64-bit Mach-O header with no load commands.
    let unsigned_header = [
        0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let unsigned = inspect_bytes(&unsigned_header, 0).unwrap();
    assert_eq!(status(&unsigned.images[0]), Observation::NotApplicable);
}

#[test]
fn rejects_ambiguous_or_partial_macho_page_hash_evidence() {
    use object::read::macho::{FatArch, MachOFatFile32};
    let fat = MachOFatFile32::parse(UNIVERSAL).unwrap();
    let thin = fat.arches()[0].data(UNIVERSAL).unwrap();
    let directory = thin
        .windows(4)
        .position(|b| b == object::macho::CSMAGIC_CODEDIRECTORY.to_be_bytes())
        .unwrap();
    // The fixture has two SHA-256 slots, including one partial final page.
    let mut data = thin.to_vec();
    for (field, value, status) in [
        (19, 1, Observation::Inconclusive),   // hash table inside header
        (19, 105, Observation::Inconclusive), // truncated last slot
        (27, 1, Observation::Inconclusive),   // special slots overlap header
        (31, 1, Observation::Inconclusive),   // too few slots
        (35, 1, Observation::Inconclusive),   // wrong coverage limit
        (36, 20, Observation::Inconclusive),  // wrong digest width
        (37, 1, Observation::Inconclusive),   // unsupported digest
        (39, 255, Observation::Inconclusive), // unsupported page size
        (47, 1, Observation::Inconclusive),   // scattered layout
        (51, 104, Observation::Inconclusive), // team identifier overlaps hashes
        (63, 1, Observation::Inconclusive),   // conflicting 64-bit coverage
        (167, thin[directory + 167] ^ 1, Observation::Absent), // last slot differs
    ] {
        data[directory + field] = value;
        let report = inspect_bytes(&data, 0).unwrap();
        let hash = report.images[0]
            .mitigations
            .iter()
            .find(|item| item.id == "code_signature_page_hashes_match")
            .unwrap();
        assert_eq!(hash.status, status, "directory byte {field}");
        data[directory + field] = thin[directory + field];
    }
}

const SIGNED_PE: &[u8] = include_bytes!("fixtures/signed.pe");
const SIGNED_PE32: &[u8] = include_bytes!("fixtures/signed32.pe");

fn pe_digest_status(bytes: &[u8]) -> Observation {
    inspect_bytes(bytes, 0).unwrap().images[0]
        .mitigations
        .iter()
        .find(|item| item.id == "authenticode_image_digest_matches")
        .expect("every PE should distinguish absent signatures from an inconclusive digest check")
        .status
}

#[test]
fn compares_authenticode_image_digest_for_pe32_and_pe32_plus() {
    assert_eq!(pe_digest_status(PE), Observation::NotApplicable);
    for fixture in [SIGNED_PE, SIGNED_PE32] {
        assert_eq!(pe_digest_status(fixture), Observation::Present);
        let before = inspect_bytes(fixture, 0).unwrap();
        let text = before.images[0]
            .sections
            .rows
            .iter()
            .find(|s| s.name.as_deref() == Some(".text"))
            .unwrap();
        let mut changed = fixture.to_vec();
        changed[text.file_range.unwrap().0 as usize] ^= 1;
        assert_eq!(pe_digest_status(&changed), Observation::Absent);
        let after = inspect_bytes(&changed, 0).unwrap();
        assert!(
            compare(&before, &after)
                .changed_fields
                .contains(&"mitigations")
        );
    }
}

#[test]
fn ambiguous_pe_signing_data_is_inconclusive() {
    let object::File::Pe64(pe) = object::File::parse(SIGNED_PE).unwrap() else {
        panic!("expected PE32+");
    };
    let entry = pe
        .data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .unwrap();
    let offset = entry.virtual_address.get(object::LittleEndian) as usize;
    let length = entry.size.get(object::LittleEndian);
    assert_eq!(offset + length as usize, SIGNED_PE.len());
    for i in [offset, offset + 4, offset + 6, offset + 8] {
        let mut damaged = SIGNED_PE.to_vec();
        damaged[i] ^= 0x80;
        assert_eq!(
            pe_digest_status(&damaged),
            Observation::Inconclusive,
            "byte {i}"
        );
    }
    let second_section = pe.section_table().iter().nth(1).unwrap();
    let field = std::ptr::from_ref(&second_section.pointer_to_raw_data) as usize
        - SIGNED_PE.as_ptr() as usize;
    let mut overlapping = SIGNED_PE.to_vec();
    let first = pe
        .section_table()
        .iter()
        .next()
        .unwrap()
        .pointer_to_raw_data
        .get(object::LittleEndian);
    overlapping[field..field + 4].copy_from_slice(&first.to_le_bytes());
    assert_eq!(pe_digest_status(&overlapping), Observation::Inconclusive);

    let mut extra = SIGNED_PE.to_vec();
    extra.extend_from_slice(&SIGNED_PE[offset..]);
    assert_eq!(pe_digest_status(&extra), Observation::Inconclusive);
    let size_field = std::ptr::from_ref(&entry.size) as usize - SIGNED_PE.as_ptr() as usize;
    extra[size_field..size_field + 4].copy_from_slice(&(length * 2).to_le_bytes());
    assert_eq!(pe_digest_status(&extra), Observation::Inconclusive);
    let mut oversized = SIGNED_PE.to_vec();
    let oversize = 65544u32;
    oversized.resize(offset + oversize as usize, 0);
    oversized[size_field..size_field + 4].copy_from_slice(&oversize.to_le_bytes());
    oversized[offset..offset + 4].copy_from_slice(&oversize.to_le_bytes());
    assert_eq!(pe_digest_status(&oversized), Observation::Inconclusive);
    assert_eq!(
        pe_digest_status(&SIGNED_PE[..SIGNED_PE.len() - 1]),
        Observation::Inconclusive
    );
}
