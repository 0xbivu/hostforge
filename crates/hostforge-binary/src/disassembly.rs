use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use object::{Architecture, Object, ObjectKind, ObjectSection, SectionKind};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64;

use crate::{Disassembly, Instruction};

const MAX_INSTRUCTIONS: usize = 128;

pub(super) fn preview(file: &object::File<'_>, entry: Option<u64>, limit: u16) -> Disassembly {
    if limit == 0 {
        return Disassembly::Disabled;
    }
    let architecture = file.architecture();
    if !file.is_little_endian()
        || !matches!(
            architecture,
            Architecture::X86_64 | Architecture::I386 | Architecture::Aarch64
        )
    {
        return Disassembly::UnsupportedArchitecture;
    }
    for section in file
        .sections()
        .filter(|section| section.kind() == SectionKind::Text)
    {
        let Some(start) =
            entry.or_else(|| (file.kind() == ObjectKind::Relocatable).then(|| section.address()))
        else {
            return Disassembly::NoCode;
        };
        let Some(offset) = start
            .checked_sub(section.address())
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            continue;
        };
        let Some(data) = section
            .data()
            .ok()
            .and_then(|data| data.get(offset..))
            .filter(|data| !data.is_empty())
        else {
            continue;
        };
        let limit = usize::from(limit).min(MAX_INSTRUCTIONS);
        return match architecture {
            Architecture::Aarch64 => decode_arm64(start, data, limit),
            _ => decode_x86(
                if architecture == Architecture::I386 {
                    32
                } else {
                    64
                },
                start,
                data,
                limit,
            ),
        };
    }
    Disassembly::NoCode
}

fn decode_x86(bitness: u32, start: u64, bytes: &[u8], limit: usize) -> Disassembly {
    let mut decoder = Decoder::with_ip(bitness, bytes, start, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut rows = Vec::new();
    for instruction in decoder.iter().take(limit) {
        if instruction.is_invalid() {
            return Disassembly::InvalidInstruction(rows);
        }
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        rows.push(Instruction {
            address: instruction.ip(),
            size: instruction.len() as u8,
            text,
        });
    }
    Disassembly::Decoded(rows)
}

fn decode_arm64(start: u64, bytes: &[u8], limit: usize) -> Disassembly {
    let mut rows = Vec::new();
    for (index, bytes) in bytes.chunks(4).take(limit).enumerate() {
        let (Some(address), Ok(instruction)) = (
            start.checked_add(index as u64 * 4),
            a64::InstDecoder::default().decode(&mut U8Reader::new(bytes)),
        ) else {
            return Disassembly::InvalidInstruction(rows);
        };
        rows.push(Instruction {
            address,
            size: 4,
            text: instruction.to_string(),
        });
    }
    Disassembly::Decoded(rows)
}
