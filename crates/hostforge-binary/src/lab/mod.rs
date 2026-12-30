//! Bounded parser regression against bundled, synthetic artifacts.

use std::sync::atomic::{AtomicBool, Ordering};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    BinaryReport, Disassembly, Format, InspectError, Observation, SCHEMA_VERSION, inspect_bytes,
};

pub const MAX_CASES: u32 = 4_096;

struct Fixture {
    name: &'static str,
    bytes: &'static [u8],
    format: Format,
    images: &'static [(&'static str, u8)],
}

macro_rules! fixture {
    ($name:literal, $format:ident, $($image:expr),+) => {
        Fixture {
            name: $name,
            bytes: include_bytes!(concat!("fixtures/", $name)),
            format: Format::$format,
            images: &[$($image),+],
        }
    };
}

const FIXTURES: [Fixture; 6] = [
    fixture!("fixture.elf", Elf, ("x86_64", 64)),
    fixture!("fixture.pe", Pe, ("x86_64", 64)),
    fixture!(
        "fixture.universal",
        UniversalMachO,
        ("x86_64", 64),
        ("aarch64", 64)
    ),
    fixture!("fixture32.elf", Elf, ("x86", 32)),
    fixture!("fixture32.pe", Pe, ("x86", 32)),
    fixture!("fixture32.macho", MachO, ("x86", 32)),
];

impl Fixture {
    fn matches(&self, report: &BinaryReport) -> bool {
        if report.format != self.format || report.images.len() != self.images.len() {
            return false;
        }
        for (image, &(arch, bits)) in report.images.iter().zip(self.images) {
            if image.architecture != arch || image.bits != bits {
                return false;
            }
            // The 32-bit DLL deliberately has no entry point.
            if self.format == Format::Pe && bits == 32 {
                if image.entry.is_some() || image.disassembly != Disassembly::NoCode {
                    return false;
                }
            } else if !matches!(&image.disassembly, Disassembly::Decoded(rows) if rows.len() == 2) {
                return false;
            }
            if self.format == Format::UniversalMachO
                && !image.mitigations.iter().any(|item| {
                    item.id == "code_signature_page_hashes_match"
                        && item.status == Observation::Present
                })
            {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Completed,
    Cancelled,
    BaselineFailed,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema_version: u32,
    pub status: Status,
    pub passed_baselines: u32,
    pub accepted_mutations: u32,
    pub rejected_mutations: u32,
}

impl Report {
    pub fn failed_baseline(&self) -> Option<&'static str> {
        if self.status != Status::BaselineFailed || !self.is_consistent() {
            return None;
        }
        Some(FIXTURES[self.passed_baselines as usize].name)
    }

    pub fn is_consistent(&self) -> bool {
        let Some(mutations) = self.accepted_mutations.checked_add(self.rejected_mutations) else {
            return false;
        };
        let fixture_count = FIXTURES.len() as u32;
        self.schema_version == SCHEMA_VERSION
            && mutations <= MAX_CASES
            && match self.status {
                Status::Completed => self.passed_baselines == fixture_count,
                Status::BaselineFailed => self.passed_baselines < fixture_count && mutations == 0,
                Status::Cancelled => {
                    self.passed_baselines == fixture_count
                        || self.passed_baselines < fixture_count && mutations == 0
                }
            }
    }
}

/// Runs only the in-process parser against fixed synthetic inputs.
pub fn test(cases: u32, cancel: &AtomicBool) -> Result<Report, InspectError> {
    if cases > MAX_CASES {
        return Err(InspectError::ResourceLimit("lab mutation count"));
    }

    let mut report = Report {
        schema_version: SCHEMA_VERSION,
        status: Status::Completed,
        passed_baselines: 0,
        accepted_mutations: 0,
        rejected_mutations: 0,
    };
    for fixture in &FIXTURES {
        if cancel.load(Ordering::Relaxed) {
            report.status = Status::Cancelled;
            return Ok(report);
        }
        if !inspect_bytes(fixture.bytes, 2).is_ok_and(|result| fixture.matches(&result)) {
            report.status = Status::BaselineFailed;
            return Ok(report);
        }
        report.passed_baselines += 1;
    }

    for index in 0..cases {
        if cancel.load(Ordering::Relaxed) {
            report.status = Status::Cancelled;
            return Ok(report);
        }
        let seed = index as usize / FIXTURES.len();
        let mut input = FIXTURES[index as usize % FIXTURES.len()].bytes.to_vec();
        // Exercise truncation and bounded byte changes at diverse offsets.
        let offset = (seed * 7919 + seed / 7) % input.len();
        if seed.is_multiple_of(2) {
            input.truncate(offset);
        } else {
            input[offset] ^= 1 << (seed % 8);
        }
        if inspect_bytes(&input, 8).is_ok() {
            report.accepted_mutations += 1;
        } else {
            report.rejected_mutations += 1;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_rejects_regressions_even_when_the_format_is_unchanged() {
        let fixture = &FIXTURES[2];
        let mut report = inspect_bytes(fixture.bytes, 2).unwrap();
        assert!(fixture.matches(&report));
        report.images[1].mitigations.clear();
        assert!(!fixture.matches(&report));
        report.images.pop();
        assert!(!fixture.matches(&report));

        let fixture = &FIXTURES[0];
        let mut report = inspect_bytes(fixture.bytes, 2).unwrap();
        report.images[0].architecture.clear();
        assert!(!fixture.matches(&report));
        assert!(!fixture.matches(&inspect_bytes(fixture.bytes, 0).unwrap()));

        let dll = &FIXTURES[4];
        let mut report = inspect_bytes(dll.bytes, 2).unwrap();
        report.images[0].entry = Some(0);
        assert!(!dll.matches(&report));
    }
}
