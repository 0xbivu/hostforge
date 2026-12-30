use crate::assessment::{Check, CheckSpec, Outcome, RunContext};
use crate::model::{Observation, PasswordAgingDefaults, Permission, Profile, Status};

pub(super) const SOURCE: &str = "/etc/login.defs";
pub(crate) struct ShadowPasswordAgingCheck;
pub(crate) static SHADOW_PASSWORD_AGING: ShadowPasswordAgingCheck = ShadowPasswordAgingCheck;

impl Check for ShadowPasswordAgingCheck {
    fn spec(&self) -> &'static CheckSpec {
        static SPEC: CheckSpec = CheckSpec {
            id: "linux.accounts.shadow_aging_defaults",
            version: 1,
            description: "Read declared shadow-utils password aging defaults for new accounts.",
            operating_systems: &["linux"],
            architectures: &[],
            permission: Permission::AccountPolicy,
            profiles: &[Profile::Standard, Profile::Deep],
            max_input_bytes: 64 * 1024,
            expected_evidence: "The configured maximum, minimum, and warning days in login.defs",
            interpretation: "Values are declared account-creation defaults. Absent directives are recorded without assuming a system default.",
            limitations: "PAM rules, existing account state, and identity provider policies require separate evidence.",
        };
        &SPEC
    }

    fn run(&self, _: &RunContext<'_>) -> Outcome {
        let text = match super::read_os_text(SOURCE, self.spec().max_input_bytes) {
            Ok(text) => text,
            Err(outcome) => return outcome,
        };
        let defaults = match parse(&text) {
            Ok(defaults) => defaults,
            Err(detail) => return Outcome::new(Status::Inconclusive, detail),
        };
        let mut outcome = if defaults == PasswordAgingDefaults::default() {
            Outcome::new(
                Status::NotApplicable,
                "No password aging defaults are declared in login.defs.",
            )
        } else {
            Outcome::new(Status::Passed, "Recorded declared password aging defaults.")
        };
        outcome
            .evidence
            .push((SOURCE, Observation::ShadowPasswordAging { defaults }));
        outcome
    }
}

fn parse(text: &str) -> Result<PasswordAgingDefaults, &'static str> {
    let mut defaults = PasswordAgingDefaults::default();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let slot = match fields.next() {
            Some("PASS_MAX_DAYS") => &mut defaults.maximum_days,
            Some("PASS_MIN_DAYS") => &mut defaults.minimum_days,
            Some("PASS_WARN_AGE") => &mut defaults.warning_days,
            _ => continue,
        };
        if slot.is_some() {
            return Err("login.defs contains repeated password aging directives.");
        }
        let value = fields.next().and_then(parse_days);
        if value.is_none() || fields.next().is_some() {
            return Err("login.defs contains an invalid password aging value.");
        }
        *slot = value;
    }
    Ok(defaults)
}

fn parse_days(value: &str) -> Option<i32> {
    let (sign, digits) = if let Some(rest) = value.strip_prefix('-') {
        (-1, rest)
    } else {
        (1, value.strip_prefix('+').unwrap_or(value))
    };
    let (radix, digits) = if let Some(rest) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, rest)
    } else if digits.starts_with('0') {
        (8, digits)
    } else {
        (10, digits)
    };
    if digits.starts_with(['+', '-']) {
        return None;
    }
    let magnitude = u32::from_str_radix(digits, radix).ok()?;
    i32::try_from(i64::from(magnitude) * sign).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_declared_aging_defaults_with_shadow_numeric_syntax() {
        assert_eq!(
            parse("# PASS_MAX_DAYS 1\nENV_PATH private fixture\nPASS_MAX_DAYS -1\nPASS_MIN_DAYS 010\nPASS_WARN_AGE 0xF\n").unwrap(),
            PasswordAgingDefaults {
                maximum_days: Some(-1),
                minimum_days: Some(8),
                warning_days: Some(15),
            }
        );
        assert_eq!(parse("OTHER 4").unwrap(), PasswordAgingDefaults::default());
    }

    #[test]
    fn rejects_ambiguous_defaults_and_invalid_values() {
        for input in [
            "PASS_MIN_DAYS",
            "PASS_MIN_DAYS 09",
            "PASS_MIN_DAYS -+1",
            "PASS_MAX_DAYS 2147483648",
            "PASS_WARN_AGE 1\nPASS_WARN_AGE 2",
        ] {
            assert!(parse(input).is_err());
        }
    }
}
