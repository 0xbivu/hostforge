#[derive(Debug, PartialEq, Eq)]
pub(super) struct OsRelease<'a> {
    pub id: &'a str,
    pub version_id: Option<&'a str>,
}

pub(super) fn parse(content: &str) -> Option<OsRelease<'_>> {
    let mut id = None;
    let mut version_id = None;
    for line in content.lines() {
        let Some((field, value)) = line.split_once('=') else {
            continue;
        };
        let slot = match field {
            "ID" => &mut id,
            "VERSION_ID" => &mut version_id,
            _ => continue,
        };
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(value);
        *slot = valid_value(value).then_some(value);
    }
    Some(OsRelease {
        id: id?,
        version_id,
    })
}

pub(super) fn valid_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_documented_identity_fields_and_ignores_display_fields() {
        assert_eq!(
            parse("PRETTY_NAME=\"New OS\"\nID=old\nID='debian'\nVERSION_ID=\"13\""),
            Some(OsRelease {
                id: "debian",
                version_id: Some("13"),
            })
        );
    }

    #[test]
    fn does_not_expand_values_or_borrow_identity_from_id_like() {
        assert_eq!(parse("ID_LIKE=debian\nID=\"$USER\""), None);
        assert_eq!(
            parse("ID=arch\nVERSION_ID='x"),
            Some(OsRelease {
                id: "arch",
                version_id: None,
            })
        );
    }
}
