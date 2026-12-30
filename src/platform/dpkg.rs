#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct DpkgPackage<'a> {
    pub name: &'a str,
    pub architecture: &'a str,
    pub version: &'a str,
}

pub(super) const MAX_PACKAGES: usize = 16_384;

pub(super) fn installed_packages(status: &str) -> Result<Vec<DpkgPackage<'_>>, &'static str> {
    let mut packages = Vec::new();
    let mut name = None;
    let mut architecture = None;
    let mut version = None;
    let mut state: Option<&str> = None;

    for line in status.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if let Some(state) = state.take() {
                let mut fields = state.split_ascii_whitespace();
                let (Some(_selection), Some(_error), Some(installed_state), None) =
                    (fields.next(), fields.next(), fields.next(), fields.next())
                else {
                    return Err("Invalid dpkg package status");
                };
                if installed_state == "installed" {
                    let (Some(name), Some(architecture), Some(version)) =
                        (name, architecture, version)
                    else {
                        return Err("Missing metadata for an installed dpkg package");
                    };
                    if !valid_metadata(name, architecture, version) {
                        return Err("Invalid metadata for an installed dpkg package");
                    }
                    if packages.len() == MAX_PACKAGES {
                        return Err("Installed package count exceeds the inventory limit");
                    }
                    packages.push(DpkgPackage {
                        name,
                        architecture,
                        version,
                    });
                }
            } else if name.is_some() || architecture.is_some() || version.is_some() {
                return Err("Missing dpkg package status");
            }
            name = None;
            architecture = None;
            version = None;
            continue;
        }

        if line.starts_with([' ', '\t']) {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let slot = if field.eq_ignore_ascii_case("package") {
            &mut name
        } else if field.eq_ignore_ascii_case("architecture") {
            &mut architecture
        } else if field.eq_ignore_ascii_case("version") {
            &mut version
        } else if field.eq_ignore_ascii_case("status") {
            &mut state
        } else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() || slot.replace(value).is_some() {
            return Err("Empty or duplicate dpkg metadata field");
        }
    }

    packages.sort_unstable();
    if packages
        .windows(2)
        .any(|pair| pair[0].name == pair[1].name && pair[0].architecture == pair[1].architecture)
    {
        return Err("Duplicate installed package identity in dpkg status");
    }
    Ok(packages)
}

pub(super) fn valid_metadata(name: &str, architecture: &str, version: &str) -> bool {
    valid_token(name, b".+-", false)
        && valid_token(architecture, b"-", false)
        && valid_token(version, b".+-:~", true)
}

fn valid_token(token: &str, punctuation: &[u8], allow_uppercase: bool) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || punctuation.contains(&b)
                || (allow_uppercase && b.is_ascii_uppercase())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_installed_and_held_packages_without_metadata_from_other_fields() {
        let status = "Package: zlib1g\r\nStatus: hold ok installed\r\nArchitecture: arm64\r\nVersion: 1:1.3.dfsg-3+deb12u2\r\nDescription: Private\r\n Package: fake\r\n\r\nPackage: leftover\nStatus: deinstall ok config-files\nArchitecture: all\nVersion: 1\n\npackage: app\nstatus: install ok installed\narchitecture: all\nversion: 1.0~rc1-1";
        assert_eq!(
            installed_packages(status).unwrap(),
            [
                DpkgPackage {
                    name: "app",
                    architecture: "all",
                    version: "1.0~rc1-1",
                },
                DpkgPackage {
                    name: "zlib1g",
                    architecture: "arm64",
                    version: "1:1.3.dfsg-3+deb12u2",
                },
            ]
        );
    }

    #[test]
    fn fails_on_incomplete_installed_metadata_and_duplicate_fields() {
        for invalid in [
            "Package: app\nArchitecture: all\nStatus: install ok installed",
            "Package: app\nArchitecture: all\nVersion: 1",
            "Package: app\npackage: other",
        ] {
            assert!(installed_packages(invalid).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_or_non_token_metadata() {
        let package = "Package: app\nArchitecture: all\nVersion: 1\nStatus: install ok installed";
        assert!(installed_packages(&format!("{package}\n\n{package}")).is_err());
        assert!(installed_packages(&package.replace("app", "private value")).is_err());
    }
}
