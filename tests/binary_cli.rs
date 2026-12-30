use std::path::PathBuf;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hostforge"))
        .args(args)
        .output()
        .unwrap()
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("crates/hostforge-binary/src/lab/fixtures")
        .join(name)
}

fn json(output: Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn inspect_and_compare_explicitly_selected_artifacts() {
    let elf = fixture("fixture.elf");
    let pe = fixture("fixture.pe");
    let elf = elf.to_str().unwrap();
    let pe = pe.to_str().unwrap();

    let result = json(cli(&["inspect", elf, "--instructions", "2", "--json"]));
    assert_eq!(result["format"], "elf");
    assert_eq!(result["images"][0]["disassembly"]["status"], "decoded");
    let result = json(cli(&["inspect", elf, "--against", pe, "--json"]));
    assert_eq!(result["identical_bytes"], false);
    assert_eq!(result["after"]["images"][0]["version"], "1.2");
    assert!(
        result["changed_fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "format")
    );

    let limited = cli(&["inspect", elf, "--max-bytes", "1"]);
    assert!(!limited.status.success());
    let missing = cli(&["inspect", "--json"]);
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn lab_is_explicit_and_returns_machine_readable_counts() {
    let result = json(cli(&["lab", "test", "--cases", "12", "--json"]));
    assert_eq!(result["status"], "completed");
    assert_eq!(result["passed_baselines"], 6);
    assert_eq!(
        result["accepted_mutations"].as_u64().unwrap()
            + result["rejected_mutations"].as_u64().unwrap(),
        12
    );
    assert_eq!(
        cli(&["lab", "test", "--cases", "4097"]).status.code(),
        Some(2)
    );
    let supplied_file = fixture("fixture.elf");
    assert_eq!(
        cli(&["lab", "test", supplied_file.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
}

#[cfg(unix)]
#[test]
fn inspect_rejects_symlink_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let link = directory.path().join("artifact");
    std::os::unix::fs::symlink(fixture("fixture.elf"), &link).unwrap();
    let output = cli(&["inspect", link.to_str().unwrap()]);
    assert!(!output.status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_lab_returns_the_same_fixture_results() {
    let Some(bwrap) = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
    else {
        eprintln!("Bubblewrap unavailable");
        return;
    };
    let probe = Command::new(bwrap)
        .args([
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind-try",
            "/lib",
            "/lib",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    if !probe.status.success() {
        eprintln!(
            "Bubblewrap namespace setup unavailable: {}",
            String::from_utf8_lossy(&probe.stderr)
        );
        return;
    }

    let ordinary = json(cli(&["lab", "test", "--cases", "12", "--json"]));
    let isolated = json(cli(&[
        "lab",
        "test",
        "--isolated",
        "--cases",
        "12",
        "--json",
    ]));
    assert_eq!(isolated, ordinary);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn isolated_lab_reports_unsupported_platform() {
    let result = cli(&["lab", "test", "--isolated", "--cases", "1"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("requires Linux namespaces"));
}

#[test]
fn detached_signature_authenticates_only_the_selected_artifact() {
    let elf = fixture("fixture.elf");
    let artifact = elf.to_str().unwrap();
    let key = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/hostforge-binary/tests/elf-test.pub"
    );
    let signature = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/hostforge-binary/tests/elf-test.sig"
    );
    let check = |path, key, sig| {
        cli(&[
            "inspect",
            path,
            "--signature",
            sig,
            "--trusted-ed25519-key",
            key,
            "--json",
        ])
    };
    let verified = json(check(artifact, key, signature));
    let fingerprint = hostforge::model::digest(&std::fs::read(key).unwrap());
    assert_eq!(verified["verified_ed25519_key_sha256"], fingerprint);
    assert!(
        json(cli(&["inspect", artifact, "--json"]))
            .get("verified_ed25519_key_sha256")
            .is_none()
    );
    let text = cli(&[
        "inspect",
        artifact,
        "--signature",
        signature,
        "--trusted-ed25519-key",
        key,
    ]);
    assert!(text.status.success());
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains(&fingerprint)
    );

    let dir = tempfile::tempdir().unwrap();
    let altered = dir.path().join("altered");
    let path = altered.to_str().unwrap();
    let rejected = |output: Output| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    };
    let unparseable = check(signature, key, signature);
    assert!(String::from_utf8_lossy(&unparseable.stderr).contains("signature verification failed"));
    rejected(unparseable);
    let mut bytes = std::fs::read(&elf).unwrap();
    bytes.push(0);
    std::fs::write(&altered, bytes).unwrap();
    rejected(check(path, key, signature));
    let mut changed = std::fs::read(signature).unwrap();
    changed[0] ^= 1;
    std::fs::write(&altered, changed).unwrap();
    rejected(check(artifact, key, path));
    for len in [0, 31, 32, 33, 63, 65] {
        std::fs::write(&altered, vec![0u8; len]).unwrap();
        rejected(check(artifact, path, signature));
        rejected(check(artifact, key, path));
    }
    #[cfg(unix)]
    {
        std::fs::remove_file(&altered).unwrap();
        std::os::unix::fs::symlink(signature, &altered).unwrap();
        rejected(check(artifact, key, path));
    }
    for output in [
        cli(&["inspect", artifact, "--signature", signature]),
        cli(&["inspect", artifact, "--trusted-ed25519-key", key]),
        cli(&[
            "inspect",
            artifact,
            "--signature",
            signature,
            "--trusted-ed25519-key",
            key,
            "--against",
            artifact,
        ]),
    ] {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}
