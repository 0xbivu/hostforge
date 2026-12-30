use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use hostforge::assessment::read_regular;
use hostforge_binary::{
    BinaryReport, Disassembly, MAX_FILE_BYTES, compare, inspect_bytes, inspect_signed_bytes, lab,
};

#[derive(Args)]
pub(super) struct InspectArgs {
    /// Exact path to a regular artifact authorized for static analysis.
    path: PathBuf,
    /// Compare this artifact with a second explicitly selected artifact.
    #[arg(long)]
    against: Option<PathBuf>,
    /// Require a raw 64-byte Ed25519 signature over this artifact before parsing.
    #[arg(long, requires = "trusted_ed25519_key", conflicts_with = "against")]
    signature: Option<PathBuf>,
    /// Independently trusted raw 32-byte Ed25519 public key file.
    #[arg(long, requires = "signature")]
    trusted_ed25519_key: Option<PathBuf>,
    /// Maximum bytes to read per artifact.
    #[arg(long, default_value_t = MAX_FILE_BYTES as u64, value_parser = clap::value_parser!(u64).range(1..=MAX_FILE_BYTES as u64))]
    max_bytes: u64,
    /// Maximum instructions to preview per image.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=128))]
    instructions: u16,
    /// Emit the structured report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
pub(super) enum LabCommand {
    /// Run bounded parser regression checks on bundled synthetic fixtures.
    Test {
        /// Number of deterministic mutations to test.
        #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u32).range(0..=lab::MAX_CASES as i64))]
        cases: u32,
        /// Emit structured results as JSON.
        #[arg(long)]
        json: bool,
        /// Run the bundled fixtures in a read-only Linux namespace sandbox.
        #[arg(long)]
        isolated: bool,
    },
}

pub(super) fn inspect(args: InspectArgs, output: &mut dyn Write) -> Result<()> {
    let before = read(&args.path, &args)?;
    if let Some(path) = &args.against {
        let after = read(path, &args)?;
        let comparison = compare(&before, &after);
        if args.json {
            return super::write_json(output, &comparison);
        }
        let identity = if comparison.identical_bytes {
            "identical"
        } else {
            "different"
        };
        writeln!(output, "Artifact bytes are {identity}.")?;
        for (role, artifact) in [("Before", &comparison.before), ("After", &comparison.after)] {
            writeln!(output, "{role} SHA-256 {}", artifact.sha256)?;
            for image in &artifact.images {
                if let Some(version) = image.version {
                    writeln!(output, "  {} image version {version}", image.architecture)?;
                }
                if let Some(build_id) = image.build_id {
                    writeln!(output, "  {} build ID {build_id}", image.architecture)?;
                }
            }
        }
        if !comparison.changed_fields.is_empty() {
            writeln!(
                output,
                "Changed metadata fields: {}",
                comparison.changed_fields.join(", ")
            )?;
        }
        return Ok(());
    }
    if args.json {
        return super::write_json(output, &before);
    }
    writeln!(
        output,
        "{:?} · {} bytes · SHA-256 {}",
        before.format, before.size, before.sha256
    )?;
    if let Some(key) = &before.verified_ed25519_key_sha256 {
        writeln!(
            output,
            "Detached Ed25519 signature verified. Public key SHA-256 {key}"
        )?;
    }
    for image in before.images {
        write!(
            output,
            "{}-bit {} {}",
            image.bits, image.architecture, image.kind
        )?;
        if let Some(version) = image.version {
            write!(output, " (image version {version})")?;
        }
        writeln!(output)?;
        for item in image.mitigations {
            writeln!(output, "  {:?}  {} ({})", item.status, item.id, item.source)?;
        }
        for finding in image.findings {
            writeln!(output, "  {}: {}", finding.id, finding.remediation)?;
        }
        let (rows, message) = match image.disassembly {
            Disassembly::Decoded(rows) => (rows, None),
            Disassembly::InvalidInstruction(rows) => (
                rows,
                Some("Instruction preview stopped at an invalid encoding."),
            ),
            Disassembly::NoCode => (
                Vec::new(),
                Some("Instruction preview unavailable for this image."),
            ),
            Disassembly::UnsupportedArchitecture => (
                Vec::new(),
                Some("Instruction preview is unsupported for this architecture."),
            ),
            Disassembly::Disabled => (Vec::new(), None),
        };
        for row in rows {
            writeln!(output, "  {:#x}  {}", row.address, row.text)?;
        }
        if let Some(message) = message {
            writeln!(output, "  {message}")?;
        }
    }
    Ok(())
}

fn read(path: &Path, args: &InspectArgs) -> Result<BinaryReport> {
    let bytes = read_regular(path, args.max_bytes)
        .with_context(|| format!("reading explicitly selected artifact {path:?}"))?;
    match (&args.signature, &args.trusted_ed25519_key) {
        (None, None) => inspect_bytes(&bytes, args.instructions),
        (Some(signature), Some(key)) => {
            let key = read_regular(key, 32).context("reading raw Ed25519 public key")?;
            let signature =
                read_regular(signature, 64).context("reading detached Ed25519 signature")?;
            inspect_signed_bytes(&bytes, args.instructions, &key, &signature)
        }
        _ => anyhow::bail!("detached verification requires both a signature and a public key"),
    }
    .context("inspecting binary artifact")
}

pub(super) fn lab(command: LabCommand, output: &mut dyn Write) -> Result<u8> {
    let LabCommand::Test {
        cases,
        json,
        isolated,
    } = command;
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancelled);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))
        .context("registering laboratory cancellation")?;
    if isolated {
        return isolated_lab(cases, json, &cancelled, output);
    }
    write_lab_report(lab::test(cases, &cancelled)?, json, output)
}

fn write_lab_report(report: lab::Report, json: bool, output: &mut dyn Write) -> Result<u8> {
    if json {
        super::write_json(output, &report)?;
    } else {
        writeln!(
            output,
            "{:?}. {} baselines passed. {} mutations accepted and {} rejected.",
            report.status,
            report.passed_baselines,
            report.accepted_mutations,
            report.rejected_mutations,
        )?;
        if let Some(name) = report.failed_baseline() {
            writeln!(output, "Baseline failed for {name}.")?;
        }
    }
    Ok(lab_exit(&report.status))
}

fn lab_exit(status: &lab::Status) -> u8 {
    match status {
        lab::Status::Completed => 0,
        lab::Status::Cancelled => 3,
        lab::Status::BaselineFailed => 1,
    }
}

#[cfg(target_os = "linux")]
fn isolated_lab(
    cases: u32,
    json: bool,
    cancelled: &AtomicBool,
    output: &mut dyn Write,
) -> Result<u8> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const LAB_DEADLINE: Duration = Duration::from_secs(30);
    let bubblewrap = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .context("isolated laboratory requires Bubblewrap in /usr/bin or /bin")?;
    let executable = std::env::current_exe().context("locating the HostForge executable")?;
    let mut command = Command::new(bubblewrap);
    command.args([
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ]);
    for path in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
        command.args(["--ro-bind-try", path, path]);
    }
    command
        .arg("--ro-bind")
        .arg(executable)
        .arg("/hostforge")
        .args([
            "--remount-ro",
            "/",
            "--chdir",
            "/",
            "--",
            "/hostforge",
            "lab",
            "test",
            "--cases",
        ])
        .arg(cases.to_string())
        .arg("--json")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().context("starting isolated laboratory")?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().context("checking isolated laboratory")? {
            break status;
        }
        let cancellation_requested = cancelled.load(Ordering::Relaxed);
        if cancellation_requested || started.elapsed() >= LAB_DEADLINE {
            if let Err(error) = child.kill()
                && child.try_wait()?.is_none()
            {
                return Err(error).context("stopping isolated laboratory");
            }
            child.wait().context("reaping isolated laboratory")?;
            if cancellation_requested {
                return write_lab_report(lab::test(0, cancelled)?, json, output);
            }
            anyhow::bail!("isolated laboratory exceeded its 30 second deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let captured = read_lab_pipe(child.stdout.take().context("opening laboratory output")?)?;
    if captured.is_empty() {
        let diagnostics = read_lab_pipe(
            child
                .stderr
                .take()
                .context("opening laboratory diagnostics")?,
        )?;
        let details = String::from_utf8_lossy(&diagnostics);
        anyhow::bail!(
            "isolated laboratory did not produce a result ({status}): {:?}",
            details.trim()
        );
    }
    let report: lab::Report =
        serde_json::from_slice(&captured).context("invalid report from isolated laboratory")?;
    let mutations = report
        .accepted_mutations
        .saturating_add(report.rejected_mutations);
    anyhow::ensure!(
        report.is_consistent()
            && status.code() == Some(i32::from(lab_exit(&report.status)))
            && mutations <= cases
            && (report.status != lab::Status::Completed || mutations == cases),
        "isolated laboratory returned inconsistent results"
    );
    write_lab_report(report, json, output)
}

#[cfg(target_os = "linux")]
fn read_lab_pipe(stream: impl std::io::Read + std::os::fd::AsFd) -> Result<Vec<u8>> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use std::io::{ErrorKind, Read};

    const OUTPUT_LIMIT: u64 = 4096;
    // A terminated sandbox monitor must not let an inherited pipe hold up the CLI.
    let flags = fcntl_getfl(&stream).context("reading laboratory pipe flags")?;
    fcntl_setfl(&stream, flags | OFlags::NONBLOCK).context("bounding laboratory pipe reads")?;
    let mut captured = Vec::new();
    if let Err(error) = stream.take(OUTPUT_LIMIT + 1).read_to_end(&mut captured)
        && error.kind() != ErrorKind::WouldBlock
    {
        return Err(error).context("reading isolated laboratory output");
    }
    anyhow::ensure!(
        captured.len() as u64 <= OUTPUT_LIMIT,
        "isolated laboratory output exceeded its limit"
    );
    Ok(captured)
}

#[cfg(not(target_os = "linux"))]
fn isolated_lab(
    _cases: u32,
    _json: bool,
    _cancelled: &AtomicBool,
    _output: &mut dyn Write,
) -> Result<u8> {
    anyhow::bail!("isolated laboratory requires Linux namespaces and Bubblewrap");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lab_failure_identifies_the_first_failed_baseline() {
        let mut report = lab::test(0, &AtomicBool::new(false)).unwrap();
        assert_eq!(report.failed_baseline(), None);
        report.status = lab::Status::BaselineFailed;
        assert_eq!(report.failed_baseline(), None);
        report.passed_baselines = 2;
        let mut output = Vec::new();
        assert_eq!(write_lab_report(report, false, &mut output).unwrap(), 1);
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("fixture.universal")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn laboratory_pipe_read_does_not_wait_for_an_inherited_writer() {
        use std::sync::mpsc;
        use std::time::Duration;

        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"bounded report").unwrap();
        let (sender, receiver) = mpsc::channel();
        let reader = std::thread::spawn(move || sender.send(read_lab_pipe(reader)).unwrap());

        let received = receiver.recv_timeout(Duration::from_secs(1));
        drop(writer);
        reader.join().unwrap();
        assert_eq!(received.unwrap().unwrap(), b"bounded report");
    }
}
