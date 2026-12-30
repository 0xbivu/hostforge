#![forbid(unsafe_code)]

mod binary_command;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, ensure};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use hostforge::advisory::export_dpkg_inventory;
use hostforge::assessment::{Inputs, assess, read_json, registry, validate_scope};
use hostforge::compare::compare;
use hostforge::export::{json_bytes, render, summary, write_bundle};
use hostforge::model::{Platform, Profile, Report, Scope, Status};
use serde::Serialize;

#[derive(Parser)]
#[command(
    version,
    about = "Portable, offline security assessment and evidence correlation"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print HostForge's version.
    Version,
    /// Display local runtime and build information.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// List registered checks and platform availability.
    Capabilities {
        #[arg(long)]
        json: bool,
    },
    /// Run checks authorized by a local scope file.
    Assess(AssessmentArgs),
    /// Inspect an explicitly selected local binary.
    Inspect(binary_command::InspectArgs),
    /// Run the synthetic parser research laboratory.
    Lab {
        #[command(subcommand)]
        command: binary_command::LabCommand,
    },
    /// Read findings from a verified bundle.
    Findings {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Emit the evidence graph from a verified bundle.
    Graph {
        bundle: PathBuf,
        #[arg(long, default_value = "json")]
        format: GraphFormat,
    },
    /// Compare findings from two bundles of the same asset.
    Compare { before: PathBuf, after: PathBuf },
    /// Reassess previously authorized checks and compare the resulting bundle.
    Retest {
        baseline: PathBuf,
        #[command(flatten)]
        assessment: AssessmentArgs,
    },
    /// Copy a verified bundle to a new directory or print a selected artifact.
    Export {
        bundle: PathBuf,
        #[arg(long, conflicts_with = "format", required_unless_present = "format")]
        output: Option<PathBuf>,
        #[arg(long)]
        format: Option<ExportFormat>,
    },
    /// Verify bundle hashes, evidence references and derived artifacts.
    Validate { bundle: PathBuf },
    /// Print a shell completion script.
    Completions { shell: clap_complete::Shell },
}

#[derive(Args)]
struct AssessmentArgs {
    /// Explicit local scope file.
    #[arg(long)]
    scope: PathBuf,
    /// New directory for the assessment bundle.
    #[arg(long)]
    output: PathBuf,
    /// Local versioned inventory snapshot.
    #[arg(long)]
    inventory: Option<PathBuf>,
    /// Local versioned vendor advisory snapshot.
    #[arg(long)]
    advisories: Option<PathBuf>,
    /// SHA-256 of the advisory snapshot from a trusted channel.
    #[arg(long)]
    advisory_sha256: Option<String>,
    /// Explicit artifact to inspect under the binary check.
    #[arg(long)]
    artifact: Option<PathBuf>,
    /// JSON result from a separately run synthetic parser lab.
    #[arg(long, requires = "lab_report_sha256")]
    lab_report: Option<PathBuf>,
    /// SHA-256 of the lab report from a trusted channel.
    #[arg(long, requires = "lab_report")]
    lab_report_sha256: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum GraphFormat {
    Json,
    Graphml,
}

#[derive(Clone, Copy, ValueEnum)]
enum ExportFormat {
    Json,
    Jsonl,
    Csv,
    Sarif,
    Graphml,
    Markdown,
    AiContext,
    Inventory,
    ValidationResults,
}

impl ExportFormat {
    fn write(self, report: &Report, stdout: &mut dyn Write) -> Result<()> {
        let file = match self {
            Self::Json => "findings.json",
            Self::Jsonl => "findings.jsonl",
            Self::Csv => "findings.csv",
            Self::Sarif => "results.sarif",
            Self::Graphml => "exposure-graph.graphml",
            Self::Markdown => "summary.md",
            Self::AiContext => "ai-context.json",
            Self::ValidationResults => "validation-results.json",
            Self::Inventory => return Ok(stdout.write_all(&export_dpkg_inventory(report)?)?),
        };
        Ok(stdout.write_all(&render(report)?[file])?)
    }
}

fn plural_suffix(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

fn run(cli: Cli, stdout: &mut dyn Write) -> Result<u8> {
    match cli.command {
        Command::Version => writeln!(stdout, "HostForge {}", env!("CARGO_PKG_VERSION"))?,
        Command::Doctor { json } => {
            let platform = Platform::local();
            if json {
                write_json(
                    stdout,
                    &serde_json::json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "platform": platform,
                        "registered_checks": registry().len(),
                        "network_required": false,
                    }),
                )?;
            } else {
                writeln!(
                    stdout,
                    "HostForge {} running on {} {}. {} checks registered.",
                    env!("CARGO_PKG_VERSION"),
                    platform.os,
                    platform.architecture,
                    registry().len()
                )?;
            }
        }
        Command::Capabilities { json } => {
            let platform = Platform::local();
            let mut specs: Vec<_> = registry().iter().map(|check| check.spec()).collect();
            specs.sort_unstable_by_key(|spec| spec.id);
            if json {
                let checks: Vec<_> = specs
                    .iter()
                    .map(|spec| {
                        serde_json::json!({
                            "check": spec, "platform_supported": spec.supports(&platform),
                        })
                    })
                    .collect();
                write_json(
                    stdout,
                    &serde_json::json!({ "platform": platform, "checks": checks }),
                )?;
            } else {
                for spec in specs {
                    let status = if spec.supports(&platform) {
                        "available"
                    } else {
                        "unsupported"
                    };
                    writeln!(
                        stdout,
                        "{} v{} [{status}] {}",
                        spec.id, spec.version, spec.description
                    )?;
                }
            }
        }
        Command::Inspect(args) => binary_command::inspect(args, stdout)?,
        Command::Lab { command } => return binary_command::lab(command, stdout),
        Command::Assess(args) => {
            let (report, status) = execute(args, None)?;
            stdout.write_all(summary(&report).as_bytes())?;
            return Ok(status);
        }
        Command::Findings { bundle, json } => {
            let report = load_bundle(&bundle)?;
            if json {
                write_json(stdout, &report.findings)?;
            } else {
                let count = report.findings.len();
                writeln!(stdout, "{count} finding{}", plural_suffix(count))?;
                for finding in &report.findings {
                    writeln!(
                        stdout,
                        "{} [{:?} / {:?}] {:?} {:?}\n  Evidence: {}\n  Remediation: {:?}",
                        finding.id,
                        finding.severity,
                        finding.confidence,
                        finding.affected_component,
                        finding.observation,
                        finding.evidence_refs.join(", "),
                        finding.remediation
                    )?;
                }
            }
        }
        Command::Graph { bundle, format } => {
            let report = load_bundle(&bundle)?;
            let name = match format {
                GraphFormat::Json => "exposure-graph.json",
                GraphFormat::Graphml => "exposure-graph.graphml",
            };
            stdout.write_all(&render(&report)?[name])?;
        }
        Command::Compare { before, after } => {
            write_json(
                stdout,
                &compare(&load_bundle(&before)?, &load_bundle(&after)?)?,
            )?;
        }
        Command::Retest {
            baseline,
            assessment,
        } => {
            let baseline = load_bundle(&baseline)?;
            let (report, status) = execute(assessment, Some(&baseline))?;
            write_json(stdout, &compare(&baseline, &report)?)?;
            return Ok(status);
        }
        Command::Export {
            bundle,
            output,
            format,
        } => {
            let report = load_bundle(&bundle)?;
            if let Some(output) = output {
                write_bundle(&report, &output)?;
            } else if let Some(format) = format {
                format.write(&report, stdout)?;
            }
        }
        Command::Validate { bundle } => {
            let report = load_bundle(&bundle)?;
            let findings = report.findings.len();
            let records = report.evidence.len();
            writeln!(
                stdout,
                "Bundle valid. {findings} finding{} and {records} evidence record{}.",
                plural_suffix(findings),
                plural_suffix(records)
            )?;
        }
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "hostforge", stdout)
        }
    }
    Ok(0)
}

fn load_bundle(path: &Path) -> Result<Report> {
    let report = hostforge::export::load_bundle(path)?;
    validate_scope(&registry(), &report.system.scope)?;
    Ok(report)
}

fn execute(args: AssessmentArgs, baseline: Option<&Report>) -> Result<(Report, u8)> {
    let scope: Scope = read_json(&args.scope, 64 * 1024)?;
    scope.validate()?;
    if let Some(baseline) = baseline {
        let original = &baseline.system.scope;
        ensure!(
            scope.profile == Profile::Retest
                && scope.checks.is_subset(&original.checks)
                && scope.permissions.is_subset(&original.permissions)
                && scope.asset_id == original.asset_id
                && Platform::local() == baseline.system.platform
                && hostforge::model::now()? >= baseline.system.assessed_at,
            "retest requires the same local asset and platform, retest profile and a subset of baseline authorization"
        );
    } else {
        ensure!(
            scope.profile != Profile::Retest,
            "the retest profile requires the retest command and a baseline bundle"
        );
    }
    validate_destination(&args.output)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancelled);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))
        .context("registering assessment cancellation")?;
    let inputs = Inputs {
        inventory: args.inventory,
        advisories: args.advisories,
        advisory_sha256: args.advisory_sha256,
        artifact: args.artifact,
        lab_report: args.lab_report,
        lab_report_sha256: args.lab_report_sha256,
    };
    if io::stderr().is_terminal() {
        eprintln!("Running scope-authorized checks…");
    }
    let report = assess(&registry(), scope, &inputs, &cancelled)?;
    write_bundle(&report, &args.output)?;
    if io::stderr().is_terminal() {
        eprintln!("Bundle written to {}", args.output.display());
    }
    let status = if cancelled.load(Ordering::Relaxed)
        || report
            .coverage
            .iter()
            .any(|entry| entry.status == Status::Cancelled)
    {
        3
    } else if report.coverage.iter().any(|entry| {
        matches!(
            entry.status,
            Status::Inconclusive | Status::Blocked | Status::BudgetSkipped | Status::Unsupported
        )
    }) {
        4
    } else {
        0
    };
    Ok((report, status))
}

fn validate_destination(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("checking output path"),
        Ok(_) => anyhow::bail!("output directory already exists"),
    }
}

fn write_json(stdout: &mut dyn Write, data: &impl Serialize) -> Result<()> {
    stdout.write_all(&json_bytes(data)?)?;
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse(), &mut io::stdout().lock()) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
            {
                return ExitCode::SUCCESS;
            }
            eprintln!("hostforge: {error:#}");
            ExitCode::FAILURE
        }
    }
}
