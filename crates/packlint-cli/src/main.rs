use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use packlint_core::{
    archive_stats, inspect_archive, load_rules, render_sarif, render_stats_text, render_text,
    repair, RepairOptions, TEMPLATE_TOML,
};

#[derive(Debug, Parser)]
#[command(
    name = "packlint",
    version,
    about = "Inspect, validate, and safely repair ZIP packs",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate an archive against rules and report findings
    Check {
        /// Archive to inspect
        archive: PathBuf,
        /// Rules file (TOML, or JSON when the file name ends in .json)
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Base preset: generic, addon-pack, or dataset
        #[arg(long)]
        preset: Option<String>,
        /// Report format
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },
    /// Show size, extension, and duplicate statistics
    Stats {
        /// Archive to inspect
        archive: PathBuf,
        /// Number of largest entries to show
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Write a repaired copy of an archive without changing the input
    Repair {
        /// Archive to copy from (never modified)
        archive: PathBuf,
        /// Output archive path; must differ from the input
        #[arg(long)]
        out: PathBuf,
        /// Remove operating-system junk files
        #[arg(long)]
        strip_junk: bool,
        /// Keep only the first copy of identical entries
        #[arg(long)]
        dedupe: bool,
        /// Build the plan and print the manifest, but write nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Write a starter packlint.toml rules file
    InitRules {
        /// Rules file to create
        #[arg(long, default_value = "packlint.toml")]
        out: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            2
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Command::Check {
            archive,
            rules,
            preset,
            format,
            strict,
        } => check(
            &archive,
            rules.as_deref(),
            preset.as_deref(),
            format,
            strict,
        ),
        Command::Stats { archive, top, json } => stats(&archive, top, json),
        Command::Repair {
            archive,
            out,
            strip_junk,
            dedupe,
            dry_run,
        } => repair_command(
            &archive,
            &out,
            RepairOptions {
                strip_junk,
                dedupe,
                dry_run,
            },
        ),
        Command::InitRules { out } => init_rules(&out),
    }
}

fn check(
    archive: &Path,
    rules_path: Option<&Path>,
    preset_name: Option<&str>,
    format: Format,
    strict: bool,
) -> Result<i32> {
    let rules = load_rules(rules_path, preset_name)?;
    let mut report = inspect_archive(archive, &rules)?;
    if strict && report.warning_count > 0 {
        report.passed = false;
    }
    match format {
        Format::Text => print!("{}", render_text(&report, strict)),
        Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        Format::Sarif => println!("{}", serde_json::to_string_pretty(&render_sarif(&report))?),
    }
    Ok(if report.passed { 0 } else { 1 })
}

fn stats(archive: &Path, top: usize, json: bool) -> Result<i32> {
    let stats = archive_stats(archive, top)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&stats)?);
    } else {
        print!("{}", render_stats_text(&stats));
    }
    Ok(0)
}

fn repair_command(archive: &Path, out: &Path, options: RepairOptions) -> Result<i32> {
    let plan = repair(archive, out, &options)?;
    println!("{}", serde_json::to_string_pretty(&plan)?);
    Ok(0)
}

fn init_rules(out: &Path) -> Result<i32> {
    if out.exists() {
        bail!(
            "`{}` already exists; choose another path with --out",
            out.display()
        );
    }
    fs::write(out, TEMPLATE_TOML).with_context(|| format!("cannot write `{}`", out.display()))?;
    println!("Wrote {}", out.display());
    Ok(0)
}
