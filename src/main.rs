mod config;
mod downloader;
mod steam;

use std::{
    collections::BTreeSet,
    error::Error,
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process,
};

use clap::{Parser, Subcommand};

use crate::config::{Anchor, Config};
use crate::steam::manifest::Manifest;
use crate::steam::resolver::{AOB_LEN, Resolved, Resolver};

const DEFAULT_DIR: &str = "tmp";
const DEFAULT_OUT_DIR: &str = "output";

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[arg(short = 'c', long = "config")]
    config_path: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Download the manifest package and extract only the binaries named in the config.
    Fetch {
        /// Manifest package that holds the binaries (default from the config).
        #[arg(short = 'p', long)]
        package: Option<String>,

        /// Directory for the zip and the extracted binaries.
        #[arg(short = 'd', long, default_value = DEFAULT_DIR)]
        out_dir: PathBuf,
    },

    /// Write every function of each configured binary to JSON.
    Dump {
        /// Directory holding the binaries.
        #[arg(short = 'd', long, default_value = DEFAULT_DIR)]
        dir: PathBuf,

        /// Directory for the JSON files.
        #[arg(short = 'o', long, default_value = DEFAULT_OUT_DIR)]
        out_dir: PathBuf,

        /// Signature bytes per function.
        #[arg(long, default_value_t = AOB_LEN)]
        aob_len: usize,
    },

    /// Print the current version from the manifest.
    Version,

    /// Resolve the configured anchors in one binary.
    Resolve {
        #[arg(short = 'b', long)]
        binary: PathBuf,

        /// Write every resolved function to this JSON file.
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();

    if let Err(e) = run(&cli) {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

fn run(cli: &Cli) -> Result<(), Box<dyn Error>> {
    let config = Config::from_file(&cli.config_path)?;

    match &cli.command {
        Command::Fetch { package, out_dir } => {
            let package = package.as_deref().unwrap_or(&config.package);
            fetch(&config, package, out_dir)
        }
        Command::Dump {
            dir,
            out_dir,
            aob_len,
        } => dump(&config, dir, out_dir, *aob_len),
        Command::Resolve { binary, out } => resolve(&config, binary, out.as_deref()),
        Command::Version => {
            let manifest = Manifest::from_url(&config.manifest_url)?;
            println!("{}", manifest.version().unwrap_or("unknown"));
            Ok(())
        }
    }
}

fn fetch(config: &Config, package_name: &str, out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let manifest = Manifest::from_url(&config.manifest_url)?;
    let package = manifest
        .package(package_name)
        .ok_or_else(|| format!("manifest has no package '{package_name}'"))?;

    let zip_path = out_dir.join(format!("{package_name}.zip"));
    let url = package.download_url();
    eprintln!(
        "manifest {}: downloading {url} ({} bytes)",
        manifest.version().unwrap_or("unknown"),
        package.size
    );
    downloader::download(&url, &zip_path)?;

    let keep: BTreeSet<String> = config.binary_anchors.keys().cloned().collect();
    let written =
        downloader::extract_matching(&zip_path, &keep, out_dir, config.subdir.as_deref())?;

    let version = manifest.version().unwrap_or("unknown");
    fs::write(out_dir.join("version.txt"), version)?;

    eprintln!(
        "extracted into {}: {} (version {version})",
        out_dir.display(),
        written.join(", ")
    );
    Ok(())
}

fn dump(config: &Config, dir: &Path, out_dir: &Path, aob_len: usize) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(out_dir)?;

    for name in config.binary_anchors.keys() {
        let path = dir.join(name);
        if !path.is_file() {
            return Err(format!("missing {} (run `fetch` first)", path.display()).into());
        }

        let resolver = Resolver::from_file(&path)?;
        let out = out_dir.join(format!("{name}.functions.json"));
        write_functions(&resolver, name, &out, aob_len)?;

        eprintln!(
            "{name}: {} functions -> {}",
            resolver.functions().len(),
            out.display()
        );
    }

    Ok(())
}

fn write_functions(
    resolver: &Resolver,
    binary: &str,
    out: &Path,
    aob_len: usize,
) -> Result<(), Box<dyn Error>> {
    let mut writer = BufWriter::new(fs::File::create(out)?);
    write!(
        writer,
        "{{\"binary\":{},\"functions\":[",
        serde_json::to_string(binary)?
    )?;

    for (i, &address) in resolver.functions().iter().enumerate() {
        if i > 0 {
            writer.write_all(b",")?;
        }
        match resolver.signature(address, aob_len) {
            Some(aob) => write!(
                writer,
                "\n{{\"address\":\"0x{address:X}\",\"aob\":\"{aob}\"}}"
            )?,
            None => write!(writer, "\n{{\"address\":\"0x{address:X}\"}}")?,
        }
    }

    writeln!(writer, "\n]}}")?;
    Ok(())
}

fn resolve(config: &Config, path: &Path, out: Option<&Path>) -> Result<(), Box<dyn Error>> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("binary path has no file name")?;
    let anchors = config
        .binary_anchors
        .get(name)
        .ok_or_else(|| format!("config has no anchors for '{name}'"))?;

    let resolver = Resolver::from_file(path)?;
    eprintln!("{name}: {} functions", resolver.functions().len());

    let mut entries: Vec<(&str, Resolved)> = Vec::new();
    let mut failed = 0;
    for anchor in anchors {
        match resolver.resolve(&anchor.anchor_value, anchor.offset) {
            Ok(found) => {
                for resolved in found {
                    show_anchor(anchor, &resolved);
                    entries.push((anchor.function_name.as_str(), resolved));
                }
            }
            Err(e) => {
                failed += 1;
                eprintln!("  {}: {e}", anchor.function_name);
            }
        }
    }

    if let Some(out) = out {
        export(out, name, &entries)?;
        eprintln!("wrote {} ({} functions)", out.display(), entries.len());
    }

    if failed > 0 {
        return Err(format!("{failed} anchor(s) failed").into());
    }
    Ok(())
}

fn show_anchor(anchor: &Anchor, resolved: &Resolved) {
    println!(
        "{} = 0x{:X} (site 0x{:X}, offset {})",
        anchor.function_name,
        resolved.function,
        resolved.site,
        signed_hex(resolved.offset)
    );
    if let Some(aob) = &resolved.aob {
        println!("    aob: {aob}");
    }
    if !resolved.identical.is_empty() {
        let list: Vec<String> = resolved
            .identical
            .iter()
            .map(|a| format!("0x{a:X}"))
            .collect();
        println!("    identical bodies elsewhere: {}", list.join(", "));
    }
}

fn export(path: &Path, binary: &str, entries: &[(&str, Resolved)]) -> Result<(), Box<dyn Error>> {
    let functions: Vec<serde_json::Value> = entries
        .iter()
        .map(|(name, r)| {
            serde_json::json!({
                "name": name,
                "address": format!("0x{:X}", r.function),
                "anchor": format!("0x{:X}", r.anchor),
                "site": format!("0x{:X}", r.site),
                "offset": r.offset,
                "offset_hex": signed_hex(r.offset),
                "aob": r.aob.as_ref().map(|a| a.to_hex()),
                "identical": r.identical.iter().map(|a| format!("0x{a:X}")).collect::<Vec<_>>(),
            })
        })
        .collect();

    let doc = serde_json::json!({ "binary": binary, "functions": functions });
    fs::write(path, serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}

fn signed_hex(value: i64) -> String {
    if value < 0 {
        format!("-0x{:X}", value.unsigned_abs())
    } else {
        format!("+0x{value:X}")
    }
}
