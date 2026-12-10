use std::{
    collections::BTreeSet,
    error::Error,
    fs::{self, File},
    io,
    path::Path,
};

use zip::ZipArchive;

pub fn get_text(url: &str) -> Result<String, Box<dyn Error>> {
    Ok(reqwest::blocking::get(url)?.error_for_status()?.text()?)
}

pub fn download(url: &str, dest: impl AsRef<Path>) -> Result<(), Box<dyn Error>> {
    let dest = dest.as_ref();
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let mut response = reqwest::blocking::get(url)?.error_for_status()?;
    let mut file = File::create(dest)?;
    io::copy(&mut response, &mut file)?;
    Ok(())
}

/// Extract only the zip entries whose file name is in `keep`, into `dest`.
/// When `subdir` is set, only entries below that directory are considered.
/// Returns the names that were written. Fails if any requested name is absent.
pub fn extract_matching(
    zip_path: impl AsRef<Path>,
    keep: &BTreeSet<String>,
    dest: impl AsRef<Path>,
    subdir: Option<&str>,
) -> Result<Vec<String>, Box<dyn Error>> {
    let dest = dest.as_ref();
    fs::create_dir_all(dest)?;

    let mut archive = ZipArchive::new(File::open(zip_path)?)?;
    let mut written: Vec<String> = Vec::new();

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        if entry.is_dir() {
            continue;
        }

        let name = entry.name()?.into_owned();
        if let Some(dir) = subdir
            && !name.starts_with(&format!("{dir}/"))
        {
            continue;
        }
        let Some(stem) = Path::new(&name).file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !keep.contains(stem) {
            continue;
        }

        io::copy(&mut entry, &mut File::create(dest.join(stem))?)?;
        written.push(stem.to_owned());
    }

    let missing: Vec<&str> = keep
        .iter()
        .filter(|name| !written.iter().any(|w| w == *name))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(format!("zip has no entries for: {}", missing.join(", ")).into());
    }

    Ok(written)
}
