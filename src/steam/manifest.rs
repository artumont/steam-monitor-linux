use std::error::Error;

use steamy_vdf::{Entry, Table};

use crate::downloader;

const CLIENT_UPDATE_BASE: &str = "https://client-update.steamstatic.com";
const GROUP: &str = "steamrt64";

/// Root of a Steam client manifest. The file has three top-level blocks:
/// `steamrt64` (packages), `kvsign2` and `kvsignatures` (signature data).
pub struct Manifest {
    root: Table,
}

#[derive(Debug)]
pub struct Package {
    pub file: String,
    pub size: u64,
}

impl Manifest {
    pub fn from_url(url: &str) -> Result<Self, Box<dyn Error>> {
        Self::parse(&downloader::get_text(url)?)
    }

    pub fn parse(text: &str) -> Result<Self, Box<dyn Error>> {
        let mut reader = steamy_vdf::read(text.as_bytes())?;
        let root = Table::load(&mut reader)?;
        Ok(Self { root })
    }

    pub fn version(&self) -> Option<&str> {
        self.group()?.get("version")?.as_str()
    }

    pub fn package(&self, name: &str) -> Option<Package> {
        let entry = self.group()?.get(name)?;
        Some(Package {
            file: entry.get("file")?.as_str()?.to_string(),
            size: entry.get("size")?.to::<u64>()?,
        })
    }

    fn group(&self) -> Option<&Entry> {
        self.root.get(GROUP)
    }
}

impl Package {
    pub fn download_url(&self) -> String {
        format!("{CLIENT_UPDATE_BASE}/{}", self.file)
    }
}
