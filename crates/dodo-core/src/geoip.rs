//! Country lookup from a MaxMind GeoLite2-Country mmdb.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeoError {
    #[error("geoip db not found: {0}")]
    Missing(PathBuf),
    #[error("geoip db: {0}")]
    Open(String),
}

/// Opened GeoLite2-Country database.
pub struct GeoDb {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl GeoDb {
    /// Decode only borrowed ISO fields; skip localized names and other maps.
    pub fn country_code(&self, ip: IpAddr) -> Option<[u8; 2]> {
        #[derive(serde::Deserialize)]
        struct Code<'a> {
            #[serde(borrow)]
            iso_code: Option<&'a str>,
        }
        #[derive(serde::Deserialize)]
        struct Record<'a> {
            #[serde(borrow)]
            country: Option<Code<'a>>,
        }
        let rec: Record<'_> = self.reader.lookup(ip).ok()??;
        let mut code: [u8; 2] = rec.country?.iso_code?.as_bytes().try_into().ok()?;
        code.make_ascii_uppercase();
        Some(code)
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GeoError> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(GeoError::Missing(path.to_path_buf()));
        }
        let reader =
            maxminddb::Reader::open_readfile(path).map_err(|e| GeoError::Open(e.to_string()))?;
        Ok(Self { reader })
    }

    /// ISO country code (`CN`, `US`, …). None if unknown or not a country record.
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let rec: maxminddb::geoip2::Country = self.reader.lookup(ip).ok()??;
        rec.country
            .and_then(|c| c.iso_code)
            .map(|s| s.to_ascii_uppercase())
    }
}

/// Default path: `DODO_GEOIP_DB` or `~/.config/dodo-plus/GeoLite2-Country.mmdb`.
pub fn default_geoip_path() -> PathBuf {
    if let Ok(p) = std::env::var("DODO_GEOIP_DB") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    dirs_fallback().join("GeoLite2-Country.mmdb")
}

fn dirs_fallback() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".config/dodo-plus");
    }
    PathBuf::from(".config/dodo-plus")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_missing_path_errors() {
        match GeoDb::open("/no/such/GeoLite2-Country.mmdb") {
            Err(GeoError::Missing(_)) => {}
            Err(e) => panic!("expected Missing, got {e}"),
            Ok(_) => panic!("expected Missing, opened unexpectedly"),
        }
    }
}
