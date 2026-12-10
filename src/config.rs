use std::{collections::HashMap, error::Error, fs, path::Path, str::FromStr};

use serde::{Deserialize, Deserializer, de};

#[derive(Debug, Deserialize)]
pub struct Config {
    pub manifest_url: String,
    /// Manifest package that holds the binaries, e.g. `bins_steamrt_steamrt64`.
    #[serde(default = "default_package")]
    pub package: String,
    /// Directory inside the package zip that holds the binaries, e.g. `steamrt64`.
    #[serde(default)]
    pub subdir: Option<String>,
    pub binary_anchors: HashMap<String, Vec<Anchor>>,
}

fn default_package() -> String {
    "bins_steamrt64".to_owned()
}

#[derive(Debug, Deserialize)]
pub struct Anchor {
    pub function_name: String,
    #[serde(deserialize_with = "deserialize_anchor_value")]
    pub anchor_value: AnchorValue,
    /// Byte delta applied to the matched address before resolving the function.
    #[serde(default)]
    pub offset: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorValue {
    /// Byte pattern where `None` is a wildcard, e.g. `hex:8B 81 ?? 10`.
    Pattern(Vec<Option<u8>>),
    /// Literal text, e.g. `str:IClientUtils`.
    Text(String),
    /// Relative virtual address stored little-endian, e.g. `rva:0x98DC90`.
    Rva(u32),
}

impl FromStr for AnchorValue {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let Some((tag, value)) = raw.split_once(':') else {
            return Err(format!(
                "missing tag prefix in `{raw}`: expected 'hex:', 'str:' or 'rva:'"
            ));
        };

        match tag {
            "hex" => parse_hex(value).map(Self::Pattern),
            "str" => Ok(Self::Text(value.to_owned())),
            "rva" => parse_rva(value).map(Self::Rva),
            other => Err(format!(
                "unknown tag `{other}:` in `{raw}`: expected 'hex:', 'str:' or 'rva:'"
            )),
        }
    }
}

fn parse_hex(value: &str) -> Result<Vec<Option<u8>>, String> {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();

    if !compact.is_ascii() {
        return Err(format!("hex: non-ascii digits in `{value}`"));
    }
    if !compact.len().is_multiple_of(2) {
        return Err(format!("hex: value has an odd number of digits: `{value}`"));
    }

    let bytes = compact.as_bytes();
    (0..bytes.len())
        .step_by(2)
        .enumerate()
        .map(|(i, at)| {
            let pair = &compact[at..at + 2];
            if pair == "??" {
                return Ok(None);
            }
            let digit = |b: u8| {
                (b as char)
                    .to_digit(16)
                    .ok_or_else(|| format!("hex: invalid digit at byte {i} of `{value}`"))
            };
            Ok(Some(
                (digit(bytes[at])? as u8) << 4 | digit(bytes[at + 1])? as u8,
            ))
        })
        .collect()
}

fn parse_rva(value: &str) -> Result<u32, String> {
    let value = value.trim();
    let parsed = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => value.parse(),
    };
    parsed.map_err(|e| format!("rva: invalid value `{value}`: {e}"))
}

fn deserialize_anchor_value<'de, D>(deserializer: D) -> Result<AnchorValue, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer)?
        .parse()
        .map_err(de::Error::custom)
}

impl Config {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Box<dyn Error>> {
        let path = path.as_ref();
        let content = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&content).map_err(|e| format!("{}: {e}", path.display()).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_anchor_tags() {
        assert_eq!(
            "hex:8B 81_D0 10 00 00".parse::<AnchorValue>(),
            Ok(AnchorValue::Pattern(vec![
                Some(0x8B),
                Some(0x81),
                Some(0xD0),
                Some(0x10),
                Some(0x00),
                Some(0x00)
            ]))
        );
        assert_eq!(
            "hex:8B 81 ?? 10".parse::<AnchorValue>(),
            Ok(AnchorValue::Pattern(vec![
                Some(0x8B),
                Some(0x81),
                None,
                Some(0x10)
            ]))
        );
        assert_eq!(
            "str:IClientUtils".parse::<AnchorValue>(),
            Ok(AnchorValue::Text("IClientUtils".into()))
        );
        assert_eq!(
            "rva:0x98DC90".parse::<AnchorValue>(),
            Ok(AnchorValue::Rva(0x98DC90))
        );
        assert_eq!(
            "rva:10017936".parse::<AnchorValue>(),
            Ok(AnchorValue::Rva(0x98DC90))
        );
    }

    #[test]
    fn rejects_bad_anchors() {
        for raw in ["8B 81", "hex:8B8", "hex:zz", "md5:abc", "rva:nope"] {
            assert!(raw.parse::<AnchorValue>().is_err(), "`{raw}` should fail");
        }
    }

    #[test]
    fn offset_defaults_to_zero_and_allows_negative() {
        let json = r#"{
            "manifest_url": "https://example.invalid/manifest",
            "binary_anchors": {
                "steamclient.so": [
                    {"function_name": "a", "anchor_value": "str:seed"},
                    {"function_name": "b", "anchor_value": "str:seed", "offset": -16}
                ]
            }
        }"#;
        let Ok(config) = serde_json::from_str::<Config>(json) else {
            panic!("test config should deserialize");
        };
        assert_eq!(config.package, "bins_steamrt64");
        assert_eq!(config.subdir, None);
        let anchors = &config.binary_anchors["steamclient.so"];
        assert_eq!(anchors[0].offset, 0);
        assert_eq!(anchors[1].offset, -16);
    }
}
