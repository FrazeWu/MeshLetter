//! Versioned inline attachment in the already authenticated/encrypted message.
//! Large streaming files will need a separately reviewed chunk protocol.
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const MAX_INLINE_FILE: usize = 2048;
pub const MAX_CHUNKED_FILE: usize = 64 * 1024;
const CHUNK_PREFIX: &str = "\u{1e}p2pchat-file-part-v1:";

const PREFIX: &str = "\u{1e}p2pchat-attachment-v1:";
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    name: String,
    data: String,
}
#[derive(Clone, Debug)]
pub struct Attachment {
    pub name: String,
    pub bytes: Vec<u8>,
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}
pub fn encode(name: &str, bytes: &[u8]) -> Result<String> {
    ensure!(valid_name(name), "Invalid attachment filename");
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_INLINE_FILE,
        "Inline attachment must be 1..=2048 bytes"
    );
    let wire = Wire {
        name: name.into(),
        data: B64.encode(bytes),
    };
    let result = format!("{PREFIX}{}", serde_json::to_string(&wire)?);
    ensure!(
        result.len() <= crate::protocol::MAX_TEXT_BYTES,
        "Attachment envelope too large"
    );
    Ok(result)
}
pub fn decode(text: &str) -> Option<Attachment> {
    let wire: Wire = serde_json::from_str(text.strip_prefix(PREFIX)?).ok()?;
    let bytes = B64.decode(wire.data).ok()?;
    if !valid_name(&wire.name) || bytes.is_empty() || bytes.len() > MAX_INLINE_FILE {
        return None;
    }
    Some(Attachment {
        name: wire.name,
        bytes,
    })
}
pub fn is_reserved(text: &str) -> bool {
    text.starts_with(PREFIX) || text.starts_with(CHUNK_PREFIX)
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileMeta {
    pub transfer: Uuid,
    pub name: String,
    pub size: usize,
    pub sha256: String,
}
impl FileMeta {
    pub fn total(&self) -> usize {
        self.size.div_ceil(MAX_INLINE_FILE)
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.transfer.get_version_num() == 4
                && valid_name(&self.name)
                && (MAX_INLINE_FILE + 1..=MAX_CHUNKED_FILE).contains(&self.size)
                && B64.decode(&self.sha256)?.len() == 32,
            "Invalid file manifest"
        );
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartWire {
    meta: FileMeta,
    index: usize,
    data: String,
}
#[derive(Clone, Debug)]
pub(crate) struct FilePart {
    pub meta: FileMeta,
    pub index: usize,
    pub data: Vec<u8>,
}
pub(crate) fn encode_parts(name: &str, bytes: &[u8]) -> Result<(Uuid, Vec<String>)> {
    let meta = FileMeta {
        transfer: Uuid::new_v4(),
        name: name.into(),
        size: bytes.len(),
        sha256: B64.encode(Sha256::digest(bytes)),
    };
    meta.validate()?;
    let mut result = Vec::new();
    for (index, chunk) in bytes.chunks(MAX_INLINE_FILE).enumerate() {
        let part = PartWire {
            meta: meta.clone(),
            index,
            data: B64.encode(chunk),
        };
        let text = format!("{CHUNK_PREFIX}{}", serde_json::to_string(&part)?);
        ensure!(
            text.len() <= crate::protocol::MAX_TEXT_BYTES,
            "File part too large"
        );
        result.push(text);
    }
    Ok((meta.transfer, result))
}
pub(crate) fn decode_part(text: &str) -> Result<Option<FilePart>> {
    let Some(raw) = text.strip_prefix(CHUNK_PREFIX) else {
        return Ok(None);
    };
    ensure!(
        text.len() <= crate::protocol::MAX_TEXT_BYTES,
        "File part too large"
    );
    let wire: PartWire = serde_json::from_str(raw)?;
    wire.meta.validate()?;
    ensure!(wire.index < wire.meta.total(), "Invalid file part index");
    let data = B64.decode(wire.data)?;
    let expected = if wire.index + 1 == wire.meta.total() {
        wire.meta.size - wire.index * MAX_INLINE_FILE
    } else {
        MAX_INLINE_FILE
    };
    ensure!(data.len() == expected, "Invalid file part length");
    Ok(Some(FilePart {
        meta: wire.meta,
        index: wire.index,
        data,
    }))
}
pub(crate) fn part_index(text: &str) -> Result<Option<(Uuid, usize)>> {
    Ok(decode_part(text)?.map(|p| (p.meta.transfer, p.index)))
}
pub(crate) struct FileParts {
    pub meta: FileMeta,
    data: BTreeMap<usize, Vec<u8>>,
}
impl FileParts {
    pub fn from_parts(parts: impl IntoIterator<Item = FilePart>) -> Result<Self> {
        let mut iter = parts.into_iter();
        let first = iter.next().context("No file parts")?;
        let mut result = Self {
            meta: first.meta.clone(),
            data: BTreeMap::new(),
        };
        result.add(first)?;
        for part in iter {
            result.add(part)?;
        }
        Ok(result)
    }
    fn add(&mut self, p: FilePart) -> Result<()> {
        ensure!(p.meta == self.meta, "Conflicting file manifest");
        if let Some(existing) = self.data.get(&p.index) {
            ensure!(*existing == p.data, "Conflicting file part");
        } else {
            self.data.insert(p.index, p.data);
        }
        Ok(())
    }
    pub fn count(&self) -> usize {
        self.data.len()
    }
    pub fn complete(&self) -> bool {
        self.count() == self.meta.total()
    }
    pub fn assemble(&self) -> Result<Vec<u8>> {
        ensure!(self.complete(), "File is still incomplete");
        let mut data = Vec::with_capacity(self.meta.size);
        for i in 0..self.meta.total() {
            data.extend(self.data.get(&i).context("Missing file part")?);
        }
        ensure!(
            data.len() == self.meta.size && B64.encode(Sha256::digest(&data)) == self.meta.sha256,
            "File integrity check failed"
        );
        Ok(data)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chunk_integrity_and_manifest_validation() {
        let bytes = vec![11; 4097];
        let (_, payloads) = encode_parts("file.bin", &bytes).unwrap();
        let mut parts = payloads
            .iter()
            .map(|t| decode_part(t).unwrap().unwrap())
            .collect::<Vec<_>>();
        parts.reverse();
        assert_eq!(
            FileParts::from_parts(parts.clone())
                .unwrap()
                .assemble()
                .unwrap(),
            bytes
        );
        assert!(FileParts::from_parts(parts[..2].to_vec())
            .unwrap()
            .assemble()
            .is_err());
        parts[0].data[0] ^= 1;
        assert!(FileParts::from_parts(parts.clone())
            .unwrap()
            .assemble()
            .is_err());
        parts[0].meta.name = "other.bin".into();
        assert!(FileParts::from_parts(parts).is_err());
        let raw = payloads[0].strip_prefix(CHUNK_PREFIX).unwrap();
        let mut wire: PartWire = serde_json::from_str(raw).unwrap();
        wire.index = 99;
        assert!(decode_part(&format!(
            "{CHUNK_PREFIX}{}",
            serde_json::to_string(&wire).unwrap()
        ))
        .is_err());
    }
    #[test]
    fn inline_bytes_and_bounds() {
        let bytes = vec![42; MAX_INLINE_FILE];
        let encoded = encode("test.bin", &bytes).unwrap();
        let a = decode(&encoded).unwrap();
        assert_eq!(a.bytes, bytes);
        assert!(encode("../key", &bytes).is_err());
        assert!(encode("x", &[0; MAX_INLINE_FILE + 1]).is_err());
        assert!(decode("ordinary text").is_none());
    }
}
