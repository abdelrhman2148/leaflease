//! Scan a directory of receipts and raw LMS signatures for the highest leaf
//! index that might have been used. Taking the max is safe: it over-burns.

use crate::error::{io, Result, StoreError};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Deserialize)]
struct Receipt {
    leaf_index: u64,
}

/// `None` means the directory had no usable evidence. Restore must then refuse
/// unless the operator passes `--i-accept-burn`.
pub fn scan_evidence(dir: &Path) -> Result<Option<u64>> {
    if !dir.exists() {
        return Err(StoreError::Invalid(format!(
            "evidence path does not exist: {}",
            dir.display()
        )));
    }
    let mut max_index: Option<u64> = None;
    let entries = fs::read_dir(dir).map_err(io)?;
    for entry in entries {
        let entry = entry.map_err(io)?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let found = if name.ends_with(".receipt.json") {
            receipt_index(&path)?
        } else if name.ends_with(".sig") {
            signature_index(&path)?
        } else {
            None
        };
        if let Some(index) = found {
            max_index = Some(max_index.map_or(index, |m| m.max(index)));
        }
    }
    Ok(max_index)
}

fn receipt_index(path: &Path) -> Result<Option<u64>> {
    let text = fs::read_to_string(path).map_err(io)?;
    let receipt: Receipt = serde_json::from_str(&text)
        .map_err(|e| StoreError::Invalid(format!("receipt {}: {e}", path.display())))?;
    Ok(Some(receipt.leaf_index))
}

fn signature_index(path: &Path) -> Result<Option<u64>> {
    let bytes = fs::read(path).map_err(io)?;
    // Shorter than a real LMS signature, or an index past any tree we will
    // plan for (height 25), is ignored rather than trusted.
    if bytes.len() <= 100 || bytes.len() < 4 {
        return Ok(None);
    }
    let q = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if u64::from(q) >= (1u64 << 25) {
        return Ok(None);
    }
    Ok(Some(u64::from(q)))
}
