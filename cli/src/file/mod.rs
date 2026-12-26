//! Local file helpers for uploads and downloads.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Biggest file we upload: the server's default `MAX_FILE_BYTES` (20 MiB)
/// minus room for the encryption overhead (nonce + tag, 40 bytes).
pub const MAX_UPLOAD_BYTES: u64 = 20 * 1024 * 1024 - 1024;

/// Reads a local file and returns the name it will have in the group.
pub fn read_for_upload(path: &Path) -> Result<(String, Vec<u8>)> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("path has no file name")?
        .to_string();
    if !common::is_valid_file_name(&name) {
        bail!("file name not allowed: '{name}' (use letters, digits, spaces, . - _)");
    }
    let size = std::fs::metadata(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .len();
    if size > MAX_UPLOAD_BYTES {
        bail!("file is larger than {} MB", MAX_UPLOAD_BYTES / 1024 / 1024);
    }
    let content = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok((name, content))
}

/// Saves a downloaded file in `<Downloads>/zkbox/<group_id>/<name>`
/// (or `./zkbox-downloads/...` if there's no Downloads folder).
pub fn save_download(group_id: i32, name: &str, content: &[u8]) -> Result<PathBuf> {
    if !common::is_valid_file_name(name) {
        bail!("file name not allowed: {name}");
    }
    let dir = dirs::download_dir()
        .map(|d| d.join("zkbox"))
        .unwrap_or_else(|| PathBuf::from("zkbox-downloads"))
        .join(group_id.to_string());
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    std::fs::write(&path, content)?;
    Ok(path)
}
