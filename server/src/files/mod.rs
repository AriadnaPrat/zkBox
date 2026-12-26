//! On-disk storage of the files uploaded to each group:
//! `$FILES_DIR/<group_id>/<file_name>` (default `FILES_DIR=data/files`).

use std::path::PathBuf;

use crate::group::GroupError;

fn base_dir() -> PathBuf {
    std::env::var("FILES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data/files"))
}

fn path_for(group_id: i32, file_name: &str) -> Result<PathBuf, GroupError> {
    if !common::is_valid_file_name(file_name) {
        return Err(GroupError::InvalidFileName(file_name.to_string()));
    }
    Ok(base_dir().join(group_id.to_string()).join(file_name))
}

pub async fn save(group_id: i32, file_name: &str, content: &[u8]) -> Result<(), GroupError> {
    let path = path_for(group_id, file_name)?;
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    tokio::fs::write(path, content).await?;
    Ok(())
}

pub async fn load(group_id: i32, file_name: &str) -> Result<Vec<u8>, GroupError> {
    let path = path_for(group_id, file_name)?;
    match tokio::fs::read(path).await {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(GroupError::FileNotFound(file_name.to_string()))
        }
        Err(e) => Err(e.into()),
    }
}

/// Deletes a stored file (no error if it was already gone).
pub async fn remove(group_id: i32, file_name: &str) -> Result<(), GroupError> {
    let path = path_for(group_id, file_name)?;
    match tokio::fs::remove_file(path).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}
