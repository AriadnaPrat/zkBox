//! On-disk storage of the files uploaded to each group:
//! `<FILES_DIR>/<group_id>/<file_name>`. They are stored as they arrive,
//! already encrypted by the clients.

use std::path::PathBuf;

use crate::error::AppError;

#[derive(Debug, Clone)]
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FileStore { dir: dir.into() }
    }

    fn path_for(&self, group_id: i32, file_name: &str) -> Result<PathBuf, AppError> {
        if !common::is_valid_file_name(file_name) {
            return Err(AppError::InvalidFileName(file_name.to_string()));
        }
        Ok(self.dir.join(group_id.to_string()).join(file_name))
    }

    pub async fn save(
        &self,
        group_id: i32,
        file_name: &str,
        content: &[u8],
    ) -> Result<(), AppError> {
        let path = self.path_for(group_id, file_name)?;
        if let Some(dir) = path.parent() {
            tokio::fs::create_dir_all(dir).await?;
        }
        tokio::fs::write(path, content).await?;
        Ok(())
    }

    pub async fn load(&self, group_id: i32, file_name: &str) -> Result<Vec<u8>, AppError> {
        let path = self.path_for(group_id, file_name)?;
        match tokio::fs::read(path).await {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(AppError::FileNotFound(file_name.to_string()))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Deletes a stored file (no error if it was already gone).
    pub async fn remove(&self, group_id: i32, file_name: &str) -> Result<(), AppError> {
        let path = self.path_for(group_id, file_name)?;
        match tokio::fs::remove_file(path).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}
