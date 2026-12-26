//! HTTP client for the zkBox server.

use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::*;
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use serde::de::DeserializeOwned;

pub struct Api {
    base: String,
    http: Client,
}

impl Api {
    /// Server address from `ZKBOX_SERVER` (default `http://127.0.0.1:3000`).
    /// For a server with a self-signed certificate, point `ZKBOX_CA_CERT` to
    /// the certificate (PEM) to trust it.
    pub fn from_env() -> Result<Self> {
        let base = std::env::var("ZKBOX_SERVER").unwrap_or_else(|_| "http://127.0.0.1:3000".into());
        let ca = std::env::var("ZKBOX_CA_CERT")
            .ok()
            .filter(|s| !s.is_empty());
        Self::new(&base, ca.as_deref())
    }

    pub fn new(base: &str, ca_cert_file: Option<&str>) -> Result<Self> {
        let mut builder = Client::builder().timeout(std::time::Duration::from_secs(300));
        if let Some(path) = ca_cert_file {
            let pem =
                std::fs::read(path).with_context(|| format!("cannot read ZKBOX_CA_CERT {path}"))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .context("ZKBOX_CA_CERT is not a PEM certificate")?;
            builder = builder.add_root_certificate(cert);
        }
        Ok(Api {
            base: base.trim_end_matches('/').to_string(),
            http: builder.build().context("failed to build HTTP client")?,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// True if traffic goes unencrypted to another machine.
    pub fn is_insecure(&self) -> bool {
        let rest = match self.base.strip_prefix("http://") {
            Some(rest) => rest,
            None => return false,
        };
        let authority = rest.split('/').next().unwrap_or("");
        let local = ["localhost", "127.0.0.1", "[::1]"]
            .iter()
            .any(|h| authority == *h || authority.starts_with(&format!("{h}:")));
        !local
    }

    pub fn get_identity(&self, commitment: &str) -> Result<Option<IdentityInfo>> {
        let resp = self
            .http
            .get(self.url(&format!("/identity/{commitment}")))
            .send()?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Ok(Some(json(resp)?))
    }

    pub fn register_identity(
        &self,
        commitment: &str,
        public_key: PublicKey,
        proof: String,
    ) -> Result<()> {
        let req = RegisterIdentityRequest {
            commitment: commitment.into(),
            public_key,
            proof,
        };
        check(self.http.post(self.url("/identity")).json(&req).send()?)?;
        Ok(())
    }

    pub fn create_group(
        &self,
        name: &str,
        owner: &str,
        wrapped_key: String,
        proof: String,
    ) -> Result<GroupInfo> {
        let req = CreateGroupRequest {
            name: name.into(),
            owner_commitment: owner.into(),
            wrapped_key,
            proof,
        };
        json(self.http.post(self.url("/groups")).json(&req).send()?)
    }

    pub fn query_groups(&self, commitment: &str, proof: String) -> Result<Vec<GroupInfo>> {
        let req = QueryGroupsRequest {
            commitment: commitment.into(),
            proof,
        };
        json(
            self.http
                .post(self.url("/groups/query"))
                .json(&req)
                .send()?,
        )
    }

    pub fn add_member(
        &self,
        id: i32,
        commitment: &str,
        wrapped_keys: Vec<WrappedKey>,
        proof: String,
    ) -> Result<GroupInfo> {
        let req = AddMemberRequest {
            commitment: commitment.into(),
            wrapped_keys,
            proof,
        };
        json(
            self.http
                .post(self.url(&format!("/groups/{id}/members")))
                .json(&req)
                .send()?,
        )
    }

    pub fn remove_member(
        &self,
        id: i32,
        commitment: &str,
        new_epoch: i32,
        wrapped_keys: Vec<MemberKey>,
        proof: String,
    ) -> Result<GroupInfo> {
        let req = RemoveMemberRequest {
            commitment: commitment.into(),
            new_epoch,
            wrapped_keys,
            proof,
        };
        json(
            self.http
                .post(self.url(&format!("/groups/{id}/members/remove")))
                .json(&req)
                .send()?,
        )
    }

    pub fn list_files(&self, id: i32, proof: String) -> Result<Vec<FileEntry>> {
        let req = ListFilesRequest { proof };
        json(
            self.http
                .post(self.url(&format!("/groups/{id}/files/list")))
                .json(&req)
                .send()?,
        )
    }

    /// `content` must already be encrypted, with the key of `key_epoch`.
    pub fn upload(
        &self,
        id: i32,
        name: &str,
        key_epoch: i32,
        content: &[u8],
        proof: String,
    ) -> Result<()> {
        let req = UploadFileRequest {
            name: name.into(),
            key_epoch,
            content: BASE64.encode(content),
            proof,
        };
        check(
            self.http
                .post(self.url(&format!("/groups/{id}/files")))
                .json(&req)
                .send()?,
        )?;
        Ok(())
    }

    /// Returns the key epoch and the encrypted content.
    pub fn download(&self, id: i32, name: &str, proof: String) -> Result<(i32, Vec<u8>)> {
        let req = DownloadFileRequest {
            name: name.into(),
            proof,
        };
        let file: FileContent = json(
            self.http
                .post(self.url(&format!("/groups/{id}/files/download")))
                .json(&req)
                .send()?,
        )?;
        Ok((file.key_epoch, BASE64.decode(file.content)?))
    }

    pub fn delete_file(&self, id: i32, name: &str, proof: String) -> Result<()> {
        let req = DeleteFileRequest {
            name: name.into(),
            proof,
        };
        check(
            self.http
                .post(self.url(&format!("/groups/{id}/files/delete")))
                .json(&req)
                .send()?,
        )?;
        Ok(())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }
}

/// Turns an error status into an error carrying the server's message.
fn check(resp: Response) -> Result<Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let msg = resp
        .json::<ErrorResponse>()
        .map(|e| e.error)
        .unwrap_or_else(|_| status.to_string());
    Err(anyhow!("server ({}): {msg}", status.as_u16()))
}

fn json<T: DeserializeOwned>(resp: Response) -> Result<T> {
    Ok(check(resp)?.json()?)
}
