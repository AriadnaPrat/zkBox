//! HTTP client for the zkBox server.

use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::*;
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use serde::Serialize;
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
        Ok(Some(check(resp)?.json()?))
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
        self.send("/identity", &req)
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
        self.post("/groups", &req)
    }

    pub fn query_groups(&self, commitment: &str, proof: String) -> Result<Vec<GroupInfo>> {
        let req = QueryGroupsRequest {
            commitment: commitment.into(),
            proof,
        };
        self.post("/groups/query", &req)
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
        self.post(&format!("/groups/{id}/members"), &req)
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
        self.post(&format!("/groups/{id}/members/remove"), &req)
    }

    pub fn list_files(&self, id: i32, proof: String) -> Result<Vec<FileEntry>> {
        self.post(
            &format!("/groups/{id}/files/list"),
            &ListFilesRequest { proof },
        )
    }

    /// The content in `req` must already be encrypted.
    pub fn upload(&self, id: i32, req: &UploadFileRequest) -> Result<()> {
        self.send(&format!("/groups/{id}/files"), req)
    }

    /// Returns the file with its content still encrypted (and base64-decoded).
    pub fn download(&self, id: i32, name: &str, proof: String) -> Result<(FileContent, Vec<u8>)> {
        let req = DownloadFileRequest {
            name: name.into(),
            proof,
        };
        let file: FileContent = self.post(&format!("/groups/{id}/files/download"), &req)?;
        let blob = BASE64.decode(&file.content)?;
        Ok((file, blob))
    }

    /// `write_token` for the uploader; `None` for the owner (with an owner proof).
    pub fn delete_file(
        &self,
        id: i32,
        name: &str,
        write_token: Option<String>,
        proof: String,
    ) -> Result<()> {
        let req = DeleteFileRequest {
            name: name.into(),
            write_token,
            proof,
        };
        self.send(&format!("/groups/{id}/files/delete"), &req)
    }

    /// POSTs `body` as JSON and parses the JSON answer.
    fn post<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        Ok(check(self.http.post(self.url(path)).json(body).send()?)?.json()?)
    }

    /// POSTs `body` as JSON, for endpoints that answer with no body.
    fn send(&self, path: &str, body: &impl Serialize) -> Result<()> {
        check(self.http.post(self.url(path)).json(body).send()?)?;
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
