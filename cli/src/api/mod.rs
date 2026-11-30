//! HTTP client for the zkBox server.

use anyhow::{Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::*;
use reqwest::blocking::{Client, Response};
use serde::de::DeserializeOwned;

pub struct Api {
    base: String,
    http: Client,
}

impl Api {
    /// Server address from `ZKBOX_SERVER` (default `http://127.0.0.1:3000`).
    pub fn from_env() -> Self {
        let base = std::env::var("ZKBOX_SERVER").unwrap_or_else(|_| "http://127.0.0.1:3000".into());
        Self::new(&base)
    }

    pub fn new(base: &str) -> Self {
        let http = Client::builder()
            .timeout(std::time::Duration::from_secs(300))
            .build()
            .expect("failed to build HTTP client");
        Api { base: base.trim_end_matches('/').to_string(), http }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn register_identity(&self, commitment: &str) -> Result<()> {
        let req = RegisterIdentityRequest { commitment: commitment.into() };
        check(self.http.post(self.url("/identity")).json(&req).send()?)?;
        Ok(())
    }

    pub fn create_group(&self, name: &str, owner: &str, proof: String) -> Result<GroupInfo> {
        let req = CreateGroupRequest { name: name.into(), owner_commitment: owner.into(), proof };
        json(self.http.post(self.url("/groups")).json(&req).send()?)
    }

    pub fn groups_owned_by(&self, commitment: &str) -> Result<Vec<GroupInfo>> {
        json(self.http.get(self.url(&format!("/groups?owner={commitment}"))).send()?)
    }

    pub fn groups_with_member(&self, commitment: &str) -> Result<Vec<GroupInfo>> {
        json(self.http.get(self.url(&format!("/groups?member={commitment}"))).send()?)
    }

    pub fn group(&self, id: i32) -> Result<GroupInfo> {
        json(self.http.get(self.url(&format!("/groups/{id}"))).send()?)
    }

    pub fn add_member(&self, id: i32, commitment: &str, proof: String) -> Result<GroupInfo> {
        let req = AddMemberRequest { commitment: commitment.into(), proof };
        json(self.http.post(self.url(&format!("/groups/{id}/members"))).json(&req).send()?)
    }

    pub fn files(&self, id: i32) -> Result<Vec<String>> {
        json(self.http.get(self.url(&format!("/groups/{id}/files"))).send()?)
    }

    pub fn upload(&self, id: i32, name: &str, content: &[u8], proof: String) -> Result<()> {
        let req = UploadFileRequest { name: name.into(), content: BASE64.encode(content), proof };
        check(self.http.post(self.url(&format!("/groups/{id}/files"))).json(&req).send()?)?;
        Ok(())
    }

    pub fn download(&self, id: i32, name: &str, proof: String) -> Result<Vec<u8>> {
        let req = DownloadFileRequest { name: name.into(), proof };
        let file: FileContent =
            json(self.http.post(self.url(&format!("/groups/{id}/files/download"))).json(&req).send()?)?;
        Ok(BASE64.decode(file.content)?)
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
