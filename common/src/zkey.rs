//! Integrity check of the Semaphore circuit keys (*zkeys*).
//!
//! `semaphore-protocol` downloads the proving/verification key for each tree
//! depth from <https://snark-artifacts.pse.dev> and caches it in the temp
//! directory, without checking it. A tampered zkey would let someone forge
//! proofs (on the server) or leak secrets (on the client), so both sides call
//! [`ensure`] before using one: the file must match the SHA-256 pinned here.
//!
//! The hashes were computed from the official 4.13.0 artifacts.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

/// Artifact version `semaphore-protocol` 0.1 downloads.
pub const ZKEY_VERSION: &str = "4.13.0";

/// SHA-256 of `semaphore-<depth>.zkey`, for depth 1..=32.
const ZKEY_SHA256: [&str; 32] = [
    "471a978875f91411b21ba5a2fbea41df30ec45eb23e3ac045edf7f30a2846a08",
    "110e2d9de78730aa4f5c78c75017cfe4d769b4b7ce60f58484fb14733d7b0f35",
    "c36653c42784df35a01f3d93415af9ad8292a540f8deb134a6a34a01752a89d3",
    "90c94bad7ad97eeb9314750e443d84da783e38a21f55538d72b10d258064f6e6",
    "a1431c24dc49e98d07d48e7bdacc002875bcb02a799d9156c6aa6bcbe0838926",
    "24a7ef2c7f4c809a502e876cb3295535a73710ec7bc3827b5a15018e434a674a",
    "d77851ee4bd496c6b5f70fbfa550f113a89bad972efd4c541267e566163d0600",
    "d02521afe7133a97421244374d4bc005c1ebd7d7cf7c51e88b7e99fdaf183146",
    "0eae4df76414b885a2f0793740330de896ab13f07504f97c81b5fe92868ce90e",
    "f644af6753be9d48454d8f9bb74bf2e9a416dd7d1a704c3cf1d50e535969a19a",
    "04d46b1be01a5ff56129318e64f3ec2c833277674a6cb787ca562893de2ec49d",
    "3beb3d676455cca9c7c66f34a6147f8ba213b1db1812e2c1be2c00f129477229",
    "54378ba8d31fff7c89857228cb9dc089e837f6c8b256ab0a1b8c8cdbdcf815f9",
    "2e85d8f4a841bc0d1e223316082d3f64c855ff52083a53278dae92f49b54ff9e",
    "076f4d7e6e2484f4cd19226b5ef622f36f6de7a99e44570e4b29c9d4fb0dfca0",
    "948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5",
    "5c750bf1fdec2b1bb4b04f66a4e64c08215c9f3f862ffb3f35de511cc6417112",
    "ef278d79e103d6944be80428ad65acdef22bdd6fe32f95a8f0ed182e1b6601ce",
    "7329ed1332c163788b36da10be73ac3eb004fbf1b8b308e1778cf815dd209e3b",
    "33f9a067a80c7daf90e085449073613a9559a1904dd40aeb6d603afb7988c2cc",
    "f5c502f249c5b11d8f87889a3c8a42f9b6b6c30ac0d37629c389a15883191793",
    "2e5c4eec112cbaab97cb54897aa4640acce0b66a98d5a612840d794403dfdbd7",
    "0cc98beaec499a27fb30d94316780ac61ec41e8c6fce4f79fe0af63ba3783621",
    "b02f7c575b5057adf85d2d15f2aa274fd3c964d4ec9f0184d032fec94513263a",
    "61e799d74d3d2628dbf12ed8d50b46b050baf5130b88da36e3b516c7b8b6ce85",
    "8c358355090cd238acdd0b519004d84012f8b98a3c017c1926d93be9a0e8d401",
    "acac2a49f009661188f5374cc8e499ec717b3316e8dc8cce07fe6e0a1c076d37",
    "639dce9a7cb1ad94eeb367ae8cbe72f3a2108198a3458917b266a352885e89ad",
    "9d29520b970b9e36df899a83d6ae22411db1c7478ace4ae73a0b7273eb19c11f",
    "a4668a81cd85fdbd160befafe9e764ad846704c9b32ba875c1e29da87df4e4b8",
    "c36a97eff543ff8df8079f84f9ef38ae078d691aaf1295545b66edc47309ecac",
    "2e5f7a9f880c337134ee4c7fc4e53573813b4c9c6ae46221c0b56e7992304650",
];

/// Where `semaphore-protocol` caches the zkey of this depth.
pub fn zkey_path(depth: u16) -> PathBuf {
    std::env::temp_dir().join(format!("semaphore-{ZKEY_VERSION}-{depth}.zkey"))
}

/// Makes sure the zkey for `depth` is on disk and matches its pinned hash.
///
/// `download` fetches it when it's missing (pass
/// `semaphore::utils::download_zkey`, `common` doesn't depend on semaphore).
/// A file that doesn't match is deleted, so the next call downloads it again.
/// Each depth is hashed once per process.
pub fn ensure<E: std::fmt::Display>(
    depth: u16,
    download: impl FnOnce(u16) -> Result<String, E>,
) -> Result<(), String> {
    static VERIFIED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let verified = VERIFIED.get_or_init(|| Mutex::new(HashSet::new()));
    if verified.lock().unwrap().contains(&depth) {
        return Ok(());
    }

    let expected = depth
        .checked_sub(1)
        .and_then(|i| ZKEY_SHA256.get(i as usize))
        .ok_or_else(|| format!("unsupported tree depth {depth}"))?;

    let path = zkey_path(depth);
    if !path.exists() {
        download(depth).map_err(|e| format!("failed to download zkey: {e}"))?;
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual != *expected {
        let _ = std::fs::remove_file(&path);
        return Err(format!(
            "zkey for depth {depth} doesn't match its pinned hash (deleted {})",
            path.display()
        ));
    }

    verified.lock().unwrap().insert(depth);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_depths() {
        let no_download = |_| -> Result<String, String> { panic!("should not download") };
        assert!(ensure(0, no_download).is_err());
        assert!(ensure(33, no_download).is_err());
    }
}
