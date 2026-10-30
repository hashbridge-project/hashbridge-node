// SPDX-FileCopyrightText: 2026 HashBridge contributors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node's libp2p identity, kept on disk so the peer ID survives restarts.

use libp2p::identity::Keypair;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::Path;
use tracing::info;

/// Load the keypair at `path`, or create an ed25519 one there if the file is
/// missing. The file holds the libp2p protobuf encoding and is written owner
/// read-only, through a temporary file so a crash never leaves half a key.
pub fn load_or_create(path: &Path) -> Result<Keypair, Box<dyn Error>> {
    if path.exists() {
        let bytes = fs::read(path)?;
        let keypair = Keypair::from_protobuf_encoding(&bytes)
            .map_err(|e| format!("node key {}: {e}", path.display()))?;
        info!("Loaded node key from {}", path.display());
        return Ok(keypair);
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let keypair = Keypair::generate_ed25519();
    let bytes = keypair.to_protobuf_encoding()?;
    let tmp = path.with_extension("tmp");
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    info!("Created node key at {}", path.display());
    Ok(keypair)
}

#[cfg(test)]
mod tests {
    use super::load_or_create;

    #[test]
    fn test_key_is_created_once_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys").join("node_key");

        let first = load_or_create(&path).unwrap();
        let second = load_or_create(&path).unwrap();
        assert_eq!(first.public().to_peer_id(), second.public().to_peer_id());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn test_corrupt_key_is_an_error_not_a_new_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node_key");
        std::fs::write(&path, b"not a key").unwrap();
        assert!(load_or_create(&path).is_err());
    }
}
