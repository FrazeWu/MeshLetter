use anyhow::{Context, Result};
use libp2p::identity::Keypair;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{fs, io::Write, path::Path};

pub fn load_or_create(path: &Path) -> Result<Keypair> {
    if let Some(bytes) = crate::vault::key_for(path)? {
        return Keypair::from_protobuf_encoding(&bytes).context("Invalid vault identity");
    }
    match fs::read(path) {
        Ok(bytes) => {
            #[cfg(unix)]
            anyhow::ensure!(
                fs::metadata(path)?.permissions().mode() & 0o077 == 0,
                "Identity file must have permissions 0600"
            );
            return Keypair::from_protobuf_encoding(&bytes).context("Invalid identity file");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let key = Keypair::generate_ed25519();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .context("Cannot create identity; retry if another process created it")?;
    file.write_all(&key.to_protobuf_encoding()?)?;
    file.sync_all()?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_survives_restart() {
        let path = std::env::temp_dir().join(format!("p2pchat-{}.key", uuid::Uuid::new_v4()));
        let first = load_or_create(&path).unwrap().public().to_peer_id();
        let second = load_or_create(&path).unwrap().public().to_peer_id();
        assert_eq!(first, second);
        fs::remove_file(path).unwrap();
    }
}
