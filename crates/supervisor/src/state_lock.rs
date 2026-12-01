//! Verrou exclusif du répertoire d'état (`state.lock`, `flock`).
//!
//! Le superviseur (`run`) le tient pendant toute sa vie : un second superviseur, ou un outil qui
//! réécrit les fichiers d'état hors de lui (`privacy forget-user`), est refusé tant qu'il tourne.
//! Le noyau relâche le verrou à la mort du processus (pas de verrou périmé).

use std::fs::File;
use std::path::Path;

use rustix::fs::{FlockOperation, flock};

use crate::error::{Error, Result};

/// Nom du fichier de verrou.
pub const LOCK_FILE: &str = "state.lock";

/// Verrou tenu (relâché à la destruction).
#[derive(Debug)]
pub struct StateLock {
    _file: File,
}

/// Prend le verrou sans attendre. `Ok(None)` : déjà tenu par un autre processus.
pub fn try_acquire(state_dir: &Path) -> Result<Option<StateLock>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let path = state_dir.join(LOCK_FILE);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| Error::Io(format!("{LOCK_FILE} : {}", e.kind())))?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(StateLock { _file: file })),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(e) => Err(Error::Io(format!("{LOCK_FILE} : {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_seul_detenteur() {
        let dir = tempfile::tempdir().unwrap();
        let first = try_acquire(dir.path()).unwrap();
        assert!(first.is_some());
        assert!(try_acquire(dir.path()).unwrap().is_none(), "second refusé tant que le premier tient");
        drop(first);
        assert!(try_acquire(dir.path()).unwrap().is_some(), "relâché à la destruction");
    }
}
