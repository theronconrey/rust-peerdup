// SPDX-License-Identifier: MIT
//! Whether a share is paused: a marker file beside the share's other
//! state, so that it outlives the daemon. A paused share sends and
//! fetches no files and serves none; its loop still runs, so membership
//! changes and key rotations reach it (`ShareLoop::set_paused`).
//!
//! The marker is a file of its own and not a field of the share's config
//! because the config is fixed for as long as a share runs (`ShareCtx`)
//! and this changes while it does.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// The marker's name in the share's directory.
pub const MARKER: &str = "paused";

fn marker(data_dir: &Path, share_id: &str) -> PathBuf {
    crate::data_dir::shares_dir(data_dir)
        .join(share_id)
        .join(MARKER)
}

/// Whether `share_id` is paused. A marker that can't be looked at counts
/// as absent: a share that should be paused and syncs is noticed sooner
/// than one that silently doesn't.
pub fn is_paused(data_dir: &Path, share_id: &str) -> bool {
    marker(data_dir, share_id).exists()
}

/// Pause or resume `share_id`, for this run of the daemon and the next.
/// Setting it to what it already is succeeds.
pub fn set(data_dir: &Path, share_id: &str, paused: bool) -> Result<()> {
    let path = marker(data_dir, share_id);
    if paused {
        std::fs::write(&path, b"paused\n").with_context(|| format!("writing {path:?}"))
    } else {
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing {path:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pause_is_kept_on_disk_until_it_is_lifted() {
        let td = std::env::temp_dir().join(format!("peerdup-pause-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&td);
        let id = "aaaa111122223333";
        let dir = crate::data_dir::shares_dir(&td).join(id);
        std::fs::create_dir_all(&dir).unwrap();

        assert!(!is_paused(&td, id));
        set(&td, id, true).unwrap();
        assert!(is_paused(&td, id));
        assert!(dir.join(MARKER).is_file());
        // Twice is once, either way.
        set(&td, id, true).unwrap();
        assert!(is_paused(&td, id));
        set(&td, id, false).unwrap();
        assert!(!is_paused(&td, id));
        set(&td, id, false).unwrap();

        // Another share is not touched, and one that doesn't exist can't
        // be paused.
        assert!(!is_paused(&td, "bbbb111122223333"));
        assert!(set(&td, "bbbb111122223333", true).is_err());
        std::fs::remove_dir_all(&td).unwrap();
    }
}
