//! `--private-tmp` gives the run its own temp dir as TMPDIR. On macOS Chromium
//! ignores TMPDIR and reads MAC_CHROMIUM_TMPDIR, so that points there too:
//! otherwise Chrome's ProcessSingleton socket goes to the shared user temp, where
//! the run cannot bind AF_UNIX.
#![cfg(unix)]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

#[test]
fn the_private_tmp_is_tmpdir_and_on_macos_chromiums_too() {
    let work = std::env::temp_dir().join(format!("tartaros-private-tmp-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let out = Command::new(BIN)
        .args(["run", "--private-tmp", "--write"])
        .arg(&work)
        .args(["--", "/bin/sh", "-c", "echo \"T=$TMPDIR\"; echo \"C=${MAC_CHROMIUM_TMPDIR:-none}\"; touch \"$TMPDIR/x\" && echo WRITABLE"])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&work);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let tmpdir = stdout
        .lines()
        .find_map(|l| l.strip_prefix("T="))
        .unwrap_or("")
        .to_string();
    let chromium = stdout
        .lines()
        .find_map(|l| l.strip_prefix("C="))
        .unwrap_or("")
        .to_string();
    assert!(
        tmpdir.contains("tartaros-"),
        "TMPDIR is not the private tmp: {stdout}"
    );
    assert!(
        stdout.contains("WRITABLE"),
        "the private tmp is not writable: {stdout}"
    );
    if cfg!(target_os = "macos") {
        assert_eq!(
            chromium, tmpdir,
            "MAC_CHROMIUM_TMPDIR does not point at the private tmp"
        );
    } else {
        assert_eq!(chromium, "none", "MAC_CHROMIUM_TMPDIR is macOS-only");
    }
}
