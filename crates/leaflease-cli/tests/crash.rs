//! Crash points in the write-ahead signer. A leaf is burned or finished, never reused.

use leaflease_cli::{sign_software, CrashPoint, SignArgs};
use std::fs;
use std::path::PathBuf;

fn run(args: &[&str]) {
    let code = leaflease_cli::main_from(std::iter::once("leaflease").chain(args.iter().copied()));
    assert_eq!(code, 0, "{args:?}");
}

fn pin(config: &std::path::Path) -> [u8; 32] {
    let text = fs::read_to_string(config).unwrap();
    let hex = text
        .lines()
        .find_map(|line| {
            line.strip_prefix("ledger_public = \"")
                .map(|s| s.trim_end_matches('"'))
        })
        .unwrap();
    let bytes = hex::decode(hex).unwrap();
    bytes.try_into().unwrap()
}

#[test]
fn crashes_burn_or_finish_the_leaf_and_do_not_release_it_early() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cfg = root.join("leaflease.toml");
    let backend = format!("file://{}", root.join("ledger").display());
    let cfg_s = cfg.display().to_string();
    run(&["--config", &cfg_s, "init", "--backend", &backend]);
    run(&[
        "--config",
        &cfg_s,
        "keygen",
        "--scheme",
        "lms-sha256-m32-h5-w4",
        "--out",
        &root.join("key.ll").display().to_string(),
    ]);
    let key_id = fs::read_to_string(root.join("key.ll.pub")).unwrap();
    let key_id = key_id
        .split("key_id")
        .nth(1)
        .unwrap()
        .split('"')
        .nth(2)
        .unwrap()
        .to_string();
    let cursor = root.join("cursor.json");
    run(&[
        "--config",
        &cfg_s,
        "lease",
        "acquire",
        "--key",
        &key_id,
        "--count",
        "8",
        "--holder",
        "crash",
        "--key-file",
        &root.join("key.ll").display().to_string(),
        "--out",
        &cursor.display().to_string(),
    ]);
    let pin = pin(&cfg);
    fs::write(root.join("a.bin"), b"alpha").unwrap();
    let args = |input: &str, output: &str, crash| SignArgs {
        cursor: cursor.clone(),
        input: root.join(input),
        output: root.join(output),
        backend_override: None,
        pin,
        allow_volatile: false,
        crash,
        format: "raw".into(),
    };

    let err = sign_software(&args("a.bin", "a.bin.sig", CrashPoint::AfterCursor)).unwrap_err();
    assert!(err.to_string().contains("AfterCursor"));
    assert!(!root.join("a.bin.sig").exists());

    let done = sign_software(&args("a.bin", "a.bin.sig", CrashPoint::None)).unwrap();
    assert_eq!(done.index, 1, "index 0 was burned by the crash");
    assert!(done.newly_signed);
    let sig = fs::read(root.join("a.bin.sig")).unwrap();
    assert_eq!(&sig[..4], &1u32.to_be_bytes());

    fs::write(root.join("b.bin"), b"beta").unwrap();
    let err = sign_software(&args("b.bin", "b.bin.sig", CrashPoint::AfterPending)).unwrap_err();
    assert!(err.to_string().contains("AfterPending"));
    assert!(
        !root.join("b.bin.sig").exists(),
        "I3: no signature file before commit"
    );
    assert!(PathBuf::from(format!("{}.pending", cursor.display())).is_file());

    fs::write(root.join("c.bin"), b"gamma").unwrap();
    let err = sign_software(&args("c.bin", "c.bin.sig", CrashPoint::None)).unwrap_err();
    assert_eq!(err.code(), 11);
    assert!(
        root.join("b.bin.sig").is_file(),
        "the burned-possible leaf was finished"
    );
    assert!(!root.join("c.bin.sig").exists());
    let recovered = fs::read(root.join("b.bin.sig")).unwrap();
    assert_eq!(&recovered[..4], &2u32.to_be_bytes());
}
