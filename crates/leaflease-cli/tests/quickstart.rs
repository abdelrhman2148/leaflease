//! The README quickstart, including a rolled-back cursor and a restored backup.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_leaflease"))
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run leaflease")
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn field(output: &std::process::Output, key: &str) -> String {
    stdout(output)
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}=")).map(str::to_string))
        .unwrap_or_else(|| panic!("missing {key} in {}", stdout(output)))
}

fn expect_ok(output: std::process::Output, what: &str) -> std::process::Output {
    if !output.status.success() {
        panic!(
            "{what} failed ({}): {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
            stdout(&output)
        );
    }
    output
}

#[test]
fn quickstart_refuses_reuse_and_a_restored_backup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cfg = root.join("leaflease.toml");
    let backend = format!("file://{}", root.join("ledger").display());
    let cfg_s = cfg.display().to_string();

    expect_ok(
        run(&["--config", &cfg_s, "init", "--backend", &backend]),
        "init",
    );
    let keygen = expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "keygen",
            "--scheme",
            "lms-sha256-m32-h5-w4",
            "--out",
            &root.join("key.ll").display().to_string(),
        ]),
        "keygen",
    );
    let stderr = String::from_utf8_lossy(&keygen.stderr);
    assert!(
        stderr.contains("SP 800-208"),
        "software mode must warn: {stderr}"
    );
    let key_id = field(&keygen, "key_id");

    let cursor = root.join("cursor.json");
    expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "lease",
            "acquire",
            "--key",
            &key_id,
            "--count",
            "4",
            "--holder",
            "demo",
            "--key-file",
            &root.join("key.ll").display().to_string(),
            "--out",
            &cursor.display().to_string(),
        ]),
        "acquire",
    );

    fs::write(root.join("firmware.bin"), b"firmware-v1").unwrap();
    let sign = expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "sign",
            "--cursor",
            &cursor.display().to_string(),
            "--in",
            &root.join("firmware.bin").display().to_string(),
            "--out",
            &root.join("firmware.bin.sig").display().to_string(),
        ]),
        "sign",
    );
    assert!(String::from_utf8_lossy(&sign.stderr).contains("SP 800-208"));
    assert_eq!(field(&sign, "leaf_index"), "0");

    let verify = expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "verify",
            "--pub",
            &root.join("key.ll.pub").display().to_string(),
            "--in",
            &root.join("firmware.bin").display().to_string(),
            "--sig",
            &root.join("firmware.bin.sig").display().to_string(),
        ]),
        "verify",
    );
    assert_eq!(field(&verify, "leaf_index"), "0");

    expect_ok(
        run(&["--config", &cfg_s, "status", "--key", &key_id]),
        "status",
    );
    expect_ok(run(&["--config", &cfg_s, "audit", "verify"]), "audit");

    let backup = root.join("backup.ll");
    expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "backup",
            "--out",
            &backup.display().to_string(),
        ]),
        "backup",
    );

    fs::write(root.join("more.bin"), b"firmware-v2").unwrap();
    expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "sign",
            "--cursor",
            &cursor.display().to_string(),
            "--in",
            &root.join("more.bin").display().to_string(),
            "--out",
            &root.join("more.bin.sig").display().to_string(),
        ]),
        "second sign",
    );

    let epoch_cursor = root.join("cursor.epoch.json");
    let reuse_cursor = root.join("cursor.reuse.json");
    fs::copy(&cursor, &epoch_cursor).unwrap();
    fs::copy(&cursor, &reuse_cursor).unwrap();

    fs::write(root.join("third.bin"), b"firmware-v3").unwrap();
    expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "sign",
            "--cursor",
            &cursor.display().to_string(),
            "--in",
            &root.join("third.bin").display().to_string(),
            "--out",
            &root.join("third.bin.sig").display().to_string(),
        ]),
        "third sign",
    );

    fs::copy(&reuse_cursor, &cursor).unwrap();
    let reused = run(&[
        "--config",
        &cfg_s,
        "sign",
        "--cursor",
        &cursor.display().to_string(),
        "--in",
        &root.join("third.bin").display().to_string(),
        "--out",
        &root.join("reuse.bin.sig").display().to_string(),
    ]);
    assert_eq!(
        reused.status.code(),
        Some(11),
        "rolled-back cursor must be refused: {}",
        String::from_utf8_lossy(&reused.stderr)
    );
    assert!(!root.join("reuse.bin.sig").exists());

    let restored = root.join("restored");
    let restore = expect_ok(
        run(&[
            "--config",
            &cfg_s,
            "restore",
            "--from",
            &backup.display().to_string(),
            "--backend",
            &format!("file://{}", restored.display()),
            "--evidence",
            &root.display().to_string(),
        ]),
        "restore",
    );
    assert_ne!(field(&restore, "epoch"), "1");

    let old = run(&[
        "--config",
        &cfg_s,
        "--backend",
        &format!("file://{}", restored.display()),
        "sign",
        "--cursor",
        &epoch_cursor.display().to_string(),
        "--in",
        &root.join("firmware.bin").display().to_string(),
        "--out",
        &root.join("restored.bin.sig").display().to_string(),
    ]);
    assert_eq!(
        old.status.code(),
        Some(13),
        "restored backup must kill the old epoch: {}",
        String::from_utf8_lossy(&old.stderr)
    );

    let bare = run(&[
        "--config",
        &cfg_s,
        "restore",
        "--from",
        &backup.display().to_string(),
        "--backend",
        &format!("file://{}", root.join("no-evidence").display()),
    ]);
    assert!(!bare.status.success(), "restore without evidence must fail");
    let err = String::from_utf8_lossy(&bare.stderr);
    assert!(
        err.contains("i-accept-burn") || err.contains("evidence"),
        "{err}"
    );
}
