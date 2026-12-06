// SPDX-License-Identifier: MIT
use enzimos_recovery_tools::{authentication, inventory, restore_inspect};
use serde_json::json;
#[test]
fn account_password_handoff_refuses_unlisted_users_and_line_injection() {
    let admins = json!([{"name":"admin","label":"Administrator"}]);
    let v = json!({"user":"admin","password":"fixture","request":{"action":"inspect"}});
    let (user, _, request) = authentication::validate_request(&v, &admins).unwrap();
    assert_eq!(user, "admin");
    assert_eq!(request["_stream"], true);
    for (k, value) in [
        ("user", json!("root")),
        ("user", json!("-c")),
        ("password", json!("bad\nline")),
        ("password", json!("bad\0line")),
        ("password", json!("")),
        ("request", json!([])),
    ] {
        let mut bad = v.clone();
        bad[k] = value;
        assert!(authentication::validate_request(&bad, &admins).is_err());
    }
    assert_eq!(
        authentication::read_line(&b"abc\nsecond\n"[..], 3)
            .unwrap()
            .as_slice(),
        b"abc"
    );
    assert!(authentication::read_line(&b"abcd\n"[..], 3).is_err());
}
#[test]
fn package_changes_describe_restore_direction_and_refuse_duplicates() {
    let v = inventory::changes("linux 1\nremoved 2\n", "linux 2\nadded 1\n").unwrap();
    assert_eq!(
        v["changes"],
        json!(["Remove added 1", "linux   2 → 1", "Restore removed 2"])
    );
    assert!(
        v["summary"]
            .as_str()
            .unwrap()
            .contains("1 restored · 1 removed")
    );
    assert!(inventory::changes("linux 1\nlinux 2\n", "").is_err());
    assert!(inventory::changes("linux\n", "").is_err());
}
#[test]
fn disk_lock_state_and_unlock_request_validation() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        authentication::lock_state_at(dir.path()),
        authentication::LockState {
            locked: false,
            has_recovery_key: false,
        }
    );
    std::fs::write(dir.path().join("locked"), "recovery_key=0\n").unwrap();
    assert_eq!(
        authentication::lock_state_at(dir.path()),
        authentication::LockState {
            locked: true,
            has_recovery_key: false,
        }
    );
    std::fs::write(dir.path().join("locked"), "recovery_key=1\n").unwrap();
    assert_eq!(
        authentication::lock_state_at(dir.path()),
        authentication::LockState {
            locked: true,
            has_recovery_key: true,
        }
    );
    std::fs::write(dir.path().join("attached"), "").unwrap();
    assert_eq!(
        authentication::lock_state_at(dir.path()),
        authentication::LockState {
            locked: false,
            has_recovery_key: false,
        }
    );
    let ok = authentication::validate_unlock_request(&json!({
        "action": "unlock",
        "passphrase": "secret-recovery-key",
    }))
    .unwrap();
    assert_eq!(ok.as_str(), "secret-recovery-key");
    for bad in [
        json!({"action": "unlock", "passphrase": ""}),
        json!({"action": "unlock", "passphrase": "bad\nkey"}),
        json!({"action": "unlock", "passphrase": "bad\0key"}),
        json!({"action": "unlock", "passphrase": "ok", "extra": true}),
        json!({"action": "other", "passphrase": "ok"}),
    ] {
        assert!(authentication::validate_unlock_request(&bad).is_err());
    }
}
#[test]
fn unlock_command_passes_exact_secret_without_newline_and_reports_rejection() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("fake-prepare");
    std::fs::write(
        &script,
        "#!/usr/bin/bash\nset -eu\nbody=$(cat)\n[[ $body == \"pass-123\" ]]\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = script.to_str().unwrap();
    assert!(
        authentication::run_unlock_command(
            path,
            &[],
            zeroize::Zeroizing::new("pass-123".to_owned()),
            true,
        )
        .is_ok()
    );
    let err_with_key = authentication::run_unlock_command(
        path,
        &[],
        zeroize::Zeroizing::new("wrong".to_owned()),
        true,
    )
    .unwrap_err();
    assert!(err_with_key.to_string().contains("recovery key"));
    let err_without_key = authentication::run_unlock_command(
        path,
        &[],
        zeroize::Zeroizing::new("wrong".to_owned()),
        false,
    )
    .unwrap_err();
    assert!(!err_without_key.to_string().contains("recovery key"));
}
#[test]
fn unlock_deadline_covers_a_helper_that_never_reads_its_input() {
    let start = std::time::Instant::now();
    let err = authentication::run_unlock_command_within(
        "/usr/bin/sleep",
        &["30"],
        zeroize::Zeroizing::new("x".repeat(1 << 20)),
        false,
        std::time::Duration::from_millis(300),
    )
    .unwrap_err();
    assert!(err.to_string().contains("took too long"));
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
}
#[test]
fn restore_finish_receipt_gate_allows_post_selection_interruption_and_blocks_failures() {
    let activation = json!({
        "phase": "selected",
        "intent": {"intent_sha256": "b".repeat(64)},
        "selection": {"flavor": "linux"},
    });
    let mut run = json!({
        "phase": "running",
        "plan_sha256": "a".repeat(64),
        "flavor": "linux",
        "result": null,
    });
    let mut workflow = json!({
        "state": "running",
        "action": "select",
        "plan_sha256": "a".repeat(64),
        "flavor": "linux",
        "activation_sha256": "b".repeat(64),
    });
    assert!(restore_inspect::can_finish_receipts(
        &activation,
        &run,
        &workflow
    ));

    workflow["state"] = json!("complete");
    assert!(restore_inspect::can_finish_receipts(
        &activation,
        &run,
        &workflow
    ));

    workflow["state"] = json!("running");
    workflow["action"] = json!("publish");
    assert!(!restore_inspect::can_finish_receipts(
        &activation,
        &run,
        &workflow
    ));

    workflow["state"] = json!("complete");
    run["phase"] = json!("failed");
    run["result"] = json!({"error": "failed"});
    assert!(!restore_inspect::can_finish_receipts(
        &activation,
        &run,
        &workflow
    ));

    run["phase"] = json!("executed");
    assert!(restore_inspect::can_finish_receipts(
        &activation,
        &run,
        &workflow
    ));
}
#[test]
fn live_update_mode_marker_gates_legacy_manual_restore_points() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("live-update-mode");
    assert!(!restore_inspect::live_update_mode_at(&marker, None).unwrap());
    std::fs::write(&marker, b"qualification-v1\n").unwrap();
    assert!(restore_inspect::live_update_mode_at(&marker, None).unwrap());
    std::fs::write(&marker, b"live-v1\n").unwrap();
    assert!(restore_inspect::live_update_mode_at(&marker, None).unwrap());
    std::fs::write(&marker, b"unknown\n").unwrap();
    assert!(restore_inspect::live_update_mode_at(&marker, None).is_err());
}
