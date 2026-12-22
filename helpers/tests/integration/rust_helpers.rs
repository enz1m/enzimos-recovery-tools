// SPDX-License-Identifier: MIT
use enzimos_recovery_tools::{authentication, restore_inspect};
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
fn a_typed_recovery_key_reaches_the_form_the_disk_stores() {
    let key = ["ABCD"; 6].join("-");
    let old = ["cbdefghi"; 8].join("-");
    for (typed, stored) in [
        (key.to_lowercase().replace('-', ""), &key),
        (key.replace('-', " "), &key),
        (old.to_uppercase().replace('-', ""), &old),
    ] {
        let found = authentication::stored_recovery_key(&typed);
        assert_eq!(
            found.as_ref().map(|key| key.as_str()),
            Some(stored.as_str())
        );
    }
    assert!(authentication::stored_recovery_key("correct horse battery st").is_none());
}
