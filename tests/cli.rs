use std::process::Command;
use tempfile::tempdir;

const BIN: &str = env!("CARGO_BIN_EXE_cede");
const ID: &str = "e090db56-65b6-4361-82e1-56a379169660";

#[test]
fn invalid_input_is_not_a_resource_decision() {
    for args in [
        vec!["inspect", "../outside", "--json"],
        vec!["run", "--need-mib", "0", "--", "true"],
        vec!["run", "--need-mib", "1", "--limit-mib", "0", "--", "true"],
        vec!["run", "--need-mib", "1"],
    ] {
        let output = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, b"");
    }
}

#[test]
fn inspect_rejects_missing_mismatched_or_inconsistent_receipts() {
    let state = tempdir().unwrap();
    let inspect = || {
        Command::new(BIN)
            .env("XDG_STATE_HOME", state.path())
            .args(["inspect", ID, "--json"])
            .output()
            .unwrap()
    };
    let missing = inspect();
    assert!(!missing.status.success());
    assert_eq!(missing.stdout, b"");

    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mut receipt = serde_json::json!({
        "schema":1, "id": ID, "host":"test-host", "uid":1000, "sampled_at_unix_ms":1,
        "recorded_at_unix_ms":2, "requested_bytes":1,
        "memory":{"available_bytes":10, "reserve_bytes":1, "ceiling_bytes":4,
            "cgroup_free_bytes":3, "headroom_bytes":3}, "outcome":{"kind":"uncollected"}
    });
    std::fs::write(&file, receipt.to_string()).unwrap();
    let saved = inspect();
    assert!(saved.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&saved.stdout).unwrap(),
        receipt
    );
    for (outcome, expected) in [
        (
            serde_json::json!({"kind":"uncollected"}),
            "Cede has no final result. Check whether the command ran and what it changed before you retry.",
        ),
        (
            serde_json::json!({"kind":"signaled","signal":9}),
            "Signal 9 ended the command. Cede does not know why.",
        ),
        (
            serde_json::json!({"kind":"exited","code":75}),
            "The command exited 75.",
        ),
    ] {
        let mut sample = receipt.clone();
        sample["outcome"] = outcome;
        std::fs::write(&file, sample.to_string()).unwrap();
        let human = Command::new(BIN)
            .env("XDG_STATE_HOME", state.path())
            .args(["inspect", ID])
            .output()
            .unwrap();
        assert!(human.status.success());
        let message = String::from_utf8(human.stdout).unwrap();
        assert_eq!(message.lines().nth(1), Some(expected));
        assert!(message.contains(ID));
        assert!(message.contains("test-host"));
    }

    let mut evidence = receipt.clone();
    evidence["schema"] = serde_json::json!(2);
    std::fs::write(&file, evidence.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted missing cgroup evidence"
    );
    evidence["memory"]["limits"] = serde_json::json!([
        {"path":"/pool/job", "max_bytes":4, "current_bytes":0},
        {"path":"/pool", "max_bytes":10, "current_bytes":7}
    ]);
    std::fs::write(&file, evidence.to_string()).unwrap();
    assert!(inspect().status.success());
    evidence["memory"]["limits"][1]["current_bytes"] = serde_json::json!(9);
    std::fs::write(&file, evidence.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted stale parent headroom"
    );

    let mut invalid = receipt.clone();
    invalid["memory"]["headroom_bytes"] = serde_json::json!(11);
    std::fs::write(&file, invalid.to_string()).unwrap();
    let impossible = inspect();
    assert!(
        !impossible.status.success(),
        "accepted more headroom than the host or group had"
    );
    assert_eq!(impossible.stdout, b"");

    invalid = receipt.clone();
    invalid["outcome"] = serde_json::json!({"kind":"deferred","reason":"memory"});
    std::fs::write(&file, invalid.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted an inconsistent deferral"
    );

    receipt["id"] = serde_json::json!("d61d5a50-8d15-4f41-8034-22f7a5d86b01");
    std::fs::write(&file, receipt.to_string()).unwrap();
    let mismatch = inspect();
    assert!(!mismatch.status.success());
    assert_eq!(mismatch.stdout, b"");
}

#[test]
fn inspect_validates_schema_3_boundaries() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let inspect = || {
        Command::new(BIN)
            .env("XDG_STATE_HOME", state.path())
            .args(["inspect", ID, "--json"])
            .output()
            .unwrap()
    };

    let mut scoped = serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000, "sampled_at_unix_ms": 1,
        "recorded_at_unix_ms": 2, "requested_bytes": 1,
        "memory": {
            "available_bytes": 10, "reserve_bytes": 1, "ceiling_bytes": 4,
            "cgroup_free_bytes": 3, "headroom_bytes": 3,
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 4, "current_bytes": 1},
                {"path": "/pool", "max_bytes": 10, "current_bytes": 7}
            ]
        },
        "outcome": {"kind": "exited", "code": 0}
    });
    std::fs::write(&file, scoped.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted schema 3 without boundary details"
    );

    scoped["boundary"] = serde_json::json!({
        "kind": "created_scope",
        "cgroup": "/pool/job.scope",
        "requested_limit_bytes": 4,
        "covers": ["command", "ordinary_children"],
        "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
    });
    std::fs::write(&file, scoped.to_string()).unwrap();
    assert!(inspect().status.success());
    let human_scoped = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["inspect", ID])
        .output()
        .unwrap();
    assert!(human_scoped.status.success());
    let human_text = String::from_utf8(human_scoped.stdout).unwrap();
    assert!(human_text.contains("Cede created scope /pool/job.scope"));
    assert!(human_text.contains("ordinary child processes"));
    assert!(human_text.contains("leaves outside the caller, sibling scopes"));

    let mut bad_limit = scoped.clone();
    bad_limit["boundary"]["requested_limit_bytes"] = serde_json::json!(3);
    std::fs::write(&file, bad_limit.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted created scope with a looser cgroup limit than requested"
    );

    let mut bad_inherited = scoped.clone();
    bad_inherited["boundary"] = serde_json::json!({
        "kind": "inherited_cgroup",
        "cgroup": "/other/job.scope",
        "covers": ["command", "ordinary_children", "same_cgroup_processes", "shared_ancestor_cgroups"],
        "leaves_outside": ["other_cgroups"]
    });
    std::fs::write(&file, bad_inherited.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted inherited boundary outside recorded cgroup limits"
    );

    let mut ancestor_only = scoped.clone();
    ancestor_only["memory"]["limits"] =
        serde_json::json!([{"path": "/pool", "max_bytes": 4, "current_bytes": 1}]);
    ancestor_only["boundary"] = serde_json::json!({
        "kind": "inherited_cgroup",
        "cgroup": "/pool/job.scope",
        "covers": ["command", "ordinary_children", "same_cgroup_processes", "shared_ancestor_cgroups"],
        "leaves_outside": ["other_cgroups"]
    });
    std::fs::write(&file, ancestor_only.to_string()).unwrap();
    assert!(inspect().status.success());

    let mut nul_path = scoped;
    nul_path["memory"]["limits"][0]["path"] = serde_json::json!("/pool/job\0.scope");
    nul_path["boundary"]["cgroup"] = serde_json::json!("/pool/job\0.scope");
    std::fs::write(&file, nul_path.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted cgroup path with embedded NUL"
    );
}

#[test]
fn inspect_validates_reserved_bytes() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let inspect = || {
        Command::new(BIN)
            .env("XDG_STATE_HOME", state.path())
            .args(["inspect", ID, "--json"])
            .output()
            .unwrap()
    };

    let mut reserved = serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000, "sampled_at_unix_ms": 1,
        "recorded_at_unix_ms": 2, "requested_bytes": 1,
        "memory": {
            "available_bytes": 10, "reserve_bytes": 1, "ceiling_bytes": 4,
            "cgroup_free_bytes": 3, "reserved_bytes": 2, "headroom_bytes": 1,
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 4, "current_bytes": 1},
                {"path": "/pool", "max_bytes": 10, "current_bytes": 7}
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/pool/job.scope",
            "requested_limit_bytes": 4,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "exited", "code": 0}
    });
    std::fs::write(&file, reserved.to_string()).unwrap();
    assert!(inspect().status.success());
    let human_reserved = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["inspect", ID])
        .output()
        .unwrap();
    assert!(
        String::from_utf8(human_reserved.stdout)
            .unwrap()
            .contains("Cede subtracted 2 bytes for competing reservations.")
    );
    reserved["memory"]["headroom_bytes"] = serde_json::json!(3);
    std::fs::write(&file, reserved.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted headroom ignoring reserved_bytes"
    );

    // Created scope keeps its private free budget when shared ancestor has room.
    let private_ok = serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000, "sampled_at_unix_ms": 1,
        "recorded_at_unix_ms": 2, "requested_bytes": 40,
        "memory": {
            "available_bytes": 500, "reserve_bytes": 50, "ceiling_bytes": 48,
            "cgroup_free_bytes": 47, "reserved_bytes": 40, "headroom_bytes": 47,
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 48, "current_bytes": 1},
                {"path": "/pool", "max_bytes": 100, "current_bytes": 0}
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/pool/job.scope",
            "requested_limit_bytes": 48,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "exited", "code": 0}
    });
    std::fs::write(&file, private_ok.to_string()).unwrap();
    assert!(inspect().status.success());
}
