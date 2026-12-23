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
        vec!["run", "--need-mib", "1", "--wait", "", "--", "true"],
        vec!["run", "--need-mib", "1", "--wait", "5", "--", "true"],
        vec!["run", "--need-mib", "1", "--wait", "-1s", "--", "true"],
        vec!["run", "--need-mib", "1", "--wait", "5d", "--", "true"],
        vec!["run", "--need-mib", "1", "--wait", "25h", "--", "true"],
        vec!["run", "--need-mib", "1", "--wait", "5s", "--", "true"],
        vec!["status", "--recent", "0"],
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

#[test]
fn explain_marks_offline_uncollected_receipts_stale() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let uncollected = serde_json::json!({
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
        "outcome": {"kind": "uncollected"}
    });
    std::fs::write(&file, uncollected.to_string()).unwrap();
    let explain_json = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["explain", ID, "--json"])
        .output()
        .unwrap();
    assert!(explain_json.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&explain_json.stdout).unwrap();
    assert_eq!(parsed["id"], ID);
    assert_eq!(parsed["host"], "test-host");
    assert_eq!(parsed["actor"], 1000);
    assert_eq!(parsed["stale"], true);
    assert_eq!(parsed["state"], "unknown");
    assert_eq!(
        parsed["permissions"],
        serde_json::json!(["inspect", "explain"])
    );
    let explain_text = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["explain", ID])
        .output()
        .unwrap();
    assert!(explain_text.status.success());
    let text = String::from_utf8(explain_text.stdout).unwrap();
    assert!(text.contains(ID));
    assert!(text.contains("test-host"));
    assert!(text.contains("stale"));
    assert!(text.contains("Permitted actions are inspect, explain."));

    // Legacy schema 1 and schema 2 uncollected receipts keep their legacy
    // inspect JSON shape while explain still reports stale=true and permissions.
    for schema in [1u8, 2u8] {
        let mut legacy = serde_json::json!({
            "schema": schema, "id": ID, "host": "legacy-host", "uid": 1000,
            "sampled_at_unix_ms": 1, "recorded_at_unix_ms": 2, "requested_bytes": 1,
            "memory": {
                "available_bytes": 10, "reserve_bytes": 1, "ceiling_bytes": 4,
                "cgroup_free_bytes": 3, "headroom_bytes": 3
            },
            "outcome": {"kind": "uncollected"}
        });
        if schema == 2 {
            legacy["memory"]["limits"] = serde_json::json!([
                {"path": "/pool/job.scope", "max_bytes": 4, "current_bytes": 1}
            ]);
        }
        std::fs::write(&file, legacy.to_string()).unwrap();
        let legacy_inspect = Command::new(BIN)
            .env("XDG_STATE_HOME", state.path())
            .args(["inspect", ID, "--json"])
            .output()
            .unwrap();
        assert!(legacy_inspect.status.success());
        let inspected: serde_json::Value = serde_json::from_slice(&legacy_inspect.stdout).unwrap();
        assert!(inspected.get("view").is_none());

        let legacy_explain = Command::new(BIN)
            .env("XDG_STATE_HOME", state.path())
            .args(["explain", ID, "--json"])
            .output()
            .unwrap();
        assert!(legacy_explain.status.success());
        let explained: serde_json::Value = serde_json::from_slice(&legacy_explain.stdout).unwrap();
        assert_eq!(explained["stale"], true);
        assert_eq!(explained["state"], "unknown");
        assert_eq!(
            explained["permissions"],
            serde_json::json!(["inspect", "explain"])
        );
    }
}

fn run_cede(state: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .env("XDG_STATE_HOME", state)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn inspect_and_explain_distinguish_deferred_and_launch_failed_states() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));

    let mib = 1024u64 * 1024;
    let gib = 1024u64 * mib;
    let cases = [
        (
            serde_json::json!({"kind": "deferred", "reason": "memory"}),
            256 * mib,
            "deferred",
        ),
        (
            serde_json::json!({"kind": "deferred", "reason": "busy"}),
            64 * mib,
            "deferred",
        ),
        (
            serde_json::json!({"kind": "launch_failed"}),
            64 * mib,
            "launch_failed",
        ),
        (
            serde_json::json!({"kind": "exited", "code": 0}),
            64 * mib,
            "completed",
        ),
    ];

    for (outcome, requested_bytes, expected_state) in cases {
        let receipt = serde_json::json!({
            "schema": 3, "id": ID, "host": "test-host", "uid": 1000,
            "sampled_at_unix_ms": 1_700_000_000_000u64,
            "recorded_at_unix_ms": 1_700_000_005_000u64,
            "requested_bytes": requested_bytes,
            "memory": {
                "available_bytes": 4 * gib, "reserve_bytes": 512 * mib,
                "ceiling_bytes": 2 * gib, "cgroup_free_bytes": 192 * mib,
                "reserved_bytes": 64 * mib, "headroom_bytes": 128 * mib,
                "limits": [
                    {"path": "/pool/job.scope", "max_bytes": 2 * gib, "current_bytes": 64 * mib},
                    {"path": "/pool", "max_bytes": 4 * gib, "current_bytes": 4 * gib - 192 * mib}
                ]
            },
            "boundary": {
                "kind": "created_scope",
                "cgroup": "/pool/job.scope",
                "requested_limit_bytes": 2 * gib,
                "covers": ["command", "ordinary_children"],
                "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
            },
            "outcome": outcome
        });
        std::fs::write(&file, receipt.to_string()).unwrap();

        let inspect_json = run_cede(state.path(), &["inspect", ID, "--json"]);
        assert!(inspect_json.status.success());
        let inspected: serde_json::Value = serde_json::from_slice(&inspect_json.stdout).unwrap();
        assert_eq!(inspected["view"]["state"], expected_state);
        assert_eq!(inspected["view"]["stale"], false);

        let inspect_text = run_cede(state.path(), &["inspect", ID]);
        assert!(inspect_text.status.success());
        let inspect_str = String::from_utf8(inspect_text.stdout).unwrap();
        assert!(inspect_str.contains(&format!("The workload state is {expected_state}.")));
        assert!(inspect_str.contains("This saved outcome is final."));
        assert!(!inspect_str.contains("Live enforced limit on "));
        assert!(inspect_str.contains("2 GiB (2147483648 bytes)"));
        assert!(inspect_str.contains("128 MiB (134217728 bytes)"));
        assert!(inspect_str.contains("ago)"));

        let explain_json = run_cede(state.path(), &["explain", ID, "--json"]);
        assert!(explain_json.status.success());
        let explained: serde_json::Value = serde_json::from_slice(&explain_json.stdout).unwrap();
        assert_eq!(explained["state"], expected_state);
        assert_eq!(explained["stale"], false);
        assert_eq!(explained["sampled_at_unix_ms"], 1_700_000_000_000u64);
        assert_eq!(explained["headroom_bytes"], 128 * mib);
        assert_eq!(explained["reserved_bytes"], 64 * mib);

        let explain_text = run_cede(state.path(), &["explain", ID]);
        assert!(explain_text.status.success());
        let explain_str = String::from_utf8(explain_text.stdout).unwrap();
        assert!(explain_str.contains(&format!("has state {expected_state}.")));
        assert!(explain_str.contains(
            "Check-time limit on /pool/job.scope was 2 GiB (2147483648 bytes) with 64 MiB (67108864 bytes) in use."
        ));
        assert!(!explain_str.contains("Live enforced limit on "));
        assert!(explain_str.contains("Check-time headroom was 128 MiB (134217728 bytes)."));
        assert!(explain_str.contains("Unix time 1700000000000 ms ("));
        assert!(explain_str.contains("ago)"));
    }
}

#[test]
fn legacy_deferred_and_launch_failed_preserve_inspect_and_report_explain_state() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));

    for schema in [1u8, 2u8] {
        for (outcome, requested_bytes, expected_state) in [
            (
                serde_json::json!({"kind": "deferred", "reason": "memory"}),
                5u64,
                "deferred",
            ),
            (
                serde_json::json!({"kind": "launch_failed"}),
                1u64,
                "launch_failed",
            ),
        ] {
            let mut legacy = serde_json::json!({
                "schema": schema, "id": ID, "host": "legacy-host", "uid": 1000,
                "sampled_at_unix_ms": 100, "recorded_at_unix_ms": 200,
                "requested_bytes": requested_bytes,
                "memory": {
                    "available_bytes": 10, "reserve_bytes": 1, "ceiling_bytes": 4,
                    "cgroup_free_bytes": 3, "headroom_bytes": 3
                },
                "outcome": outcome
            });
            if schema == 2 {
                legacy["memory"]["limits"] = serde_json::json!([
                    {"path": "/pool/job.scope", "max_bytes": 4, "current_bytes": 1}
                ]);
            }
            std::fs::write(&file, legacy.to_string()).unwrap();

            let legacy_inspect = Command::new(BIN)
                .env("XDG_STATE_HOME", state.path())
                .args(["inspect", ID, "--json"])
                .output()
                .unwrap();
            assert!(legacy_inspect.status.success());
            let inspected: serde_json::Value =
                serde_json::from_slice(&legacy_inspect.stdout).unwrap();
            assert_eq!(inspected, legacy);

            let legacy_explain = Command::new(BIN)
                .env("XDG_STATE_HOME", state.path())
                .args(["explain", ID, "--json"])
                .output()
                .unwrap();
            assert!(legacy_explain.status.success());
            let explained: serde_json::Value =
                serde_json::from_slice(&legacy_explain.stdout).unwrap();
            assert_eq!(explained["state"], expected_state);
            assert_eq!(explained["stale"], false);
            assert_eq!(explained["sampled_at_unix_ms"], 100);
            assert_eq!(explained["headroom_bytes"], 3);
            assert_eq!(explained["reserved_bytes"], 0);
        }
    }
}

fn write_offline_receipt(
    dir: &std::path::Path,
    id: &str,
    recorded_ms: u64,
    requested: u64,
    outcome: &serde_json::Value,
) {
    let mib = 1024u64 * 1024;
    let r = serde_json::json!({
        "schema": 3, "id": id, "host": "test-host", "uid": 1000,
        "sampled_at_unix_ms": recorded_ms - 10,
        "recorded_at_unix_ms": recorded_ms,
        "requested_bytes": requested,
        "memory": {
            "available_bytes": 512 * mib, "reserve_bytes": 64 * mib,
            "ceiling_bytes": 128 * mib, "cgroup_free_bytes": 100 * mib,
            "headroom_bytes": 100 * mib,
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 128 * mib, "current_bytes": 28 * mib}
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/pool/job.scope",
            "requested_limit_bytes": 128 * mib,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": outcome
    });
    std::fs::write(dir.join(format!("{id}.json")), r.to_string()).unwrap();
}

#[test]
fn status_reports_real_timestamp_when_stopped_and_empty() {
    let state = tempdir().unwrap();

    let empty_status = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(empty_status.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&empty_status.stdout).unwrap();
    assert!(parsed["observed_at_unix_ms"].as_u64().unwrap() > 0);
    assert_eq!(parsed["stale"], true);
    assert_eq!(parsed["total_reserved_bytes"], 0);
    assert_eq!(parsed["receipt_scan_ok"], true);
    assert_eq!(parsed["workloads"], serde_json::json!([]));
    assert!(parsed.get("recent").is_none());

    let empty_recent = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["status", "--recent", "--json"])
        .output()
        .unwrap();
    assert!(empty_recent.status.success());
    let parsed_recent: serde_json::Value = serde_json::from_slice(&empty_recent.stdout).unwrap();
    assert_eq!(parsed_recent["recent"], serde_json::json!([]));

    // Long nonexistent state paths (>107B sun_path limit and, on Linux, near 4096B
    // PATH_MAX) still report stopped/unsupported, not unreachable.
    #[cfg(target_os = "linux")]
    let candidates = {
        let mut near_path_max = String::from("/");
        for _ in 0..2041 {
            near_path_max.push_str("a/");
        }
        vec![
            state.path().join("a".repeat(110)),
            std::path::PathBuf::from(near_path_max),
        ]
    };
    #[cfg(not(target_os = "linux"))]
    let candidates = vec![state.path().join("a".repeat(110))];
    for candidate in candidates {
        assert!(candidate.is_absolute());
        let long_status = run_cede(&candidate, &["status", "--json"]);
        assert!(long_status.status.success());
        let parsed_long: serde_json::Value = serde_json::from_slice(&long_status.stdout).unwrap();
        assert!(parsed_long["observed_at_unix_ms"].as_u64().unwrap() > 0);
        #[cfg(target_os = "linux")]
        assert_eq!(parsed_long["service_state"], "stopped");
        #[cfg(not(target_os = "linux"))]
        assert_eq!(parsed_long["service_state"], "unsupported");
    }
}

#[test]
fn status_and_doctor_scan_offline_receipts_and_discover_recent() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;

    let id_uncollected = "10000000-0000-4000-8000-000000000001";
    let id_exited = "10000000-0000-4000-8000-000000000002";
    let id_deferred = "10000000-0000-4000-8000-000000000003";
    let id_failed = "10000000-0000-4000-8000-000000000004";

    write_offline_receipt(
        &dir,
        id_uncollected,
        1_700_000_001_000,
        16 * mib,
        &serde_json::json!({"kind": "uncollected"}),
    );
    write_offline_receipt(
        &dir,
        id_exited,
        1_700_000_002_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
    );
    write_offline_receipt(
        &dir,
        id_deferred,
        1_700_000_003_000,
        129 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "memory"}),
    );
    write_offline_receipt(
        &dir,
        id_failed,
        1_700_000_004_000,
        16 * mib,
        &serde_json::json!({"kind": "launch_failed"}),
    );

    let status_plain = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(status_plain.status.success());
    let plain: serde_json::Value = serde_json::from_slice(&status_plain.stdout).unwrap();
    assert!(plain["observed_at_unix_ms"].as_u64().unwrap() > 1_700_000_004_000);
    assert_eq!(plain["workloads"].as_array().unwrap().len(), 1);
    assert_eq!(plain["workloads"][0]["id"], id_uncollected);
    assert!(plain.get("recent").is_none());

    let status_recent_2 = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["status", "--recent", "2", "--json"])
        .output()
        .unwrap();
    assert!(status_recent_2.status.success());
    let recent_2: serde_json::Value = serde_json::from_slice(&status_recent_2.stdout).unwrap();
    let recent_arr = recent_2["recent"].as_array().unwrap();
    assert_eq!(recent_arr.len(), 2);
    assert_eq!(recent_arr[0]["id"], id_failed);
    assert_eq!(recent_arr[0]["state"], "launch_failed");
    assert_eq!(recent_arr[0]["stale"], false);
    assert_eq!(recent_arr[1]["id"], id_deferred);
    assert_eq!(recent_arr[1]["state"], "deferred");
    assert_eq!(recent_arr[1]["stale"], false);

    let status_recent_all = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["status", "--recent", "--json"])
        .output()
        .unwrap();
    assert!(status_recent_all.status.success());
    let recent_all: serde_json::Value = serde_json::from_slice(&status_recent_all.stdout).unwrap();
    let all_arr = recent_all["recent"].as_array().unwrap();
    assert_eq!(all_arr.len(), 3);
    assert_eq!(all_arr[0]["id"], id_failed);
    assert_eq!(all_arr[1]["id"], id_deferred);
    assert_eq!(all_arr[2]["id"], id_exited);
    assert_eq!(all_arr[2]["state"], "completed");

    let status_text = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["status", "--recent", "2"])
        .output()
        .unwrap();
    assert!(status_text.status.success());
    let text = String::from_utf8(status_text.stdout).unwrap();
    assert!(text.contains(id_uncollected));
    assert!(text.contains(id_failed));
    assert!(text.contains(id_deferred));
    assert!(!text.contains(id_exited));
    assert!(text.contains("129 MiB (135266304 bytes)"));
    assert!(text.contains("ago)"));

    let doctor_json = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&doctor_json.stdout).unwrap();
    assert!(doc["observed_at_unix_ms"].as_u64().unwrap() > 1_700_000_004_000);
    assert_eq!(doc["receipt_scan_ok"], true);
    assert_eq!(
        doc["unresolved_receipts"],
        serde_json::json!([id_uncollected])
    );
}

#[test]
fn status_recent_text_distinguishes_exit_signal_and_deferral_outcomes() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;

    write_offline_receipt(
        &dir,
        "40000000-0000-4000-8000-000000000001",
        1_700_000_001_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
    );
    write_offline_receipt(
        &dir,
        "40000000-0000-4000-8000-000000000002",
        1_700_000_002_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 75}),
    );
    write_offline_receipt(
        &dir,
        "40000000-0000-4000-8000-000000000003",
        1_700_000_003_000,
        16 * mib,
        &serde_json::json!({"kind": "signaled", "signal": 9}),
    );
    write_offline_receipt(
        &dir,
        "40000000-0000-4000-8000-000000000004",
        1_700_000_004_000,
        129 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "memory"}),
    );
    write_offline_receipt(
        &dir,
        "40000000-0000-4000-8000-000000000005",
        1_700_000_005_000,
        16 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "busy"}),
    );

    let out = run_cede(state.path(), &["status", "--recent", "10"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Outcome is exited with status 0."));
    assert!(text.contains("Outcome is exited with status 75."));
    assert!(text.contains("Outcome is signaled with signal 9."));
    assert!(text.contains("Outcome is deferred because of memory."));
    assert!(text.contains("Outcome is deferred because another request held the slot."));
    assert!(!text.contains("direct launch held the slot"));

    let busy_explain = run_cede(
        state.path(),
        &["explain", "40000000-0000-4000-8000-000000000005"],
    );
    assert!(busy_explain.status.success());
    let busy_text = String::from_utf8(busy_explain.stdout).unwrap();
    assert!(busy_text.contains("Another request held the slot."));
    assert!(!busy_text.contains("direct launch held the slot"));
}

#[cfg(target_os = "linux")]
#[test]
fn status_degrades_cleanly_when_service_is_unreachable() {
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    use std::thread;

    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;
    let uncollected_id = "20000000-0000-4000-8000-000000000001";
    let deferred_id = "20000000-0000-4000-8000-000000000002";
    write_offline_receipt(
        &dir,
        uncollected_id,
        1_700_000_001_000,
        16 * mib,
        &serde_json::json!({"kind": "uncollected"}),
    );
    write_offline_receipt(
        &dir,
        deferred_id,
        1_700_000_001_000,
        129 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "memory"}),
    );

    // Case 1: owner.sock is listening but accepts and drops without replying.
    let sock_path = dir.join("owner.sock");
    let listener = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    net::bind(&listener, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
    net::listen(&listener, 2).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok(conn) = net::accept_with(&listener, SocketFlags::CLOEXEC) {
                drop(conn);
            }
        }
    });

    let assert_unreachable = || {
        let out = run_cede(state.path(), &["status", "--json"]);
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["service_state"], "unreachable");
        assert_eq!(parsed["stale"], true);
        assert_eq!(
            parsed.get("total_reserved_bytes"),
            Some(&serde_json::Value::Null)
        );
        assert!(parsed["observed_at_unix_ms"].as_u64().unwrap() > 1_700_000_001_000);
        assert_eq!(parsed["workloads"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["workloads"][0]["id"], uncollected_id);
        assert_eq!(parsed["workloads"][0]["state"], "unknown");
        assert_eq!(parsed["workloads"][0]["stale"], true);
    };

    assert_unreachable();

    let out_recent = run_cede(state.path(), &["status", "--recent", "5", "--json"]);
    assert!(out_recent.status.success());
    let parsed_recent: serde_json::Value = serde_json::from_slice(&out_recent.stdout).unwrap();
    assert_eq!(parsed_recent["service_state"], "unreachable");
    assert_eq!(parsed_recent["recent"].as_array().unwrap().len(), 1);
    assert_eq!(parsed_recent["recent"][0]["id"], deferred_id);
    assert_eq!(parsed_recent["recent"][0]["state"], "deferred");
    server.join().unwrap();

    // Case 2: owner.sock exists as a stale socket refusing connections (ECONNREFUSED).
    assert_unreachable();
    let text_unreachable = run_cede(state.path(), &["status"]);
    assert!(text_unreachable.status.success());
    let text = String::from_utf8(text_unreachable.stdout).unwrap();
    assert!(text.contains("Reserved memory is unknown while the service is unreachable."));
    assert!(!text.contains("Reserved memory is 0 bytes."));

    // Case 3: owner.sock exists as a non-socket regular file.
    std::fs::remove_file(&sock_path).unwrap();
    std::fs::write(&sock_path, b"not a socket").unwrap();
    assert_unreachable();

    // Case 4: unreachable service with no unresolved receipts does not claim
    // there are no active workloads.
    std::fs::remove_file(dir.join(format!("{uncollected_id}.json"))).unwrap();
    let empty_unreachable = run_cede(state.path(), &["status"]);
    assert!(empty_unreachable.status.success());
    let empty_text = String::from_utf8(empty_unreachable.stdout).unwrap();
    assert!(empty_text.contains(
        "There are no unresolved receipts. Active workloads are unknown while the service is unreachable."
    ));
    assert!(!empty_text.contains("There are no active or unresolved workloads."));
}

#[cfg(target_os = "linux")]
#[test]
fn status_degrades_when_listener_backlog_is_full() {
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    use std::time::{Duration, Instant};

    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let uncollected_id = "20000000-0000-4000-8000-000000000009";
    write_offline_receipt(
        &dir,
        uncollected_id,
        1_700_000_001_000,
        16 * 1024 * 1024,
        &serde_json::json!({"kind": "uncollected"}),
    );

    let sock_path = dir.join("owner.sock");
    let listener = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    net::bind(&listener, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
    net::listen(&listener, 1).unwrap();

    // Fill the accept backlog completely so a blocking connect would stall without a timeout.
    let mut fillers = Vec::new();
    for _ in 0..64 {
        let client = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        match net::connect(&client, &SocketAddrUnix::new(&sock_path).unwrap()) {
            Ok(()) => fillers.push(client),
            Err(rustix::io::Errno::AGAIN) => break,
            Err(error) => panic!("unexpected connect error while filling backlog: {error}"),
        }
    }
    assert!(!fillers.is_empty());

    let started = Instant::now();
    let out = run_cede(state.path(), &["status", "--json"]);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "status took too long on full backlog: {:?}",
        started.elapsed()
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["service_state"], "unreachable");
    assert_eq!(parsed["stale"], true);
    assert_eq!(
        parsed.get("total_reserved_bytes"),
        Some(&serde_json::Value::Null)
    );
    assert!(parsed["observed_at_unix_ms"].as_u64().unwrap() > 1_700_000_001_000);
    assert_eq!(parsed["workloads"][0]["id"], uncollected_id);

    drop(fillers);
    drop(listener);
}

#[test]
fn status_recent_does_not_claim_empty_when_receipt_scan_fails() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let corrupt_id = "30000000-0000-4000-8000-000000000001";
    std::fs::write(dir.join(format!("{corrupt_id}.json")), "{not-json\n").unwrap();

    let json_out = run_cede(state.path(), &["status", "--recent", "--json"]);
    assert!(json_out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["receipt_scan_ok"], false);
    assert!(
        parsed["receipt_scan_error"]
            .as_str()
            .is_some_and(|msg| msg.contains(corrupt_id))
    );
    assert_eq!(parsed["recent"], serde_json::json!([]));

    let text_out = run_cede(state.path(), &["status", "--recent"]);
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("Cede could not scan all saved receipts."));
    assert!(text.contains("Recent saved receipts list may be incomplete."));
    assert!(!text.contains("There are no recent saved receipts."));
}

fn wait_receipt(
    requested: u64,
    outcome: &serde_json::Value,
    wait: &serde_json::Value,
) -> serde_json::Value {
    let mib = 1024u64 * 1024;
    serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": requested,
        "memory": {
            "available_bytes": 512 * mib, "reserve_bytes": 64 * mib,
            "ceiling_bytes": 128 * mib, "cgroup_free_bytes": 100 * mib,
            "reserved_bytes": 40 * mib, "headroom_bytes": 60 * mib,
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 128 * mib, "current_bytes": 28 * mib},
                {"path": "/pool", "max_bytes": 256 * mib, "current_bytes": 156 * mib}
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/pool/job.scope",
            "requested_limit_bytes": 128 * mib,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "wait": wait,
        "outcome": outcome
    })
}

fn wait_block(
    queued: u64,
    deadline: u64,
    wait_ms: u64,
    ended: u64,
    reason: &str,
    resolution: &str,
) -> serde_json::Value {
    serde_json::json!({
        "queued_at_unix_ms": queued,
        "deadline_unix_ms": deadline,
        "wait_ms": wait_ms,
        "ended_at_unix_ms": ended,
        "reason": reason,
        "resolution": resolution
    })
}

#[test]
fn inspect_and_explain_render_valid_wait_records() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;
    let t0 = 1_700_000_000_000u64;

    let admitted = wait_receipt(
        32 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
        &wait_block(
            t0,
            t0 + 3_661_250,
            3_661_250,
            t0 + 3_659_500,
            "memory",
            "admitted",
        ),
    );
    std::fs::write(&file, admitted.to_string()).unwrap();
    let explain = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(explain.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&explain.stdout).unwrap();
    assert_eq!(parsed["state"], "completed");
    assert_eq!(parsed["wait"]["resolution"], "admitted");
    assert_eq!(parsed["wait"]["wait_ms"], 3_661_250);
    let inspect_text = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(inspect_text.contains("wait budget 1h 1m 1s 250ms"));
    assert!(inspect_text.contains("after 1h 59s 500ms waiting for memory"));
    let explain_text = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(explain_text.contains("after 1h 59s 500ms"));

    let expired = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "memory"}),
        &wait_block(t0, t0 + 5_000, 5_000, t0 + 5_000, "memory", "expired"),
    );
    std::fs::write(&file, expired.to_string()).unwrap();
    let exp_json = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(exp_json.status.success());
    let parsed_exp: serde_json::Value = serde_json::from_slice(&exp_json.stdout).unwrap();
    assert_eq!(parsed_exp["state"], "deferred");
    assert_eq!(parsed_exp["wait"]["resolution"], "expired");
    let exp_text = run_cede(state.path(), &["explain", ID]);
    assert!(
        String::from_utf8(exp_text.stdout)
            .unwrap()
            .contains("wait deadline expired while waiting for memory")
    );

    let cancelled = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "cancelled"}),
        &wait_block(t0, t0 + 10_000, 10_000, t0 + 2_000, "memory", "cancelled"),
    );
    std::fs::write(&file, cancelled.to_string()).unwrap();
    let can_json = run_cede(state.path(), &["inspect", ID, "--json"]);
    assert!(can_json.status.success());
    let parsed_can: serde_json::Value = serde_json::from_slice(&can_json.stdout).unwrap();
    assert_eq!(parsed_can["view"]["state"], "cancelled");
    let recent = run_cede(state.path(), &["status", "--recent", "5", "--json"]);
    assert!(recent.status.success());
    let parsed_recent: serde_json::Value = serde_json::from_slice(&recent.stdout).unwrap();
    assert_eq!(parsed_recent["workloads"], serde_json::json!([]));
    assert_eq!(parsed_recent["recent"][0]["state"], "cancelled");

    let deferred_after_wait = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "memory"}),
        &wait_block(t0, t0 + 10_000, 10_000, t0 + 1_000, "memory", "deferred"),
    );
    std::fs::write(&file, deferred_after_wait.to_string()).unwrap();
    let def_json = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(def_json.status.success());
    let parsed_def: serde_json::Value = serde_json::from_slice(&def_json.stdout).unwrap();
    assert_eq!(parsed_def["state"], "deferred");
    assert_eq!(parsed_def["wait"]["resolution"], "deferred");
    let def_text = run_cede(state.path(), &["inspect", ID]);
    assert!(String::from_utf8(def_text.stdout).unwrap().contains(
        "The request waited in the queue, then the verified boundary had too little memory"
    ));

    let mut queue_deferred = wait_receipt(
        32 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "queue"}),
        &serde_json::json!(null),
    );
    queue_deferred.as_object_mut().unwrap().remove("wait");
    std::fs::write(&file, queue_deferred.to_string()).unwrap();
    let q_explain = run_cede(state.path(), &["explain", ID]);
    assert!(q_explain.status.success());
    let q_text = String::from_utf8(q_explain.stdout).unwrap();
    assert!(q_text.contains("An earlier queued request has priority in the queue."));
    assert!(!q_text.contains("Another request held the slot."));

    // 6. Deadline expiry where capacity became available at expiry (reason "timeout").
    let timeout_expired = wait_receipt(
        32 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "timeout"}),
        &wait_block(t0, t0 + 5_000, 5_000, t0 + 5_000, "memory", "expired"),
    );
    std::fs::write(&file, timeout_expired.to_string()).unwrap();
    let t_explain = run_cede(state.path(), &["explain", ID]);
    assert!(t_explain.status.success());
    let t_text = String::from_utf8(t_explain.stdout).unwrap();
    assert!(t_text.contains("wait deadline expired before Cede could admit the request"));
    assert!(!t_text.contains("Another request held the slot."));
}

#[test]
fn inspect_rejects_invalid_wait_and_queued_receipts() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;
    let t0 = 1_700_000_000_000u64;

    let cancelled = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "cancelled"}),
        &wait_block(t0, t0 + 10_000, 10_000, t0 + 2_000, "memory", "cancelled"),
    );
    let mut bad_queued = cancelled.clone();
    bad_queued["outcome"] = serde_json::json!({"kind": "queued", "reason": "memory"});
    let mut bad_cancel_no_wait = cancelled.clone();
    bad_cancel_no_wait.as_object_mut().unwrap().remove("wait");
    let mut bad_deadline = cancelled;
    bad_deadline["wait"]["deadline_unix_ms"] = serde_json::json!(t0 + 99_000);
    let mut bad_deferred_inherited = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "memory"}),
        &wait_block(t0, t0 + 10_000, 10_000, t0 + 1_000, "memory", "deferred"),
    );
    bad_deferred_inherited["boundary"] = serde_json::json!({
        "kind": "inherited_cgroup",
        "cgroup": "/pool/job.scope",
        "covers": ["command", "ordinary_children", "same_cgroup_processes"],
        "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
    });

    let cases = [
        ("persisted queued outcome", bad_queued),
        ("cancelled outcome without wait record", bad_cancel_no_wait),
        ("mismatched wait deadline", bad_deadline),
        (
            "expired wait resolution on exited outcome",
            wait_receipt(
                32 * mib,
                &serde_json::json!({"kind": "exited", "code": 0}),
                &wait_block(t0, t0 + 10_000, 10_000, t0 + 10_000, "memory", "expired"),
            ),
        ),
        (
            "expired wait that ended before deadline",
            wait_receipt(
                80 * mib,
                &serde_json::json!({"kind": "deferred", "reason": "memory"}),
                &wait_block(t0, t0 + 10_000, 10_000, t0 + 1_000, "memory", "expired"),
            ),
        ),
        (
            "wait exceeding 24h maximum",
            wait_receipt(
                80 * mib,
                &serde_json::json!({"kind": "cancelled"}),
                &wait_block(
                    t0,
                    t0 + 86_400_001,
                    86_400_001,
                    t0 + 1_000,
                    "memory",
                    "cancelled",
                ),
            ),
        ),
        (
            "saturated wait deadline overflow",
            wait_receipt(
                80 * mib,
                &serde_json::json!({"kind": "cancelled"}),
                &wait_block(
                    u64::MAX - 5,
                    u64::MAX,
                    1_000,
                    u64::MAX,
                    "memory",
                    "cancelled",
                ),
            ),
        ),
        (
            "deferred wait resolution paired with busy reason",
            wait_receipt(
                80 * mib,
                &serde_json::json!({"kind": "deferred", "reason": "busy"}),
                &wait_block(t0, t0 + 10_000, 10_000, t0 + 1_000, "memory", "deferred"),
            ),
        ),
        (
            "deferred wait resolution on inherited boundary",
            bad_deferred_inherited,
        ),
    ];

    for (label, receipt) in cases {
        std::fs::write(&file, receipt.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success(),
            "accepted {label}"
        );
    }
}

#[test]
fn inspect_rejects_invalid_queue_and_timeout_deferrals() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;

    let mut bad_q = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "queue"}),
        &serde_json::json!(null),
    );
    bad_q.as_object_mut().unwrap().remove("wait");

    let mut bad_t = wait_receipt(
        32 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "timeout"}),
        &serde_json::json!(null),
    );
    bad_t.as_object_mut().unwrap().remove("wait");

    let t0 = 1_700_000_000_000u64;
    let bad_t_unfit = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "timeout"}),
        &wait_block(t0, t0 + 5_000, 5_000, t0 + 5_000, "memory", "expired"),
    );

    let bad_expired_mismatch = wait_receipt(
        80 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "memory"}),
        &wait_block(t0, t0 + 5_000, 5_000, t0 + 5_000, "queue", "expired"),
    );
    let mut bad_aborted_no_wait = wait_receipt(
        32 * mib,
        &serde_json::json!({"kind": "deferred", "reason": "aborted"}),
        &wait_block(t0, t0 + 5_000, 5_000, t0 + 1_000, "memory", "aborted"),
    );
    bad_aborted_no_wait.as_object_mut().unwrap().remove("wait");

    for (label, receipt) in [
        ("queue refusal when request exceeds headroom", bad_q),
        ("timeout refusal without expired wait record", bad_t),
        ("timeout refusal when request exceeds headroom", bad_t_unfit),
        (
            "expired wait with mismatched deferral reason",
            bad_expired_mismatch,
        ),
        (
            "aborted refusal without aborted wait record",
            bad_aborted_no_wait,
        ),
    ] {
        std::fs::write(&file, receipt.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success(),
            "accepted {label}"
        );
    }
}

#[test]
fn explain_and_inspect_report_host_reserve_refusals() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let gib = 1024u64 * 1024 * 1024;
    let total = 16 * gib;
    let reserve = total / 100 * 15;
    let available = 14 * gib;
    let headroom = available - reserve;

    let host_refusal = serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": 15 * gib,
        "memory": {
            "total_memory_bytes": total,
            "available_bytes": available,
            "reserve_bytes": reserve,
            "ceiling_bytes": total,
            "cgroup_free_bytes": total,
            "headroom_bytes": headroom,
            "limits": [
                {"path": "/pool", "max_bytes": total, "current_bytes": 0}
            ]
        },
        "boundary": {
            "kind": "inherited_cgroup",
            "cgroup": "/pool",
            "covers": ["command", "ordinary_children", "same_cgroup_processes"],
            "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "deferred", "reason": "memory"}
    });
    std::fs::write(&file, host_refusal.to_string()).unwrap();

    let inspect = run_cede(state.path(), &["inspect", ID]);
    assert!(inspect.status.success());
    let inspect_text = String::from_utf8(inspect.stdout).unwrap();
    assert!(inspect_text.contains("exceeds usable host memory after the reserve"));

    let explain = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(explain.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&explain.stdout).unwrap();
    let next_step = parsed["next_step"].as_str().unwrap();
    assert!(
        next_step.contains("Lower --need-mib or run on a host with more memory"),
        "unexpected next_step: {next_step}"
    );
    assert!(!next_step.contains("Wait for memory"));

    // Invalid total_memory_bytes smaller than available_bytes must be rejected.
    let mut bad_total = host_refusal;
    bad_total["memory"]["total_memory_bytes"] = serde_json::json!(available - 1);
    std::fs::write(&file, bad_total.to_string()).unwrap();
    assert!(
        !run_cede(state.path(), &["inspect", ID, "--json"])
            .status
            .success()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn status_falls_back_to_legacy_control_version_3() {
    use rustix::net::{self, AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType};
    use std::thread;

    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let sock_path = dir.join("owner.sock");
    let listener = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    net::bind(&listener, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
    net::listen(&listener, 4).unwrap();

    let server = thread::spawn(move || {
        // First connection: new client sends version 5; old service rejects it.
        let conn1 = net::accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
        let mut buf = [0u8; 4096];
        let n1 = rustix::io::read(&conn1, &mut buf).unwrap();
        assert_eq!(buf[0], 5);
        assert!(n1 > 1);
        net::send(
            &conn1,
            b"cede: The service request version is unsupported.",
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        net::send(&conn1, &[1u8], SendFlags::NOSIGNAL).unwrap();
        drop(conn1);

        // Second connection: client falls back to legacy version 3.
        let conn2 = net::accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
        let n2 = rustix::io::read(&conn2, &mut buf).unwrap();
        assert_eq!(buf[0], 3);
        assert!(n2 > 1);
        let reply = serde_json::json!({
            "Status": {
                "host": "legacy-service",
                "actor": 1000,
                "observed_at_unix_ms": 1_700_000_000_000u64,
                "stale": false,
                "service_state": "running",
                "service_cgroup": "/pool",
                "enforced_limits": [],
                "total_reserved_bytes": 0,
                "receipt_scan_ok": true,
                "permissions": ["doctor", "status", "inspect", "explain"],
                "workloads": []
            }
        });
        net::send(&conn2, reply.to_string().as_bytes(), SendFlags::NOSIGNAL).unwrap();
        drop(conn2);
    });

    let out = run_cede(state.path(), &["status", "--json"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["service_state"], "running");
    assert_eq!(parsed["host"], "legacy-service");
    assert_eq!(parsed["stale"], false);
    server.join().unwrap();
}
