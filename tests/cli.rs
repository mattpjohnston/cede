use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};
use tempfile::tempdir;

const BIN: &str = env!("CARGO_BIN_EXE_cede");
const ID: &str = "e090db56-65b6-4361-82e1-56a379169660";

fn quiet_host_readings() -> &'static Path {
    static FILE: OnceLock<tempfile::NamedTempFile> = OnceLock::new();
    FILE.get_or_init(|| {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut f,
            br#"{"memory_pressure":0,"disk_pressure":0,"state_disk":{"available_bytes":50000000000,"total_bytes":100000000000},"working_dir_disk":{"available_bytes":50000000000,"total_bytes":100000000000}}"#,
        )
        .unwrap();
        f
    })
    .path()
}

fn cede_cmd() -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env("CEDE_TEST_HOST_READINGS", quiet_host_readings());
    cmd
}

#[test]
fn invalid_input_is_not_a_resource_decision() {
    let state = tempdir().unwrap();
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
        vec![
            "run",
            "--need-mib",
            "1",
            "--stop-on-disconnect",
            "--",
            "true",
        ],
        vec!["status", "--recent", "0"],
        vec!["serve", "--max-running", "0"],
        vec!["serve", "--max-running", "65"],
    ] {
        let mut child = cede_cmd()
            .env("XDG_STATE_HOME", state.path())
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("command did not exit within 5s: {args:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(2), "args={args:?}");
        assert_eq!(output.stdout, b"", "args={args:?}");
    }
}

#[test]
fn inspect_rejects_missing_mismatched_or_inconsistent_receipts() {
    let state = tempdir().unwrap();
    let inspect = || {
        cede_cmd()
            .env("XDG_STATE_HOME", state.path())
            .args(["inspect", ID, "--json"])
            .output()
            .unwrap()
    };
    let missing = inspect();
    assert!(!missing.status.success());
    assert_error_stdout(&["--json"], &missing.stdout);

    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mut receipt = serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000, "sampled_at_unix_ms": 1,
        "recorded_at_unix_ms": 2, "requested_bytes": 1,
        "memory": {
            "available_bytes": 10, "reserve_bytes": 1, "ceiling_bytes": 4,
            "cgroup_free_bytes": 3, "headroom_bytes": 3,
            "limits": [
                {"path": "/pool/job", "max_bytes": 4, "current_bytes": 0},
                {"path": "/pool", "max_bytes": 10, "current_bytes": 7}
            ]
        },
        "boundary": {
            "kind": "inherited_cgroup",
            "cgroup": "/pool/job",
            "covers": ["command", "ordinary_children", "same_cgroup_processes"],
            "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "uncollected"}
    });
    std::fs::write(&file, receipt.to_string()).unwrap();
    let saved = inspect();
    assert!(saved.status.success());
    let saved_json: serde_json::Value = serde_json::from_slice(&saved.stdout).unwrap();
    assert_eq!(saved_json["schema"], 3);
    assert_eq!(saved_json["id"], ID);
    assert_eq!(saved_json["view"]["state"], "unknown");
    assert_eq!(saved_json["view"]["stale"], true);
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
        let human = cede_cmd()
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

    let mut stale_parent = receipt.clone();
    stale_parent["memory"]["limits"][1]["current_bytes"] = serde_json::json!(9);
    std::fs::write(&file, stale_parent.to_string()).unwrap();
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
    assert_error_stdout(&["--json"], &impossible.stdout);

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
    assert_error_stdout(&["--json"], &mismatch.stdout);
}

#[test]
fn inspect_validates_schema_3_boundaries() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let inspect = || {
        cede_cmd()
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
    let human_scoped = cede_cmd()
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
        cede_cmd()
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
    let human_reserved = cede_cmd()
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

    // The 1 byte a running job already used is not subtracted again, and file
    // cache does not count as used. Each reading must agree with the totals.
    let mut shared = reserved.clone();
    shared["memory"]["reserved_used_bytes"] = serde_json::json!(1);
    shared["memory"]["headroom_bytes"] = serde_json::json!(2);
    std::fs::write(&file, shared.to_string()).unwrap();
    assert!(inspect().status.success());
    shared["memory"]["limits"][1]["reclaimable_bytes"] = serde_json::json!(5);
    shared["memory"]["headroom_bytes"] = serde_json::json!(3);
    std::fs::write(&file, shared.to_string()).unwrap();
    assert!(inspect().status.success());
    let mut excess = shared.clone();
    excess["memory"]["reserved_used_bytes"] = serde_json::json!(3);
    std::fs::write(&file, excess.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted more used than reserved"
    );
    shared["memory"]["limits"][1]["reclaimable_bytes"] = serde_json::json!(8);
    std::fs::write(&file, shared.to_string()).unwrap();
    assert!(
        !inspect().status.success(),
        "accepted more file cache than memory in use"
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
    let explain_json = cede_cmd()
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
    let explain_text = cede_cmd()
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
}

fn run_cede(state: &std::path::Path, args: &[&str]) -> std::process::Output {
    cede_cmd()
        .env("XDG_STATE_HOME", state)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn missing_receipt_explains_what_can_happen_to_a_waiting_job() {
    let state = tempdir().unwrap();
    let out = run_cede_with_timeout(
        state.path(),
        &["inspect", ID, "--json"],
        Duration::from_secs(5),
    );
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], false);
    let error = report["error"].as_str().unwrap();
    assert!(
        error.contains("may never have started") && error.contains("cede status"),
        "{error}"
    );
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
            "Check-time limit on /pool/job.scope was 2 GiB (2147483648 bytes) with 64 MiB (67108864 bytes) in use, with no reading of reclaimable file cache."
        ));
        assert!(!explain_str.contains("Live enforced limit on "));
        assert!(explain_str.contains("Check-time headroom was 128 MiB (134217728 bytes)."));
        assert!(explain_str.contains("Unix time 1700000000000 ms ("));
        assert!(explain_str.contains("ago)"));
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
fn output_says_when_the_end_is_missing_or_nothing_was_saved() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let ended = serde_json::json!({"kind": "exited", "code": 0});
    write_offline_receipt(&dir, ID, 1_700_000_000_000, 1024, &ended);
    let out = run_cede(state.path(), &["output", ID]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--keep-output"));

    let file = dir.join(format!("{ID}.out"));
    std::fs::write(&file, b"half\xff").unwrap();
    let out = run_cede(state.path(), &["output", ID]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"half\xff");
    assert!(String::from_utf8_lossy(&out.stderr).contains("end of the output may be missing"));

    let mut mode = file.metadata().unwrap().permissions();
    mode.set_readonly(true);
    std::fs::set_permissions(&file, mode).unwrap();
    let out = run_cede(state.path(), &["output", ID]);
    assert_eq!(out.stdout, b"half\xff");
    assert_eq!(out.stderr, b"");
}

#[test]
fn status_reports_real_timestamp_when_stopped_and_empty() {
    let state = tempdir().unwrap();

    let empty_status = cede_cmd()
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

    let empty_recent = cede_cmd()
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

    let status_plain = cede_cmd()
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

    let status_recent_2 = cede_cmd()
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

    let status_recent_all = cede_cmd()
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

    let status_text = cede_cmd()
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

    let doctor_json = cede_cmd()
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
    assert!(text.contains("Outcome is deferred because Cede had no free place to run it."));
    assert!(!text.contains("direct launch held the slot"));

    let busy_explain = run_cede(
        state.path(),
        &["explain", "40000000-0000-4000-8000-000000000005"],
    );
    assert!(busy_explain.status.success());
    let busy_text = String::from_utf8(busy_explain.stdout).unwrap();
    assert!(busy_text.contains("Cede had no free place to run it."));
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
    assert!(!q_text.contains("Cede had no free place to run it."));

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
    assert!(!t_text.contains("Cede had no free place to run it."));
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
fn receipts_are_checked_against_the_reserve_they_recorded() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let gib = 1024u64 * 1024 * 1024;
    let (total, available) = (16 * gib, 8 * gib);
    let full = cede::host_reserve_bytes(total);
    // The service caps its work group at RAM minus the full reserve.
    let work_group_max = total - full;
    let receipt = |reserve: u64, headroom: u64| {
        serde_json::json!({
            "schema": 3, "id": ID, "host": "test-host", "uid": 1000, "service": true,
            "sampled_at_unix_ms": 1_700_000_005_000u64,
            "recorded_at_unix_ms": 1_700_000_005_100u64,
            "requested_bytes": headroom,
            "memory": {
                "total_memory_bytes": total,
                "available_bytes": available,
                "reserve_bytes": reserve,
                "ceiling_bytes": work_group_max,
                "cgroup_free_bytes": work_group_max,
                "headroom_bytes": headroom,
                "binding_limit": {"kind": "host_memory", "limit_bytes": available - reserve},
                "static_limit": {
                    "kind": "memory_max", "path": "/pool", "limit_bytes": work_group_max
                },
                "limits": [{"path": "/pool", "max_bytes": work_group_max, "current_bytes": 0}]
            },
            "boundary": {
                "kind": "inherited_cgroup", "cgroup": "/pool",
                "covers": ["command", "ordinary_children", "same_cgroup_processes"],
                "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
            },
            "outcome": {"kind": "exited", "code": 0}
        })
    };
    // Receipts from before the lower idle reserve all recorded the full one.
    for reserve in [full, cede::admission_reserve_bytes(full, 0)] {
        let headroom = available - reserve;
        std::fs::write(&file, receipt(reserve, headroom).to_string()).unwrap();
        let out = run_cede(state.path(), &["inspect", ID, "--json"]);
        assert!(out.status.success(), "{out:?}");
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["memory"]["reserve_bytes"], reserve);
        let explain = run_cede(state.path(), &["explain", ID, "--json"]);
        let parsed: serde_json::Value = serde_json::from_slice(&explain.stdout).unwrap();
        assert_eq!(parsed["headroom_bytes"], headroom);
        assert_eq!(parsed["static_limit"]["limit_bytes"], work_group_max);

        std::fs::write(&file, receipt(reserve, headroom - 1).to_string()).unwrap();
        let out = run_cede(state.path(), &["inspect", ID, "--json"]);
        assert!(!out.status.success(), "wrong headroom was accepted");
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

#[test]
fn explain_combines_host_and_scope_limits() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let gib = 1024u64 * 1024 * 1024;
    let total_8 = 8 * gib;
    let reserve_8 = total_8 / 100 * 15;
    let avail_8 = 6 * gib;

    // Request exceeding both usable host memory (8 GiB host) and a 4 GiB scope
    // limit must advise raising the memory limit on a host with more memory.
    let host_and_scope = serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": 8 * gib,
        "memory": {
            "total_memory_bytes": total_8,
            "available_bytes": avail_8,
            "reserve_bytes": reserve_8,
            "ceiling_bytes": 4 * gib,
            "cgroup_free_bytes": 4 * gib,
            "headroom_bytes": 4 * gib,
            "binding_limit": {
                "kind": "memory_max",
                "path": "/pool/job.scope",
                "limit_bytes": 4 * gib
            },
            "static_limit": {
                "kind": "memory_max",
                "path": "/pool/job.scope",
                "limit_bytes": 4 * gib
            },
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 4 * gib, "current_bytes": 0}
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/pool/job.scope",
            "requested_limit_bytes": 4 * gib,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "deferred", "reason": "memory"}
    });
    std::fs::write(&file, host_and_scope.to_string()).unwrap();
    let hs_explain = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(hs_explain.status.success());
    let hs_parsed: serde_json::Value = serde_json::from_slice(&hs_explain.stdout).unwrap();
    assert_eq!(
        hs_parsed["next_step"].as_str().unwrap(),
        "Lower --need-mib or raise the memory limit on a host with more memory before submitting a new request. Cede did not queue this request."
    );
}

#[test]
fn inspect_and_explain_format_host_memory_expiry() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let gib = 1024u64 * 1024 * 1024;
    let t0 = 1_700_000_000_000u64;
    let total = 16 * gib;
    let reserve = total / 100 * 15;
    let available = 14 * gib;

    // Expired wait bound by host memory must not say "below usable host memory".
    let host_expired = serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000,
        "sampled_at_unix_ms": t0 + 10_000,
        "recorded_at_unix_ms": t0 + 10_100,
        "requested_bytes": 13 * gib,
        "memory": {
            "total_memory_bytes": total,
            "available_bytes": available,
            "reserve_bytes": reserve,
            "ceiling_bytes": total,
            "cgroup_free_bytes": total,
            "headroom_bytes": available - reserve,
            "binding_limit": {
                "kind": "host_memory",
                "limit_bytes": available - reserve
            },
            "static_limit": {
                "kind": "host_memory",
                "limit_bytes": total - reserve
            },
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
        "wait": wait_block(t0, t0 + 10_000, 10_000, t0 + 10_000, "memory", "expired"),
        "outcome": {"kind": "deferred", "reason": "memory"}
    });
    std::fs::write(&file, host_expired.to_string()).unwrap();
    let expired_inspect =
        String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(
        expired_inspect.contains(
            "The wait deadline expired because the host had too little memory available after the reserve."
        ),
        "unexpected host-expired inspect:\n{expired_inspect}"
    );
    assert!(!expired_inspect.contains("below usable host memory"));
    let expired_explain =
        String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(expired_explain.contains("after the host memory reserve."));
    assert!(!expired_explain.contains("below usable host memory"));

    // Competing reservations under host memory must be named when they push
    // headroom below the request.
    let mut host_reserved = host_expired;
    host_reserved["requested_bytes"] = serde_json::json!(8 * gib);
    host_reserved["memory"]["reserved_bytes"] = serde_json::json!(4 * gib);
    host_reserved["memory"]["headroom_bytes"] = serde_json::json!((available - reserve) - 4 * gib);
    std::fs::write(&file, host_reserved.to_string()).unwrap();
    let hr_inspect = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(
        hr_inspect.contains("host memory after the reserve and active reservations"),
        "unexpected reserved host-expired inspect:\n{hr_inspect}"
    );
    assert!(!hr_inspect.contains("because the host had too little memory available"));

    // Same for an immediate refusal where active reservations reduce headroom.
    host_reserved.as_object_mut().unwrap().remove("wait");
    std::fs::write(&file, host_reserved.to_string()).unwrap();
    let hr_imm = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(
        hr_imm.contains("Host memory after the reserve and active reservations left too little memory available."),
        "unexpected reserved immediate inspect:\n{hr_imm}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_commands_report_protocol_version_mismatch_against_old_service() {
    use rustix::net::{self, AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType};
    use std::os::unix::fs::PermissionsExt;
    use std::thread;

    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let token_path = dir.join("owner.token");
    std::fs::write(&token_path, "0".repeat(64)).unwrap();
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mib = 1024u64 * 1024;
    let uncollected_id = "60000000-0000-4000-8000-000000000001";
    let completed_id = "60000000-0000-4000-8000-000000000002";
    write_offline_receipt(
        &dir,
        uncollected_id,
        1_700_000_001_000,
        16 * mib,
        &serde_json::json!({"kind": "uncollected"}),
    );
    write_offline_receipt(
        &dir,
        completed_id,
        1_700_000_002_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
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
    net::listen(&listener, 4).unwrap();

    // Simulate an older service that rejects control version 6. Each command
    // must send version 6 once and report a clear version mismatch error
    // without falling back to versions 5 or 3.
    let server = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        for _ in 0..4 {
            let conn = net::accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
            let n = rustix::io::read(&conn, &mut buf).unwrap();
            assert_eq!(buf[0], 6, "client must send control version 6 only");
            assert!(n > 1);
            net::send(
                &conn,
                b"cede: The service request version is unsupported.",
                SendFlags::NOSIGNAL,
            )
            .unwrap();
            net::send(&conn, &[1u8], SendFlags::NOSIGNAL).unwrap();
            drop(conn);
        }
    });

    for args in [
        vec!["status", "--json"],
        vec!["doctor", "--json"],
        vec!["cancel", uncollected_id],
        vec!["inspect", uncollected_id, "--json"],
    ] {
        let out = run_cede(state.path(), &args);
        assert_eq!(out.status.code(), Some(1), "args: {args:?}");
        assert_error_stdout(&args, &out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("version is unsupported") && stderr.contains("control version 6"),
            "args {args:?} stderr: {stderr}"
        );
    }

    // Completed receipts on disk remain inspectable offline without calling the service.
    let completed = run_cede(state.path(), &["inspect", completed_id, "--json"]);
    assert!(completed.status.success());
    server.join().unwrap();
}

fn issue_23_incident_receipt() -> serde_json::Value {
    let mib = 1024u64 * 1024;
    // Issue #23 incident: 5,412 MiB in use, 8,192 MiB memory.high, 18,432 MiB memory.max.
    // Requesting 4,096 MiB fits memory.max (13,020 MiB left) but fails memory.high (2,780 MiB left).
    serde_json::json!({
        "schema": 3, "id": ID, "host": "ws", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": 4_096 * mib,
        "memory": {
            "total_memory_bytes": 32_768 * mib,
            "available_bytes": 24_000 * mib,
            "reserve_bytes": 4_915 * mib,
            "ceiling_bytes": 8_192 * mib,
            "cgroup_free_bytes": 2_780 * mib,
            "headroom_bytes": 2_780 * mib,
            "binding_limit": {
                "kind": "memory_high",
                "path": "/user.slice/compute.slice",
                "limit_bytes": 8_192 * mib
            },
            "static_limit": {
                "kind": "memory_high",
                "path": "/user.slice/compute.slice",
                "limit_bytes": 8_192 * mib
            },
            "limits": [
                {
                    "path": "/user.slice/compute.slice",
                    "max_bytes": 18_432 * mib,
                    "high_bytes": 8_192 * mib,
                    "current_bytes": 5_412 * mib
                }
            ]
        },
        "boundary": {
            "kind": "inherited_cgroup",
            "cgroup": "/user.slice/compute.slice",
            "covers": ["command", "ordinary_children", "same_cgroup_processes"],
            "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "deferred", "reason": "memory"}
    })
}

#[test]
fn inspect_and_explain_report_memory_high_throttle() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;
    let throttle_deferred = issue_23_incident_receipt();
    std::fs::write(&file, throttle_deferred.to_string()).unwrap();

    let inspect_json = run_cede(state.path(), &["inspect", ID, "--json"]);
    assert!(inspect_json.status.success());
    let inspected: serde_json::Value = serde_json::from_slice(&inspect_json.stdout).unwrap();
    assert_eq!(inspected["memory"]["binding_limit"]["kind"], "memory_high");
    assert_eq!(
        inspected["memory"]["binding_limit"]["path"],
        "/user.slice/compute.slice"
    );
    assert_eq!(inspected["memory"]["limits"][0]["high_bytes"], 8_192 * mib);

    let inspect_text = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(inspect_text.contains(
        "The memory.high throttle on /user.slice/compute.slice left too little memory available."
    ));
    assert!(inspect_text.contains("The binding limit was memory.high on /user.slice/compute.slice at 8 GiB (8589934592 bytes)."));
    assert!(
        inspect_text.contains(
            "memory.max 18 GiB (19327352832 bytes), memory.high 8 GiB (8589934592 bytes)."
        )
    );

    let explain_json = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(explain_json.status.success());
    let explained: serde_json::Value = serde_json::from_slice(&explain_json.stdout).unwrap();
    assert_eq!(explained["binding_limit"]["kind"], "memory_high");
    assert!(
        explained["summary"]
            .as_str()
            .unwrap()
            .contains("below the memory.high throttle on /user.slice/compute.slice")
    );
    assert!(
        explained["next_step"]
            .as_str()
            .unwrap()
            .contains("Wait for memory or reservations to free up")
    );

    let explain_text = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(explain_text.contains("The check-time binding limit was memory.high on /user.slice/compute.slice at 8 GiB (8589934592 bytes)."));
    assert!(explain_text.contains(
        "memory.max 18 GiB (19327352832 bytes) and memory.high 8 GiB (8589934592 bytes)"
    ));

    let status_recent = run_cede(state.path(), &["status", "--recent", "5", "--json"]);
    assert!(status_recent.status.success());
    let status_val: serde_json::Value = serde_json::from_slice(&status_recent.stdout).unwrap();
    assert_eq!(
        status_val["recent"][0]["binding_limit"]["kind"],
        "memory_high"
    );
    let status_text =
        String::from_utf8(run_cede(state.path(), &["status", "--recent", "5"]).stdout).unwrap();
    assert!(
        status_text
            .contains("The check-time binding limit was memory.high on /user.slice/compute.slice")
    );

    // Static refusal exceeding memory.high while still below memory.max.
    let mut ceiling_high = throttle_deferred;
    ceiling_high["requested_bytes"] = serde_json::json!(9_000 * mib);
    std::fs::write(&file, ceiling_high.to_string()).unwrap();
    let ceil_inspect = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(ceil_inspect.contains("The request exceeds the cgroup memory.high throttle."));
    let ceil_explain: serde_json::Value =
        serde_json::from_slice(&run_cede(state.path(), &["explain", ID, "--json"]).stdout).unwrap();
    assert!(
        ceil_explain["next_step"]
            .as_str()
            .unwrap()
            .contains("Lower --need-mib or raise memory.high")
    );
}

#[test]
fn inspect_validates_ancestor_memory_high_with_reservations() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;

    // Created scope with high-only ancestor where competing reservations pull
    // shared_headroom below leaf_free so the ancestor memory.high binds.
    let scoped_ancestor_high = serde_json::json!({
        "schema": 3, "id": ID, "host": "ws", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": 55 * mib,
        "memory": {
            "total_memory_bytes": 4_096 * mib,
            "available_bytes": 2_048 * mib,
            "reserve_bytes": 512 * mib,
            "ceiling_bytes": 64 * mib,
            "cgroup_free_bytes": 63 * mib,
            "reserved_bytes": 20 * mib,
            "headroom_bytes": 50 * mib,
            "binding_limit": {
                "kind": "memory_high",
                "path": "/pool",
                "limit_bytes": 80 * mib
            },
            "static_limit": {
                "kind": "memory_max",
                "path": "/pool/job.scope",
                "limit_bytes": 64 * mib
            },
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 64 * mib, "current_bytes": mib},
                {"path": "/pool", "high_bytes": 80 * mib, "current_bytes": 10 * mib}
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/pool/job.scope",
            "requested_limit_bytes": 64 * mib,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "deferred", "reason": "memory"}
    });
    std::fs::write(&file, scoped_ancestor_high.to_string()).unwrap();
    assert!(
        run_cede(state.path(), &["inspect", ID, "--json"])
            .status
            .success()
    );

    // Same scope deferred after waiting: ancestor memory.high binds headroom,
    // so explain must not recommend raising --limit-mib on the child scope.
    let mut scoped_after_wait = scoped_ancestor_high;
    scoped_after_wait["wait"] = wait_block(
        1_700_000_000_000,
        1_700_000_010_000,
        10_000,
        1_700_000_005_000,
        "memory",
        "deferred",
    );
    std::fs::write(&file, scoped_after_wait.to_string()).unwrap();
    let explain = run_cede(state.path(), &["explain", ID]);
    assert!(explain.status.success());
    let explain_str = String::from_utf8(explain.stdout).unwrap();
    assert!(
        explain_str.contains(
            "After the request left the queue, Cede checked the scope and found 50 MiB (52428800 bytes) of headroom below the memory.high throttle on /pool."
        ),
        "unexpected explain text:\n{explain_str}"
    );
    assert!(
        explain_str
            .contains("Wait for memory or reservations to free up, then submit a new request."),
        "unexpected next step:\n{explain_str}"
    );
    assert!(
        !explain_str.contains("raise --limit-mib"),
        "ancestor memory.high refusal must not advise raising --limit-mib:\n{explain_str}"
    );
}

#[test]
fn inspect_and_explain_separate_headroom_and_idle_limits() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;

    // Distinct headroom binding_limit (parent memory.max) vs upfront static_limit (leaf memory.high),
    // plus delegated cgroup namespace mount root "/" as outermost ancestor.
    let split_limits = serde_json::json!({
        "schema": 3, "id": ID, "host": "ws", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": 72 * mib,
        "memory": {
            "total_memory_bytes": 4_096 * mib,
            "available_bytes": 2_048 * mib,
            "reserve_bytes": 512 * mib,
            "ceiling_bytes": 64 * mib,
            "cgroup_free_bytes": 16 * mib,
            "headroom_bytes": 16 * mib,
            "binding_limit": {
                "kind": "memory_max",
                "path": "/parent",
                "limit_bytes": 96 * mib
            },
            "static_limit": {
                "kind": "memory_high",
                "path": "/parent/leaf",
                "limit_bytes": 64 * mib
            },
            "limits": [
                {"path": "/parent/leaf", "max_bytes": 128 * mib, "high_bytes": 64 * mib, "current_bytes": 4 * mib},
                {"path": "/parent", "max_bytes": 96 * mib, "current_bytes": 80 * mib},
                {"path": "/", "high_bytes": 256 * mib, "current_bytes": 90 * mib}
            ]
        },
        "boundary": {
            "kind": "inherited_cgroup",
            "cgroup": "/parent/leaf",
            "covers": ["command", "ordinary_children", "same_cgroup_processes"],
            "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "deferred", "reason": "memory"}
    });
    std::fs::write(&file, split_limits.to_string()).unwrap();
    let split_inspect = run_cede(state.path(), &["inspect", ID, "--json"]);
    assert!(split_inspect.status.success());
    let split_val: serde_json::Value = serde_json::from_slice(&split_inspect.stdout).unwrap();
    assert_eq!(split_val["memory"]["binding_limit"]["kind"], "memory_max");
    assert_eq!(split_val["memory"]["static_limit"]["kind"], "memory_high");
    assert_eq!(split_val["memory"]["static_limit"]["path"], "/parent/leaf");

    let split_explain_json = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(split_explain_json.status.success());
    let split_exp: serde_json::Value = serde_json::from_slice(&split_explain_json.stdout).unwrap();
    assert_eq!(split_exp["binding_limit"]["kind"], "memory_max");
    assert_eq!(split_exp["static_limit"]["kind"], "memory_high");
    let split_exp_text =
        String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(split_exp_text.contains("exceeds memory.high on /parent/leaf"));
    assert!(split_exp_text.contains("The check-time binding limit was memory.max on /parent"));
    assert!(split_exp_text.contains("The check-time idle limit was memory.high on /parent/leaf"));

    let split_status = run_cede(state.path(), &["status", "--recent", "5", "--json"]);
    assert!(split_status.status.success());
    let split_st: serde_json::Value = serde_json::from_slice(&split_status.stdout).unwrap();
    assert_eq!(split_st["recent"][0]["binding_limit"]["kind"], "memory_max");
    assert_eq!(split_st["recent"][0]["static_limit"]["kind"], "memory_high");
}

#[test]
fn inspect_rejects_mismatched_memory_high_receipts() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;
    let throttle_deferred = issue_23_incident_receipt();

    let mut wrong_kind = throttle_deferred.clone();
    wrong_kind["memory"]["binding_limit"]["kind"] = serde_json::json!("memory_max");
    wrong_kind["memory"]["binding_limit"]["limit_bytes"] = serde_json::json!(18_432 * mib);

    let mut missing_binding = throttle_deferred.clone();
    missing_binding["memory"]
        .as_object_mut()
        .unwrap()
        .remove("binding_limit");

    let mut ignored_high = throttle_deferred.clone();
    ignored_high["memory"]["ceiling_bytes"] = serde_json::json!(18_432 * mib);
    ignored_high["memory"]["cgroup_free_bytes"] = serde_json::json!(13_020 * mib);
    ignored_high["memory"]["headroom_bytes"] = serde_json::json!(13_020 * mib);
    ignored_high["memory"]["binding_limit"] = serde_json::json!({
        "kind": "memory_max",
        "path": "/user.slice/compute.slice",
        "limit_bytes": 18_432 * mib
    });
    ignored_high["outcome"] = serde_json::json!({"kind": "exited", "code": 0});

    let mut no_hard_limit = throttle_deferred.clone();
    no_hard_limit["memory"]["limits"][0]
        .as_object_mut()
        .unwrap()
        .remove("max_bytes");

    let mut empty_group = throttle_deferred.clone();
    empty_group["memory"]["limits"][0]
        .as_object_mut()
        .unwrap()
        .remove("max_bytes");
    empty_group["memory"]["limits"][0]
        .as_object_mut()
        .unwrap()
        .remove("high_bytes");

    let mut wrong_static = throttle_deferred.clone();
    wrong_static["memory"]["static_limit"]["kind"] = serde_json::json!("memory_max");
    wrong_static["memory"]["static_limit"]["limit_bytes"] = serde_json::json!(18_432 * mib);

    for (label, bad) in [
        ("mismatched binding_limit kind", wrong_kind),
        ("mismatched static_limit kind", wrong_static),
        (
            "missing binding_limit when high_bytes is present",
            missing_binding,
        ),
        ("ceiling and free ignoring memory.high", ignored_high),
        (
            "receipt with memory.high only and no memory.max",
            no_hard_limit,
        ),
        (
            "group limit with neither max_bytes nor high_bytes",
            empty_group,
        ),
    ] {
        std::fs::write(&file, bad.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success(),
            "accepted {label}"
        );
    }
}

#[test]
fn pre_throttle_schema_3_receipts_remain_readable() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;
    let id3 = "50000000-0000-4000-8000-000000000003";

    let s3_pre23 = serde_json::json!({
        "schema": 3, "id": id3, "host": "old-host", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_003_000u64,
        "recorded_at_unix_ms": 1_700_000_003_100u64,
        "requested_bytes": 120 * mib,
        "memory": {
            "total_memory_bytes": 4_096 * mib,
            "available_bytes": 512 * mib, "reserve_bytes": 64 * mib,
            "ceiling_bytes": 128 * mib, "cgroup_free_bytes": 100 * mib,
            "headroom_bytes": 100 * mib,
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 128 * mib, "current_bytes": 28 * mib}
            ]
        },
        "boundary": {
            "kind": "inherited_cgroup",
            "cgroup": "/pool/job.scope",
            "covers": ["command", "ordinary_children", "same_cgroup_processes"],
            "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "deferred", "reason": "memory"}
    });
    std::fs::write(dir.join(format!("{id3}.json")), s3_pre23.to_string()).unwrap();

    let out3 = run_cede(state.path(), &["inspect", id3, "--json"]);
    assert!(out3.status.success());
    let parsed3: serde_json::Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert!(parsed3["memory"].get("binding_limit").is_none());
    assert!(parsed3["memory"]["limits"][0].get("high_bytes").is_none());
    assert!(run_cede(state.path(), &["inspect", id3]).status.success());

    let exp = run_cede(state.path(), &["explain", id3, "--json"]);
    assert!(exp.status.success());
    let exp_val: serde_json::Value = serde_json::from_slice(&exp.stdout).unwrap();
    assert!(exp_val.get("binding_limit").is_none());
    assert!(run_cede(state.path(), &["explain", id3]).status.success());

    let status_out = run_cede(state.path(), &["status", "--recent", "10", "--json"]);
    assert!(status_out.status.success());
    let status_val: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_val["receipt_scan_ok"], true);
    assert_eq!(status_val["recent"].as_array().unwrap().len(), 1);
}

#[test]
fn old_receipt_schemas_are_reported_untouched_without_blocking_other_receipts() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;
    let (id1, id2, id3, id4) = (
        "50000000-0000-4000-8000-000000000001",
        "50000000-0000-4000-8000-000000000002",
        "50000000-0000-4000-8000-000000000003",
        "50000000-0000-4000-8000-000000000004",
    );
    let bytes1 = serde_json::json!({
        "schema": 1, "id": id1, "host": "old-host", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_001_000u64, "recorded_at_unix_ms": 1_700_000_001_100u64,
        "requested_bytes": 4 * mib,
        "memory": {
            "available_bytes": 512 * mib, "reserve_bytes": 64 * mib,
            "ceiling_bytes": 128 * mib, "cgroup_free_bytes": 100 * mib, "headroom_bytes": 100 * mib
        },
        "outcome": {"kind": "exited", "code": 0}
    })
    .to_string();
    let bytes2 = serde_json::json!({
        "schema": 2, "id": id2, "host": "old-host", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_002_000u64, "recorded_at_unix_ms": 1_700_000_002_100u64,
        "requested_bytes": 4 * mib,
        "memory": {
            "available_bytes": 512 * mib, "reserve_bytes": 64 * mib,
            "ceiling_bytes": 128 * mib, "cgroup_free_bytes": 100 * mib, "headroom_bytes": 100 * mib,
            "limits": [{"path": "/pool/job.scope", "max_bytes": 128 * mib, "current_bytes": 28 * mib}]
        },
        "outcome": {"kind": "uncollected"}
    })
    .to_string();

    let (path1, path2) = (
        dir.join(format!("{id1}.json")),
        dir.join(format!("{id2}.json")),
    );
    std::fs::write(&path1, &bytes1).unwrap();
    std::fs::write(&path2, &bytes2).unwrap();
    write_offline_receipt(
        &dir,
        id3,
        1_700_000_003_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
    );
    write_offline_receipt(
        &dir,
        id4,
        1_700_000_004_000,
        16 * mib,
        &serde_json::json!({"kind": "uncollected"}),
    );

    for (id, schema, path) in [(id1, 1u8, &path1), (id2, 2u8, &path2)] {
        let path_str = path.display().to_string();
        for args in [
            vec!["inspect", id],
            vec!["inspect", id, "--json"],
            vec!["explain", id],
            vec!["explain", id, "--json"],
        ] {
            let out = run_cede(state.path(), &args);
            assert_eq!(out.status.code(), Some(1), "args: {args:?}");
            assert_error_stdout(&args, &out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(stderr.lines().count(), 1, "expected one line: {stderr}");
            assert!(
                stderr.contains(&format!("schema {schema}"))
                    && stderr.contains(&path_str)
                    && stderr.contains("schema 3"),
                "unexpected stderr for schema {schema}: {stderr}"
            );
        }
    }

    for id in [id3, id4] {
        let out = run_cede(state.path(), &["inspect", id, "--json"]);
        assert!(out.status.success());
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["id"], id);
        assert_eq!(parsed["schema"], 3);
    }

    let status_out = run_cede(state.path(), &["status", "--recent", "10", "--json"]);
    assert!(status_out.status.success());
    let status_val: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_val["receipt_scan_ok"], false);
    let scan_err = status_val["receipt_scan_error"].as_str().unwrap();
    assert!(scan_err.contains("schema 1") && scan_err.contains(&path1.display().to_string()));
    assert!(scan_err.contains("schema 2") && scan_err.contains(&path2.display().to_string()));
    assert_eq!(status_val["workloads"][0]["id"], id4);
    assert_eq!(status_val["recent"][0]["id"], id3);

    let doc_out = run_cede(state.path(), &["doctor", "--json"]);
    let doc_val: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_val["receipt_scan_ok"], false);
    let doc_err = doc_val["receipt_scan_error"].as_str().unwrap();
    assert!(doc_err.contains("schema 1") && doc_err.contains(&path1.display().to_string()));
    assert!(doc_err.contains("schema 2") && doc_err.contains(&path2.display().to_string()));
    assert_eq!(doc_val["unresolved_receipts"], serde_json::json!([id4]));

    // Old receipt files must not be modified or deleted.
    assert_eq!(std::fs::read_to_string(&path1).unwrap(), bytes1);
    assert_eq!(std::fs::read_to_string(&path2).unwrap(), bytes2);
}

fn recheck_failed_receipt() -> serde_json::Value {
    let mib = 1024u64 * 1024;
    serde_json::json!({
        "schema": 3, "id": ID, "host": "ws", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": 40 * mib,
        "memory": {
            "total_memory_bytes": 4_096 * mib,
            "available_bytes": 2_048 * mib,
            "reserve_bytes": 512 * mib,
            "ceiling_bytes": 64 * mib,
            "cgroup_free_bytes": 50 * mib,
            "headroom_bytes": 50 * mib,
            "binding_limit": {
                "kind": "memory_high",
                "path": "/pool",
                "limit_bytes": 64 * mib
            },
            "static_limit": {
                "kind": "memory_high",
                "path": "/pool",
                "limit_bytes": 64 * mib
            },
            "limits": [
                {"path": "/pool", "max_bytes": 128 * mib, "high_bytes": 64 * mib, "current_bytes": 14 * mib}
            ]
        },
        "recheck_memory": {
            "total_memory_bytes": 4_096 * mib,
            "available_bytes": 2_048 * mib,
            "reserve_bytes": 512 * mib,
            "ceiling_bytes": 64 * mib,
            "cgroup_free_bytes": 20 * mib,
            "headroom_bytes": 20 * mib,
            "binding_limit": {
                "kind": "memory_high",
                "path": "/pool",
                "limit_bytes": 64 * mib
            },
            "static_limit": {
                "kind": "memory_high",
                "path": "/pool",
                "limit_bytes": 64 * mib
            },
            "limits": [
                {"path": "/pool", "max_bytes": 128 * mib, "high_bytes": 64 * mib, "current_bytes": 44 * mib}
            ]
        },
        "boundary": {
            "kind": "inherited_cgroup",
            "cgroup": "/pool",
            "covers": ["command", "ordinary_children", "same_cgroup_processes"],
            "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "launch_failed"}
    })
}

#[test]
fn inspect_distinguishes_pre_scope_recheck_from_verification_failure() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;

    let mut scoped_recheck = recheck_failed_receipt();
    scoped_recheck["boundary"]["requested_limit_bytes"] = serde_json::json!(48 * mib);
    scoped_recheck["memory"]["static_limit"] = serde_json::json!({
        "kind": "memory_max",
        "limit_bytes": 48 * mib
    });
    scoped_recheck["recheck_memory"]["static_limit"] = serde_json::json!({
        "kind": "memory_max",
        "limit_bytes": 48 * mib
    });
    std::fs::write(&file, scoped_recheck.to_string()).unwrap();
    let pre_scope_text =
        String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(pre_scope_text.contains("You requested a new scope with a limit of 48 MiB"));
    assert!(pre_scope_text.contains("Cede did not create that scope."));
    assert!(!pre_scope_text.contains("Cede could not verify that scope."));

    scoped_recheck
        .as_object_mut()
        .unwrap()
        .remove("recheck_memory");
    std::fs::write(&file, scoped_recheck.to_string()).unwrap();
    let verify_fail_text =
        String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(verify_fail_text.contains("Cede could not verify that scope."));

    // Final recheck where competing reservations push headroom below the request
    // must report the recheck reservation in inspect, explain text, and JSON.
    let mut reserved_recheck = recheck_failed_receipt();
    reserved_recheck["recheck_memory"]["limits"][0]["current_bytes"] = serde_json::json!(18 * mib);
    reserved_recheck["recheck_memory"]["cgroup_free_bytes"] = serde_json::json!(46 * mib);
    reserved_recheck["recheck_memory"]["reserved_bytes"] = serde_json::json!(8 * mib);
    reserved_recheck["recheck_memory"]["headroom_bytes"] = serde_json::json!(38 * mib);
    std::fs::write(&file, reserved_recheck.to_string()).unwrap();
    let rr_inspect = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(
        rr_inspect
            .contains("Other active workloads reserved 8 MiB (8388608 bytes) at the recheck."),
        "missing recheck reservation in inspect:\n{rr_inspect}"
    );
    let rr_explain_out = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(rr_explain_out.status.success());
    let rr_exp: serde_json::Value = serde_json::from_slice(&rr_explain_out.stdout).unwrap();
    assert_eq!(rr_exp["recheck_reserved_bytes"], 8 * mib);
    assert!(
        rr_exp["summary"]
            .as_str()
            .unwrap()
            .contains("Other active workloads reserved 8 MiB (8388608 bytes) at the recheck."),
        "missing recheck reservation in explain summary: {}",
        rr_exp["summary"]
    );
}

fn scope_overhead_receipt() -> serde_json::Value {
    let mib = 1024u64 * 1024;
    serde_json::json!({
        "schema": 3, "id": ID, "host": "ws", "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_100u64,
        "requested_bytes": 32 * mib,
        "memory": {
            "total_memory_bytes": 4_096 * mib,
            "available_bytes": 2_048 * mib,
            "reserve_bytes": 512 * mib,
            "ceiling_bytes": 32 * mib,
            "cgroup_free_bytes": 31 * mib,
            "reserved_bytes": 20 * mib,
            "headroom_bytes": 31 * mib,
            "binding_limit": {
                "kind": "memory_max",
                "path": "/pool/job.scope",
                "limit_bytes": 32 * mib
            },
            "static_limit": {
                "kind": "memory_max",
                "path": "/pool/job.scope",
                "limit_bytes": 32 * mib
            },
            "limits": [
                {"path": "/pool/job.scope", "max_bytes": 32 * mib, "current_bytes": mib},
                {"path": "/pool", "max_bytes": 128 * mib, "high_bytes": 96 * mib, "current_bytes": 12 * mib}
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/pool/job.scope",
            "requested_limit_bytes": 32 * mib,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "deferred", "reason": "memory"}
    })
}

#[test]
fn private_scope_overhead_does_not_blame_unrelated_reservations() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;

    let scope_overhead = scope_overhead_receipt();
    std::fs::write(&file, scope_overhead.to_string()).unwrap();
    let inspect_text = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(
        inspect_text
            .contains("The memory.max limit on /pool/job.scope left too little memory available."),
        "unexpected inspect text:\n{inspect_text}"
    );
    assert!(
        !inspect_text.contains("and active reservations"),
        "private scope overhead must not blame unrelated reservations:\n{inspect_text}"
    );
    let explain_text = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(
        explain_text.contains(
            "Lower --need-mib or raise --limit-mib to leave room for scope overhead before submitting a new request. Cede did not queue this request."
        ),
        "unexpected explain text:\n{explain_text}"
    );

    // Same 32 MiB scope with 1 MiB overhead (31 MiB free) when an ancestor's
    // memory.high only has 24 MiB free: ancestor binds, yet BOTH scope overhead
    // and shared ancestor capacity block a 32 MiB request (immediate and post-wait).
    let mut both_block = scope_overhead;
    both_block["memory"]["limits"][1]["current_bytes"] = serde_json::json!(72 * mib);
    both_block["memory"]["cgroup_free_bytes"] = serde_json::json!(24 * mib);
    both_block["memory"]["reserved_bytes"] = serde_json::json!(0);
    both_block["memory"]["headroom_bytes"] = serde_json::json!(24 * mib);
    both_block["memory"]["binding_limit"] = serde_json::json!({
        "kind": "memory_high",
        "path": "/pool",
        "limit_bytes": 96 * mib
    });
    std::fs::write(&file, both_block.to_string()).unwrap();
    let both_imm = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(
        both_imm.contains(
            "Lower --need-mib, or raise --limit-mib to leave room for scope overhead and wait for memory or reservations to free up before submitting a new request. Cede did not queue this request."
        ),
        "unexpected immediate both-block explain:\n{both_imm}"
    );

    both_block["wait"] = wait_block(
        1_700_000_000_000,
        1_700_000_010_000,
        10_000,
        1_700_000_005_000,
        "memory",
        "deferred",
    );
    std::fs::write(&file, both_block.to_string()).unwrap();
    let both_wait = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(
        both_wait.contains(
            "Lower --need-mib, or raise --limit-mib to leave room for scope overhead and wait for memory or reservations to free up before submitting a new request."
        ),
        "unexpected post-wait both-block explain:\n{both_wait}"
    );

    // Same 32 MiB scope with 1 MiB overhead (31 MiB free) when parent memory.high
    // itself is 24 MiB (statically below 32 MiB): raising memory.high alone still
    // leaves only 31 MiB in the scope, so explain must advise raising both.
    let mut high_and_overhead = both_block;
    high_and_overhead.as_object_mut().unwrap().remove("wait");
    high_and_overhead["memory"]["limits"][1]["high_bytes"] = serde_json::json!(24 * mib);
    high_and_overhead["memory"]["limits"][1]["current_bytes"] = serde_json::json!(0);
    high_and_overhead["memory"]["ceiling_bytes"] = serde_json::json!(24 * mib);
    high_and_overhead["memory"]["cgroup_free_bytes"] = serde_json::json!(24 * mib);
    high_and_overhead["memory"]["headroom_bytes"] = serde_json::json!(24 * mib);
    high_and_overhead["memory"]["binding_limit"] = serde_json::json!({
        "kind": "memory_high",
        "path": "/pool",
        "limit_bytes": 24 * mib
    });
    high_and_overhead["memory"]["static_limit"] = serde_json::json!({
        "kind": "memory_high",
        "path": "/pool",
        "limit_bytes": 24 * mib
    });
    std::fs::write(&file, high_and_overhead.to_string()).unwrap();
    let ho_out = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(
        ho_out.contains(
            "Lower --need-mib or raise memory.high and memory.max before submitting a new request. Cede did not queue this request."
        ),
        "unexpected high+overhead explain:\n{ho_out}"
    );
}

#[test]
fn scope_overhead_advice_counts_held_vm_memory() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;

    // 32 MiB scope with 1 MiB overhead (31 MiB free) when host memory minus
    // reserve alone (1536 MiB) would fit 32 MiB, but a running VM holds back
    // 1516 MiB so shared host headroom is only 20 MiB: both scope overhead and
    // held VM memory block the request, so explain must advise waiting too.
    let mut vm_and_overhead = scope_overhead_receipt();
    vm_and_overhead["memory"]["reserved_bytes"] = serde_json::json!(0);
    vm_and_overhead["memory"]["vms"] = serde_json::json!({
        "count": 1,
        "held_bytes": 1_516 * mib
    });
    vm_and_overhead["memory"]["headroom_bytes"] = serde_json::json!(20 * mib);
    vm_and_overhead["memory"]["binding_limit"] = serde_json::json!({
        "kind": "host_memory",
        "limit_bytes": 20 * mib
    });
    std::fs::write(&file, vm_and_overhead.to_string()).unwrap();
    let vm_imm_out = run_cede(state.path(), &["explain", ID]);
    assert!(
        vm_imm_out.status.success(),
        "{}",
        String::from_utf8_lossy(&vm_imm_out.stderr)
    );
    let vm_imm = String::from_utf8(vm_imm_out.stdout).unwrap();
    assert!(
        vm_imm.contains(
            "Lower --need-mib, or raise --limit-mib to leave room for scope overhead and wait for memory or reservations to free up before submitting a new request. Cede did not queue this request."
        ),
        "unexpected VM+overhead immediate explain:\n{vm_imm}"
    );
    vm_and_overhead["wait"] = wait_block(
        1_700_000_000_000,
        1_700_000_010_000,
        10_000,
        1_700_000_005_000,
        "memory",
        "deferred",
    );
    std::fs::write(&file, vm_and_overhead.to_string()).unwrap();
    let vm_wait_out = run_cede(state.path(), &["explain", ID]);
    assert!(
        vm_wait_out.status.success(),
        "{}",
        String::from_utf8_lossy(&vm_wait_out.stderr)
    );
    let vm_wait = String::from_utf8(vm_wait_out.stdout).unwrap();
    assert!(
        vm_wait.contains(
            "Lower --need-mib, or raise --limit-mib to leave room for scope overhead and wait for memory or reservations to free up before submitting a new request."
        ),
        "unexpected VM+overhead post-wait explain:\n{vm_wait}"
    );
}

#[test]
fn inspect_and_explain_report_final_recheck_memory_failure() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024u64 * 1024;
    let recheck_failed = recheck_failed_receipt();
    std::fs::write(&file, recheck_failed.to_string()).unwrap();

    let inspect_text = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
    assert!(inspect_text.contains("Before launch, a final memory recheck found 20 MiB"));
    assert!(inspect_text.contains("bound by memory.high on /pool at 64 MiB"));

    let explain_text = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert_eq!(
        explain_text
            .matches("final memory recheck before launch found 20 MiB")
            .count(),
        1,
        "explain must not repeat the final memory recheck:\n{explain_text}"
    );
    assert!(explain_text.contains("bound by memory.high on /pool at 64 MiB"));

    let explain_json = run_cede(state.path(), &["explain", ID, "--json"]);
    assert!(explain_json.status.success());
    let exp: serde_json::Value = serde_json::from_slice(&explain_json.stdout).unwrap();
    assert_eq!(exp["recheck_headroom_bytes"], 20 * mib);
    assert_eq!(exp["recheck_binding_limit"]["kind"], "memory_high");
    assert!(
        exp["summary"]
            .as_str()
            .unwrap()
            .contains("final memory recheck before launch found 20 MiB")
    );
    assert!(
        exp["next_step"]
            .as_str()
            .unwrap()
            .contains("Wait for memory or reservations to free up")
    );
    assert!(
        !exp["next_step"]
            .as_str()
            .unwrap()
            .contains("Check the executable path")
    );

    // Tampered recheck_memory that still fits, appears on exited, or inherited
    // requested_limit_bytes on an exited outcome must all fail validation.
    let mut fits_recheck = recheck_failed.clone();
    fits_recheck["recheck_memory"]["cgroup_free_bytes"] = serde_json::json!(50 * mib);
    fits_recheck["recheck_memory"]["headroom_bytes"] = serde_json::json!(50 * mib);
    fits_recheck["recheck_memory"]["limits"][0]["current_bytes"] = serde_json::json!(14 * mib);

    let mut exited_with_recheck = recheck_failed.clone();
    exited_with_recheck["outcome"] = serde_json::json!({"kind": "exited", "code": 0});

    let mut unrelated_recheck = recheck_failed.clone();
    unrelated_recheck["recheck_memory"]["binding_limit"]["path"] = serde_json::json!("/unrelated");
    unrelated_recheck["recheck_memory"]["static_limit"]["path"] = serde_json::json!("/unrelated");
    unrelated_recheck["recheck_memory"]["limits"][0]["path"] = serde_json::json!("/unrelated");

    let mut exited_inherited_with_req_limit = recheck_failed;
    exited_inherited_with_req_limit
        .as_object_mut()
        .unwrap()
        .remove("recheck_memory");
    exited_inherited_with_req_limit["outcome"] = serde_json::json!({"kind": "exited", "code": 0});
    exited_inherited_with_req_limit["boundary"]["requested_limit_bytes"] =
        serde_json::json!(48 * mib);

    for (label, bad) in [
        ("recheck_memory that fits requested_bytes", fits_recheck),
        ("recheck_memory on exited outcome", exited_with_recheck),
        ("recheck_memory from unrelated cgroup", unrelated_recheck),
        (
            "inherited_cgroup with requested_limit_bytes on exited outcome",
            exited_inherited_with_req_limit,
        ),
    ] {
        std::fs::write(&file, bad.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success(),
            "accepted {label}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn run_service_refuses_a_service_that_ignores_the_caller() {
    use rustix::net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvFlags, SendFlags, SocketAddrUnix,
        SocketFlags, SocketType,
    };
    use std::io::IoSliceMut;
    use std::mem::MaybeUninit;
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

    // Simulate an older service that rejects run version 10 with
    // UNSUPPORTED_VERSION_MSG + exit 1.
    let server = thread::spawn(move || {
        for expected_flags in [0u8, 0u8, 1u8] {
            let conn = net::accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
            let mut buf = [0u8; 4096];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let msg = net::recvmsg(
                &conn,
                &mut [IoSliceMut::new(&mut buf)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            )
            .unwrap();
            assert!(msg.bytes > 1);
            assert_eq!(buf[0], 10, "client must send run version 10");
            assert_eq!(buf[1], expected_flags, "unexpected run flags byte");
            net::send(
                &conn,
                b"cede: The service request version is unsupported.",
                SendFlags::NOSIGNAL,
            )
            .unwrap();
            net::send(&conn, &[1u8], SendFlags::NOSIGNAL).unwrap();
        }
    });

    let marker = state.path().join("ran");
    let marker_str = marker.to_str().unwrap();
    for args in [
        vec![
            "run",
            "--service",
            "--need-mib",
            "1",
            "--",
            "touch",
            marker_str,
        ],
        vec![
            "run",
            "--service",
            "--need-mib",
            "1",
            "--wait",
            "5s",
            "--",
            "touch",
            marker_str,
        ],
        vec![
            "run",
            "--service",
            "--stop-on-disconnect",
            "--need-mib",
            "1",
            "--",
            "touch",
            marker_str,
        ],
    ] {
        let out = run_cede(state.path(), &args);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("version is unsupported"),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!marker.exists());
    }
    server.join().unwrap();
}

fn tightened_high_wait_receipt(t0: u64, wait: &serde_json::Value) -> serde_json::Value {
    let mib = 1024u64 * 1024;
    serde_json::json!({
        "schema": 3, "id": ID, "host": "test-host", "uid": 1000,
        "sampled_at_unix_ms": t0 + 1_000,
        "recorded_at_unix_ms": t0 + 1_050,
        "requested_bytes": 80 * mib,
        "memory": {
            "total_memory_bytes": 4096 * mib,
            "available_bytes": 2048 * mib,
            "reserve_bytes": 512 * mib,
            "ceiling_bytes": 64 * mib,
            "cgroup_free_bytes": 54 * mib,
            "reserved_bytes": 0,
            "headroom_bytes": 54 * mib,
            "binding_limit": {
                "kind": "memory_high",
                "path": "/pool.slice/job.scope",
                "limit_bytes": 64 * mib
            },
            "static_limit": {
                "kind": "memory_high",
                "path": "/pool.slice/job.scope",
                "limit_bytes": 64 * mib
            },
            "limits": [{
                "path": "/pool.slice/job.scope",
                "max_bytes": 128 * mib,
                "high_bytes": 64 * mib,
                "current_bytes": 10 * mib
            }]
        },
        "boundary": {
            "kind": "inherited_cgroup",
            "cgroup": "/pool.slice/job.scope",
            "covers": ["command", "ordinary_children", "same_cgroup_processes"],
            "leaves_outside": ["sibling_scopes", "other_cgroups", "external_services"]
        },
        "wait": wait,
        "outcome": {"kind": "deferred", "reason": "memory"}
    })
}

#[test]
fn inspect_and_explain_handle_tightened_memory_high_during_wait() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let t0 = 1_700_000_000_000u64;

    let deferred = tightened_high_wait_receipt(
        t0,
        &wait_block(t0, t0 + 60_000, 60_000, t0 + 1_000, "memory", "deferred"),
    );
    std::fs::write(&file, deferred.to_string()).unwrap();

    let inspect_txt = run_cede(state.path(), &["inspect", ID]);
    assert!(
        inspect_txt.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect_txt.stderr)
    );
    let inspect_str = String::from_utf8(inspect_txt.stdout).unwrap();
    assert!(inspect_str.contains(
        "The cgroup memory.high throttle became smaller than the request while it waited."
    ));
    assert!(!inspect_str.contains("verified boundary"));

    let explain_txt = run_cede(state.path(), &["explain", ID]);
    assert!(explain_txt.status.success());
    let explain_str = String::from_utf8(explain_txt.stdout).unwrap();
    assert!(explain_str.contains(
        "While the request waited, 80 MiB (83886080 bytes) exceeded memory.high on /pool.slice/job.scope at 64 MiB (67108864 bytes)."
    ));
    assert!(
        explain_str
            .contains("Lower --need-mib or raise memory.high before submitting a new request.")
    );
    assert!(!explain_str.contains("Wait for memory or reservations to free up"));

    // Waiter queued behind a busy lock whose memory.high tightened below its
    // request preserves its observed wait reason while recording memory deferral.
    let busy_deferred = tightened_high_wait_receipt(
        t0,
        &wait_block(t0, t0 + 60_000, 60_000, t0 + 1_000, "busy", "deferred"),
    );
    std::fs::write(&file, busy_deferred.to_string()).unwrap();
    let bd_inspect = run_cede(state.path(), &["inspect", ID]);
    assert!(bd_inspect.status.success());
    let bd_str = String::from_utf8(bd_inspect.stdout).unwrap();
    assert!(bd_str.contains("waiting for a free place to run."));
    let bd_explain = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(bd_explain.contains("waiting for a free place to run."));
    assert!(bd_explain.contains("Lower --need-mib or raise memory.high"));

    // Expired receipt whose memory.high tightened below request advises raising memory.high,
    // both when expiry recorded memory and when a busy slot was held at expiry.
    for (reason, outcome_reason) in [("memory", "memory"), ("busy", "busy")] {
        let mut expired_tight = tightened_high_wait_receipt(
            t0,
            &wait_block(t0, t0 + 60_000, 60_000, t0 + 60_000, reason, "expired"),
        );
        expired_tight["outcome"] = serde_json::json!({
            "kind": "deferred",
            "reason": outcome_reason
        });
        std::fs::write(&file, expired_tight.to_string()).unwrap();
        let exp_out = run_cede(state.path(), &["explain", ID]);
        assert!(exp_out.status.success());
        let exp_str = String::from_utf8(exp_out.stdout).unwrap();
        assert!(exp_str.contains(
            "Lower --need-mib or raise memory.high before submitting a new request. Cede removed the expired request from the queue."
        ));
        assert!(!exp_str.contains("Wait for memory or reservations to free up"));
        assert!(!exp_str.contains("Wait for active or earlier queued workloads"));
    }

    // Immediate busy deferral for an impossible request (above memory.high) must
    // advise lowering --need-mib or raising memory.high, not waiting for the slot.
    let mut imm_busy = tightened_high_wait_receipt(t0, &serde_json::json!(null));
    imm_busy.as_object_mut().unwrap().remove("wait");
    imm_busy["outcome"] = serde_json::json!({"kind": "deferred", "reason": "busy"});
    std::fs::write(&file, imm_busy.to_string()).unwrap();
    let busy_out = run_cede(state.path(), &["explain", ID]);
    assert!(busy_out.status.success());
    let busy_str = String::from_utf8(busy_out.stdout).unwrap();
    assert!(busy_str.contains(
        "Lower --need-mib or raise memory.high before submitting a new request. Cede did not queue this request."
    ));
    assert!(!busy_str.contains("Wait for active work to finish"));

    // Request exceeding both memory.high (64 MiB) and memory.max (128 MiB) must
    // advise raising both limits rather than raising memory.high alone.
    let mib = 1024u64 * 1024;
    let mut above_both = tightened_high_wait_receipt(t0, &serde_json::json!(null));
    above_both.as_object_mut().unwrap().remove("wait");
    above_both["requested_bytes"] = serde_json::json!(160 * mib);
    std::fs::write(&file, above_both.to_string()).unwrap();
    let both_out = run_cede(state.path(), &["explain", ID]);
    assert!(both_out.status.success());
    let both_str = String::from_utf8(both_out.stdout).unwrap();
    assert!(
        both_str.contains(
            "Lower --need-mib or raise memory.high and memory.max before submitting a new request. Cede did not queue this request."
        ),
        "unexpected next step:\n{both_str}"
    );
}

#[cfg(target_os = "linux")]
fn run_service_touch(
    state: &std::path::Path,
    marker: &std::path::Path,
    extra: Option<&str>,
    expected: i32,
) -> String {
    let mut args = vec!["run", "--service", "--need-mib", "1", "--", "touch"];
    args.push(marker.to_str().unwrap());
    if let Some(arg) = extra {
        args.push(arg);
    }
    let out = run_cede(state, &args);
    assert_eq!(out.status.code(), Some(expected));
    assert!(!marker.exists());
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[cfg(target_os = "linux")]
fn spawn_mock_service(
    state: &std::path::Path,
    replies: Vec<(Option<String>, Option<u8>)>,
) -> std::thread::JoinHandle<()> {
    use rustix::net::{self, RecvAncillaryBuffer, RecvFlags, SendFlags, SocketFlags};
    let dir = state.join("cede");
    std::fs::create_dir_all(&dir).unwrap();
    let sock = net::socket_with(
        net::AddressFamily::UNIX,
        net::SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let addr = net::SocketAddrUnix::new(dir.join("owner.sock")).unwrap();
    net::bind(&sock, &addr).unwrap();
    net::listen(&sock, 4).unwrap();
    std::thread::spawn(move || {
        for (msg, code) in replies {
            let conn = net::accept_with(&sock, SocketFlags::CLOEXEC).unwrap();
            if msg.is_none() && code == Some(0) {
                continue;
            }
            let mut buf = [0u8; 4096];
            let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut ctrl = RecvAncillaryBuffer::new(&mut space);
            let mut iov = [std::io::IoSliceMut::new(&mut buf)];
            let req = net::recvmsg(&conn, &mut iov, &mut ctrl, RecvFlags::CMSG_CLOEXEC).unwrap();
            assert!(req.bytes > 0);
            if let Some(text) = msg {
                net::send(&conn, text.as_bytes(), SendFlags::NOSIGNAL).unwrap();
            }
            if let Some(status) = code {
                net::send(&conn, &[status], SendFlags::NOSIGNAL).unwrap();
            }
        }
    })
}

#[cfg(target_os = "linux")]
#[test]
fn run_service_pre_delivery_failures_name_service_and_say_nothing_started() {
    let state = tempdir().unwrap();
    let marker = state.path().join("ran");
    let long_state = state.path().join("a".repeat(110));
    std::fs::create_dir(&long_state).unwrap();
    for dir in [state.path(), long_state.as_path()] {
        let err = run_service_touch(dir, &marker, None, 1);
        assert!(err.contains("Cede service"), "{err}");
        assert!(err.contains("Nothing started."), "{err}");
    }
    let server = spawn_mock_service(state.path(), vec![(None, Some(0))]);
    let big = "x".repeat(70 * 1024);
    let err = run_service_touch(state.path(), &marker, Some(&big), 1);
    server.join().unwrap();
    assert!(err.contains("service"), "{err}");
    assert!(err.contains("Nothing started."), "{err}");
}

fn termination_base_receipt() -> serde_json::Value {
    serde_json::from_str(&format!(
        r#"{{"schema":3,"id":"{ID}","host":"test-host","uid":1000,"sampled_at_unix_ms":1,"recorded_at_unix_ms":2,"requested_bytes":1048576,"memory":{{"available_bytes":134217728,"reserve_bytes":16777216,"ceiling_bytes":16777216,"cgroup_free_bytes":16777216,"headroom_bytes":16777216,"limits":[{{"path":"/pool/job.scope","max_bytes":16777216,"current_bytes":0}},{{"path":"/pool","max_bytes":33554432,"current_bytes":0}}]}},"boundary":{{"kind":"created_scope","cgroup":"/pool/job.scope","requested_limit_bytes":16777216,"covers":["command","ordinary_children"],"leaves_outside":["caller_cgroup","sibling_scopes","other_cgroups","external_services"]}},"outcome":{{"kind":"signaled","signal":9}}}}"#
    ))
    .unwrap()
}

#[test]
fn termination_receipts_render_across_views() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let base = termination_base_receipt();
    let json = |args| {
        serde_json::from_slice::<serde_json::Value>(&run_cede(state.path(), args).stdout).unwrap()
    };
    let text = |args| String::from_utf8(run_cede(state.path(), args).stdout).unwrap();
    std::fs::write(&file, base.to_string()).unwrap();
    assert!(
        json(&["inspect", ID, "--json"])
            .get("termination")
            .is_none()
    );

    let sig9 = r#"{"kind":"signaled","signal":9}"#;
    let sig15 = r#"{"kind":"signaled","signal":15}"#;
    let exit0 = r#"{"kind":"exited","code":0}"#;
    let job = r#"{"cause":"job_limit","limit_cgroup":"/pool/job.scope","limit_bytes":16777216}"#;
    let shared = r#"{"cause":"shared_limit","limit_cgroup":"/pool","limit_bytes":33554432}"#;
    let oomd = r#"{"cause":"systemd_oomd"}"#;
    let memory = r#"{"cause":"memory"}"#;
    let cancel = r#"{"cause":"owner_cancel"}"#;
    let wait = "wait or run less at once";
    let again = "decide whether to run it again";
    let flag = "--limit-mib";
    let check = |outcome_json, termination_json, expected, advice, forbidden, status_want| {
        let mut receipt = base.clone();
        let termination: serde_json::Value = serde_json::from_str(termination_json).unwrap();
        receipt["outcome"] = serde_json::from_str(outcome_json).unwrap();
        receipt["termination"] = termination.clone();
        std::fs::write(&file, receipt.to_string()).unwrap();
        assert_eq!(json(&["inspect", ID, "--json"])["termination"], termination);
        assert_eq!(json(&["explain", ID, "--json"])["termination"], termination);
        let recent = &json(&["status", "--recent", "1", "--json"])["recent"][0];
        assert_eq!(recent["termination"], termination);
        let inspect_text = text(&["inspect", ID]);
        let explain_text = text(&["explain", ID]);
        let status_text = text(&["status", "--recent", "1"]);
        assert!(
            inspect_text.contains(expected) && inspect_text.contains("Files may have changed.")
        );
        assert!(explain_text.contains(expected) && explain_text.contains(advice));
        assert!(
            explain_text.contains("Files may have changed.") && !explain_text.contains(forbidden)
        );
        assert!(status_text.contains(status_want), "{status_text}");
    };
    let (killed, cancelled) = ("killed a process", "owner requested cancellation");
    check(sig9, job, "16 MiB (16777216 bytes)", flag, wait, killed);
    check(
        exit0,
        job,
        "The command exited 0. The kernel",
        flag,
        "succeeded",
        killed,
    );
    check(sig9, shared, "32 MiB (33554432 bytes)", wait, flag, killed);
    check(
        sig9,
        oomd,
        "systemd-oomd killed a process",
        wait,
        flag,
        killed,
    );
    check(
        sig9,
        memory,
        "could not tell which limit fired",
        wait,
        flag,
        killed,
    );
    check(
        sig15,
        cancel,
        "The owner requested cancellation before this job exited.",
        again,
        flag,
        cancelled,
    );
    check(
        exit0,
        cancel,
        "The command exited 0. The owner requested",
        again,
        wait,
        cancelled,
    );
}

#[test]
fn guard_receipts_render_across_views() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let json = |args| {
        serde_json::from_slice::<serde_json::Value>(&run_cede(state.path(), args).stdout).unwrap()
    };
    let text = |args| String::from_utf8(run_cede(state.path(), args).stdout).unwrap();

    // Paused only: guard record without stop keeps termination absent.
    let mut paused_receipt = termination_base_receipt();
    paused_receipt["guard"] =
        serde_json::json!({"stopped": false, "pause_count": 2, "pause_total_ms": 4200});
    std::fs::write(&file, paused_receipt.to_string()).unwrap();
    assert_eq!(
        json(&["inspect", ID, "--json"])["guard"],
        paused_receipt["guard"]
    );
    assert!(
        json(&["inspect", ID, "--json"])
            .get("termination")
            .is_none()
    );
    assert_eq!(
        json(&["explain", ID, "--json"])["guard"],
        paused_receipt["guard"]
    );
    assert_eq!(
        json(&["status", "--recent", "1", "--json"])["recent"][0]["guard"],
        paused_receipt["guard"]
    );
    for cmd in [
        &["inspect", ID][..],
        &["explain", ID][..],
        &["status", "--recent", "1"][..],
    ] {
        let out = text(cmd);
        assert!(
            out.contains("paused this job 2 times for 4s 200ms."),
            "{out}"
        );
    }

    // Stopped by guard: recorded in optional guard field, no termination cause enum value.
    let mut stopped_receipt = termination_base_receipt();
    stopped_receipt["guard"] =
        serde_json::json!({"stopped": true, "pause_count": 1, "pause_total_ms": 3000});
    std::fs::write(&file, stopped_receipt.to_string()).unwrap();
    assert_eq!(
        json(&["inspect", ID, "--json"])["guard"],
        stopped_receipt["guard"]
    );
    assert!(
        json(&["inspect", ID, "--json"])
            .get("termination")
            .is_none()
    );
    let inspect_text = text(&["inspect", ID]);
    let explain_text = text(&["explain", ID]);
    let status_text = text(&["status", "--recent", "1"]);
    assert!(
        inspect_text.contains("short of memory after pausing it")
            && inspect_text.contains("Files may have changed.")
            && inspect_text.contains("paused this job 1 time for 3s.")
    );
    assert!(
        explain_text.contains("short of memory after pausing it")
            && explain_text.contains("run it again when the PC is less busy")
            && explain_text.contains("Files may have changed.")
    );
    assert!(status_text.contains("The memory guard sent SIGKILL to this job"));

    // Deferred while memory guard paused running jobs.
    let mut held_receipt = termination_base_receipt();
    held_receipt["outcome"] = serde_json::json!({"kind": "deferred", "reason": "busy"});
    held_receipt["hold"] = serde_json::json!({"kind": "memory_guard"});
    std::fs::write(&file, held_receipt.to_string()).unwrap();
    assert_eq!(
        json(&["inspect", ID, "--json"])["hold"],
        held_receipt["hold"]
    );
    assert!(text(&["inspect", ID]).contains("memory guard had paused running jobs"));
    assert!(text(&["explain", ID]).contains("Wait for paused jobs to resume"));
}

#[test]
fn stopped_on_disconnect_receipts_validate_and_render_across_views() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let json = |args| {
        serde_json::from_slice::<serde_json::Value>(&run_cede(state.path(), args).stdout).unwrap()
    };
    let text = |args| String::from_utf8(run_cede(state.path(), args).stdout).unwrap();
    let views: [&[&str]; 3] = [
        &["inspect", ID],
        &["explain", ID],
        &["status", "--recent", "1"],
    ];

    let base = termination_base_receipt();
    std::fs::write(&file, base.to_string()).unwrap();
    for val in [
        json(&["inspect", ID, "--json"]),
        json(&["explain", ID, "--json"]),
        json(&["status", "--recent", "1", "--json"])["recent"][0].clone(),
    ] {
        assert!(val.get("stopped_on_disconnect").is_none());
    }

    for (outcome, with_guard, lead) in [
        (
            serde_json::json!({"kind": "signaled", "signal": 15}),
            false,
            "Signal 15 ended the command.",
        ),
        (
            serde_json::json!({"kind": "exited", "code": 0}),
            true,
            "The command exited 0.",
        ),
    ] {
        let mut r = base.clone();
        r["outcome"] = outcome;
        r["stopped_on_disconnect"] = serde_json::json!(true);
        if with_guard {
            r["guard"] =
                serde_json::json!({"stopped": false, "pause_count": 1, "pause_total_ms": 500});
        }
        std::fs::write(&file, r.to_string()).unwrap();
        assert_eq!(
            json(&["inspect", ID, "--json"])["stopped_on_disconnect"],
            true
        );
        assert!(
            json(&["inspect", ID, "--json"])
                .get("termination")
                .is_none()
        );
        assert_eq!(
            json(&["explain", ID, "--json"])["stopped_on_disconnect"],
            true
        );
        assert_eq!(
            json(&["status", "--recent", "1", "--json"])["recent"][0]["stopped_on_disconnect"],
            true
        );
        for cmd in views {
            let out = text(cmd);
            assert!(
                out.contains("Cede told this job to stop because its client disconnected."),
                "{out}"
            );
            assert!(
                !out.contains("owner requested cancellation") && !out.contains("owner cancelled"),
                "{out}"
            );
        }
        let exp = text(&["explain", ID]);
        assert!(exp.contains(lead) && exp.contains("Files may have changed."));
        assert!(exp.contains("decide whether to run it again"));
    }
}

#[test]
fn stopped_on_disconnect_pre_launch_receipts_render_across_views() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let json = |args| {
        serde_json::from_slice::<serde_json::Value>(&run_cede(state.path(), args).stdout).unwrap()
    };
    let text = |args| String::from_utf8(run_cede(state.path(), args).stdout).unwrap();
    let views: [&[&str]; 3] = [
        &["inspect", ID],
        &["explain", ID],
        &["status", "--recent", "1"],
    ];
    let base = termination_base_receipt();
    for (outcome, wait, want, forbid) in [
        (
            serde_json::json!({"kind": "cancelled"}),
            Some(serde_json::json!({
                "queued_at_unix_ms": 1, "deadline_unix_ms": 1001, "wait_ms": 1000,
                "ended_at_unix_ms": 500, "reason": "memory", "resolution": "cancelled"
            })),
            "Cede removed the queued request because its client disconnected.",
            "Cede cancelled the queued request",
        ),
        (
            serde_json::json!({"kind": "launch_failed"}),
            None,
            "Cede stopped the request before launch because its client disconnected.",
            "Cede could not start the command.",
        ),
    ] {
        let mut r = base.clone();
        r["outcome"] = outcome;
        if let Some(w) = wait {
            r["wait"] = w;
        }
        r["stopped_on_disconnect"] = serde_json::json!(true);
        std::fs::write(&file, r.to_string()).unwrap();
        assert_eq!(
            json(&["inspect", ID, "--json"])["stopped_on_disconnect"],
            true
        );
        for cmd in views {
            let out = text(cmd);
            assert!(out.contains(want) && !out.contains(forbid), "{out}");
        }
    }
}

#[test]
fn stopped_on_disconnect_receipts_reject_inconsistent_fields() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let base = termination_base_receipt();
    for mut bad in [
        {
            let mut r = base.clone();
            r["outcome"] = serde_json::json!({"kind": "uncollected"});
            r
        },
        {
            let mut r = base.clone();
            r["outcome"] = serde_json::json!({"kind": "deferred", "reason": "busy"});
            r
        },
        {
            let mut r = base.clone();
            r["termination"] = serde_json::json!({"cause": "owner_cancel"});
            r
        },
        {
            let mut r = base.clone();
            r["guard"] =
                serde_json::json!({"stopped": true, "pause_count": 1, "pause_total_ms": 1000});
            r
        },
        {
            let mut r = base;
            r["outcome"] = serde_json::json!({"kind": "launch_failed"});
            let mut recheck = r["memory"].clone();
            recheck["cgroup_free_bytes"] = serde_json::json!(0);
            recheck["headroom_bytes"] = serde_json::json!(0);
            recheck["limits"][0]["current_bytes"] = serde_json::json!(16_777_216);
            r["recheck_memory"] = recheck;
            r
        },
    ] {
        bad["stopped_on_disconnect"] = serde_json::json!(true);
        std::fs::write(&file, bad.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success(),
            "accepted invalid stopped_on_disconnect receipt: {bad}"
        );
    }
}

#[test]
fn termination_receipts_reject_inconsistent_fields() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let base = termination_base_receipt();
    let sig9 = r#"{"kind":"signaled","signal":9}"#;
    let reject = |outcome_json, termination_json| {
        let mut receipt = base.clone();
        receipt["outcome"] = serde_json::from_str(outcome_json).unwrap();
        receipt["termination"] = serde_json::from_str(termination_json).unwrap();
        std::fs::write(&file, receipt.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success()
        );
    };
    reject(r#"{"kind":"uncollected"}"#, r#"{"cause":"memory"}"#);
    reject(r#"{"kind":"launch_failed"}"#, r#"{"cause":"memory"}"#);
    reject(sig9, r#"{"cause":"job_limit","limit_cgroup":"/pool"}"#);
    reject(
        sig9,
        r#"{"cause":"shared_limit","limit_cgroup":"/pool/job.scope"}"#,
    );
    reject(sig9, r#"{"cause":"memory","limit_cgroup":"/pool"}"#);
    reject(sig9, r#"{"cause":"systemd_oomd","limit_bytes":16777216}"#);
    reject(sig9, r#"{"cause":"job_limit","limit_bytes":16777216}"#);

    for (outcome, guard, term) in [
        (
            sig9,
            r#"{"stopped":false,"pause_count":0,"pause_total_ms":0}"#,
            None,
        ),
        (
            sig9,
            r#"{"stopped":true,"pause_count":0,"pause_total_ms":100}"#,
            None,
        ),
        (
            r#"{"kind":"uncollected"}"#,
            r#"{"stopped":false,"pause_count":1,"pause_total_ms":100}"#,
            None,
        ),
        (
            r#"{"kind":"launch_failed"}"#,
            r#"{"stopped":false,"pause_count":1,"pause_total_ms":100}"#,
            None,
        ),
        (
            sig9,
            r#"{"stopped":true,"pause_count":1,"pause_total_ms":100}"#,
            Some(r#"{"cause":"memory"}"#),
        ),
    ] {
        let mut receipt = base.clone();
        receipt["outcome"] = serde_json::from_str(outcome).unwrap();
        receipt["guard"] = serde_json::from_str(guard).unwrap();
        if let Some(t) = term {
            receipt["termination"] = serde_json::from_str(t).unwrap();
        }
        std::fs::write(&file, receipt.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success()
        );
    }

    // The guard may pause a virtual machine, but never stops one.
    for (stopped, valid) in [(false, true), (true, false)] {
        let mut receipt = base.clone();
        receipt["outcome"] = serde_json::from_str(sig9).unwrap();
        receipt["service"] = true.into();
        receipt["vm"] = true.into();
        receipt["guard"] =
            serde_json::json!({"stopped": stopped, "pause_count": 1, "pause_total_ms": 100});
        std::fs::write(&file, receipt.to_string()).unwrap();
        let output = run_cede(state.path(), &["inspect", ID, "--json"]);
        assert_eq!(output.status.success(), valid, "{output:?}");
    }

    // A label belongs to a service job and has the form that `--label` accepts.
    for (service, label, valid) in [
        (true, "cargo-test", true),
        (true, "two words", false),
        (true, "", false),
        (false, "cargo-test", false),
    ] {
        let mut receipt = base.clone();
        receipt["service"] = service.into();
        receipt["label"] = label.into();
        std::fs::write(&file, receipt.to_string()).unwrap();
        let output = run_cede(state.path(), &["inspect", ID, "--json"]);
        assert_eq!(output.status.success(), valid, "{output:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn run_service_post_delivery_disconnect_reports_unknown_and_id_state() {
    let state = tempdir().unwrap();
    let marker = state.path().join("ran");
    let single = format!("cede: receipt {ID}");
    let queued = format!("{single}\ncede: queued {ID} waiting");
    let replies = vec![(None, None), (Some(single), None), (Some(queued), None)];
    let server = spawn_mock_service(state.path(), replies);
    let err = run_service_touch(state.path(), &marker, None, 1);
    assert!(err.contains("unknown"), "{err}");
    assert!(err.contains("No receipt ID arrived"), "{err}");
    assert!(err.contains("Do not retry automatically"), "{err}");
    assert!(!err.to_lowercase().contains("nothing started"), "{err}");

    let inspect = format!("cede inspect {ID}");
    for _ in 0..2 {
        let err = run_service_touch(state.path(), &marker, None, 1);
        assert!(err.contains("unknown"), "{err}");
        assert!(err.contains(&inspect), "{err}");
        assert!(!err.to_lowercase().contains("nothing started"), "{err}");
    }
    server.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn run_service_refusals_keep_message_and_exit_code_without_fallback() {
    let state = tempdir().unwrap();
    let marker = state.path().join("ran");
    let refusal = "cede: The service refused the request. Nothing started.";
    let deferred = format!("cede: receipt {ID}\nCede deferred this request.");
    let replies = vec![
        (Some(refusal.to_owned()), Some(1)),
        (Some(deferred), Some(75)),
    ];
    let server = spawn_mock_service(state.path(), replies);
    let err = run_service_touch(state.path(), &marker, None, 1);
    assert_eq!(err, format!("{refusal}\n"));
    let err = run_service_touch(state.path(), &marker, None, 75);
    assert!(err.contains("Cede deferred this request."), "{err}");
    assert!(!err.contains("unknown"), "{err}");
    server.join().unwrap();
}

#[test]
fn hold_receipts_validate_and_render_across_views() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mut base = termination_base_receipt();
    base["outcome"] = serde_json::json!({"kind": "deferred", "reason": "busy"});
    for (hold_json, phrase) in [
        (
            r#"{"kind":"memory_pressure","avg10_percent":25.5,"hold_above_percent":20.0,"resume_below_percent":10.0}"#,
            "25.50%",
        ),
        (
            r#"{"kind":"disk_pressure","avg10_percent":62.0,"hold_above_percent":60.0,"resume_below_percent":30.0}"#,
            "62.00%",
        ),
        (
            r#"{"kind":"disk_space","target":"working_dir","available_bytes":100,"total_bytes":10000,"floor_bytes":500}"#,
            "working directory filesystem",
        ),
        (r#"{"kind":"pacing"}"#, "two seconds apart"),
    ] {
        let mut r = base.clone();
        r["hold"] = serde_json::from_str(hold_json).unwrap();
        std::fs::write(&file, r.to_string()).unwrap();
        let ins = run_cede(state.path(), &["inspect", ID]);
        assert!(
            ins.status.success(),
            "{}",
            String::from_utf8_lossy(&ins.stderr)
        );
        assert!(String::from_utf8_lossy(&ins.stdout).contains(phrase));
        let exp = run_cede(state.path(), &["explain", ID]);
        assert!(exp.status.success());
        assert!(String::from_utf8_lossy(&exp.stdout).contains(phrase));
    }
    // A job that waited for a hold and then ran keeps the hold in its saved receipt.
    let mut ran_after_hold = base.clone();
    ran_after_hold["outcome"] = serde_json::json!({"kind": "exited", "code": 0});
    ran_after_hold["wait"] = serde_json::json!({
        "queued_at_unix_ms": 1, "deadline_unix_ms": 5000, "wait_ms": 4999,
        "ended_at_unix_ms": 2000, "reason": "busy", "resolution": "admitted"
    });
    ran_after_hold["hold"] = serde_json::json!({
        "kind": "memory_pressure", "avg10_percent": 25.0,
        "hold_above_percent": 20.0, "resume_below_percent": 10.0
    });
    std::fs::write(&file, ran_after_hold.to_string()).unwrap();
    for cmd in [&["inspect", ID][..], &["explain", ID][..]] {
        let out = run_cede(state.path(), cmd);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("memory pressure to fall"), "{txt}");
        assert!(!txt.contains("a free place to run"), "{txt}");
    }
    for (outcome_json, hold_json) in [
        (
            r#"{"kind":"exited","code":0}"#,
            r#"{"kind":"memory_pressure","avg10_percent":25.0,"hold_above_percent":20.0,"resume_below_percent":10.0}"#,
        ),
        (
            r#"{"kind":"deferred","reason":"busy"}"#,
            r#"{"kind":"memory_pressure","avg10_percent":5.0,"hold_above_percent":20.0,"resume_below_percent":10.0}"#,
        ),
        (
            r#"{"kind":"deferred","reason":"busy"}"#,
            r#"{"kind":"disk_space","target":"state_dir","available_bytes":500,"total_bytes":10000,"floor_bytes":500}"#,
        ),
    ] {
        let mut r = base.clone();
        r["outcome"] = serde_json::from_str(outcome_json).unwrap();
        r["hold"] = serde_json::from_str(hold_json).unwrap();
        std::fs::write(&file, r.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_reports_unreadable_host_readings_without_low_false_positive() {
    let state = tempdir().unwrap();
    let readings = state.path().join("host.json");
    std::fs::write(
        &readings,
        r#"{"memory_pressure":{"error":"PSI unavailable"},"disk_pressure":{"error":"PSI unavailable"},"state_disk":{"error":"mount timed out"}}"#,
    )
    .unwrap();
    let out = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .env("CEDE_TEST_HOST_READINGS", &readings)
        .args(["doctor"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("Host memory pressure could not be read."),
        "{text}"
    );
    assert!(text.contains("PSI unavailable"), "{text}");
    assert!(text.contains("mount timed out"), "{text}");
    assert!(!text.contains("0.00%"), "{text}");
    let json_out = Command::new(BIN)
        .env("XDG_STATE_HOME", state.path())
        .env("CEDE_TEST_HOST_READINGS", &readings)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert!(v["host_checks"]["memory_pressure_avg10"].is_null());
    assert!(v["host_checks"]["disk_pressure_avg10"].is_null());
    assert!(v["host_checks"]["state_disk_available_bytes"].is_null());
}

#[test]
fn pause_receipts_and_offline_status_doctor() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let txt = |a: &[&str]| String::from_utf8(run_cede(state.path(), a).stdout).unwrap();
    let mut base = termination_base_receipt();
    base["outcome"] = serde_json::json!({"kind": "deferred", "reason": "busy"});
    for (h, want) in [
        (
            r#"{"kind":"paused","since_unix_ms":1700000000000}"#,
            "cede resume",
        ),
        (r#"{"kind":"paused","error":"bad json"}"#, "bad json"),
    ] {
        base["hold"] = serde_json::from_str(h).unwrap();
        std::fs::write(&file, base.to_string()).unwrap();
        assert!(txt(&["inspect", ID]).contains(want) && txt(&["explain", ID]).contains(want));
    }
    for bad in [
        r#"{"kind":"paused","since_unix_ms":0}"#,
        r#"{"kind":"paused","error":"  "}"#,
        r#"{"kind":"paused","since_unix_ms":1,"error":"x"}"#,
    ] {
        base["hold"] = serde_json::from_str(bad).unwrap();
        std::fs::write(&file, base.to_string()).unwrap();
        assert!(
            !run_cede(state.path(), &["inspect", ID, "--json"])
                .status
                .success()
        );
    }
    std::fs::remove_file(&file).unwrap();
    let pfile = dir.join("paused.json");
    std::fs::write(&pfile, r#"{"paused_at_unix_ms":1700000000000}"#).unwrap();
    let sv: serde_json::Value = serde_json::from_str(&txt(&["status", "--json"])).unwrap();
    assert_eq!(sv["holds"][0]["since_unix_ms"], 1_700_000_000_000u64);
    assert!(txt(&["doctor"]).contains("1700000000000"));
    std::fs::write(&pfile, "{bad").unwrap();
    assert!(
        txt(&["status"]).contains("valid pause time")
            && txt(&["doctor"]).contains("valid pause time")
    );
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(run_cede(state.path(), &["pause"]).status.code(), Some(1));
        assert_eq!(run_cede(state.path(), &["resume"]).status.code(), Some(1));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn seed_many_receipts(dir: &Path, count: usize) {
    let mib = 1024u64 * 1024;
    write_offline_receipt(
        dir,
        ID,
        1_700_000_000_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
    );
    for i in 1..count {
        let id = format!("50000000-0000-4000-8000-{i:012}");
        write_offline_receipt(
            dir,
            &id,
            1_700_000_000_000 + u64::try_from(i).unwrap() * 1_000,
            16 * mib,
            &serde_json::json!({"kind": "exited", "code": 0}),
        );
    }
}

fn run_with_closed_stdout(state: &Path, args: &[&str]) -> std::process::Output {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let child = cede_cmd()
        .env("XDG_STATE_HOME", state)
        .args(args)
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn broken_pipe_exits_quietly_for_text_and_json() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    seed_many_receipts(&dir, 200);

    // Partial reader: output exceeds the pipe buffer so cede hits BrokenPipe
    // mid-write after the reader takes only the first line of text or first
    // byte of --json output.
    for (args, read_line) in [
        (&["status", "--recent", "200"][..], true),
        (&["status", "--recent", "200", "--json"][..], false),
    ] {
        let full = run_cede(state.path(), args);
        assert!(full.status.success(), "args={args:?}");
        assert!(
            full.stdout.len() > 65_536,
            "expected >64 KiB stdout for {args:?}, got {}",
            full.stdout.len()
        );
        let (mut reader, writer) = std::io::pipe().unwrap();
        let child = cede_cmd()
            .env("XDG_STATE_HOME", state.path())
            .args(args)
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut taken = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            std::io::Read::read_exact(&mut reader, &mut byte).unwrap();
            taken.push(byte[0]);
            if !read_line || byte[0] == b'\n' {
                break;
            }
        }
        if read_line {
            assert!(taken.ends_with(b"\n") && taken.len() > 1);
        } else {
            assert_eq!(taken, b"{");
        }
        drop(reader);
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stderr,
            b"",
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Immediate closed pipe across every report and help command.
    let doctor_expected = run_cede(state.path(), &["doctor"]).status.code();
    let cases: &[(&[&str], Option<i32>)] = &[
        (&["status"], Some(0)),
        (&["status", "--json"], Some(0)),
        (&["inspect", ID], Some(0)),
        (&["inspect", ID, "--json"], Some(0)),
        (&["explain", ID], Some(0)),
        (&["explain", ID, "--json"], Some(0)),
        (&["doctor"], doctor_expected),
        (&["doctor", "--json"], doctor_expected),
        (&["--help"], Some(0)),
        (&["--version"], Some(0)),
        (&["status", "--help"], Some(0)),
        #[cfg(target_os = "linux")]
        (&["pause"], Some(0)),
        #[cfg(target_os = "linux")]
        (&["pause", "--json"], Some(0)),
        #[cfg(target_os = "linux")]
        (&["resume"], Some(0)),
        #[cfg(target_os = "linux")]
        (&["resume", "--json"], Some(0)),
    ];
    for &(args, expected) in cases {
        let out = run_with_closed_stdout(state.path(), args);
        assert_eq!(
            out.status.code(),
            expected,
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stderr,
            b"",
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn stdout_write_error_reports_and_exits_one() {
    use std::os::unix::fs::PermissionsExt;

    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    seed_many_receipts(&dir, 1);

    for args in [
        &["status"][..],
        &["status", "--json"][..],
        &["doctor"][..],
        &["doctor", "--json"][..],
        &["inspect", ID][..],
        &["inspect", ID, "--json"][..],
        &["explain", ID][..],
        &["explain", ID, "--json"][..],
        &["pause"][..],
        &["pause", "--json"][..],
        &["resume"][..],
        &["resume", "--json"][..],
        &["--help"][..],
        &["--version"][..],
    ] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let child = cede_cmd()
            .env("XDG_STATE_HOME", state.path())
            .args(args)
            .stdout(full)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "args={args:?} stderr={err}");
        assert!(err.starts_with("cede: "), "args={args:?} stderr={err}");
        assert!(!err.contains("panicked"), "args={args:?} stderr={err}");
        assert!(
            err.contains("No space left on device"),
            "args={args:?} stderr={err}"
        );
    }
}

#[test]
fn inspect_and_explain_accept_service_created_scope_admission_receipt_without_leaf() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let mib = 1024 * 1024u64;
    let receipt = serde_json::json!({
        "schema": 3,
        "id": ID,
        "host": "test-host",
        "uid": 1000,
        "sampled_at_unix_ms": 1_700_000_005_000u64,
        "recorded_at_unix_ms": 1_700_000_005_010u64,
        "requested_bytes": 32 * mib,
        "memory": {
            "total_memory_bytes": 512 * mib,
            "available_bytes": 512 * mib,
            "reserve_bytes": 64 * mib,
            "ceiling_bytes": 128 * mib,
            "cgroup_free_bytes": 88 * mib,
            "headroom_bytes": 88 * mib,
            "binding_limit": {
                "kind": "memory_max",
                "path": "/user.slice/test-slice.slice",
                "limit_bytes": 128 * mib
            },
            "static_limit": {
                "kind": "memory_max",
                "path": "/user.slice/test-slice.slice/cede-job.scope",
                "limit_bytes": 32 * mib
            },
            "limits": [
                {
                    "path": "/user.slice/test-slice.slice",
                    "max_bytes": 128 * mib,
                    "current_bytes": 40 * mib,
                    "reclaimable_bytes": 0
                }
            ]
        },
        "boundary": {
            "kind": "created_scope",
            "cgroup": "/user.slice/test-slice.slice/cede-job.scope",
            "requested_limit_bytes": 32 * mib,
            "covers": ["command", "ordinary_children"],
            "leaves_outside": ["caller_cgroup", "sibling_scopes", "other_cgroups", "external_services"]
        },
        "outcome": {"kind": "exited", "code": 0},
        "service": true
    });
    std::fs::write(&file, receipt.to_string()).unwrap();

    let inspect = cede_cmd()
        .env("XDG_STATE_HOME", state.path())
        .args(["inspect", ID, "--json"])
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let inspect_text = cede_cmd()
        .env("XDG_STATE_HOME", state.path())
        .args(["inspect", ID])
        .output()
        .unwrap();
    assert!(inspect_text.status.success());
    let text = String::from_utf8(inspect_text.stdout).unwrap();
    assert!(text.contains("Cede created scope /user.slice/test-slice.slice/cede-job.scope"));
    assert!(text.contains("Shared ancestor limits above this scope"));

    let explain = cede_cmd()
        .env("XDG_STATE_HOME", state.path())
        .args(["explain", ID, "--json"])
        .output()
        .unwrap();
    assert!(
        explain.status.success(),
        "explain failed: {}",
        String::from_utf8_lossy(&explain.stderr)
    );

    // Direct (non-service) created_scope receipts without the leaf must still be rejected.
    let mut direct = receipt;
    direct["service"] = serde_json::json!(false);
    std::fs::write(&file, direct.to_string()).unwrap();
    let bad_direct = cede_cmd()
        .env("XDG_STATE_HOME", state.path())
        .args(["inspect", ID, "--json"])
        .output()
        .unwrap();
    assert!(!bad_direct.status.success());
}

fn wait_bounded(child: std::process::Child, label: &str) -> std::process::Output {
    wait_within(child, Duration::from_secs(5), label)
}

/// Read while the command runs. Linux makes new pipes small once a user has many,
/// and a command that fills its pipe would never exit.
fn wait_within(
    mut child: std::process::Child,
    limit: Duration,
    label: &str,
) -> std::process::Output {
    fn drain(pipe: Option<impl std::io::Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                pipe.read_to_end(&mut bytes).unwrap();
            }
            let _ = send.send(bytes);
        });
        receive
    }
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("command did not exit within {limit:?}: {label}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // A child of the command can hold a pipe open after the command has ended.
    let read = |pipe: mpsc::Receiver<Vec<u8>>| {
        pipe.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|_| panic!("output did not end within {limit:?}: {label}"))
    };
    std::process::Output {
        status,
        stdout: read(stdout),
        stderr: read(stderr),
    }
}

fn run_with_closed_stderr(home: &Path, state: &Path, args: &[&str]) -> std::process::Output {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let child = cede_cmd()
        .env("HOME", home)
        .env("XDG_STATE_HOME", state)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(writer)
        .spawn()
        .unwrap();
    wait_bounded(child, &format!("closed-stderr {args:?}"))
}

#[test]
fn closed_stderr_never_panics_or_changes_exit_code() {
    let home = tempdir().unwrap();
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let missing_id = "99999999-9999-4999-8999-999999999999";
    let cases: &[(&[&str], i32)] = &[
        (&["inspect", missing_id], 1),
        (&["explain", missing_id], 1),
        (&["cancel", missing_id], 1),
        (&["run", "--service", "--need-mib", "1", "--", "true"], 1),
        (&["run", "--need-mib", "1", "--wait", "1s", "--", "true"], 2),
        (
            &[
                "run",
                "--need-mib",
                "1",
                "--stop-on-disconnect",
                "--",
                "true",
            ],
            2,
        ),
        (&["--not-a-flag"], 2),
    ];
    for &(args, expected) in cases {
        let out = run_with_closed_stderr(home.path(), state.path(), args);
        assert_eq!(out.status.code(), Some(expected), "args={args:?}");
        assert_eq!(out.stdout, b"", "args={args:?}");
    }

    // Permanent serve config error (wrong state directory mode on Linux, or
    // unsupported OS elsewhere) must exit 78 even with closed stderr, using
    // private HOME and XDG_STATE_HOME.
    let bad_state = tempdir().unwrap();
    let bad_dir = bad_state.path().join("cede");
    std::fs::create_dir(&bad_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let bad_serve = run_with_closed_stderr(home.path(), bad_state.path(), &["serve"]);
    assert_eq!(bad_serve.status.code(), Some(78));
    assert_eq!(bad_serve.stdout, b"");
    assert!(!bad_dir.join("owner.lock").exists());
    assert!(!bad_dir.join("owner.sock").exists());

    #[cfg(target_os = "linux")]
    assert_linux_unwritable_stderr(
        home.path(),
        state.path(),
        bad_state.path(),
        cases,
        missing_id,
    );
}

#[cfg(target_os = "linux")]
fn assert_linux_unwritable_stderr(
    home: &Path,
    state: &Path,
    bad_state: &Path,
    cases: &[(&[&str], i32)],
    missing_id: &str,
) {
    // Failing stdout (/dev/full) combined with closed stderr must still exit 1.
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let child = cede_cmd()
        .env("HOME", home)
        .env("XDG_STATE_HOME", state)
        .args(["status"])
        .stdout(full)
        .stderr(writer)
        .spawn()
        .unwrap();
    let both_fail = wait_bounded(child, "dev/full stdout + closed stderr status");
    assert_eq!(both_fail.status.code(), Some(1));

    // /dev/full as stderr must never panic or alter exit codes.
    for (state_dir, args, expected) in cases
        .iter()
        .map(|&(args, expected)| (state, args, expected))
        .chain(std::iter::once((bad_state, &["serve"][..], 78)))
    {
        let full_err = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let child = cede_cmd()
            .env("HOME", home)
            .env("XDG_STATE_HOME", state_dir)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(full_err)
            .spawn()
            .unwrap();
        let out = wait_bounded(child, &format!("dev/full stderr {args:?}"));
        assert_eq!(out.status.code(), Some(expected), "dev/full args={args:?}");
        assert_eq!(out.stdout, b"", "dev/full args={args:?}");
    }

    // Literally closed fd 2 (2>&-) must preserve exit codes too.
    for &(state_dir, args, expected) in &[
        (state, &["inspect", missing_id][..], 1),
        (
            state,
            &["run", "--need-mib", "1", "--wait", "1s", "--", "true"][..],
            2,
        ),
        (bad_state, &["serve"][..], 78),
    ] {
        let child = Command::new("sh")
            .env("HOME", home)
            .env("XDG_STATE_HOME", state_dir)
            .env("CEDE_TEST_HOST_READINGS", quiet_host_readings())
            .args(["-c", "exec \"$@\" 2>&-", "_", BIN])
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = wait_bounded(child, &format!("2>&- {args:?}"));
        assert_eq!(out.status.code(), Some(expected), "2>&- args={args:?}");
        assert_eq!(out.stdout, b"", "2>&- args={args:?}");
    }
}

fn run_cede_with_timeout(state: &Path, args: &[&str], limit: Duration) -> std::process::Output {
    let child = cede_cmd()
        .env("XDG_STATE_HOME", state)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_within(child, limit, &format!("cede {args:?}"))
}

#[test]
fn non_regular_and_damaged_receipts_do_not_block_or_hide_valid_receipts() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;

    let valid_uncollected = "70000000-0000-4000-8000-000000000001";
    let valid_completed = "70000000-0000-4000-8000-000000000002";
    let dir_id = "70000000-0000-4000-8000-000000000003";
    let corrupt_id = "70000000-0000-4000-8000-000000000004";

    write_offline_receipt(
        &dir,
        valid_uncollected,
        1_700_000_001_000,
        16 * mib,
        &serde_json::json!({"kind": "uncollected"}),
    );
    write_offline_receipt(
        &dir,
        valid_completed,
        1_700_000_002_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
    );
    std::fs::create_dir(dir.join(format!("{dir_id}.json"))).unwrap();
    std::fs::write(dir.join(format!("{corrupt_id}.json")), "{bad-json\n").unwrap();

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut non_regular_ids = vec![dir_id];

    #[cfg(unix)]
    let (fifo_id, sym_fifo_id, sym_valid_id, sym_dangling_id) = (
        "70000000-0000-4000-8000-000000000005",
        "70000000-0000-4000-8000-000000000006",
        "70000000-0000-4000-8000-000000000007",
        "70000000-0000-4000-8000-000000000008",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let fifo_path = dir.join(format!("{fifo_id}.json"));
        let status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
        assert!(status.success(), "mkfifo failed");
        symlink(&fifo_path, dir.join(format!("{sym_fifo_id}.json"))).unwrap();

        let outside = state.path().join("outside-valid.json");
        write_offline_receipt(
            state.path(),
            sym_valid_id,
            1_700_000_003_000,
            16 * mib,
            &serde_json::json!({"kind": "uncollected"}),
        );
        std::fs::rename(state.path().join(format!("{sym_valid_id}.json")), &outside).unwrap();
        symlink(&outside, dir.join(format!("{sym_valid_id}.json"))).unwrap();
        symlink(
            state.path().join("does-not-exist.json"),
            dir.join(format!("{sym_dangling_id}.json")),
        )
        .unwrap();
        non_regular_ids.extend([fifo_id, sym_fifo_id, sym_valid_id, sym_dangling_id]);
    }

    for bad_id in &non_regular_ids {
        for args in [
            vec!["inspect", bad_id],
            vec!["inspect", bad_id, "--json"],
            vec!["explain", bad_id],
            vec!["explain", bad_id, "--json"],
        ] {
            let out = run_cede_with_timeout(state.path(), &args, Duration::from_secs(3));
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "args={args:?} stderr={err}");
            assert_error_stdout(&args, &out.stdout);
            assert!(
                err.contains("Expected a regular receipt file") && err.contains(bad_id),
                "args={args:?} stderr={err}"
            );
        }
    }

    let status_out = run_cede_with_timeout(
        state.path(),
        &["status", "--recent", "10", "--json"],
        Duration::from_secs(3),
    );
    assert!(status_out.status.success());
    let status_val: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_val["receipt_scan_ok"], false);
    let scan_err = status_val["receipt_scan_error"].as_str().unwrap();
    assert!(scan_err.contains(dir_id), "{scan_err}");
    assert!(scan_err.contains(corrupt_id), "{scan_err}");
    for bad_id in &non_regular_ids {
        assert!(scan_err.contains(bad_id), "missing {bad_id} in {scan_err}");
    }
    assert_eq!(status_val["workloads"].as_array().unwrap().len(), 1);
    assert_eq!(status_val["workloads"][0]["id"], valid_uncollected);
    assert_eq!(status_val["recent"].as_array().unwrap().len(), 1);
    assert_eq!(status_val["recent"][0]["id"], valid_completed);

    let doc_out =
        run_cede_with_timeout(state.path(), &["doctor", "--json"], Duration::from_secs(3));
    let doc_val: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_val["receipt_scan_ok"], false);
    assert_eq!(
        doc_val["unresolved_receipts"],
        serde_json::json!([valid_uncollected])
    );
}

#[test]
fn damaged_receipt_errors_escape_terminal_controls_on_stderr() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let kind = "\x1b[31m\r\u{202e}café";
    let outcome = serde_json::json!({"kind": kind});
    write_offline_receipt(&dir, ID, 1_700_000_000_000, 16 << 20, &outcome);
    for command in ["inspect", "explain"] {
        let out = run_cede(state.path(), &[command, ID, "--json"]);
        assert_eq!(out.status.code(), Some(1));
        let error: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(error["error"].as_str().unwrap().contains(kind));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains(['\x1b', '\r', '\u{202e}']), "{stderr:?}");
        assert!(stderr.contains(r"\u{1b}[31m\r\u{202e}café"), "{stderr:?}");
    }
}

#[test]
fn status_limits_receipts_by_bytes_before_rendering() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    for number in (1..=5).rev() {
        let id = format!("70000000-0000-4000-8000-{number:012}");
        write_offline_receipt(
            &dir,
            &id,
            1_700_000_000_000 + number,
            16 << 20,
            &serde_json::json!({"kind": "uncollected"}),
        );
        let path = dir.join(format!("{id}.json"));
        let mut receipt = std::fs::read(&path).unwrap();
        receipt.resize(900 << 10, b' ');
        std::fs::write(path, receipt).unwrap();
    }
    let out = run_cede_with_timeout(state.path(), &["status", "--json"], Duration::from_secs(10));
    assert!(out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids: Vec<_> = report["workloads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(report["omitted_unresolved_receipts"], 1);
    assert_eq!(
        ids,
        (2..=5)
            .rev()
            .map(|n| format!("70000000-0000-4000-8000-{n:012}"))
            .collect::<Vec<_>>()
    );
}

#[test]
fn status_shortens_many_unresolved_receipts_and_reports_omission() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;
    let total = 270usize;
    for i in (1..=total).rev() {
        let id = format!("80000000-0000-4000-8000-{i:012}");
        write_offline_receipt(
            &dir,
            &id,
            1_700_000_000_000 + u64::try_from(i).unwrap() * 1_000,
            16 * mib,
            &serde_json::json!({"kind": "uncollected"}),
        );
    }

    let json_out = run_cede(state.path(), &["status", "--json"]);
    assert!(json_out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["receipt_scan_ok"], true);
    assert_eq!(parsed["workloads"].as_array().unwrap().len(), 256);
    assert_eq!(
        parsed["workloads"][0]["id"],
        format!("80000000-0000-4000-8000-{total:012}")
    );
    assert_eq!(parsed["omitted_unresolved_receipts"], 14);

    let text_out = run_cede(state.path(), &["status"]);
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains("Cede shortened the workload list and left out 14 unresolved receipts."),
        "{text}"
    );

    // Exactly 1 omitted unresolved receipt uses singular phrasing, and >10 bad
    // entries are summarized without growing unboundedly.
    for i in 258..=total {
        std::fs::remove_file(dir.join(format!("80000000-0000-4000-8000-{i:012}.json"))).unwrap();
    }
    let one_text = String::from_utf8(run_cede(state.path(), &["status"]).stdout).unwrap();
    assert!(
        one_text.contains("Cede shortened the workload list and left out 1 unresolved receipt."),
        "{one_text}"
    );
    for i in 1..=12usize {
        std::fs::write(
            dir.join(format!("81000000-0000-4000-8000-{i:012}.json")),
            "{bad\n",
        )
        .unwrap();
    }
    let many_err_out = run_cede(state.path(), &["status", "--json"]);
    assert!(many_err_out.status.success());
    let many_err: serde_json::Value = serde_json::from_slice(&many_err_out.stdout).unwrap();
    assert_eq!(many_err["receipt_scan_ok"], false);
    assert!(
        many_err["receipt_scan_error"]
            .as_str()
            .is_some_and(|msg| msg.contains("Cede omitted 2 more receipt errors.")),
        "{many_err}"
    );
}

#[test]
fn every_command_agrees_on_canonical_receipt_filenames() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;

    let valid_completed = "90000000-0000-4000-8000-000000000001";
    let valid_uncollected = "90000000-0000-4000-8000-000000000002";
    write_offline_receipt(
        &dir,
        valid_completed,
        1_700_000_001_000,
        16 * mib,
        &serde_json::json!({"kind": "exited", "code": 0}),
    );
    write_offline_receipt(
        &dir,
        valid_uncollected,
        1_700_000_002_000,
        16 * mib,
        &serde_json::json!({"kind": "uncollected"}),
    );

    let non_canonical = [
        (
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01",
            "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAA01.json",
            serde_json::json!({"kind": "exited", "code": 0}),
        ),
        (
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb02",
            "bbbbbbbbbbbb4bbb8bbbbbbbbbbbbb02.json",
            serde_json::json!({"kind": "uncollected"}),
        ),
        (
            "cccccccc-cccc-4ccc-8ccc-cccccccccc03",
            "{cccccccc-cccc-4ccc-8ccc-cccccccccc03}.json",
            serde_json::json!({"kind": "uncollected"}),
        ),
    ];
    for (id, filename, outcome) in &non_canonical {
        write_offline_receipt(&dir, id, 1_700_000_003_000, 16 * mib, outcome);
        std::fs::rename(dir.join(format!("{id}.json")), dir.join(filename)).unwrap();
    }

    let status_out = run_cede(state.path(), &["status", "--recent", "10", "--json"]);
    assert!(status_out.status.success());
    let status_val: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_val["receipt_scan_ok"], true);
    assert_eq!(status_val["workloads"].as_array().unwrap().len(), 1);
    assert_eq!(status_val["workloads"][0]["id"], valid_uncollected);
    assert_eq!(status_val["recent"].as_array().unwrap().len(), 1);
    assert_eq!(status_val["recent"][0]["id"], valid_completed);

    let doc_out = run_cede(state.path(), &["doctor", "--json"]);
    let doc_val: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_val["receipt_scan_ok"], true);
    assert_eq!(
        doc_val["unresolved_receipts"],
        serde_json::json!([valid_uncollected])
    );

    for (id, _, _) in &non_canonical {
        for cmd in ["inspect", "explain"] {
            let out = run_cede(state.path(), &[cmd, id, "--json"]);
            assert_eq!(out.status.code(), Some(1), "{cmd} {id}");
        }
    }
}

#[test]
fn damaged_receipt_error_is_capped_in_status() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();

    let giant_id = "91000000-0000-4000-8000-000000000001";
    let mut payload = String::with_capacity(1_048_570);
    payload.push_str("{\"uid\":\"");
    for _ in 0..524_280 {
        payload.push_str("\\\\");
    }
    payload.push_str("\"}");
    assert_eq!(payload.len(), 1_048_570);
    std::fs::write(dir.join(format!("{giant_id}.json")), payload).unwrap();

    let out = run_cede(state.path(), &["status", "--json"]);
    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["receipt_scan_ok"], false);
    let err = parsed["receipt_scan_error"].as_str().unwrap();
    assert!(err.contains(giant_id), "{err}");
    assert!(
        err.chars().count() <= 300,
        "expected capped error <= 300 chars, got {}",
        err.chars().count()
    );

    // A long state path (two 140-character folders) must still keep the
    // receipt filename and unsupported schema message inside the 300-char cap.
    let long_state = state.path().join("a".repeat(140)).join("b".repeat(140));
    let long_dir = long_state.join("cede");
    std::fs::create_dir_all(&long_dir).unwrap();
    let old_id = "91000000-0000-4000-8000-000000000002";
    std::fs::write(long_dir.join(format!("{old_id}.json")), r#"{"schema":2}"#).unwrap();

    for args in [&["status", "--json"][..], &["doctor", "--json"][..]] {
        let out = run_cede(&long_state, args);
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(val["receipt_scan_ok"], false, "args={args:?}");
        let msg = val["receipt_scan_error"].as_str().unwrap();
        assert!(
            msg.chars().count() <= 300,
            "args={args:?} len={} msg={msg}",
            msg.chars().count()
        );
        assert!(
            msg.contains(old_id)
                && msg.contains("unsupported schema 2")
                && msg.contains("Cede supports only schema 3."),
            "args={args:?} msg={msg}"
        );
    }
}

#[cfg(target_os = "linux")]
fn run_hm(state: &Path, root: &Path, args: &[&str]) -> Vec<u8> {
    let mut cmd = cede_cmd();
    cmd.env("XDG_STATE_HOME", state)
        .env("CEDE_TEST_HOST_MEMORY_ROOT", root);
    let out = cmd.args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}");
    out.stdout
}

#[cfg(target_os = "linux")]
fn hm_json(state: &Path, root: &Path) -> serde_json::Value {
    serde_json::from_slice(&run_hm(state, root, &["status", "--json"])).unwrap()
}

#[cfg(target_os = "linux")]
fn write_cg(cg: &Path, rel: &str, anon_m: u64, shmem_m: u64, swap_m: Option<u64>) {
    let (mib, dir) = (1024u64 * 1024, cg.join(rel));
    std::fs::create_dir_all(&dir).unwrap();
    let stat = format!("anon {}\nshmem {}\n", anon_m * mib, shmem_m * mib);
    std::fs::write(dir.join("memory.stat"), stat).unwrap();
    if let Some(val) = swap_m {
        std::fs::write(dir.join("memory.swap.current"), format!("{}\n", val * mib)).unwrap();
    }
}

#[cfg(target_os = "linux")]
fn seed_rolled_up_tree(root: &Path) {
    // Duplicate device 0:52 for /tmp and /bind-tmp must count once.
    std::fs::create_dir_all(root.join("proc/self")).unwrap();
    std::fs::create_dir_all(root.join("sys/block/zram0")).unwrap();
    std::fs::write(root.join("proc/meminfo"), "MemTotal: 33554432 kB\nMemAvailable: 8388608 kB\nShmem: 3145728 kB\nSwapTotal: 8388608 kB\nSwapFree: 0 kB\nZswap: 0 kB\nZswapped: 0 kB\n").unwrap();
    let sw = "Filename\tType\tSize\tUsed\tPriority\n/dev/zram0\tpartition\t8388604\t8388604\t100\n";
    std::fs::write(root.join("proc/swaps"), sw).unwrap();
    std::fs::write(root.join("proc/self/mountinfo"), "44 42 0:29 / /dev/shm rw - tmpfs tmpfs rw\n63 45 0:52 / /tmp rw - tmpfs tmpfs rw\n64 45 0:52 / /bind-tmp rw - tmpfs tmpfs rw\n56 45 0:31 / /run rw - tmpfs tmpfs rw\n").unwrap();
    std::fs::write(root.join("test.json"), r#"{"budget_ms":60000,"statvfs":{"/tmp":{"used_bytes":7516192768,"total_bytes":17179869184},"/dev/shm":{"used_bytes":52428800,"total_bytes":17179869184},"/run":{"used_bytes":2097152,"total_bytes":4294967296}}}"#).unwrap();
    let mm = "8589934592 4294967296 4400000000 0 4400000000\n";
    std::fs::write(root.join("sys/block/zram0/mm_stat"), mm).unwrap();
    let (cg, us) = (root.join("sys/fs/cgroup"), "user.slice/user-1000.slice");
    let uu = format!("{us}/user@1000.service");
    let job = format!("{uu}/cede.slice/cede-10000000-0000-4000-8000-000000000001.scope");
    let hub = format!("{uu}/app.slice/hub.service");
    let vm = "machine.slice/machine-qemu-1-dev\\x2dvm.scope";
    let emu = format!("{vm}/libvirt/emulator");
    let sess = format!("{us}/session-7.scope");
    for (rel, anon, sh, sw) in [
        ("", 0, 0, None),
        (job.as_str(), 1024, 100, Some(10)),
        (hub.as_str(), 5120, 2048, Some(4096)),
        (vm, 3072, 0, Some(0)),
        (emu.as_str(), 3072, 0, Some(0)),
        (sess.as_str(), 500, 0, Some(100)),
        ("system.slice/svc-a.service", 400, 0, Some(0)),
        ("system.slice/svc-b.service", 300, 0, Some(0)),
        ("system.slice/svc-c.service", 200, 0, Some(0)),
        ("system.slice/tiny.service", 30, 0, Some(10)),
        ("system.slice/ctrl\x1b[31m\x07.service", 80, 0, Some(0)),
    ] {
        write_cg(&cg, rel, anon, sh, sw);
    }
    let lfs = [(2048, 500), (1536, 400), (1024, 300), (400, 100), (112, 50)];
    for (idx, (anon, sw)) in lfs.into_iter().enumerate() {
        write_cg(&cg, &format!("{hub}/leaf-{}", idx + 1), anon, 1, Some(sw));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn status_reports_rolled_up_host_memory_from_fake_tree() {
    use serde_json::json;
    let (state, fake) = (tempdir().unwrap(), tempdir().unwrap());
    let (dir, root) = (state.path().join("cede"), fake.path());
    std::fs::create_dir(&dir).unwrap();
    let (mib, gib) = (1024u64 * 1024, 1024u64 * 1024 * 1024);
    let rid = "92000000-0000-4000-8000-000000000001";
    let uncol = json!({"kind": "uncollected"});
    write_offline_receipt(&dir, rid, 1_700_000_001_000, 16 * mib, &uncol);
    seed_rolled_up_tree(root);
    let val = hm_json(state.path(), root);
    let hm = &val["host_memory"];
    let res = cede::host_reserve_bytes(32 * gib);
    let unacc = 24 * gib - (gib + 9702 * mib + 3 * gib + 4_400_000_000);
    let cj = json!({"count": 1, "private_bytes": gib, "swap_including_files_bytes": 10 * mib});
    let rem =
        json!({"count": 1, "private_bytes": 30 * mib, "swap_including_files_bytes": 10 * mib});
    let sw = json!({"total_bytes": 8 * gib, "used_bytes": 8 * gib, "compressed_orig_bytes": 8 * gib, "compressed_ram_bytes": 4_400_000_000u64, "outside_groups_bytes": 8 * gib - 4216 * mib});
    assert_eq!(hm["cede_jobs"], cj);
    assert_eq!(hm["other_groups"]["remaining"], rem);
    assert_eq!(hm["swap"], sw);
    for (ptr, exp) in [
        ("/total_bytes", 32 * gib),
        ("/available_bytes", 8 * gib),
        ("/reserve_bytes", res),
        ("/free_for_new_work_bytes", 8 * gib - res),
        ("/in_use_bytes", 24 * gib),
        ("/unaccounted_bytes", unacc),
        ("/files_in_memory/in_ram_bytes", 3 * gib),
        ("/files_in_memory/tmpfs_used_bytes", 7 * gib + 52 * mib),
        ("/other_groups/count", 8),
        ("/other_groups/private_bytes", 9702 * mib),
        ("/other_groups/groups/0/private_bytes", 5 * gib),
        ("/other_groups/groups/0/swap_including_files_bytes", 4 * gib),
        ("/other_groups/groups/0/leaf_count", 5),
        ("/other_groups/groups/0/remainder/private_bytes", 0),
        (
            "/other_groups/groups/0/remainder/swap_including_files_bytes",
            2746 * mib,
        ),
    ] {
        assert_eq!(hm.pointer(ptr).unwrap(), exp, "{ptr}");
    }
    let gs = hm["other_groups"]["groups"].as_array().unwrap();
    assert!(gs.len() == 7 && gs[0]["leaves"].as_array().unwrap().len() == 5);
    assert!(gs[0]["name"] == "hub.service" && gs[1]["kind"] == "vm" && gs[1]["name"] == "dev-vm");
    let ctrl = gs
        .iter()
        .find(|grp| grp["private_bytes"] == 80 * mib)
        .unwrap();
    let cname = ctrl["name"].as_str().unwrap();
    assert!(!cname.chars().any(char::is_control) && cname.contains("\\u{1b}"));
    let text = String::from_utf8(run_hm(state.path(), root, &["status"])).unwrap();
    assert!(!text.chars().any(|ch| ch.is_control() && ch != '\n'));
    let (w_pos, hm_pos) = (text.find(rid).unwrap(), text.find("Host memory:").unwrap());
    assert!(w_pos < hm_pos, "host memory must follow Cede jobs:\n{text}");
    let blk = &text[hm_pos..];
    let lines: Vec<&str> = blk.lines().collect();
    assert!(lines.iter().all(|ln| ln.chars().count() <= 80), "{blk}");
    assert!(lines[0].contains("free for new work"));
    assert!(lines.iter().any(|ln| ln.starts_with("Unaccounted memory:")));
    for item in "Cede jobs:|Direct runs without --limit-mib count in the group they run in.|hub.service|in RAM|leaf-1|leaf-3|2 others inside it|the rest of this group|vm dev-vm|svc-b.service|3 smaller groups|not tied to the groups shown.|/tmp".split('|') {
        assert!(blk.contains(item), "missing {item}:\n{blk}");
    }
    for item in [
        "leaf-4",
        "svc-c.service",
        "(34359738368 bytes)",
        "ended processes",
        "other leaves",
        "cgroup",
    ] {
        assert!(!blk.contains(item), "unexpected {item}:\n{blk}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn status_host_memory_handles_unknowns_unreadable_groups_and_timeout() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let (state, fake) = (tempdir().unwrap(), tempdir().unwrap());
    let root = fake.path();
    fs::create_dir_all(root.join("proc/self")).unwrap();
    fs::write(root.join("proc/meminfo"), "MemTotal: 16777216 kB\nMemAvailable: 2097152 kB\nShmem: 1048576 kB\nSwapTotal: 4194304 kB\nSwapFree: 2097152 kB\n").unwrap();
    let sw = "Filename\tType\tSize\tUsed\tPriority\n/dev/sda2\tpartition\t4194304\t2097152\t-2\n";
    let mnt = "63 45 0:52 / /tmp rw - tmpfs tmpfs rw\n64 45 0:53 / /locked rw - tmpfs tmpfs rw\n";
    fs::write(root.join("proc/swaps"), sw).unwrap();
    fs::write(root.join("proc/self/mountinfo"), mnt).unwrap();
    fs::write(root.join("test.json"), r#"{"budget_ms":60000,"statvfs":{"/tmp":{"used_bytes":536870912,"total_bytes":4294967296},"/locked":{"error":"Permission denied"}}}"#).unwrap();
    let cg = root.join("sys/fs/cgroup");
    write_cg(&cg, "system.slice/ok.service", 200, 0, None);
    let cede_denied = cg.join("user.slice/user-1000.slice/user@1000.service/cede.slice/cede-20000000-0000-4000-8000-000000000002.scope");
    write_cg(
        &cg,
        "user.slice/user-1000.slice/user@1000.service/cede.slice/cede-20000000-0000-4000-8000-000000000002.scope",
        100,
        0,
        Some(0),
    );
    fs::create_dir_all(cg.join("system.slice/nostat.service")).unwrap();
    fs::write(
        cg.join("system.slice/nostat.service/cgroup.events"),
        "populated 1\n",
    )
    .unwrap();
    fs::set_permissions(&cede_denied, fs::Permissions::from_mode(0o000)).unwrap();
    let val = hm_json(state.path(), root);
    let txt = String::from_utf8(run_hm(state.path(), root, &["status"])).unwrap();
    let _ = fs::set_permissions(&cede_denied, fs::Permissions::from_mode(0o700));
    let hm = &val["host_memory"];
    assert_eq!(hm["free_for_new_work_bytes"], 0);
    for ptr in "/cede_jobs/count,/cede_jobs/private_bytes,/cede_jobs/swap_including_files_bytes,/other_groups/count,/other_groups/private_bytes,/other_groups/swap_including_files_bytes,/other_groups/remaining/count,/other_groups/groups/0/swap_including_files_bytes,/files_in_memory/tmpfs_used_bytes,/swap/compressed_orig_bytes,/swap/compressed_ram_bytes,/swap/outside_groups_bytes,/unaccounted_bytes".split(',') {
        assert!(hm.pointer(ptr).unwrap().is_null(), "{ptr}");
    }
    let bad_paths: Vec<&str> = hm["unreadable_groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["path"].as_str())
        .collect();
    assert!(bad_paths.contains(&"/system.slice/nostat.service"));
    assert!(
        bad_paths
            .iter()
            .any(|p| p.ends_with("cede-20000000-0000-4000-8000-000000000002.scope"))
    );
    assert_eq!(
        hm["files_in_memory"]["unreadable_mounts"][0]["path"],
        "/locked"
    );
    let blk = &txt[txt.find("Host memory:").unwrap()..];
    assert!(blk.lines().all(|ln| ln.chars().count() <= 80), "{blk}");
    for item in [
        "Cede jobs: unknown.",
        "Tmpfs holds at least 512 MiB; 1 mount unreadable.",
        "Swap uses 2 GiB of 4 GiB.",
        "Unaccounted memory: unknown.",
        "Cede could not read 2 groups",
    ] {
        assert!(blk.contains(item), "missing {item}:\n{blk}");
    }
    for item in ["compressed", "cgroup", "Cede jobs: 0"] {
        assert!(!blk.contains(item), "unexpected {item}:\n{blk}");
    }
    fs::write(
        root.join("test.json"),
        r#"{"budget_ms":30,"delay_ms":10000}"#,
    )
    .unwrap();
    let t0 = Instant::now();
    let tval = hm_json(state.path(), root);
    assert!(t0.elapsed() < Duration::from_secs(5) && tval["service_state"] == "stopped");
    assert!(
        tval["host_memory"]["truncated"] == true
            && tval["host_memory"]["error"] == "Host memory check stopped at 200 ms."
            && tval["host_memory"]["unaccounted_bytes"].is_null()
    );
    let timeout_txt = String::from_utf8(run_hm(state.path(), root, &["status"])).unwrap();
    assert!(timeout_txt.contains("stopped at 200 ms"));
    fs::write(root.join("test.json"), r#"{"root":"/","budget_ms":60000}"#).unwrap();
    let rhm = &hm_json(state.path(), root)["host_memory"];
    let total = rhm["total_bytes"].as_u64().unwrap();
    assert!(total > 0 && rhm["available_bytes"].as_u64().unwrap() <= total);
    assert!(
        rhm["reserve_bytes"] == cede::host_reserve_bytes(total) && rhm.get("truncated").is_none()
    );
}

fn assert_error_stdout(args: &[&str], stdout: &[u8]) {
    if args.contains(&"--json") {
        let val: serde_json::Value = serde_json::from_slice(stdout).unwrap();
        assert_eq!(val["ok"], false, "args: {args:?}");
    } else {
        assert_eq!(stdout, b"", "args: {args:?}");
    }
}

fn jcmd(root: &Path, args: &[&str]) -> (Option<i32>, serde_json::Value) {
    let o = run_cede(root, args);
    (o.status.code(), serde_json::from_slice(&o.stdout).unwrap())
}

fn put_rcpt(dir: &Path, id: &str, ts: u64, out: &str, kvs: &[(&str, &str)]) {
    write_offline_receipt(dir, id, ts, 16 << 20, &serde_json::from_str(out).unwrap());
    if !kvs.is_empty() {
        let p = dir.join(format!("{id}.json"));
        let mut r: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        for &(k, v) in kvs {
            r[k] = serde_json::from_str(v).unwrap();
        }
        std::fs::write(&p, r.to_string()).unwrap();
    }
}

#[test]
fn clear_messages_truth_and_aborted() {
    use serde_json::json;
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let (ok, s15, s9) = (
        r#"{"kind":"exited","code":0}"#,
        r#"{"kind":"signaled","signal":15}"#,
        r#"{"kind":"signaled","signal":9}"#,
    );
    let gd = r#"{"stopped":true,"pause_count":2,"pause_total_ms":4500}"#;
    let oc = r#"{"cause":"owner_cancel"}"#;
    let oc_txt = "The owner requested cancellation before this job exited.";
    let gd_txt = "The memory guard sent SIGKILL to this job because the PC was still short of memory after pausing it.";
    let dc_txt = "Cede told this job to stop because its client disconnected.";
    let cases = [
        (1, ok, ("termination", oc), oc_txt, "owner cancelled"),
        (2, s15, ("termination", oc), oc_txt, "owner cancelled"),
        (3, s9, ("guard", gd), gd_txt, "Cede stopped this job"),
        (4, ok, ("guard", gd), gd_txt, "Cede stopped this job"),
        (
            5,
            s15,
            ("stopped_on_disconnect", "true"),
            dc_txt,
            "Cede stopped",
        ),
        (
            6,
            ok,
            ("stopped_on_disconnect", "true"),
            dc_txt,
            "Cede stopped",
        ),
    ];
    for (n, out, kv, want, forbid) in cases {
        let id = format!("a1000000-0000-4000-8000-00000000000{n}");
        put_rcpt(&dir, &id, 1_700_000_000_000 + n * 1000, out, &[kv]);
        let i = jcmd(state.path(), &["inspect", &id, "--json"]).1;
        let e = jcmd(state.path(), &["explain", &id, "--json"]).1;
        for v in [&i, &i["view"], &e] {
            assert!(v.get("stopped_by_cede").is_none(), "case {n}: {v}");
            assert!(v.get("cede_stop_reason").is_none(), "case {n}: {v}");
            assert!(v.get("cancel_signaled").is_none(), "case {n}: {v}");
        }
        for cmd in [&["inspect", &id][..], &["explain", &id][..]] {
            let txt = String::from_utf8(run_cede(state.path(), cmd).stdout).unwrap();
            assert!(txt.contains(want) && !txt.contains(forbid), "{n}: {txt}");
        }
    }
    let rec = jcmd(state.path(), &["status", "--recent", "10", "--json"]).1;
    for w in rec["recent"].as_array().unwrap() {
        assert!(w.get("stopped_by_cede").is_none(), "{w}");
        assert!(w.get("cede_stop_reason").is_none(), "{w}");
    }
    let stxt =
        String::from_utf8(run_cede(state.path(), &["status", "--recent", "10"]).stdout).unwrap();
    for want in [oc_txt, gd_txt, dc_txt] {
        assert!(stxt.contains(want), "missing {want}:\n{stxt}");
    }
    let t = 1_700_000_009_000;
    let wb = wait_block(t, t + 30_000, 30_000, t + 100, "memory", "aborted");
    let ab = wait_receipt(
        16 << 20,
        &json!({"kind": "deferred", "reason": "aborted"}),
        &wb,
    );
    std::fs::write(dir.join(format!("{ID}.json")), ab.to_string()).unwrap();
    let txt = String::from_utf8(run_cede(state.path(), &["explain", ID]).stdout).unwrap();
    assert!(txt.contains("cede serve"));
}

#[test]
fn clear_messages_errors_escaping_and_scope() {
    let (state, bad) = (tempdir().unwrap(), tempdir().unwrap());
    let (dir, bdir) = (state.path().join("cede"), bad.path().join("cede"));
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&bdir).unwrap();
    let txt = |p: &Path, a: &[&str]| String::from_utf8(run_cede(p, a).stdout).unwrap();
    let clean = |s: &str| !s.contains(['\x1b', '\x07', '\r', '\u{202e}']);
    let eid = "a1000000-0000-4000-8000-000000000010";
    let h = r#"{"kind":"paused","error":"\u001b[31mRED\u001b[0m\rOVER\nLINE\u001b]0;T\u0007\u202eEVIL"}"#;
    put_rcpt(
        &dir,
        eid,
        1_700_000_010_000,
        r#"{"kind":"deferred","reason":"busy"}"#,
        &[("hold", h)],
    );
    for c in ["inspect", "explain"] {
        assert!(clean(&txt(state.path(), &[c, eid])));
    }
    assert!(clean(&txt(state.path(), &["status", "--recent", "10"])));
    #[cfg(unix)]
    std::fs::set_permissions(&bdir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let m = "00000000-0000-4000-8000-000000000000";
    for a in [
        &["inspect", m, "--json"][..],
        &["explain", m, "--json"][..],
        &["pause", "--json"][..],
        &["resume", "--json"][..],
    ] {
        let (code, val) = jcmd(bad.path(), a);
        assert_eq!((code, val["ok"].as_bool()), (Some(1), Some(false)));
        assert_ne!(val["error"].as_str().unwrap_or(""), "");
    }
    #[cfg(target_os = "linux")]
    {
        use serde_json::json;
        let doc = jcmd(state.path(), &["doctor", "--json"]).1;
        let (host, uid) = (
            doc["host"].as_str().unwrap(),
            doc["actor"].as_u64().unwrap(),
        );
        let (hq, uq, unc) = (
            json!(host).to_string(),
            uid.to_string(),
            r#"{"kind":"uncollected"}"#,
        );
        for (id, svc) in [
            ("a1000000-0000-4000-8000-000000000011", false),
            ("a1000000-0000-4000-8000-000000000012", true),
        ] {
            let cg = format!(
                "/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/cede-{id}.scope"
            );
            let svc_s = if svc { "true" } else { "false" };
            put_rcpt(
                &dir,
                id,
                1_700_000_011_000,
                unc,
                &[("host", &hq), ("uid", &uq), ("service", svc_s)],
            );
            let path = dir.join(format!("{id}.json"));
            let raw = std::fs::read_to_string(&path)
                .unwrap()
                .replace("/pool/job.scope", &cg);
            std::fs::write(&path, raw).unwrap();
            let (ec, exp) = jcmd(state.path(), &["explain", id, "--json"]);
            assert_eq!(ec, Some(0), "svc={svc} err={exp}");
            let et = txt(state.path(), &["explain", id]);
            assert_eq!(
                exp.get("confirmed_not_running"),
                svc.then_some(&json!(true)),
                "svc={svc}"
            );
            assert_eq!(
                et.contains("exit status was lost"),
                svc,
                "svc={svc} text={et}"
            );
        }
        let er = state.path().join("p\x1b[31mRED\x1b[0m\r\u{202e}DIR");
        let ec = er.join("cede");
        std::fs::create_dir_all(&ec).unwrap();
        std::fs::set_permissions(&ec, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        std::fs::write(ec.join("paused.json"), "BAD").unwrap();
        let (ps, rs) = (txt(&er, &["pause"]), txt(&er, &["resume"]));
        assert!(clean(&ps) && ps.contains("service is not running"));
        assert!(rs.contains("service is not running") && !rs.contains("Waiting jobs can start"));
        for cmd in ["pause", "resume"] {
            assert_eq!(jcmd(&er, &[cmd, "--json"]).1["service_state"], "stopped");
        }
    }
}

#[test]
fn uncollected_service_receipt_process_identity_validates_strictly() {
    let state = tempdir().unwrap();
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let mib = 1024u64 * 1024;
    let base = || {
        serde_json::json!({
            "schema": 3,
            "id": ID,
            "host": "ws",
            "uid": 1000,
            "sampled_at_unix_ms": 1_700_000_000_000u64,
            "recorded_at_unix_ms": 1_700_000_000_100u64,
            "requested_bytes": 16 * mib,
            "memory": {
                "total_memory_bytes": 4_096 * mib,
                "available_bytes": 2_048 * mib,
                "reserve_bytes": 512 * mib,
                "ceiling_bytes": 128 * mib,
                "cgroup_free_bytes": 120 * mib,
                "reserved_bytes": 0,
                "headroom_bytes": 120 * mib,
                "limits": [{
                    "path": "/user.slice/user-1000.slice/user@1000.service/app.slice",
                    "max_bytes": 128 * mib,
                    "current_bytes": 8 * mib
                }]
            },
            "boundary": {
                "kind": "inherited_cgroup",
                "cgroup": format!("/user.slice/user-1000.slice/user@1000.service/app.slice/cede-{ID}.scope"),
                "covers": ["command", "ordinary_children", "same_cgroup_processes", "shared_ancestor_cgroups"],
                "leaves_outside": ["other_cgroups"]
            },
            "outcome": { "kind": "uncollected" },
            "service": true,
            "process": { "pid": 12345, "start_time_ticks": 67890 }
        })
    };
    let file = dir.join(format!("{ID}.json"));

    std::fs::write(&file, base().to_string()).unwrap();
    let ok = run_cede(state.path(), &["inspect", ID, "--json"]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(parsed["process"]["pid"], 12345);
    assert_eq!(parsed["process"]["start_time_ticks"], 67890);

    for (label, mut bad) in [
        ("pid zero", {
            let mut v = base();
            v["process"]["pid"] = serde_json::json!(0);
            v
        }),
        ("non-service receipt", {
            let mut v = base();
            v["service"] = serde_json::json!(false);
            v
        }),
        ("cancelled outcome", {
            let mut v = base();
            v["outcome"] = serde_json::json!({"kind": "cancelled"});
            v
        }),
    ] {
        let _ = &mut bad;
        std::fs::write(&file, bad.to_string()).unwrap();
        let out = run_cede(state.path(), &["inspect", ID, "--json"]);
        assert!(
            !out.status.success(),
            "{label} should fail receipt validation"
        );
    }
}

#[cfg(target_os = "linux")]
fn init_vm_host(root: &std::path::Path) -> (std::path::PathBuf, u64) {
    let gib = 1024u64 * 1024 * 1024;
    std::fs::create_dir_all(root.join("proc/self")).unwrap();
    let mem = "MemTotal: 33554432 kB\nMemAvailable: 12582912 kB\nShmem: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n";
    std::fs::write(root.join("proc/meminfo"), mem).unwrap();
    std::fs::write(root.join("proc/swaps"), "Filename\tType\n").unwrap();
    std::fs::write(root.join("proc/self/mountinfo"), "").unwrap();
    std::fs::write(root.join("test.json"), r#"{"budget_ms":60000}"#).unwrap();
    let cg = root.join("sys/fs/cgroup");
    write_cg(&cg, "", 0, 0, None);
    (cg, 12 * gib - cede::host_reserve_bytes(32 * gib))
}

#[cfg(target_os = "linux")]
fn add_fake_vm(root: &std::path::Path, sc: &str, sub: &str, a: u64, s: u64, pid: u32, cmd: &str) {
    let cg = root.join("sys/fs/cgroup");
    write_cg(&cg, &format!("machine.slice/{sc}"), a, s, Some(0));
    let pdir = cg.join("machine.slice").join(sc).join(sub);
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::write(pdir.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let p = root.join(format!("proc/{pid}"));
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(p.join("cmdline"), format!("{}\0", cmd.replace('|', "\0"))).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn status_reports_vm_memory_and_reduces_free_for_new_work() {
    let (state, fake) = (tempdir().unwrap(), tempdir().unwrap());
    let (root, mib, gib) = (fake.path(), 1024u64 * 1024, 1024u64 * 1024 * 1024);
    let (cg, spare) = init_vm_host(root);
    let nhm = &hm_json(state.path(), root)["host_memory"];
    assert_eq!(nhm["free_for_new_work_bytes"], spare);
    assert!(nhm.get("vm_held_bytes").is_none() && nhm.get("vms").is_none());
    let plain = String::from_utf8(run_hm(state.path(), root, &["status"])).unwrap();
    assert!(!plain.contains("Virtual machines:"));

    let (little, full, opaque) = (
        "machine-qemu-1-dev\\x2dvm.scope",
        "machine-qemu-2-full.scope",
        "machine-qemu-3-opaque.scope",
    );
    let c1 = "/usr/bin/qemu-system-x86_64|-machine|pc-q35|-m|size=6144M,slots=16,maxmem=12288M|-object|secret,data=DO_NOT_LEAK";
    add_fake_vm(root, little, "libvirt/emulator", 600, 200, 4242, c1);
    add_fake_vm(
        root,
        full,
        "",
        1536,
        512,
        4243,
        "/usr/libexec/qemu-kvm|-m|2G",
    );
    add_fake_vm(
        root,
        opaque,
        "",
        1024,
        0,
        4244,
        "/usr/bin/qemu-system-x86_64|-name|DO_NOT_LEAK_2",
    );
    let raw = String::from_utf8(run_hm(state.path(), root, &["status", "--json"])).unwrap();
    let hm = &serde_json::from_str::<serde_json::Value>(&raw).unwrap()["host_memory"];
    let held = 5344 * mib;
    assert!(!raw.contains("DO_NOT_LEAK") && hm["available_bytes"] == 12 * gib);
    assert_eq!(
        (
            hm["vm_held_bytes"].as_u64(),
            hm["free_for_new_work_bytes"].as_u64()
        ),
        (Some(held), Some(spare - held))
    );
    let vms = hm["vms"].as_array().unwrap();
    let by = |n| vms.iter().find(|v| v["name"] == n).unwrap();
    let (v1, v2, v3) = (by("dev-vm"), by("full"), by("opaque"));
    let triple = |v: &serde_json::Value| {
        (
            v["size_bytes"].as_u64(),
            v["used_bytes"].as_u64(),
            v["held_back_bytes"].as_u64(),
        )
    };
    assert_eq!(
        (vms.len(), triple(v1)),
        (3, (Some(6 * gib), Some(800 * mib), Some(held)))
    );
    assert_eq!(triple(v2), (Some(2 * gib), Some(2 * gib), Some(0)));
    assert_eq!(
        (triple(v3), v3["error"].is_string()),
        ((None, Some(gib), None), true)
    );
    let txt = String::from_utf8(run_hm(state.path(), root, &["status"])).unwrap();
    let blk = &txt[txt.find("Host memory:").unwrap()..];
    assert!(
        !txt.contains("DO_NOT_LEAK") && blk.lines().all(|l| l.chars().count() <= 80),
        "{blk}"
    );
    for w in [
        "Virtual machines: 5.2 GiB held back; cannot count 1.",
        "dev-vm, 800 MiB of 6 GiB used, 5.2 GiB held back",
        "full, 2 GiB of 2 GiB used, 0 bytes held back",
        "opaque, cannot count",
    ] {
        assert!(blk.contains(w), "missing {w}:\n{blk}");
    }
    for sc in [little, full] {
        std::fs::remove_dir_all(cg.join("machine.slice").join(sc)).unwrap();
    }
    let bhm = &hm_json(state.path(), root)["host_memory"];
    assert!(bhm.get("vm_held_bytes").is_none() && bhm["free_for_new_work_bytes"] == spare);
}

#[cfg(target_os = "linux")]
#[test]
fn status_vm_clamps_drops_empty_scope_and_reports_timeout() {
    let (state, fake) = (tempdir().unwrap(), tempdir().unwrap());
    let (root, (cg, spare)) = (fake.path(), init_vm_host(fake.path()));
    let (full, empty) = ("machine-qemu-2-full.scope", "machine-qemu-1-dev.scope");
    add_fake_vm(
        root,
        full,
        "",
        2100,
        100,
        4243,
        "/usr/libexec/qemu-kvm|-m|2048",
    );
    add_fake_vm(
        root,
        empty,
        "libvirt/emulator",
        0,
        0,
        4242,
        "/usr/bin/qemu-system-x86_64|-m|6G",
    );
    let ev = cg.join("machine.slice").join(empty).join("cgroup.events");
    std::fs::write(&ev, "populated 0\n").unwrap();
    let fhm = &hm_json(state.path(), root)["host_memory"];
    assert_eq!(
        (
            fhm["vm_held_bytes"].as_u64(),
            fhm["vms"].as_array().unwrap().len(),
            fhm["free_for_new_work_bytes"].as_u64()
        ),
        (Some(0), 1, Some(spare))
    );
    std::fs::write(&ev, "populated 1\n").unwrap();
    std::fs::write(
        root.join("test.json"),
        r#"{"budget_ms":3000,"delay_ms":2450}"#,
    )
    .unwrap();
    let thm = &hm_json(state.path(), root)["host_memory"];
    let tvms = thm["vms"].as_array().unwrap();
    assert!(thm["truncated"] == true && thm.get("vm_held_bytes").is_none() && tvms.len() == 2);
    assert!(
        tvms.iter()
            .all(|v| v["held_back_bytes"].is_null() && v["error"].is_string())
    );
}

#[test]
fn inspect_displays_and_validates_peak_memory_offline() {
    use serde_json::{Value, json};
    let (state, mib, big) = (tempdir().unwrap(), 1024u64 * 1024, 1_288_490_189u64);
    let dir = state.path().join("cede");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join(format!("{ID}.json"));
    let ok_out = json!({"kind": "exited", "code": 0});
    write_offline_receipt(&dir, ID, 100, 64 * mib, &ok_out);
    let base: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let check = |doc: &Value| {
        std::fs::write(&file, doc.to_string()).unwrap();
        let out = run_cede(state.path(), &["inspect", ID, "--json"]);
        (
            out.status.success(),
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        )
    };
    let mut extra = base.clone();
    extra["future_field"] = json!({"a": 1});
    assert!(check(&base).0 && check(&base).1.get("peak").is_none());
    assert!(check(&extra).0 && check(&extra).1.get("peak").is_none());
    let used = "1.2 GiB (1288490189 bytes)";
    let swap_txt = "and 64 MiB (67108864 bytes) of swap";
    for (peak, swap) in [
        (json!({"memory_bytes": big}), false),
        (json!({"memory_bytes": big, "swap_bytes": 0}), false),
        (json!({"memory_bytes": big, "swap_bytes": 64 * mib}), true),
        (json!({"memory_bytes": big, "at_least": true}), false),
        (json!({"memory_bytes": big, "own_bytes": 3 * mib}), false),
    ] {
        let mut rec = base.clone();
        rec["peak"] = peak.clone();
        let (ok, val) = check(&rec);
        let txt = String::from_utf8(run_cede(state.path(), &["inspect", ID]).stdout).unwrap();
        let how = if peak["at_least"] == true {
            "at least"
        } else {
            "up to"
        };
        let want = format!("Asked for 64 MiB (67108864 bytes), used {how} {used}");
        assert!(ok && val["peak"] == peak && txt.contains(&want) && txt.contains(swap_txt) == swap);
        let own_txt = "Without file cache, it held at least 3 MiB (3145728 bytes).";
        assert_eq!(txt.contains(own_txt), peak.get("own_bytes").is_some());
    }
    let mut adopted = base.clone();
    (adopted["service"], adopted["outcome"]) = (json!(true), json!({"kind": "uncollected"}));
    adopted["memory"]["limits"][0]["path"] = json!("/pool");
    adopted["boundary"] = json!({"kind": "inherited_cgroup", "cgroup": "/pool/cede-job.scope",
        "covers": ["command", "ordinary_children", "same_cgroup_processes", "shared_ancestor_cgroups"],
        "leaves_outside": ["other_cgroups"]});
    adopted["peak"] = json!({"memory_bytes": 40 * mib});
    assert!(check(&adopted).0);
    (adopted["service"], adopted["outcome"]) = (json!(false), ok_out);
    let mut deferred = base;
    (deferred["requested_bytes"], deferred["outcome"]) = (
        json!(200 * mib),
        json!({"kind": "deferred", "reason": "memory"}),
    );
    deferred["peak"] = json!({"memory_bytes": 40 * mib});
    assert!(!check(&adopted).0 && !check(&deferred).0);
}
