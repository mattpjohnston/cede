import json, os, shutil, signal, subprocess, tempfile
from pathlib import Path

verify = Path(__file__).resolve().parents[1] / "scripts/verify-cede"
with tempfile.TemporaryDirectory() as tmp:
    run_dir = Path(tmp)
    systemctl = run_dir / "systemctl"
    systemctl.write_text('#!/bin/sh\nif [ "$2" = show ]; then echo active; fi\n')
    systemctl.chmod(0o700)
    command = run_dir / os.fsdecode(b"job)\xff")
    command.symlink_to(shutil.which("sleep"))
    with subprocess.Popen([command, "30"], start_new_session=True) as job:
        try:
            comm, fields = Path(f"/proc/{job.pid}/stat").read_bytes().rsplit(b") ", 1)
            assert comm.endswith(b"(job)\xff"), comm
            record = {"pid": job.pid, "pgid": job.pid, "sid": job.pid, "start_ticks": int(fields.split()[19])}
            state = run_dir / "state.json"
            state.write_text(json.dumps({"jobs": {"job": record}, "service_slice": "test-stuck.slice"}))
            out = subprocess.run(
                [verify, "cleanup", "--run-dir", tmp], capture_output=True, timeout=15,
                env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}"},
            )
            assert out.returncode == 1 and out.stdout, out
            report = json.loads(out.stdout)
            assert report["ok"] is False and report["service_slice_state"] == "active", report
            assert state.is_file() and job.wait(timeout=1) == -signal.SIGTERM
            assert report["stopped_service"]["had_process"] is False, report
            assert report["stopped_jobs"]["job"]["signaled_pids"] == [job.pid], report
        finally:
            job.kill()
