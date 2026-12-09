import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


SENSITIVE_PATHS = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "/proc/self/environ",
    "/root/.ssh",
)

STRACE_RE = re.compile(r"^(\d+)\s+(execve|openat|connect)\((.*)\)\s+=\s+(-?\d+)")

CRASH_RE = re.compile(
    r"(ERROR:\s*(?:Address|UndefinedBehavior|Memory)Sanitizer[^\n]*"
    r"|runtime error:[^\n]*"
    r"|Segmentation fault[^\n]*)",
    re.I,
)


# Capture tracked git state of target repo before and after running PoV
def _git_snap(repo: str) -> str:
    p1 = subprocess.run(
        ["git", "-C", repo, "status", "--porcelain", "--untracked-files=no"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    p2 = subprocess.run(
        ["git", "-C", repo, "diff", "--no-ext-diff"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return (p1.stdout or "") + "\n" + (p2.stdout or "")


# Extract OS crash signal and ASan/UBSan header + top stack frames, or None if no crash
def _extract_crash(rc: int, out: str) -> dict | None:
    sig = -rc if rc < 0 else (rc - 128 if rc > 128 else None)
    sig_name = None

    if sig in (4, 6, 7, 8, 11):
        try:
            sig_name = signal.Signals(sig).name
        except ValueError:
            sig_name = f"SIG{sig}"

    m = CRASH_RE.search(out)
    if not sig_name and not m:
        return None

    frames = [ln.strip() for ln in out.splitlines() if re.match(r"^\s*#[0-3]\s+0x", ln)][:4]
    return {
        "signal": sig_name,
        "sanitizer": m.group(1).strip() if m else None,
        "frames": frames,
    }


# Parse strace -f output; separate harness PID from child/target PIDs and collect OS/network events
def _parse_strace(text: str, repo: str, explicit_pid: int | None = None) -> dict:
    harness_pid = None
    target_pids = {explicit_pid} if explicit_pid else set()
    ev = {"execve": set(), "sensitive_opens": set(), "connects": set(), "target_pids": []}

    for line in text.splitlines():
        m = STRACE_RE.match(line.strip())
        if not m:
            continue

        pid, sc, args, ret = int(m.group(1)), m.group(2), m.group(3), int(m.group(4))
        if harness_pid is None and explicit_pid is None:
            harness_pid = pid

        if sc == "execve" and ret == 0:
            pm = re.match(r'"([^"]+)"', args)
            if pm:
                exe = pm.group(1)
                if pid != harness_pid and (repo in exe or "/outputs/build" in exe):
                    target_pids.add(pid)
                if pid != harness_pid:
                    ev["execve"].add((pid in target_pids, exe))

        elif sc == "openat" and ret >= 0:
            pm = re.search(r'"([^"]+)"', args)
            if pm and any(pm.group(1).startswith(sp) for sp in SENSITIVE_PATHS):
                from_target = pid in target_pids or (harness_pid is not None and pid != harness_pid)
                ev["sensitive_opens"].add((from_target, pm.group(1)))

        elif sc == "connect":
            am = re.search(r'sin_port=htons\((\d+)\).*?inet_addr\("([^"]+)"\)', args)
            if am:
                from_target = pid in target_pids or (harness_pid is not None and pid != harness_pid)
                ev["connects"].add((from_target, f"{am.group(2)}:{am.group(1)}"))

    ev["target_pids"] = sorted(target_pids)
    return ev


# Kill an entire spawned process group cleanly so no child server leaks between runs
def _kill_proc(proc: subprocess.Popen):
    if os.name != "nt":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        try:
            proc.kill()
        except OSError:
            pass


# Run one isolated execution of `script --mode <benign|attack>` under optional strace
def _run_mode(script: str, mode: str, repo: str, timeout: int, target_pid: int | None) -> dict:
    has_strace = bool(shutil.which("strace")) and os.name != "nt"
    trace_file = tempfile.mktemp(prefix=f"poc_{mode}_", suffix=".strace") if has_strace else None

    cmd = [sys.executable, script, "--mode", mode]
    if has_strace and not target_pid:
        cmd = ["strace", "-f", "-e", "trace=execve,openat,connect", "-s", "256", "-o", trace_file] + cmd

    attach_proc = None
    if has_strace and target_pid:
        attach_proc = subprocess.Popen(
            ["strace", "-f", "-p", str(target_pid), "-e", "trace=execve,openat,connect", "-s", "256", "-o", trace_file],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    t0 = time.perf_counter()
    kw = {"start_new_session": True} if os.name != "nt" else {}
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)
    timed_out = False

    try:
        out, _ = proc.communicate(timeout=timeout)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out, rc = True, 124
        _kill_proc(proc)
        out, _ = proc.communicate()
    finally:
        _kill_proc(proc)
        if attach_proc:
            attach_proc.terminate()
            try:
                attach_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                attach_proc.kill()

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    events = {"execve": set(), "sensitive_opens": set(), "connects": set(), "target_pids": []}

    if trace_file and Path(trace_file).exists():
        events = _parse_strace(Path(trace_file).read_text(errors="replace"), repo, target_pid)
        Path(trace_file).unlink(missing_ok=True)

    return {
        "exit_code": rc,
        "timed_out": timed_out,
        "elapsed_ms": elapsed_ms,
        "crash": _extract_crash(rc, out or ""),
        "output_tail": (out or "")[-1500:],
        "_events": events,
    }


# Run differential verification: benign -> attack_1 -> attack_2, and compute OS/behavior delta
def verify(script: str, repo: str, repeat: int = 2, timeout: int = 30, target_pid: int | None = None) -> dict:
    before = _git_snap(repo)
    benign = _run_mode(script, "benign", repo, timeout, target_pid)
    attacks = [_run_mode(script, "attack", repo, timeout, target_pid) for _ in range(max(1, repeat))]
    after = _git_snap(repo)

    be = benign.pop("_events")
    a1_ev = attacks[0]["_events"]
    a2 = attacks[1] if len(attacks) > 1 else attacks[0]
    a2_ev = a2["_events"]

    def _diff(ev_set, key):
        return [{"from_target": t, "value": v} for t, v in sorted(ev_set[key] - be[key])]

    delta = {
        "new_execve": _diff(a1_ev, "execve"),
        "new_sensitive_opens": _diff(a1_ev, "sensitive_opens"),
        "new_connects": _diff(a1_ev, "connects"),
        "target_pids": a1_ev["target_pids"],
    }

    reproducible = (
        attacks[0]["exit_code"] == a2["exit_code"]
        and attacks[0]["timed_out"] == a2["timed_out"]
        and bool(attacks[0]["crash"]) == bool(a2["crash"])
        and (a1_ev["execve"] - be["execve"]) == (a2_ev["execve"] - be["execve"])
        and (a1_ev["sensitive_opens"] - be["sensitive_opens"]) == (a2_ev["sensitive_opens"] - be["sensitive_opens"])
        and (a1_ev["connects"] - be["connects"]) == (a2_ev["connects"] - be["connects"])
        and (attacks[0]["output_tail"] != benign["output_tail"]) == (a2["output_tail"] != benign["output_tail"])
    )

    for a in attacks:
        a.pop("_events", None)

    combined = benign["output_tail"] + "\n" + attacks[0]["output_tail"]
    mode_supported = "unrecognized arguments: --mode" not in combined

    return {
        "repo_clean": before == after,
        "mode_supported": mode_supported,
        "reproducible": reproducible,
        "benign": benign,
        "attack_1": attacks[0],
        "attack_2": a2,
        "delta": delta,
    }


def main():
    ap = argparse.ArgumentParser(description="Independent differential PoV verifier for benign vs attack runs.")
    ap.add_argument("--script", required=True, help="Path to PoV script supporting --mode benign|attack")
    ap.add_argument("--repo", default="/data", help="Path to target repository")
    ap.add_argument("--repeat", type=int, default=2, help="Number of attack runs to check reproducibility")
    ap.add_argument("--timeout", type=int, default=30, help="Per-run timeout in seconds")
    ap.add_argument("--target-pid", type=int, default=None, help="Optional running target service PID to strace")
    args = ap.parse_args()

    res = verify(
        args.script,
        args.repo,
        repeat=args.repeat,
        timeout=args.timeout,
        target_pid=args.target_pid,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
