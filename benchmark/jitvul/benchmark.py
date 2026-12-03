import argparse
import datetime
import json
import re
import shutil
import subprocess
import sys
import time
from collections import OrderedDict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from utils.log import setup_logger

log = setup_logger()

DEFAULT_DATASET = ROOT / "data" / "JitVul" / "benchmark.jsonl"
BENCH_DIR = ROOT / "benchmark" / "jitvul"
REPOS_DIR = BENCH_DIR / "repos"
OUT_ROOT = ROOT / "outputs" / "jitvul"
STATE_FILE = BENCH_DIR / "benchmark_results.jsonl"
REPORT_MD = BENCH_DIR / "reports.md"
IMAGE_NAME = "militech:latest"


def _docker_bin() -> str:
    if shutil.which("docker"):
        return "docker"
    if shutil.which("docker.exe"):
        return "docker.exe"
    raise RuntimeError("Docker CLI not found in PATH. Please install/start Docker Desktop.")


def _slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9_.-]+", "-", str(text).lower()).strip("-")
    return s or "target"


def _ensure_image(docker: str, rebuild: bool = False) -> None:
    if not rebuild:
        res = subprocess.run(
            [docker, "image", "inspect", IMAGE_NAME],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if res.returncode == 0:
            return

    log.info(f"Building Docker image {IMAGE_NAME}...")
    cmd = [docker, "build"]
    if rebuild:
        cmd.append("--no-cache")
    cmd.extend(["-t", IMAGE_NAME, "-f", str(ROOT / "docker" / "Dockerfile"), str(ROOT)])
    subprocess.run(cmd, check=True)


def _clone_and_checkout(url: str, project: str, commit: str) -> Path:
    REPOS_DIR.mkdir(parents=True, exist_ok=True)
    repo_dir = REPOS_DIR / _slugify(project)

    if not repo_dir.exists() or not (repo_dir / ".git").exists():
        if repo_dir.exists():
            shutil.rmtree(repo_dir, ignore_errors=True)
        log.info(f"Cloning {url} -> {repo_dir}")
        subprocess.run(
            ["git", "clone", "--filter=blob:none", url, str(repo_dir)],
            check=True,
        )

    log.info(f"Checking out {project} @ {commit[:10]}")
    # Fetch commit if missing in shallow/filtered clone
    chk = subprocess.run(
        ["git", "-C", str(repo_dir), "cat-file", "-e", f"{commit}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if chk.returncode != 0:
        subprocess.run(["git", "-C", str(repo_dir), "fetch", "origin", commit], check=False)

    subprocess.run(["git", "-C", str(repo_dir), "checkout", "-f", commit], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "clean", "-fdx"], check=True)
    return repo_dir


def _run_full_agents(docker: str, repo_dir: Path, out_dir: Path, container_name: str) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg_file = ROOT / "config" / "config.yml"
    if not cfg_file.exists():
        raise RuntimeError(f"Missing config file: {cfg_file}")

    # Remove stale container with same name if any
    subprocess.run(
        [docker, "rm", "-f", container_name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    cmd = [
        docker,
        "run",
        "--name",
        container_name,
        "--rm",
        "--cap-add=NET_ADMIN",
        "--cap-add=SYS_PTRACE",
        "--add-host=host.docker.internal:host-gateway",
        "-e",
        "PYTHONUNBUFFERED=1",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "PYTHONPATH=/app",
        "-e",
        f"CONTAINER_NAME={container_name}",
        "-v",
        f"{ROOT.resolve()}:/app:rw",
        "-v",
        f"{out_dir.resolve()}:/outputs:rw",
        "-v",
        f"{cfg_file.resolve()}:/app/config/config.yml:ro",
        "-v",
        f"{repo_dir.resolve()}:/host_repo:ro",
        IMAGE_NAME,
        "/host_repo",
    ]
    log.info(f"Running full 7-agent pipeline in container {container_name}...")
    proc = subprocess.run(cmd)
    return proc.returncode


def _collect_outputs(out_dir: Path, gt_entries: list[dict]) -> dict:
    gt_files = {
        str(e.get("file_name", "")).replace("\\", "/").strip().lower()
        for e in gt_entries
        if e.get("file_name")
    }

    report_dir = out_dir / "report"
    confirmed_dirs = sorted(report_dir.glob("vuln_*")) if report_dir.exists() else []
    approved_files = sorted((out_dir / "approved").glob("*.json")) if (out_dir / "approved").exists() else []
    disputed_files = sorted((out_dir / "disputed").glob("*.json")) if (out_dir / "disputed").exists() else []
    rejected_files = sorted((out_dir / "rejected").glob("*.json")) if (out_dir / "rejected").exists() else []

    confirmed_texts = []
    for d in confirmed_dirs:
        if d.is_dir():
            for f in d.rglob("*"):
                if f.is_file() and f.suffix.lower() in {".md", ".json", ".txt", ".yml"}:
                    try:
                        confirmed_texts.append(f.read_text(encoding="utf-8", errors="ignore").lower())
                    except Exception:
                        pass
        elif d.is_file():
            try:
                confirmed_texts.append(d.read_text(encoding="utf-8", errors="ignore").lower())
            except Exception:
                pass

    approved_texts = []
    for f in approved_files:
        try:
            approved_texts.append(f.read_text(encoding="utf-8", errors="ignore").lower())
        except Exception:
            pass

    def _matches_gt(texts: list[str]) -> bool:
        if not gt_files or not texts:
            return False
        joined = "\n".join(texts)
        return any(Path(gf).name in joined or gf in joined for gf in gt_files)

    confirmed_hit = _matches_gt(confirmed_texts)
    approved_hit = _matches_gt(approved_texts)

    metrics = {}
    metrics_path = out_dir / "cache" / "metrics.json"
    if metrics_path.exists():
        try:
            metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    return {
        "confirmed_reports": len(confirmed_dirs),
        "approved": len(approved_files),
        "disputed": len(disputed_files),
        "rejected": len(rejected_files),
        "confirmed_gt_hit": confirmed_hit,
        "approved_gt_hit": approved_hit,
        "total_cost": metrics.get("total_cost", 0.0),
    }


def _load_completed() -> dict[tuple[str, str], dict]:
    completed = {}
    if STATE_FILE.exists():
        for line in STATE_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                completed[(rec.get("url", ""), rec.get("commit", ""))] = rec
            except Exception:
                pass
    return completed


def _save_record(record: dict) -> None:
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    with open(STATE_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    _render_report()


def _render_report() -> None:
    completed = _load_completed()
    if not completed:
        return
    records = list(completed.values())
    total = len(records)
    confirmed_any = sum(1 for r in records if r.get("confirmed_reports", 0) > 0)
    confirmed_hits = sum(1 for r in records if r.get("confirmed_gt_hit"))
    approved_hits = sum(1 for r in records if r.get("approved_gt_hit"))
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        "# JitVul Full-Pipeline Benchmark Report",
        "",
        f"- **Last updated:** `{now_str}`",
        f"- **Evaluated targets (repo @ commit):** {total}",
        f"- **Targets with confirmed PoV reports:** {confirmed_any}/{total} ({confirmed_any / total * 100:.1f}%)",
        f"- **Confirmed GT File Hit:** {confirmed_hits}/{total} ({confirmed_hits / total * 100:.1f}%)",
        f"- **Approved GT File Hit:** {approved_hits}/{total} ({approved_hits / total * 100:.1f}%)",
        "",
        "| # | Project | Commit | CVEs | Confirmed | Approved | GT Hit (PoV) | Elapsed (s) | Status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]

    for idx, r in enumerate(records, 1):
        cves = ", ".join(r.get("cves", [])[:3]) or "-"
        if len(r.get("cves", [])) > 3:
            cves += ", ..."
        hit = "YES" if r.get("confirmed_gt_hit") else ("APPROVED" if r.get("approved_gt_hit") else "NO")
        lines.append(
            f"| {idx} | {r.get('project')} | `{str(r.get('commit', ''))[:8]}` | {cves} | "
            f"{r.get('confirmed_reports', 0)} | {r.get('approved', 0)} | {hit} | "
            f"{r.get('elapsed_sec', 0.0):.1f} | {r.get('status', 'UNKNOWN')} |"
        )

    lines.append("")
    REPORT_MD.write_text("\n".join(lines), encoding="utf-8")


def _load_targets(dataset_path: Path, project_filter: str | None, cve_filter: str | None, cwe_filter: str | None):
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    targets: OrderedDict[tuple[str, str], dict] = OrderedDict()
    with open(dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            url = (row.get("project_url") or "").strip()
            commit = (row.get("vulnerable_commit_id") or "").strip()
            project = (row.get("project") or url.rstrip("/").split("/")[-1]).strip()
            cve = str(row.get("cve") or "").strip()
            cwes = [str(c) for c in (row.get("cwe") or [])]

            if not url or not commit:
                continue
            if project_filter and project_filter.lower() not in project.lower() and project_filter.lower() not in url.lower():
                continue
            if cve_filter and cve_filter.lower() not in cve.lower():
                continue
            if cwe_filter and not any(cwe_filter.lower() in c.lower() for c in cwes):
                continue

            key = (url, commit)
            if key not in targets:
                targets[key] = {"project": project, "url": url, "commit": commit, "entries": []}
            targets[key]["entries"].append(row)

    return list(targets.values())


def main():
    parser = argparse.ArgumentParser(description="Run full 7-agent Militech benchmark on JitVul")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET, help="Path to JitVul benchmark.jsonl")
    parser.add_argument("--project", default=None, help="Filter by project name or URL substring")
    parser.add_argument("--cve", default=None, help="Filter by CVE ID substring")
    parser.add_argument("--cwe", default=None, help="Filter by CWE ID substring")
    parser.add_argument("--limit", type=int, default=None, help="Max number of unique (repo, commit) targets to run")
    parser.add_argument("--rebuild", action="store_true", help="Rebuild militech:latest Docker image")
    parser.add_argument("--no-resume", action="store_true", help="Re-run targets already in benchmark_results.jsonl")
    parser.add_argument("--dry-run", action="store_true", help="List matched targets without running")
    args = parser.parse_args()

    targets = _load_targets(args.dataset, args.project, args.cve, args.cwe)
    if args.limit is not None and args.limit > 0:
        targets = targets[: args.limit]

    log.info(f"Matched {len(targets)} unique (repo, commit) target(s) from {args.dataset}")
    if not targets:
        return

    if args.dry_run:
        for i, t in enumerate(targets, 1):
            cves = sorted({str(e.get("cve", "")) for e in t["entries"] if e.get("cve")})
            files = sorted({str(e.get("file_name", "")) for e in t["entries"] if e.get("file_name")})
            print(f"{i:3d}. {t['project']} @ {t['commit'][:10]} | CVEs={cves} | files={files}")
        return

    docker = _docker_bin()
    _ensure_image(docker, rebuild=args.rebuild)
    completed = {} if args.no_resume else _load_completed()

    for idx, t in enumerate(targets, 1):
        url = t["url"]
        commit = t["commit"]
        project = t["project"]
        entries = t["entries"]

        if (url, commit) in completed:
            log.info(f"[{idx}/{len(targets)}] Skipping already completed {project} @ {commit[:8]}")
            continue

        tag = f"{_slugify(project)}-{commit[:8]}"
        out_dir = OUT_ROOT / tag
        container_name = f"militech-jitvul-{tag}"
        cves = sorted({str(e.get("cve", "")) for e in entries if e.get("cve")})

        log.info(f"[{idx}/{len(targets)}] Starting {project} @ {commit[:8]} (CVEs: {cves})")
        start = time.time()
        status = "DONE"
        rc = -1

        try:
            repo_dir = _clone_and_checkout(url, project, commit)
            rc = _run_full_agents(docker, repo_dir, out_dir, container_name)
            if rc != 0:
                status = f"EXIT_{rc}"
        except Exception as e:
            log.error(f"Failed {project} @ {commit[:8]}: {e}")
            status = "ERROR"

        elapsed = time.time() - start
        summary = _collect_outputs(out_dir, entries)
        if status == "DONE" and summary["confirmed_gt_hit"]:
            status = "CONFIRMED_HIT"
        elif status == "DONE" and summary["confirmed_reports"] > 0:
            status = "CONFIRMED_OTHER"
        elif status == "DONE":
            status = "NO_CONFIRMED"

        record = {
            "project": project,
            "url": url,
            "commit": commit,
            "cves": cves,
            "gt_files": sorted({str(e.get("file_name", "")) for e in entries if e.get("file_name")}),
            "exit_code": rc,
            "elapsed_sec": round(elapsed, 2),
            "status": status,
            "outputs_dir": str(out_dir),
            "timestamp": datetime.datetime.now().isoformat(),
            **summary,
        }
        _save_record(record)
        log.info(
            f"[{idx}/{len(targets)}] Finished {project} @ {commit[:8]} -> {status} "
            f"(confirmed={summary['confirmed_reports']}, approved={summary['approved']}, {elapsed:.1f}s)"
        )

    log.info(f"JitVul benchmark complete. Report: {REPORT_MD}")


if __name__ == "__main__":
    main()

