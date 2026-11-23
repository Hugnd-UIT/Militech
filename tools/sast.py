import json
import os
import shutil
import subprocess
from pathlib import Path

from utils.skip import is_non_prod

CONFIGS = (
    "p/security-audit",
    "p/cwe-top-25",
)

EXCLUDES = (
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    "test",
    "tests",
    "example",
    "examples",
    "fixture",
    "fixtures",
    "mock",
    "docs",
)


def out(repo_path: str | Path) -> Path:
    repo = Path(repo_path).resolve()
    return Path("outputs") / repo.name / "sast" / "findings.json"


def scan(
    repo_path: str | Path,
    out_path: str | Path | None = None,
    configs: tuple[str, ...] = CONFIGS,
    timeout: int = 120,
) -> dict:
    """Run Semgrep scan on repo_path and return/write its full default JSON output."""
    repo = Path(repo_path).resolve()
    if not repo.exists() or not shutil.which("semgrep"):
        return {}

    cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--no-git-ignore"]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    for ex in EXCLUDES:
        cmd.extend(["--exclude", ex])
    cmd.append(".")

    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        data = json.loads(proc.stdout or "{}")
    except Exception:
        return {}

    if isinstance(data, dict) and isinstance(data.get("results"), list):
        data["results"] = [
            r for r in data["results"]
            if not is_non_prod(str(r.get("path") or ""))
        ]

    target_out = Path(out_path) if out_path is not None else out(repo)
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    return data if isinstance(data, dict) else {}


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m tools.sast <repo_path> [out_path]")
        sys.exit(1)
    res = scan(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    print(f"Saved {len(res.get('results', []))} findings")


__all__ = ["CONFIGS", "out", "scan"]
