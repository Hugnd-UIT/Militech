import json
from pathlib import Path
from agents.base import BaseAgent
from models.provider import OpenAI


class RepoBuilderAgent(BaseAgent):
    def __init__(self, sandbox=None, config_path=None, provider_cls=OpenAI):
        
        # Initialize base agent
        super().__init__(
            name="repo-builder",
            sandbox=sandbox,
            config_path=config_path,
            provider_cls=provider_cls,
        )

    def manifest(self, repo_path):
        manifest_names = {
            "Makefile", "makefile", "GNUmakefile",
            "CMakeLists.txt", "configure.ac", "configure.in", "configure",
            "meson.build", "build.ninja", "build.sh",
            "package.json", "setup.py", "pyproject.toml", "requirements.txt",
            "Cargo.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
            "composer.json", "Gemfile", "build.zig", "mix.exs",
        }
        skip_dirs = {".git", "node_modules", "venv", ".venv", "test", "tests", "docs", "vendor"}

        def _is_manifest(name):
            return name in manifest_names or name.endswith((".csproj", ".sln"))

        found = []
        if self.sandbox:
            code, out = self.execute(f"find {repo_path} -maxdepth 2 -type f 2>/dev/null")
            if code == 0:
                prefix = str(repo_path).rstrip("/") + "/"
                for line in out.splitlines():
                    raw = line.strip()
                    rel = raw[len(prefix):] if raw.startswith(prefix) else raw
                    parts = rel.split("/")
                    if any(p in skip_dirs for p in parts[:-1]):
                        continue
                    if parts and _is_manifest(parts[-1]):
                        found.append(rel)
                return sorted(set(found))

        target = Path(repo_path).resolve()
        if target.exists():
            for p in target.rglob("*"):
                if not p.is_file():
                    continue
                rel_parts = p.relative_to(target).parts
                if len(rel_parts) > 2 or any(d in skip_dirs for d in rel_parts[:-1]):
                    continue
                if _is_manifest(p.name):
                    found.append("/".join(rel_parts))
        return sorted(set(found))

    def run(self, repo_path, build_script="/outputs/build/build.sh", status_file="/outputs/build/status.json", task_hint=None):
        # Reset memory
        self.memory.clear()
        self.step = 0
        self.cmd_history = []

        manifests = self.manifest(repo_path)

        # Build prompt
        initial_task = self.render(
            self.user_prompt,
            repo=str(repo_path),
            manifests=", ".join(manifests) if manifests else "none detected",
            build_script=str(build_script),
            status_file=str(status_file),
        )

        if task_hint:
            initial_task += f"\n\n## Note\n{task_hint}\n"

        self.messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": initial_task},
        ]

        def finish(thought, reply):
            extracted = self.extract_json(reply)
            if not extracted and status_file:
                _, raw = self.execute(f"cat {status_file} 2>/dev/null")
                if raw:
                    extracted = self.extract_json(raw)
                    
            if extracted and isinstance(extracted, dict):
                if self.sandbox and status_file:
                    payload = json.dumps(extracted, indent=2, ensure_ascii=False)
                    self.execute(f"mkdir -p $(dirname {status_file}) && cat << '__MILITECH_EOF__' > {status_file}\n{payload}\n__MILITECH_EOF__")
                self.log_action("finish")
                self.log(thought=thought, action="finish", observation="Repo builder completed")
                return True, extracted
            
            return False, None

        return self.loop(finish=finish, default=False)

    # Explain why the target failed to build
    def explain(self):
        query = (
            "The repository build failed or could not be completed. "
            "Please explain concisely why the target failed to build, "
            "what specific errors or missing dependencies occurred, and "
            "what is needed to make it build successfully."
        )
        if not self.messages:
            self.messages = [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": query},
            ]
        else:
            self.messages.append({"role": "user", "content": query})

        reply = self.call(self.messages)
        return reply


__all__ = ["RepoBuilderAgent"]