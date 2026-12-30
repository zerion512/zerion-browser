import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def run(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True)


def gpg_env():
    env = os.environ.copy()
    if not shutil.which("gpg"):
        git_bin = Path(r"C:\Program Files\Git\usr\bin")
        if (git_bin / "gpg.exe").is_file():
            env["PATH"] = str(git_bin) + os.pathsep + env.get("PATH", "")
    return env


def verify_git_repo(repo_dir: Path, expected_tag: str, allowed_keys: list[str]) -> str:
    if not (repo_dir / ".git").exists():
        raise RuntimeError(f"Not a git repository: {repo_dir}")
    env = gpg_env()
    rev = run(["git", "rev-parse", f"{expected_tag}^{{commit}}"], cwd=repo_dir, env=env)
    if rev.returncode != 0:
        raise RuntimeError(f"Tag '{expected_tag}' not found: {rev.stderr.strip()}")
    commit_sha = rev.stdout.strip()
    sig = run(["git", "verify-tag", "--raw", expected_tag], cwd=repo_dir, env=env)
    if sig.returncode != 0:
        raise RuntimeError(f"GPG verification failed for '{expected_tag}':\n{sig.stderr.strip()}")
    raw_status = sig.stderr + "\n" + sig.stdout
    if "VALIDSIG" not in raw_status:
        raise RuntimeError(f"Missing VALIDSIG for tag '{expected_tag}'")
    if allowed_keys and not any(k.upper() in raw_status.upper() for k in allowed_keys):
        raise RuntimeError(f"Tag '{expected_tag}' signer mismatch")
    head = run(["git", "rev-parse", "HEAD"], cwd=repo_dir, env=env)
    if head.returncode != 0 or head.stdout.strip() != commit_sha:
        raise RuntimeError(f"HEAD does not match tag '{expected_tag}'")
    return commit_sha


def main():
    repo_root = Path(__file__).resolve().parent.parent
    manifest = json.loads((repo_root / "build.json").read_text(encoding="utf-8"))
    if len(sys.argv) < 2:
        print("Usage: verify_upstream.py <source-dir>")
        sys.exit(2)
    src_dir = Path(sys.argv[1]).resolve()
    tag = manifest["source"]["tag"]
    commit = verify_git_repo(src_dir, tag, manifest["source"]["signers"])
    print(f"VERIFIED tag={tag} commit={commit}")


if __name__ == "__main__":
    main()
