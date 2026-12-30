import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def default_zerion_data_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "zerion"
    return Path.home() / ".local/share/zerion"


def native_roundtrip(host_bin: Path, data_dir: Path, cmd: str, payload: dict) -> dict:
    env = os.environ.copy()
    env["ZERION_DATA_DIR"] = str(data_dir)
    proc = subprocess.Popen(
        [str(host_bin)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    req = json.dumps({"id": "mig-1", "cmd": cmd, "payload": payload}).encode("utf-8")
    frame = struct.pack("<I", len(req)) + req
    out, err = proc.communicate(frame, timeout=20)
    if len(out) < 4:
        raise RuntimeError(f"Vault host returned short output: {err.decode('utf-8', 'ignore')}")
    resp_len = struct.unpack("<I", out[:4])[0]
    return json.loads(out[4:4 + resp_len].decode("utf-8"))


def verify_container_schema(vault_copy: Path) -> dict:
    raw = json.loads(vault_copy.read_text(encoding="utf-8"))
    ver = int(raw.get("version", 0))
    if ver not in (3, 4, 5, 6, 7, 8):
        raise RuntimeError(f"Unsupported vault container version: {ver}")
    for req_field in ("salt", "ciphertext"):
        if req_field not in raw or not raw[req_field]:
            raise RuntimeError(f"Vault container missing required field: {req_field}")
    return {
        "version": ver,
        "hardware_bound": bool(raw.get("hardware_bound", False)),
        "keyfile_bound": bool(raw.get("keyfile_bound", False)),
        "tpm_bound": bool(raw.get("tpm_bound", False)),
        "tpm_user_presence": bool(raw.get("tpm_user_presence", False)),
        "kdf_mem_kib": raw.get("kdf_mem_kib"),
    }


def main():
    src_root = Path(sys.argv[1]).resolve() if len(sys.argv) >= 2 else default_zerion_data_dir()
    host_bin = Path(sys.argv[2]).resolve() if len(sys.argv) >= 3 else None

    vault_orig = src_root / "vault" / "vault.zrn"
    if not vault_orig.is_file():
        legacy = src_root / "vault.zrn"
        if legacy.is_file():
            vault_orig = legacy
        else:
            print(f"No existing vault.zrn found under {src_root}")
            sys.exit(1)

    tracked = [vault_orig]
    for key_name in ("vault.tpm", "vault_up.tpm"):
        kp = src_root / "keys" / key_name
        if kp.is_file():
            tracked.append(kp)

    before_hashes = {p: sha256_file(p) for p in tracked}

    with tempfile.TemporaryDirectory(prefix="zerion-vault-migration-copy-") as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "vault").mkdir(parents=True, exist_ok=True)
        (tmp_root / "keys").mkdir(parents=True, exist_ok=True)

        vault_copy = tmp_root / "vault" / "vault.zrn"
        shutil.copy2(vault_orig, vault_copy)
        for kp in tracked[1:]:
            shutil.copy2(kp, tmp_root / "keys" / kp.name)

        meta = verify_container_schema(vault_copy)
        print("COPY_SCHEMA_VERIFIED:", json.dumps(meta))

        if host_bin and host_bin.is_file():
            st = native_roundtrip(host_bin, tmp_root, "vault_status", {})
            print("HOST_STATUS_ON_COPY:", json.dumps(st))
            pw = os.environ.get("ZERION_TEST_VAULT_PASSPHRASE")
            if pw:
                un = native_roundtrip(host_bin, tmp_root, "vault_unlock", {"passphrase": pw})
                print("HOST_UNLOCK_ON_COPY:", json.dumps({"ok": un.get("ok"), "error": un.get("error")}))

    after_hashes = {p: sha256_file(p) for p in tracked}
    if before_hashes != after_hashes:
        raise RuntimeError("CRITICAL: Original vault file hash changed during test")
    print("ORIGINAL_FILES_UNCHANGED_SHA256_VERIFIED:", len(tracked))


if __name__ == "__main__":
    main()
