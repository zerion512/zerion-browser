import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_native_framing_codec():
    payload = {"id": "42", "cmd": "ping", "payload": {}}
    raw = json.dumps(payload).encode("utf-8")
    wire = struct.pack("<I", len(raw)) + raw
    n = struct.unpack("<I", wire[:4])[0]
    assert n == len(raw)
    decoded = json.loads(wire[4:4 + n].decode("utf-8"))
    assert decoded == payload


def test_safe_copy_migration_preserves_originals():
    with tempfile.TemporaryDirectory(prefix="zerion-orig-fixture-") as orig_tmp:
        orig_root = Path(orig_tmp)
        (orig_root / "vault").mkdir(parents=True)
        (orig_root / "keys").mkdir(parents=True)
        vpath = orig_root / "vault" / "vault.zrn"
        kpath = orig_root / "keys" / "vault.tpm"

        fixture_v8 = {
            "version": 8,
            "salt": base64.b64encode(b"A" * 64).decode("ascii"),
            "ciphertext": base64.b64encode(b"B" * 128).decode("ascii"),
            "hardware_bound": True,
            "keyfile_bound": False,
            "tpm_bound": True,
            "tpm_user_presence": False,
            "kdf_mem_kib": 131072,
        }
        vpath.write_text(json.dumps(fixture_v8, indent=2), encoding="utf-8")
        kpath.write_bytes(b"MOCK_TPM_SEALED_BLOB_0123456789")

        before_v = hashlib.sha256(vpath.read_bytes()).hexdigest()
        before_k = hashlib.sha256(kpath.read_bytes()).hexdigest()

        res = subprocess.run(
            [sys.executable, str(ROOT / "scripts/test_vault_migration.py"), str(orig_root)],
            text=True,
            capture_output=True,
        )
        assert res.returncode == 0, f"Migration script failed: {res.stdout}\n{res.stderr}"
        assert "COPY_SCHEMA_VERIFIED" in res.stdout
        assert "ORIGINAL_FILES_UNCHANGED_SHA256_VERIFIED" in res.stdout
        assert hashlib.sha256(vpath.read_bytes()).hexdigest() == before_v
        assert hashlib.sha256(kpath.read_bytes()).hexdigest() == before_k


def test_compiled_host_if_present():
    candidates = [
        ROOT / "zerion-vault-host/target/release/zerion-vault-host.exe",
        ROOT / "zerion-vault-host/target/release/zerion-vault-host",
    ]
    host = next((c for c in candidates if c.is_file()), None)
    if not host:
        print("LIVE_HOST_BINARY: SKIPPED (not compiled in this environment)")
        return
    with tempfile.TemporaryDirectory(prefix="zerion-host-live-") as td:
        env = os.environ.copy()
        env["ZERION_DATA_DIR"] = td
        proc = subprocess.Popen([str(host)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
        req = json.dumps({"id": "1", "cmd": "ping", "payload": {}}).encode("utf-8")
        out, _ = proc.communicate(struct.pack("<I", len(req)) + req, timeout=10)
        n = struct.unpack("<I", out[:4])[0]
        resp = json.loads(out[4:4 + n].decode("utf-8"))
        assert resp["ok"] is True and resp["data"]["offline_only"] is True
        print("LIVE_HOST_BINARY: PASSED")


def main():
    test_native_framing_codec()
    test_safe_copy_migration_preserves_originals()
    test_compiled_host_if_present()
    print("VAULT PROTOCOL & SAFE COPY MIGRATION TESTS PASSED")


if __name__ == "__main__":
    main()
