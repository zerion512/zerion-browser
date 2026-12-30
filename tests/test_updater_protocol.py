# SPDX-License-Identifier: MIT
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPDATER_BIN = ROOT / "zerion-updater/target/release/zerion-updater.exe"


def rpc(proc, req: dict) -> dict:
    body = json.dumps(req).encode("utf-8")
    proc.stdin.write(struct.pack("<I", len(body)) + body)
    proc.stdin.flush()
    hdr = proc.stdout.read(4)
    if len(hdr) != 4:
        raise RuntimeError("Updater closed stdout unexpectedly")
    size = struct.unpack("<I", hdr)[0]
    raw = proc.stdout.read(size)
    return json.loads(raw.decode("utf-8"))


def main():
    if not UPDATER_BIN.is_file():
        print(f"SKIP: {UPDATER_BIN} not built yet")
        sys.exit(0)
    proc = subprocess.Popen(
        [str(UPDATER_BIN)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        st = rpc(proc, {"id": "t-1", "cmd": "updater_status", "payload": {}})
        assert st.get("ok") is True, f"updater_status failed: {st}"
        data = st["data"]
        assert data.get("current_version") == "4.0.6", f"unexpected version: {data}"
        assert data.get("repo") == "zerion512/zerion-browser", f"unexpected repo: {data}"
        bad = rpc(proc, {"id": "t-2", "cmd": "unknown_cmd", "payload": {}})
        assert bad.get("ok") is False
        print("LIVE_UPDATER_BINARY: PASSED | version=4.0.6 | signing_keys_configured=", data.get("signing_keys_configured"))
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)


if __name__ == "__main__":
    main()
