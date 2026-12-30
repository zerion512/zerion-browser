import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def start_udp_dns_trap():
    hits = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.25)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
                hits.append({"from": addr[0], "bytes": len(data)})
            except socket.timeout:
                continue
            except OSError:
                break

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    return port, hits, stop, sock


def capture_cold_boot_packets(binary: Path, seconds: int = 20) -> dict:
    tshark = shutil.which("tshark")
    with tempfile.TemporaryDirectory(prefix="zerion-coldboot-", ignore_cleanup_errors=True) as profile_dir:
        cap_file = Path(profile_dir) / "coldboot.pcapng"
        tshark_proc = None
        if tshark:
            tshark_proc = subprocess.Popen(
                [tshark, "-a", f"duration:{seconds + 3}", "-w", str(cap_file)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(1.5)

        browser_proc = subprocess.Popen(
            [str(binary), "-profile", profile_dir, "-no-remote", "about:blank"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(seconds)
        browser_proc.terminate()
        try:
            browser_proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            browser_proc.kill()

        if tshark_proc:
            tshark_proc.wait(timeout=15)
            dns53 = subprocess.run(
                [tshark, "-r", str(cap_file), "-Y", "udp.port == 53 || tcp.port == 53"],
                text=True,
                capture_output=True,
            ).stdout.strip()
            stun = subprocess.run(
                [tshark, "-r", str(cap_file), "-Y", "stun || dtls"],
                text=True,
                capture_output=True,
            ).stdout.strip()
            v6 = subprocess.run(
                [tshark, "-r", str(cap_file), "-Y", "ipv6 && !icmpv6"],
                text=True,
                capture_output=True,
            ).stdout.strip()
            return {
                "captured": True,
                "udp_tcp_53_lines": len(dns53.splitlines()) if dns53 else 0,
                "stun_webrtc_lines": len(stun.splitlines()) if stun else 0,
                "ipv6_non_icmp_lines": len(v6.splitlines()) if v6 else 0,
            }
        return {"captured": False, "reason": "tshark not installed on host"}


def verify_dead_proxy_fail_closed(binary: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="zerion-deadproxy-", ignore_cleanup_errors=True) as profile_dir:
        user_js = Path(profile_dir) / "user.js"
        user_js.write_text(
            'user_pref("network.proxy.type", 1);\n'
            'user_pref("network.proxy.socks", "127.0.0.1");\n'
            'user_pref("network.proxy.socks_port", 1);\n'
            'user_pref("network.proxy.socks_version", 5);\n'
            'user_pref("network.proxy.socks_remote_dns", true);\n'
            'user_pref("network.proxy.failover_direct", false);\n'
            'user_pref("network.proxy.no_proxies_on", "");\n',
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [str(binary), "-profile", profile_dir, "-no-remote", "-headless", "https://example.com"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            rc = proc.wait(timeout=8)
            return {"executed": True, "exit_code": rc, "timed_out": False}
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
            return {"executed": True, "exit_code": None, "timed_out": True}


def main():
    if len(sys.argv) < 2:
        print("Usage: security_verify.py <path-to-compiled-zerion.exe>")
        print("Manual live comparison targets after automated checks:")
        print("  1. https://browserleaks.com/dns (Quad9 DoH and VPN DNS modes)")
        print("  2. https://browserleaks.com/dns , /webrtc , /ip , /canvas , /webgl , /fonts")
        print("  3. https://coveryourtracks.eff.org/")
        sys.exit(2)

    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        print(f"Compiled binary not found: {binary}")
        sys.exit(1)

    report = {
        "binary": str(binary),
        "cold_boot_pcap": capture_cold_boot_packets(binary),
        "dead_proxy_test": verify_dead_proxy_fail_closed(binary),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
