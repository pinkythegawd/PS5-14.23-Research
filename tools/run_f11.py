#!/usr/bin/env python3
"""One-command automation for the F11 cross-object reclaim campaign.

Runs on your PC (the machine on the same LAN as the PS5). It:
  1. Detects / accepts the PC's LAN IP (what you put in PS5 DNS settings)
  2. Starts tools/browser_runner/dns_hijack.py  (UDP 53)   -> hijacks
     ps5.np.playstation.net / manuals.playstation.net to that IP
  3. Starts tools/browser_runner/serve.py       (TCP 443)  -> serves
     launcher.html + probes/fw1423/f11-cross-object-reclaim.html,
     captures beacons into tools/browser_runner/beacon_logs/*.jsonl
  4. Waits while you drive the console:
       PS5 -> Settings -> Network -> Internet -> Advanced -> Manual DNS = <PC IP>
       PS5 -> User's Guide -> accept cert warning -> /launcher.html -> [f11]
  5. Watches the live beacon log for 'F11-VERDICT LEAK' or 'F11-VERDICT CLEAN',
     prints a summary of every F11-* phase beacon, then tears both servers down.

Usage:
    sudo python3 tools/run_f11.py                 # auto-detect LAN IP, 5-min window
    sudo python3 tools/run_f11.py --ip 192.168.1.50 --timeout 600
    python3 tools/run_f11.py --no-dns             # if DNS is already pointed at you

Requires root (or CAP_NET_BIND_SERVICE) for ports 53 and 443.
Exit codes: 0 = verdict received, 1 = timeout/crashed without verdict, 2 = setup error.
"""

import argparse
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent          # repo root
RUNNER = ROOT / "tools" / "browser_runner"
BEACON_DIR = RUNNER / "beacon_logs"

VERDICT_RE = re.compile(r"F11-VERDICT\s+(LEAK|CLEAN)")
PHASE_RE = re.compile(r"(F11-[A-Za-z0-9_-]+)")


def detect_lan_ip():
    """Best-effort: primary non-loopback IPv4 of this machine."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))       # no packets actually sent
        return s.getsockname()[0]
    except OSError:
        pass
    finally:
        s.close()
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True)
        for ip in out.split():
            if ip.count(".") == 3 and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return None


def port_free(proto, port):
    sock = socket.socket(
        socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    try:
        if proto == "tcp":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
        else:
            sock.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def snapshot_logs():
    """Map jsonl/log files -> current size so we only read new lines."""
    snaps = {}
    if BEACON_DIR.exists():
        for f in BEACON_DIR.iterdir():
            if f.suffix in (".jsonl", ".log"):
                snaps[f] = f.stat().st_size
    return snaps


def new_beacons(snaps):
    """Yield (file, line) for beacon lines written since the snapshot."""
    if not BEACON_DIR.exists():
        return
    for f in sorted(BEACON_DIR.iterdir()):
        if f.suffix not in (".jsonl", ".log"):
            continue
        try:
            size = f.stat().st_size
        except OSError:
            continue
        start = snaps.get(f, 0)
        if size <= start:
            continue
        with open(f, "r", errors="replace") as fh:
            fh.seek(start)
            for line in fh:
                line = line.strip()
                if line:
                    yield f.name, line
        snaps[f] = size


def tail_phases(lines):
    """Extract F11-* tags from raw beacon lines, deduped, order preserved."""
    seen, ordered = set(), []
    for _, line in lines:
        m = PHASE_RE.search(line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            ordered.append(m.group(1))
    return ordered


def spawn(cmd, label, logs):
    log_path = logs / (label.replace(" ", "_") + ".out")
    fh = open(log_path, "w")
    proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT)
    print(f"  started {label} (pid {proc.pid}) -> {log_path.name}")
    return proc, fh


def cleanup(procs, fds):
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
    deadline = time.time() + 5
    for p in procs:
        while p.poll() is None and time.time() < deadline:
            time.sleep(0.2)
        if p.poll() is None:
            p.kill()
    for fh in fds:
        try:
            fh.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ip", help="PC LAN IP the PS5 should resolve us to "
                                 "(auto-detected if omitted)")
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--https-port", type=int, default=443)
    ap.add_argument("--timeout", type=int, default=300,
                    help="seconds to wait for the F11 verdict (default 300)")
    ap.add_argument("--no-dns", action="store_true",
                    help="skip dns_hijack.py (DNS already points at this PC)")
    ap.add_argument("--no-tls", action="store_true",
                    help="serve plain HTTP (lab testing only; PS5 flow needs TLS)")
    args = ap.parse_args()

    ip = args.ip or detect_lan_ip()
    if not ip:
        print("ERROR: could not detect a LAN IP. Pass --ip <your PC address>.",
              file=sys.stderr)
        return 2

    print("=" * 64)
    print(" F11 cross-object reclaim — automated run")
    print("=" * 64)
    print(f" PC LAN IP : {ip}   <- enter this as Manual DNS on the PS5")
    print(f" Logs      : {BEACON_DIR}")
    print("-" * 64)

    if os.geteuid() != 0 and (args.dns_port < 1024 or args.https_port < 1024):
        print("WARNING: binding privileged ports usually needs sudo. "
              "If a server fails to start, re-run with sudo.", file=sys.stderr)

    for proto, port, needed in (("udp", args.dns_port, not args.no_dns),
                                ("tcp", args.https_port, True)):
        if needed and not port_free(proto, port):
            print(f"ERROR: {proto.upper()} port {port} is busy. Stop the other "
                  f"listener (previous serve.py/dns_hijack.py?) and retry.",
                  file=sys.stderr)
            return 2

    logs_dir = RUNNER
    procs, fds = [], []
    verdict_lines = []

    try:
        if not args.no_dns:
            p, fh = spawn([sys.executable, str(RUNNER / "dns_hijack.py"),
                           "--ip", ip, "--port", str(args.dns_port)],
                          "dns_hijack", logs_dir)
            procs.append(p); fds.append(fh)

        serve_cmd = [sys.executable, str(RUNNER / "serve.py"),
                     "--port", str(args.https_port)]
        if args.no_tls:
            serve_cmd.append("--no-tls")
        p, fh = spawn(serve_cmd, "serve", logs_dir)
        procs.append(p); fds.append(fh)
        time.sleep(1.5)
        for pr in procs:
            if pr.poll() is not None:
                print("ERROR: a helper process exited immediately. Check "
                      "*_out logs in tools/browser_runner/.", file=sys.stderr)
                return 2

        print("\nSERVERS UP. Now on the PS5:")
        print("  1. Settings > Network > Settings > Set Up Internet Connection")
        print("     > (your connection) > Advanced > DNS Settings > Manual")
        print(f"     Primary DNS: {ip}")
        print("  2. Open User's Guide, proceed past the certificate warning")
        print(f"  3. Visit https://{ip}/launcher.html and tap [f11]")
        print(f"  4. Let all 4 phases finish. If it crashes, relaunch and")
        print("     re-run up to 3 attempts total.")
        print(f"\nWatching for F11-VERDICT (timeout {args.timeout}s)...\n")

        snaps = snapshot_logs()
        deadline = time.time() + args.timeout
        verdict = None
        while time.time() < deadline:
            for name, line in new_beacons(snaps):
                print(f"  [{name}] {line}")
                if "F11-" in line:
                    verdict_lines.append(line)
                m = VERDICT_RE.search(line)
                if m:
                    verdict = m.group(1)
                    break
            if verdict:
                break
            for pr in procs:
                if pr.poll() is not None:
                    print("\nERROR: a server process died mid-run. See logs.",
                          file=sys.stderr)
                    return 2
            time.sleep(1)

        print("\n" + "=" * 64)
        phases = tail_phases((None, l) for l in verdict_lines)
        print(f" F11 phase beacons seen ({len(phases)}): "
              + (", ".join(phases) if phases else "NONE"))
        if verdict == "LEAK":
            print(" VERDICT: F11-VERDICT LEAK  -> cross-object reclaim works.")
            print(" Next: capture leaked bytes, update findings/progress.json")
            print(" leak tier, and draft FW1423_F11_LEAK report.")
            return 0
        elif verdict == "CLEAN":
            print(" VERDICT: F11-VERDICT CLEAN -> gap closed; log negative result.")
            print(" Next: append F11 to details/, keep 'leak exhausted' honest")
            print(" scope note, move to next candidate class.")
            return 0
        else:
            print(" NO VERDICT within timeout (crash before final beacon, or")
            print(" probe never reached). Re-run once more; if the browser dies")
            print(" mid-probe note the last phase beacon above — that phase is")
            print(" the crash site and belongs in details/ as a negative result.")
            return 1
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        return 1
    finally:
        cleanup(procs, fds)
        print("Servers stopped.")


if __name__ == "__main__":
    sys.exit(main())
