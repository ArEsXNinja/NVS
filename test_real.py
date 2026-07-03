"""
test_real.py -- Quick smoke-test for NVS host discovery fixes.
Tests both local + remote (TryHackMe-style) targets.

Usage:  python test_real.py [optional_thm_ip]
Example: python test_real.py 10.10.123.45
"""

import sys
import socket
import scanner_core


def test_host(label: str, host: str, timeout: float = 2.0) -> None:
    print(f"\n{'='*55}")
    print(f"  Target : {label}  ({host})")
    print(f"{'='*55}")

    # --- 1. Basic TCP connect to port 80/22/443 ---
    for port in (80, 22, 443):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                print(f"  TCP {port:>5}/tcp  : OPEN  [connected]")
                break
        except ConnectionRefusedError:
            print(f"  TCP {port:>5}/tcp  : REFUSED (host is UP)")
            break
        except Exception as e:
            print(f"  TCP {port:>5}/tcp  : {type(e).__name__}: {e}")

    # --- 2. HostDiscovery.ping_sweep (full pipeline) ---
    hd = scanner_core.HostDiscovery()

    def log(msg: str) -> None:
        # Replace non-ASCII arrows for Windows console safety
        print("  [log] " + msg.encode("ascii", errors="replace").decode("ascii"))

    print()
    results = hd.ping_sweep(host, timeout=timeout, log_cb=log)
    print(f"\n  >> ping_sweep result: {results}")

    # --- 3. ICMP ping alone ---
    try:
        icmp_ok = hd._icmp_ping(host, timeout)
        print(f"  ICMP ping direct  : {icmp_ok}")
    except Exception as e:
        print(f"  ICMP ping error   : {type(e).__name__}: {e}")

    # --- 4. _probe_host ---
    try:
        probe_ok = hd._probe_host(host, timeout)
        print(f"  _probe_host       : {probe_ok}")
    except Exception as e:
        print(f"  _probe_host error : {type(e).__name__}: {e}")


# --------------------------------------------------------------------------
# Default targets
# --------------------------------------------------------------------------
targets = [
    ("scanme.nmap.org",  "scanme.nmap.org"),
    ("Localhost",        "127.0.0.1"),
]

# Allow an extra THM IP from command line:  python test_real.py 10.10.x.x
if len(sys.argv) > 1:
    thm_ip = sys.argv[1]
    targets.insert(0, (f"TryHackMe box ({thm_ip})", thm_ip))

for label, host in targets:
    test_host(label, host)

print("\nDone.")
