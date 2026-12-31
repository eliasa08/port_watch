#!/usr/bin/env python3
"""
port_watch — CLI port scanner.
Python orchestrator + Rust scanner (προαιρετικό) + C++ entropy (προαιρετικό).
"""
import argparse, datetime, json, os, pathlib, signal, socket, subprocess, sys, time

HERE = pathlib.Path(__file__).resolve().parent
STATE = HERE / "state.json"

DEFAULT_PORTS = (
    "21,22,23,25,53,80,110,143,443,445,587,993,995,"
    "1433,3000,3306,3389,5000,5432,5900,6379,8000,"
    "8080,8443,9000,27017"
)

class C:
    R="\033[0m"; B="\033[1m"; DIM="\033[2m"
    GREEN="\033[32m"; RED="\033[31m"; YEL="\033[33m"
    BLUE="\033[34m"; MAG="\033[35m"; CYAN="\033[36m"

def colorize(on):
    if on: return
    for k in ("R","B","DIM","GREEN","RED","YEL","BLUE","MAG","CYAN"):
        setattr(C, k, "")

def _find_bin(name):
    for cand in (HERE / name, HERE / (name + ".exe")):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None

def _run(cmd, timeout=180):
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=timeout)
        return out.decode("utf-8","ignore").splitlines()
    except (OSError, subprocess.SubprocessError):
        return []

def parse_ports(s):
    out = []
    for part in s.split(","):
        part = part.strip()
        if not part: continue
        if "-" in part:
            a,b = part.split("-",1)
            if a.isdigit() and b.isdigit():
                lo,hi = int(a),int(b)
                if 0 < lo <= hi < 65536 and (hi-lo) <= 65535:
                    out.extend(range(lo,hi+1))
        elif part.isdigit():
            p = int(part)
            if 0 < p < 65536: out.append(p)
    return sorted(set(out))

def _normalize_open(rows):
    out = []
    if not isinstance(rows,(list,tuple)): return out
    for x in rows:
        if isinstance(x,int):
            out.append(("tcp","",int(x),""))
        elif isinstance(x,(list,tuple)) and len(x) >= 3:
            try: port = int(x[2])
            except (TypeError,ValueError): continue
            out.append((str(x[0]), str(x[1]), port, str(x[3]) if len(x)>3 else ""))
    return out

def _parse_lines(lines):
    found = []
    for ln in lines:
        ln = ln.strip()
        if not ln: continue
        proto = "tcp"
        if ln.startswith("udp:"):
            proto, ln = "udp", ln[4:]
        banner = ""
        if "|" in ln:
            ln, banner = ln.split("|",1)
        if ":" not in ln: continue
        ip,p = ln.rsplit(":",1)
        if not p.isdigit(): continue
        port = int(p)
        if not (0 < port < 65536): continue
        found.append((proto, ip, port, banner.strip()[:120]))
    return sorted(found, key=lambda x:(x[0],x[1],x[2]))

def scan_with_rust(rs, host, ports_arg, threads, timeout_ms, banner, udp):
    cmd = [str(rs), host, ports_arg, "-t", str(threads), "-T", str(timeout_ms)]
    if banner: cmd.append("--banner")
    if udp: cmd.append("--udp")
    return _parse_lines(_run(cmd)), "rust"

def scan_with_python(host, ports_arg, timeout_ms, banner, udp):
    ports = parse_ports(ports_arg)
    found = []
    tmo = max(0.05, timeout_ms/1000.0)
    for p in ports:
        if udp:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(tmo)
                s.sendto(b"", (host, p))
                try:
                    data,_ = s.recvfrom(256)
                    clean = "".join(chr(b) for b in data if 0x20 <= b <= 0x7E)[:80]
                    found.append(("udp", host, p, clean or "udp-reply"))
                except socket.timeout: pass
                finally: s.close()
            except OSError: pass
        else:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(tmo)
                    if s.connect_ex((host,p)) == 0:
                        bt = ""
                        if banner:
                            try:
                                s.settimeout(0.4)
                                if p in (80,8080,8000,8888,3000,5000):
                                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")
                                raw = s.recv(256)
                                if raw[:2] == b"\x16\x03":
                                    bt = "TLS"
                                else:
                                    line = raw.split(b"\n",1)[0]
                                    bt = "".join(chr(b) for b in line if 0x20 <= b <= 0x7E)[:120]
                            except (OSError, socket.timeout): pass
                        found.append(("tcp", host, p, bt))
            except OSError: pass
    return sorted(found, key=lambda x:(x[0],x[1],x[2])), "python"

def scan(host, ports_arg, threads, timeout_ms, banner, udp):
    rs = _find_bin("scan")
    if rs:
        return scan_with_rust(rs, host, ports_arg, threads, timeout_ms, banner, udp)
    return scan_with_python(host, ports_arg, timeout_ms, banner, udp)

def entropy_of(path=STATE):
    eb = _find_bin("entropy")
    if not eb or not path.is_file(): return None
    try:
        return float(subprocess.check_output([str(eb), str(path)], timeout=10).decode().strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return None

def load_state():
    if STATE.is_file():
        try:
            data = json.loads(STATE.read_text("utf-8"))
            if isinstance(data, dict) and "open" in data:
                data["open"] = [list(r) for r in _normalize_open(data["open"])]
            return data
        except (json.JSONDecodeError, OSError): pass
    return {"host":"", "open":[], "diff":{}, "scanner":"—"}

def save_state(host, found, scanner, elapsed):
    old = {tuple(r) for r in _normalize_open(load_state().get("open", []))}
    new = {tuple(r) for r in _normalize_open(found)}
    added = sorted(new - old)
    removed = sorted(old - new)
    state = {
        "host": host,
        "open": [list(x) for x in sorted(new)],
        "diff": {"added":[list(x) for x in added], "removed":[list(x) for x in removed]},
        "scanner": scanner,
        "elapsed_s": round(elapsed,3),
        "ts": time.time(),
    }
    try: STATE.write_text(json.dumps(state, indent=2), "utf-8")
    except OSError: pass
    state["entropy"] = entropy_of()
    return state

def fmt_ports(rows):
    if not rows: return f"{C.DIM}—{C.R}"
    parts = []
    for r in rows:
        proto, ip, port = r[0], r[1], r[2]
        banner = r[3] if len(r) > 3 else ""
        tag = f"{C.MAG}udp{C.R} " if proto == "udp" else ""
        b = f"  {C.DIM}[{banner[:40]}]{C.R}" if banner else ""
        parts.append(f"{tag}{C.BLUE}{ip}{C.R}:{C.B}{port}{C.R}{b}")
    return ", ".join(parts)

def print_report(state, quiet=False):
    if quiet: return
    d = state.get("diff", {})
    print(f"\n{C.B}Host:{C.R} {state.get('host','—')}  "
          f"{C.DIM}·{C.R}  {C.B}Scanner:{C.R} {C.CYAN}{state.get('scanner','—')}{C.R}  "
          f"{C.DIM}·{C.R}  {C.B}Time:{C.R} {state.get('elapsed_s',0)}s")
    print(f"{C.GREEN}●{C.R} Ανοιχτές: {fmt_ports(state.get('open',[]))}")
    print(f"{C.CYAN}+{C.R} Νέες:     {fmt_ports(d.get('added',[]))}")
    print(f"{C.RED}-{C.R} Έκλεισαν: {fmt_ports(d.get('removed',[]))}")
    e = state.get("entropy")
    if e is not None:
        col = C.GREEN if e > 5 else C.YEL if e > 3 else C.RED
        print(f"{C.MAG}⚡{C.R} Entropy:  {col}{e:.2f}{C.R} / 8.00  {C.DIM}(state.json){C.R}")
    print()

def run_once(host, ports_arg, threads, timeout_ms, banner, udp, output_path, quiet, as_json):
    t0 = time.time()
    found, scanner = scan(host, ports_arg, threads, timeout_ms, banner, udp)
    elapsed = time.time() - t0
    state = save_state(host, found, scanner, elapsed)
    state["scanned_at"] = datetime.datetime.now().isoformat(timespec="seconds")
    if output_path:
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), "utf-8")
        except OSError as e:
            print(f"{C.RED}⚠ {e}{C.R}", file=sys.stderr)
    if as_json:
        print(json.dumps(state, indent=2, ensure_ascii=False))
    else:
        print_report(state, quiet=quiet)
    return state

def watch_loop(interval, **kw):
    n = 0
    try:
        while True:
            n += 1
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            print(f"{C.DIM}─── #{n} · {ts} ───{C.R}")
            run_once(**kw)
            print(f"{C.DIM}Αναμονή {interval}s… (Ctrl+C){C.R}")
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n{C.YEL}Διακοπή.{C.R}")
        sys.exit(0)

def main():
    ap = argparse.ArgumentParser(prog="port_watch", description="CLI port scanner (Python + Rust + C++ entropy).")
    ap.add_argument("host", nargs="?", default="127.0.0.1")
    ap.add_argument("--ports")
    ap.add_argument("--range")
    ap.add_argument("-t","--threads", type=int, default=64)
    ap.add_argument("-T","--timeout", type=int, default=300)
    ap.add_argument("--banner", action="store_true")
    ap.add_argument("--udp", action="store_true")
    ap.add_argument("-q","--quiet", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--output", metavar="FILE")
    ap.add_argument("--watch", type=int, metavar="SEC")
    a = ap.parse_args()

    colorize(not a.no_color and sys.stdout.isatty())

    if a.ports: ports_arg = a.ports
    elif a.range:
        lo,hi = a.range.split("-",1); ports_arg = f"{lo}-{hi}"
    else: ports_arg = DEFAULT_PORTS

    if not parse_ports(ports_arg): raise SystemExit("Άκυρες θύρες")

    def _sigint(*_):
        print(f"\n{C.YEL}Διακοπή.{C.R}"); sys.exit(130)
    signal.signal(signal.SIGINT, _sigint)

    output_path = pathlib.Path(a.output).expanduser().resolve() if a.output else None

    if a.watch is not None:
        if a.watch < 1: raise SystemExit("--watch θέλει >= 1")
        if a.json: raise SystemExit("--json δεν συνδυάζεται με --watch")
        watch_loop(a.watch, host=a.host, ports_arg=ports_arg, threads=a.threads,
                   timeout_ms=a.timeout, banner=a.banner, udp=a.udp,
                   output_path=output_path, quiet=a.quiet, as_json=False)
        return

    run_once(host=a.host, ports_arg=ports_arg, threads=a.threads, timeout_ms=a.timeout,
             banner=a.banner, udp=a.udp, output_path=output_path, quiet=a.quiet, as_json=a.json)

if __name__ == "__main__":
    main()