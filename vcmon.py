#!/usr/bin/env python3
"""
vcmon - video-conference quality monitor (Meet / Zoom / Teams).

Run it on the affected user's laptop BEFORE the meeting, leave it running,
press Enter during the call whenever the user feels a glitch (drops a marker),
stop with Ctrl+C. It writes a JSONL capture and a self-contained HTML report.

    python vcmon.py                    # capture until Ctrl+C, then build report
    python vcmon.py --duration 3600    # capture 1 hour
    python vcmon.py report <file.jsonl># rebuild report from a capture

What it records (read-only, no admin needed, no config changes):
  * RTT / jitter / loss per second to: default gateway (ICMP), Google Meet
    (STUN/UDP 19302 + TCP 443), Teams (STUN/UDP 3478 + TCP 443), Zoom (TCP 443)
  * Path: traceroute to every target every --trace-every seconds -> detects re-route
  * Egress: public IP + Cloudflare colo every 15 s -> detects SD-WAN ISP switch
  * Local: default-gateway/interface change, Wi-Fi BSSID/signal/channel/rate (Windows)
  * Host: total CPU, memory, CPU frequency ratio, top process, Zoom/Teams/browser CPU+RAM
  * Markers: Enter key = "user felt a glitch now"
"""
import argparse, json, os, re, socket, struct, subprocess, sys, threading, time, datetime, collections, urllib.request

try:
    import psutil
except ImportError:
    psutil = None

HERE = os.path.dirname(os.path.abspath(__file__))  # bundled read-only files (template, profiles.json)
# Folder the user sees: next to vcmon.exe when frozen (HERE is then a temp dir deleted on exit), else the script folder.
APP_DIR = os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else HERE
NT = os.name == "nt"
NOWIN = 0x08000000 if NT else 0

# name -> probes. stun = real UDP RTT (what media uses); tcp = TCP connect RTT.
TARGETS = {
    "meet":  {"stun": ("stun.l.google.com", 19302), "tcp": ("meet.google.com", 443)},
    "teams": {"stun": ("worldaz.tr.teams.microsoft.com", 3478), "tcp": ("teams.microsoft.com", 443)},
    "zoom":  {"tcp": ("zoom.us", 443)},
}
APP_PROCS = {  # process name (lower) -> app label
    "zoom.exe": "zoom", "zoom": "zoom", "zoom.us": "zoom",
    "ms-teams.exe": "teams", "teams.exe": "teams", "msteams": "teams", "teams": "teams",
    "chrome.exe": "browser", "msedge.exe": "browser", "firefox.exe": "browser",
    "google chrome": "browser", "chrome": "browser",
}

# ----------------------------------------------------------------- output
class Sink:
    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")
        self.lock = threading.Lock()
        self.recent = collections.defaultdict(lambda: collections.deque(maxlen=10))
        self.n = 0

    def emit(self, rec):
        rec.setdefault("t", round(time.time(), 3))
        with self.lock:
            if self.f.closed:
                return
            self.f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            self.f.flush()
            self.n += 1
            if rec.get("k") == "rtt":
                self.recent[rec["n"]].append(rec["ms"])

    def event(self, typ, detail, **kw):
        self.emit({"k": "ev", "type": typ, "detail": detail, **kw})
        print(f"  [{time.strftime('%H:%M:%S')}] EVENT {typ}: {detail}", flush=True)


def run_cmd(cmd, timeout=10):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, creationflags=NOWIN).stdout
    except Exception:
        return ""

# ----------------------------------------------------------------- probes
def stun_rtt(ip, port, timeout=1.0):
    txid = os.urandom(12)
    pkt = struct.pack("!HHI", 1, 0, 0x2112A442) + txid
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t = time.perf_counter()
        s.sendto(pkt, (ip, port))
        while True:
            d, _ = s.recvfrom(2048)
            if len(d) >= 20 and d[8:20] == txid:
                return (time.perf_counter() - t) * 1000
    finally:
        s.close()


def tcp_rtt(ip, port, timeout=1.5):
    t = time.perf_counter()
    s = socket.create_connection((ip, port), timeout=timeout)
    ms = (time.perf_counter() - t) * 1000
    s.close()
    return ms


def icmp_rtt(ip, timeout_ms=1000):
    cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip] if NT else ["ping", "-c", "1", "-W", "1", ip]
    out = run_cmd(cmd, 3)
    for line in out.splitlines():
        if re.search(r"ttl", line, re.I):
            m = re.search(r"[=<]\s*([\d.]+)\s*ms", line, re.I)
            if m:
                return float(m.group(1))
    return None


class Resolver:
    """Resolve once, re-resolve every 60 s, emit an event if the IP changes."""
    def __init__(self, sink, label, host):
        self.sink, self.label, self.host = sink, label, host
        self.ip, self.next = None, 0

    def get(self):
        if time.time() >= self.next:
            self.next = time.time() + 60
            try:
                ip = socket.getaddrinfo(self.host, None, socket.AF_INET)[0][4][0]
                if self.ip and ip != self.ip:
                    self.sink.event("dns_change", f"{self.host} now resolves to {ip} (was {self.ip})", target=self.label)
                self.ip = ip
            except Exception:
                pass
        return self.ip


def probe_loop(sink, name, fn, interval, stop):
    nxt = time.time()
    while not stop.is_set():
        t = time.time()
        try:
            ms = fn()
        except Exception:
            ms = None
        sink.emit({"t": round(t, 3), "k": "rtt", "n": name, "ms": None if ms is None else round(ms, 2)})
        nxt += interval
        if nxt < time.time() - 5:
            nxt = time.time()
        stop.wait(max(0, nxt - time.time()))

# ----------------------------------------------------------------- local state
def default_gateway():
    """Returns (gateway_ip, interface_ip) with the lowest metric."""
    if NT:
        best = None
        for l in run_cmd(["route", "print", "-4", "0.0.0.0"], 5).splitlines():
            p = l.split()
            if len(p) >= 5 and p[0] == "0.0.0.0" and p[1] == "0.0.0.0" and re.match(r"\d+\.\d+\.\d+\.\d+$", p[2]):
                try:
                    m = int(p[4])
                except ValueError:
                    continue
                if best is None or m < best[0]:
                    best = (m, p[2], p[3])
        return (best[1], best[2]) if best else (None, None)
    out = run_cmd(["ip", "route", "show", "default"], 5)
    m = re.search(r"default via (\S+)", out)
    src = re.search(r"\bsrc (\S+)", out)
    return (m.group(1), src.group(1) if src else None) if m else (None, None)


def wifi_info():
    if not NT:
        return None
    out = run_cmd(["netsh", "wlan", "show", "interfaces"], 5)
    d = {}
    for l in out.splitlines():
        if ":" not in l:
            continue
        k, v = l.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "ssid":
            d["ssid"] = v
        elif k == "bssid":
            d["bssid"] = v
        elif k == "signal":
            d["signal"] = int(re.sub(r"\D", "", v) or 0)
        elif k == "channel":
            d["channel"] = v
        elif k.startswith("receive rate"):
            d["rx"] = v
        elif k.startswith("transmit rate"):
            d["tx"] = v
        elif k == "radio type":
            d["radio"] = v
    return d if d.get("bssid") or d.get("ssid") else None


def local_loop(sink, state, stop):
    last_wifi, last_gw = None, None
    n = 0
    while not stop.is_set():
        gw, ifip = default_gateway()
        if gw:
            state["gw"] = gw
            if last_gw and (gw, ifip) != last_gw:
                sink.event("gateway_change", f"default route changed {last_gw[0]}@{last_gw[1]} -> {gw}@{ifip}")
            last_gw = (gw, ifip)
        if n % 1 == 0:
            w = wifi_info()
            if w:
                sink.emit({"k": "wifi", **w})
                if last_wifi and w.get("bssid") != last_wifi.get("bssid"):
                    sink.event("roam", f"Wi-Fi roam {last_wifi.get('bssid')} (ch {last_wifi.get('channel')}) -> "
                                       f"{w.get('bssid')} (ch {w.get('channel')}), signal {w.get('signal')}%")
                last_wifi = w
        n += 1
        stop.wait(3)


def load_profile(site):
    """SD-WAN boundary profile: member next-hop gateways + per-member SNAT IPs."""
    try:
        # private, gitignored; overrides the example. Frozen .exe: looked up next to the exe.
        local = os.path.join(APP_DIR, "profiles.local.json")
        cfg = json.load(open(local if os.path.exists(local) else os.path.join(HERE, "profiles.json"), encoding="utf-8"))
    except Exception:
        return {}
    site = cfg.get("default_site") if site is None else site
    if not site or site.lower() == "none":
        return {}
    p = cfg.get("sites", {}).get(site.lower())
    return {"name": site.lower(), "member_gateways": p.get("member_gateways", {}), "snat": p.get("snat", {})} if p else {}


def load_extra_targets():
    """Private extra targets from profiles.local.json (gitignored), e.g.
    {"targets": {"voip": {"icmp": "<ip-or-host>"}}}; kinds: icmp | tcp | stun (tcp/stun take [host, port])."""
    try:
        cfg = json.load(open(os.path.join(APP_DIR, "profiles.local.json"), encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for label, spec in (cfg.get("targets") or {}).items():
        if not re.fullmatch(r"[a-z0-9_-]{1,24}", str(label)) or not isinstance(spec, dict):
            continue
        s = {}
        for kind, v in spec.items():
            if kind == "icmp" and isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", v):
                s[kind] = (v, 0)
            elif kind in ("tcp", "stun") and isinstance(v, list) and len(v) == 2 and isinstance(v[1], int) and 0 < v[1] < 65536 \
                    and isinstance(v[0], str) and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", v[0]):
                s[kind] = (v[0], v[1])
        if s:
            out[label] = s
    return out


def classify_path_change(a, b, prof):
    """a/b = old/new hop lists (responding hops only). Returns (type, detail)."""
    mg = prof.get("member_gateways", {}) if prof else {}
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    x, y = (a[i] if i < len(a) else "-"), (b[i] if i < len(b) else "-")
    base = f"hop {i + 1}: {x} -> {y}"
    gi = [k for k in (next((j for j, h in enumerate(p) if h in mg), None) for p in (a, b)) if k is not None]
    if not gi:
        return "path_change", f"route changed at {base} (no SD-WAN boundary known)"
    g = min(gi)
    if i == g:
        return "sdwan_change", f"SD-WAN next hop switched at {base}: {mg.get(x, x)} -> {mg.get(y, y)}"
    if i < g:
        return "lan_change", f"path changed BEFORE the SD-WAN boundary (LAN/firewall side) at {base}"
    gw = next(h for h in (a + b) if h in mg)
    return "isp_path_change", (f"ISP/upstream re-route at {base}, AFTER the SD-WAN boundary "
                               f"({gw} {mg.get(gw, '')}); not an SD-WAN decision")


def egress_loop(sink, stop, prof=None):
    snat = (prof or {}).get("snat", {})
    last = None
    while not stop.is_set():
        try:
            txt = urllib.request.urlopen("https://www.cloudflare.com/cdn-cgi/trace", timeout=4).read().decode()
            kv = dict(l.split("=", 1) for l in txt.splitlines() if "=" in l)
            cur = {"ip": kv.get("ip"), "colo": kv.get("colo"), "loc": kv.get("loc")}
            sink.emit({"k": "egress", **cur})
            if last and (cur["ip"] != last["ip"] or cur["colo"] != last["colo"]):
                if last["ip"] in snat and cur["ip"] in snat and snat[last["ip"]] != snat[cur["ip"]]:
                    sink.event("sdwan_change", f"SD-WAN member switched (egress SNAT {last['ip']} {snat[last['ip']]} -> "
                                               f"{cur['ip']} {snat[cur['ip']]})")
                sink.event("egress_change", f"public egress {last['ip']} ({last['colo']}) -> {cur['ip']} ({cur['colo']})")
            last = cur
        except Exception:
            sink.emit({"k": "egress", "ip": None, "colo": None, "loc": None})
        stop.wait(15)


def traceroute(ip):
    if NT:
        out = run_cmd(["tracert", "-d", "-h", "16", "-w", "400", ip], 60)
    else:
        out = run_cmd(["traceroute", "-n", "-m", "16", "-w", "1", "-q", "1", ip], 60)
    hops = []
    for l in out.splitlines():
        m = re.match(r"\s*(\d+)\s+(.*)", l)
        if not m:
            continue
        ips = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", m.group(2))
        hops.append(ips[-1] if ips else "*")
    return hops


def trace_loop(sink, resolvers, every, stop, prof=None):
    last = {}
    while not stop.is_set():
        t0 = time.time()
        for label, r in resolvers.items():
            ip = r.get()
            if not ip or stop.is_set():
                continue
            hops = traceroute(ip)
            sink.emit({"k": "trace", "n": label, "dst": ip, "hops": hops})
            sig = [h for h in hops if h != "*"]
            if label in last and sig != last[label]:
                typ, detail = classify_path_change(last[label], sig, prof)
                sink.event(typ, f"[{label}] {detail}", target=label)
            last[label] = sig
        stop.wait(max(1, every - (time.time() - t0)))


def sys_loop(sink, stop):
    if not psutil:
        print("  psutil missing: CPU/memory not recorded (pip install psutil)")
        return
    ncpu = psutil.cpu_count() or 1
    procs, apps_prev = {}, set()
    psutil.cpu_percent(None)
    while not stop.is_set():
        stop.wait(2)
        cpu = psutil.cpu_percent(None)
        vm = psutil.virtual_memory()
        try:
            fq = psutil.cpu_freq()
            ratio = round(fq.current / fq.max, 2) if fq and fq.max else None
        except Exception:
            ratio = None
        apps, top, seen = {}, ("", 0.0), set()
        for p in psutil.process_iter(["pid", "name"]):
            try:
                pid, nm = p.info["pid"], (p.info["name"] or "")
                seen.add(pid)
                pr = procs.get(pid)
                if pr is None:
                    procs[pid] = p
                    p.cpu_percent(None)
                    continue
                c = pr.cpu_percent(None) / ncpu
                if nm.lower() not in ("system idle process", "idle") and c > top[1]:
                    top = (nm, round(c, 1))
                a = APP_PROCS.get(nm.lower())
                if a:
                    d = apps.setdefault(a, {"cpu": 0.0, "rss": 0})
                    d["cpu"] += c
                    d["rss"] += pr.memory_info().rss // 1048576
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        for pid in list(procs):
            if pid not in seen:
                del procs[pid]
        for d in apps.values():
            d["cpu"] = round(d["cpu"], 1)
        sink.emit({"k": "sys", "cpu": cpu, "mem": vm.percent, "freq": ratio, "top": list(top), "apps": apps})
        cur = {a for a in apps if a != "browser"} | ({"browser"} if apps.get("browser", {}).get("cpu", 0) > 1 else set())
        if cur != apps_prev:
            sink.event("apps", "meeting-related processes active: " + (", ".join(sorted(cur)) or "none"))
            apps_prev = cur


def marker_loop(sink):
    try:
        for _ in sys.stdin:
            sink.event("marker", "USER MARKER - glitch felt now")
    except Exception:
        pass

# ----------------------------------------------------------------- run
def status_line(sink, state):
    parts = []
    for n, dq in sink.recent.items():
        vals = [v for v in dq if v is not None]
        loss = 100 * (len(dq) - len(vals)) / len(dq) if dq else 0
        parts.append(f"{n}:{(sum(vals) / len(vals)):.0f}ms/{loss:.0f}%" if vals else f"{n}:--/{loss:.0f}%")
    print("  " + time.strftime("%H:%M:%S") + "  " + "  ".join(parts), flush=True)


def writable_dir(d):
    try:
        os.makedirs(d, exist_ok=True)
        probe = os.path.join(d, f".vcmon-write-test-{os.getpid()}")
        open(probe, "w").close()
        os.remove(probe)
        return True
    except OSError:
        return False


def output_dir(requested):
    if requested:
        if not writable_dir(requested):
            sys.exit(f"vcmon: cannot write to output folder: {requested}")
        return requested
    d = os.path.join(APP_DIR, "captures")
    if writable_dir(d):
        return d
    # e.g. exe placed in Program Files: fall back to the user's Documents
    d = os.path.join(os.path.expanduser("~"), "Documents", "vcmon-captures")
    if not writable_dir(d):
        sys.exit("vcmon: no writable output folder; use --out <folder>")
    return d


def capture(args):
    outdir = output_dir(args.out)
    stamp = datetime.datetime.now().strftime("%y%m%d-vc-%H%M%S")
    path = os.path.join(outdir, stamp + ".jsonl")
    k = 1
    while os.path.exists(path):  # never append to an older capture
        k += 1
        path = os.path.join(outdir, f"{stamp}-{k}.jsonl")
    sink, stop, state = Sink(path), threading.Event(), {}
    host = socket.gethostname()
    prof = load_profile(args.site)
    sink.emit({"k": "meta", "start": time.time(), "host": host, "os": sys.platform, "interval": args.interval,
               "trace_every": args.trace_every, "version": 2, "profile": prof})
    print(f"  SD-WAN boundary profile: {prof.get('name') or 'none'}"
          + (f" (member gateways: {', '.join(prof['member_gateways'])})" if prof else ""))
    print(f"vcmon capturing -> {path}\nPress ENTER when the user feels a glitch. Ctrl+C to stop.\n")

    state["gw"], _ = default_gateway()
    if args.gateway:
        state["gw"] = args.gateway
    print(f"  default gateway: {state['gw']}")

    resolvers, threads = {}, []

    def spawn(fn, *a):
        t = threading.Thread(target=fn, args=a, daemon=True)
        t.start()
        threads.append(t)

    spawn(probe_loop, sink, "gateway", lambda: icmp_rtt(state["gw"]) if state.get("gw") else None, args.interval, stop)
    for label, spec in {**TARGETS, **load_extra_targets()}.items():
        first = spec.get("tcp") or spec.get("stun") or spec.get("icmp")
        resolvers[label] = Resolver(sink, label, first[0])
        for kind, (h, port) in spec.items():
            r = resolvers[label] if kind in ("tcp", "icmp") else Resolver(sink, f"{label}-{kind}", h)
            if kind == "tcp":
                fn = lambda r=r, port=port: (lambda ip: tcp_rtt(ip, port) if ip else None)(r.get())
            elif kind == "icmp":
                fn = lambda r=r: (lambda ip: icmp_rtt(ip) if ip else None)(r.get())
            else:
                fn = lambda r=r, port=port: (lambda ip: stun_rtt(ip, port) if ip else None)(r.get())
            spawn(probe_loop, sink, f"{label}-{kind}" if len(spec) > 1 else label, fn, args.interval, stop)
    spawn(local_loop, sink, state, stop)
    spawn(egress_loop, sink, stop, prof)
    spawn(sys_loop, sink, stop)
    if not args.no_trace:
        spawn(trace_loop, sink, resolvers, args.trace_every, stop, prof)
    if sys.stdin and sys.stdin.isatty():
        threading.Thread(target=marker_loop, args=(sink,), daemon=True).start()

    t0 = time.time()
    try:
        while not args.duration or time.time() - t0 < args.duration:
            time.sleep(5)
            status_line(sink, state)
    except KeyboardInterrupt:
        pass
    print("\nstopping...")
    stop.set()
    try:
        time.sleep(1.5)
    except KeyboardInterrupt:  # second Ctrl+C: still save what we have
        pass
    with sink.lock:
        sink.f.close()
    return path


def report(path):
    tpl = open(os.path.join(HERE, "report_template.html"), encoding="utf-8").read()
    recs, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for l in f:
            if not l.strip():
                continue
            try:
                r = json.loads(l)
            except ValueError:  # e.g. last line cut off by a crash / power loss
                bad += 1
                continue
            if isinstance(r, dict) and isinstance(r.get("t"), (int, float)):
                recs.append(r)
            else:
                bad += 1
    if bad:
        print(f"  skipped {bad} unreadable line(s) in {path}")
    data = json.dumps(recs, separators=(",", ":")).replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    out = os.path.splitext(path)[0] + "-report.html"
    open(out, "w", encoding="utf-8").write(tpl.replace("/*__DATA__*/[]", data))
    print(f"report -> {out}")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", default="run", help="run (default) | report")
    ap.add_argument("file", nargs="?", help="capture .jsonl (for report)")
    ap.add_argument("--duration", type=int, default=0, help="seconds, 0 = until Ctrl+C")
    ap.add_argument("--interval", type=float, default=1.0, help="probe interval seconds")
    ap.add_argument("--trace-every", type=int, default=30, help="traceroute period seconds")
    ap.add_argument("--no-trace", action="store_true")
    ap.add_argument("--gateway", help="override gateway IP to probe")
    ap.add_argument("--out", help="output folder")
    ap.add_argument("--site", help="SD-WAN boundary profile from profiles.json (default: its default_site; 'none' disables)")
    ap.add_argument("--no-open", action="store_true", help="do not open the report in the browser when done")
    a = ap.parse_args()
    if a.cmd not in ("run", "report"):
        ap.error(f"unknown command '{a.cmd}' (use: run | report <file.jsonl>)")
    if a.duration < 0:
        ap.error("--duration must be 0 or more")
    if not 0.2 <= a.interval <= 60:
        ap.error("--interval must be between 0.2 and 60 seconds")
    if not 5 <= a.trace_every <= 3600:
        ap.error("--trace-every must be between 5 and 3600 seconds")
    if a.cmd == "report":
        if not a.file:
            ap.error("report needs a .jsonl file")
        if not os.path.isfile(a.file):
            ap.error(f"file not found: {a.file}")
        report(a.file)
    else:
        p = capture(a)
        out = report(p)
        print(f"capture saved -> {p}")
        if a.no_open:
            return
        try:
            os.startfile(out) if NT else None
        except Exception:
            pass


if __name__ == "__main__":
    main()
