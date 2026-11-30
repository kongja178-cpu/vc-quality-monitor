# VC Quality Monitor (Meet / Zoom / Teams)

Finds *why* a video call broke up: SD-WAN re-route, Wi-Fi/LAN, WAN/ISP, or the laptop itself.

## Download (Windows)
**Easy download:** see the [`download/`](download/) folder for direct links and checksums.
The `.exe` is **Windows-only** (Windows 10/11, 64-bit). On macOS or Linux, run `python vcmon.py` from source.
Get **vcmon.exe** and `SHA256SUMS.txt` from the [latest Release](../../releases/latest). No Python needed.
Verify before running: `certutil -hashfile "vcmon.exe" SHA256` must match `SHA256SUMS.txt`.
The exe is **not code-signed**, so SmartScreen may warn: *More info -> Run anyway*.
Run it from a terminal, e.g. `vcmon.exe --duration 300`. Optional `profiles.local.json` next to the exe is your private SD-WAN profile.
This repository is published **read-only**: source is for reading and auditing; issues and pull requests are not accepted. Security reports: see `SECURITY.md`.

## Use

```
pip install psutil            # once (CPU/RAM); everything else is stdlib
python vcmon.py               # start BEFORE the meeting; Ctrl+C when done
```
- Press **Enter** in the window the moment the user feels a glitch -> drops a marker.
- On Ctrl+C it writes `captures/<yymmdd>-vc-<HHMMSS>.jsonl` and opens `...-report.html`. `captures/` is created next to `vcmon.exe` (or next to `vcmon.py`); if that folder is not writable it falls back to `Documentscmon-captures`.
- Rebuild a report: `python vcmon.py report captures\<file>.jsonl`
- Options: `--duration 3600`, `--interval 1` (0.2-60), `--trace-every 30` (5-3600), `--no-trace`, `--gateway <ip>`, `--out <dir>`, `--no-open` (don't open the report).
- A cut-off last line (crash / power loss) is skipped when building the report.
- Read-only, no admin, no config changes. ~6 small probes/s + a traceroute every 30 s.

## What it measures

| Signal | How | Tells you |
|---|---|---|
| Gateway RTT/jitter/loss | ICMP to default gateway | LAN / Wi-Fi segment |
| Meet, Teams | STUN over UDP (19302 / 3478) + TCP 443 | real UDP media-path quality |
| Zoom | TCP 443 connect | path to Zoom (Zoom has no public UDP echo) |
| Route | traceroute to each target every 30 s | path change / SD-WAN re-route |
| Egress | Cloudflare `cdn-cgi/trace` every 15 s (IP + colo) | SD-WAN uplink switch |
| Local | default route change, Wi-Fi BSSID/signal/channel/rate (`netsh wlan`) | roam, weak signal |
| Host | CPU, RAM, clock ratio, top process, Zoom/Teams/browser CPU+RAM | laptop overload / throttling |

## Report tabs
Verdict (incidents + markers + root-cause tally, editable thresholds) · Timeline & replay (live topology, scrubber, synced charts, event lines) · Path changes (hop diff, egress timeline) · Decision flow (highlighted flowchart + per-verdict checklist). Light/dark theme.

## SD-WAN boundary (profiles.json, `--site example`, default)
SD-WAN only picks the **member = next-hop gateway** (example: ISP-A `203.0.113.1` / ISP-B `198.51.100.1`, SNAT `203.0.113.10` / `198.51.100.10`). Everything after that hop is ISP routing.
- path differs **at** the member gateway hop, or egress SNAT moves between members -> **SD-WAN member switch**
- path differs **after** the member gateway -> **ISP / upstream re-route** (not SD-WAN)
- path differs **before** it -> LAN/firewall side change
- no profile (`--site none`) -> generic "path change (boundary unknown)"
Put your real sites in `profiles.local.json` (gitignored, same format, takes precedence over `profiles.json`) from `show system sdwan` (member gateways + SNAT IPs). Never commit real gateway/SNAT IPs.

## Verdict order
1. SD-WAN member switch, then ISP re-route, then other path/egress/gateway change within look-back; Wi-Fi BSSID change -> **Roam**
2. CPU/RAM high or throttled -> **Laptop**
3. gateway bad or weak Wi-Fi -> **LAN/Wi-Fi**
4. otherwise (gateway fine, targets bad) -> **WAN/ISP/remote**
5. marker with nothing degraded -> **No local cause** (remote participant / service / headset)

## Tests
```
python -m unittest discover -s tests
```

## Limits (be honest)
- Probes measure the path to public anchors, not the exact media relay of a live call (those IPs rotate). Strongest when correlated with a path/egress change or a marker.
- Windowed jitter/loss lag a glitch by up to one window (15 s).
- Wi-Fi parsing expects English `netsh` field names; other locales may show no Wi-Fi data.
- If the gateway ignores ping, LAN vs WAN cannot be separated (report says so).
- Run on the **affected user's laptop**; for A/B, run a second copy on wired Ethernet or another site at the same time.
