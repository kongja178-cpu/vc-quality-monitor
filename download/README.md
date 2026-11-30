# Download vcmon (Windows)

**Windows 10/11, 64-bit only.** On macOS/Linux run `python vcmon.py` from source (see the main README).

| File | What it is | Direct download |
|---|---|---|
| `vcmon.exe` | Command-line tool (run it from a terminal) | [Download](https://github.com/kongja178-cpu/vc-quality-monitor/releases/latest/download/vcmon.exe) |
| `SHA256SUMS.txt` | Checksums to verify the file | [Download](https://github.com/kongja178-cpu/vc-quality-monitor/releases/latest/download/SHA256SUMS.txt) |

All versions: [Releases](https://github.com/kongja178-cpu/vc-quality-monitor/releases).

## Use
Open a terminal in the folder with the file, then:
```
vcmon.exe --duration 300
```
It writes an HTML report (open it in your browser) and a `.jsonl` data file to the output folder (`--out`).
Review a report before sharing it: it contains network paths.

## Verify the file (recommended)
```
certutil -hashfile vcmon.exe SHA256
```
The result must match `SHA256SUMS.txt`.

## "Windows protected your PC" (SmartScreen)
The exe is **not code-signed yet**, so Windows may warn. Click **More info -> Run anyway**, only for a file downloaded from this repository's Releases page and verified with the checksum.

Security reports: see [SECURITY.md](../SECURITY.md).
