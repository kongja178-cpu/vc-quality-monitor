# Security Policy

Please do **not** open a public issue for security problems.
Use GitHub private reporting: **Security -> Report a vulnerability**. Do not include real IPs, credentials, or captured network data in reports.

## Notes
- Real network topology (gateway/SNAT IPs) belongs in the gitignored `profiles.local.json`, never in the repo.
- `captures/` output may contain network paths; it is gitignored. Review reports before sharing them.
