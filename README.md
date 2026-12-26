# subradar

Subdomain scanner with OSINT metadata in a single Python file. No external dependencies, just Python 3.9+ and the standard library.

Made by: voidschema

## Features

- Passive subdomain discovery from Certificate Transparency, passive DNS, web archives, and URL search sources.
- `first_seen` and `last_seen` dates with per-source evidence, plus certificate counts and latest expiry.
- Active DNS over HTTPS: A, AAAA, CNAME, MX, TXT, and NS, with Google DoH and Cloudflare fallback.
- Wildcard DNS detection and optional brute force with a built-in or custom wordlist.
- HTTP probing: status, final URL, title, server, X-Powered-By, content type, and technology detection.
- TLS inspection: subject, issuer, validity dates, days left, SAN count, version, cipher, verification, and self-signed status.
- Domain RDAP data: registration and expiration dates, registrar, nameservers, status, handle, and domain age.
- Passive IP addresses from sources plus Shodan InternetDB ports, tags, vulnerabilities, CPEs, and hostnames per IPv4.
- Local SQLite history with new-host detection since the previous scan.
- Output as table, verbose detail view, JSON, CSV, or Markdown.
- Live progress and per-source logs on stderr, keeping machine-readable output clean on stdout.

## Requirements

- Python 3.9 or newer.
- Standard library only. No `pip install`.

## Usage

```bash
python3 subradar.py example.com
python3 subradar.py example.com -v
python3 subradar.py example.com --format json
python3 subradar.py example.com --format json -o hasil.json
python3 subradar.py example.com -o hasil.csv
python3 subradar.py example.com -o laporan.md
python3 subradar.py example.com --new-within 30 --sort first_seen
python3 subradar.py example.com --passive --sources crt.sh,certspotter,mnemonic
python3 subradar.py example.com --brute --wordlist words.txt
python3 subradar.py example.com --no-http --no-shodan
python3 subradar.py --list-sources
```

`domain` accepts a bare domain, a URL, a wildcard (`*.example.com`), a domain with a port, a trailing-dot FQDN, or an IDN (converted to punycode).

## Options

| Option | Description |
| --- | --- |
| `-s, --sources LIST` | Comma-separated passive sources or `all` (default: `all`). Aliases: `crt`, `crtsh`, `cert-spotter`, `rapiddns.io`, `hackertarget.com`, `subdomaincenter`, `subdomain-center`, `jldc`. |
| `--list-sources` | List available passive sources and exit. |
| `--passive` | Passive sources only; skips DNS, HTTP, TLS, and Shodan. |
| `--no-http` | Skip HTTP and TLS probing (DNS and Shodan still run). |
| `--no-shodan` | Skip Shodan InternetDB enrichment. |
| `--max-idb-ips N` | Maximum unique IPv4 addresses checked against Shodan InternetDB (default: 100). |
| `--brute` | Brute-force common labels over DoH using the built-in list (482 labels). |
| `--wordlist FILE` | Read labels from a file, one per line; enables `--brute`. Lines starting with `#` are ignored. |
| `--threads N` | Threads for HTTP/TLS probing (default: 80). DoH, brute force, and InternetDB use at most 40. |
| `--timeout SECONDS` | Per-request timeout for HTTP, TLS, and DNS (default: 6). DoH is capped at 10s, InternetDB at 6s. |
| `--source-timeout SECONDS` | Per-request timeout for passive sources and RDAP (default: 30). |
| `--new-within DAYS` | Show only hosts with `first_seen` within the last N days. |
| `--sort MODE` | Sort by `host`, `first_seen`, `last_seen`, or `sources` (default: `host`; date sorts are newest first). |
| `--reverse` | Reverse the result order. |
| `--db FILE` | SQLite history database path (default: `$XDG_DATA_HOME/subradar/history.db` or `~/.local/share/subradar/history.db`). |
| `--no-db` | Disable local history. |
| `-f, --format FORMAT` | Output format: `table`, `json`, `csv`, or `md`. Default `table`; with `-o`, inferred from `.json`, `.csv`, `.md`, or `.markdown`. |
| `-o, --output FILE` | Write the report to a file. The report is written when the scan completes. |
| `-v, --verbose` | Per-source logs on stderr and detailed per-host blocks in table output. |
| `--no-color` | Disable ANSI colors. |
| `--version` | Show version. |

Exit codes: `0` success, `1` output write failure, `2` invalid arguments, `130` cancelled.

## Output

`table`, `json`, `csv`, and `md` print to stdout. With `-o FILE`, the report goes to the file only. Progress lines always go to stderr:

```text
[src]  scanning nasa.gov across 10 passive sources + RDAP...
[src]  7/10 sources ok · 730 unique hosts
[dns]  wildcard not detected · resolving 730 hosts via DoH...
[dns]  resolved 730 hosts via DoH (397 resolved)
[idb]  checking Shodan InternetDB (up to 100 IPs)...
[idb]  57 hosts have InternetDB data
[web]  probing HTTP/TLS for 397 hosts (threads=80, timeout=6s)...
[web]  40/397 hosts probed
...
[web]  397/397 hosts probed
[web]  122 HTTP live out of 397 hosts probed
[out]  json report written to hasil.json
```

To keep stdout clean, progress and warnings go to stderr for every format. JSON reports contain the full schema documented in [docs/output.md](docs/output.md).

## Sources

Passive sources:

| Source | Data | Date evidence |
| --- | --- | --- |
| `crt.sh` | Certificate Transparency | `not_before` as first seen; `not_after` for expiry |
| `certspotter` | Certificate Transparency | `not_before` as first seen; `not_after` for expiry |
| `mnemonic` | Mnemonic passive DNS | `firstSeenTimestamp` / `lastSeenTimestamp` |
| `rapiddns` | RapidDNS subdomain table | record date as last seen; passive IPs |
| `hackertarget` | HackerTarget hostsearch | hosts + IPs |
| `subdomain.center` | subdomain.center | hosts |
| `otx` | AlienVault OTX passive DNS | `first` / `last` |
| `urlscan` | urlscan.io search | scan time; `page.ip` |
| `wayback` | Wayback Machine CDX | snapshot timestamps |
| `anubis` | Anubis (jldc.me) | hosts |

Optional tokens: `CERTSPOTTER_TOKEN`, `OTX_API_KEY`, `URLSCAN_API_KEY`.

Active enrichment (default, skipped with `--passive`):

- DoH resolution through `dns.google` with `cloudflare-dns.com` fallback.
- Wildcard detection with a random label; brute-force results that only resolve to wildcard IPs are marked `wildcard_suspect`.
- HTTP and TLS probing for hosts with an A or AAAA record.
- Shodan InternetDB for unique global IPv4 addresses.
- RDAP domain data from `rdap.org`.

## first_seen and last_seen

Every host stores per-source evidence in `source_evidence`:

```json
"source_evidence": {
  "certspotter": {"first": "2024-01-01T00:00:00Z", "last": null},
  "mnemonic": {"first": "2023-06-01T00:00:00Z", "last": "2025-11-01T00:00:00Z"},
  "rapiddns": {"first": null, "last": "2026-12-20T00:00:00Z"},
  "active-dns": {"first": null, "last": "2026-12-27T10:00:00Z"}
}
```

- `first_seen` is the earliest first evidence across sources; `first_seen_source` lists the matching sources (joined with `+` on ties).
- `last_seen` is the latest last evidence; `last_seen_source` lists the matching sources. Active DNS adds `active-dns` at scan time for hosts with A/AAAA records.
- Sources without dates do not fill `first_seen` or `last_seen`.
- `age_days` is the number of days since `first_seen`.
- CT dates come from certificate validity dates.

## Local history

Scans are stored in SQLite by default. On later scans:

- Previous local first/last dates are added as `history` evidence.
- Hosts not recorded before in that domain are marked `new_since_last_scan: true` and listed in `history.new_hosts_since_last_scan`.
- On a domain's first scan, `new_since_last_scan` is `null`.
- `history.previous_scan_at`, `history.scan_number`, and per-host local dates are included in JSON output.

## Documentation

- [Documentation index](docs/index.md)
- [Usage and CLI reference](docs/usage.md)
- [Sources and evidence model](docs/sources.md)
- [Output formats and JSON schema](docs/output.md)

## License

MIT. See [LICENSE](LICENSE).

Made by: voidschema
