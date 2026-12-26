# Usage and CLI reference

Made by: voidschema

## Synopsis

```text
python3 subradar.py <domain> [options]
python3 subradar.py --list-sources
python3 subradar.py --version
```

`subradar.py` is executable and can also be run as `./subradar.py example.com`.

## Domain input

`domain` accepts:

- a bare domain: `example.com`
- a URL: `https://www.example.com/path?x=1`
- a wildcard: `*.example.com`
- a host with a port: `example.com:8443`
- a trailing-dot FQDN: `example.com.`
- a Unicode domain: `bücher.de` (converted to punycode)

The domain is lowercased and must contain a dot. Empty input, IP addresses, spaces, invalid labels, and domains without a dot are rejected with exit code `2`.

Every hostname returned by a source or brute force must equal the target domain or end with `.<domain>`. Wildcard prefixes are removed and malformed labels are dropped.

## Output routing

| Destination | Behavior |
| --- | --- |
| stdout | Report output only. With `-o`, nothing is written to stdout. Without `-o`, `json`, `csv`, and `md` print as pure data; `table` prints a summary and table, or detailed blocks with `-v`. |
| stderr | Progress lines, per-source logs with `-v`, and warnings. |
| `-o FILE` | Report is written when the scan completes. Parent directories are created when needed. Format comes from `--format`, otherwise from the extension (`.json`, `.csv`, `.md`, `.markdown`), otherwise `table`. |

Table output uses ANSI colors only on a TTY, and only when neither `--no-color` nor `NO_COLOR` is set. Terminal table width follows the terminal (fallback 150 columns); files use width 160 without color.

## Progress output

Progress is printed to stderr with these tags:

| Tag | Stage |
| --- | --- |
| `[src]` | Passive sources and RDAP lookup |
| `[dns]` | Wildcard check, brute force, DoH resolution |
| `[idb]` | Shodan InternetDB enrichment |
| `[web]` | HTTP/TLS probing, about every 10% plus the final count |
| `[out]` | Report file written |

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

With `-v`, each source also logs when it finishes:

```text
[ok]   subdomain.center: 500 hosts (1.0s)
[fail] crt.sh: HTTP 502 Bad Gateway (4.3s)
```

## Options

### Source selection

| Option | Default | Description |
| --- | --- | --- |
| `-s, --sources LIST` | `all` | Comma-separated passive source names. Names and aliases are case-insensitive. `all` selects every passive source. Unknown names fail with exit code `2`. See [sources.md](sources.md#passive-sources). |
| `--list-sources` | off | Print available passive sources, descriptions, and token notes, then exit `0`. Does not require a domain. |

Aliases: `crt` and `crtsh` for `crt.sh`; `cert-spotter` for `certspotter`; `rapiddns.io` for `rapiddns`; `hackertarget.com` for `hackertarget`; `subdomaincenter` and `subdomain-center` for `subdomain.center`; `jldc` for `anubis`.

### Active stages

| Option | Default | Description |
| --- | --- | --- |
| `--passive` | off | Skip wildcard detection, brute force, DoH resolution, Shodan InternetDB, HTTP, and TLS. RDAP still runs. Cannot be combined with `--brute` or `--wordlist`. |
| `--no-http` | off | Skip HTTP and TLS probing only. DNS, wildcard detection, brute force, and Shodan InternetDB still run. |
| `--no-shodan` | off | Skip Shodan InternetDB enrichment. |
| `--max-idb-ips N` | `100` | Maximum unique global IPv4 addresses sent to Shodan InternetDB. IPv6 and non-global IPv4 addresses are never sent. |
| `--brute` | off | Brute-force labels from the built-in list (482 labels) through DoH. |
| `--wordlist FILE` | none | Read labels from `FILE`, one per line. Blank lines and lines starting with `#` are ignored. Implies `--brute`. Missing or empty files fail with exit code `2`. |
| `--threads N` | `80` | Workers for HTTP/TLS probing (`N >= 1`). DoH, brute force, and Shodan InternetDB use `min(N, 40)` workers. |
| `--timeout SECONDS` | `6` | Per-request timeout (`> 0`) for HTTP and TLS. DoH uses `min(SECONDS, 10)`; Shodan InternetDB uses `min(SECONDS, 6)`. |
| `--source-timeout SECONDS` | `30` | Per-request timeout (`> 0`) for passive sources and RDAP. Each `crt.sh` attempt is capped at 20s; `subdomain.center` uses at least 10s. |

Brute force behavior:

- Candidates are `<label>.<domain>`, validated against the target domain.
- Built-in labels are used when `--brute` is given without `--wordlist`.
- Brute-force hosts are tagged with source `brute`.
- With wildcard DNS detected, a brute-force host whose resolved IPs are all wildcard IPs gets `wildcard_suspect: true`.
- Results share the resolver cache with the bulk DoH resolution stage.

### Filtering and sorting

| Option | Default | Description |
| --- | --- | --- |
| `--new-within DAYS` | unset | Show only hosts whose `first_seen` is within the last `DAYS` days (`DAYS >= 1`). Hosts without `first_seen` are excluded. `stats.discovered` still counts all discovered hosts; `stats.host_count` counts the filtered set. |
| `--sort MODE` | `host` | `host`: alphabetical. `first_seen` and `last_seen`: newest first, hosts without a date last. `sources`: most sources first, then host name. |
| `--reverse` | off | Reverse the final order. |

### History

| Option | Default | Description |
| --- | --- | --- |
| `--db FILE` | `$XDG_DATA_HOME/subradar/history.db` or `~/.local/share/subradar/history.db` | SQLite history database path. Parent directories are created. If the database cannot be opened, a warning is printed and the scan continues without history. |
| `--no-db` | off | Disable local history. |

See [output.md](output.md#local-history-and-sqlite-schema) for history fields and the database schema.

### Output and display

| Option | Default | Description |
| --- | --- | --- |
| `-f, --format {table,json,csv,md}` | `table` | Report format. With `-o` and no `--format`, the extension selects `.json`, `.csv`, `.md`/`.markdown`, or `table`. |
| `-o, --output FILE` | none | Write the report to `FILE`; stdout receives no report. |
| `-v, --verbose` | off | Print per-source completion lines to stderr and use detailed per-host blocks for table output. JSON, CSV, and Markdown content is unchanged. |
| `--no-color` | off | Disable ANSI colors. `NO_COLOR` in the environment has the same effect. |
| `--version` | none | Print `subradar 0.1.0` and exit. |

## Exit codes and validation

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed and output was written or printed, even if some sources failed. |
| `1` | The output file could not be written. |
| `2` | Invalid arguments. |
| `130` | Cancelled with Ctrl-C. No report file is written. |

Exit code `2` covers: missing domain, invalid domain, unknown or empty source name, `--new-within` below 1, `--threads` below 1, non-positive `--timeout` or `--source-timeout`, `--passive` combined with `--brute` or `--wordlist`, and unreadable or empty wordlists.

Source failures never abort a scan. They appear in `sources.<name>` with `ok: false` and an `error` string.

## Environment variables

| Variable | Effect |
| --- | --- |
| `CERTSPOTTER_TOKEN` | Sent as `Authorization: Bearer <token>` to Cert Spotter. |
| `OTX_API_KEY` | Sent as `X-OTX-API-Key` to AlienVault OTX. |
| `URLSCAN_API_KEY` | Sent as `API-Key` to urlscan.io. |
| `NO_COLOR` | Any non-empty value disables ANSI colors for table output. |
| `XDG_DATA_HOME` | Overrides the base directory for the default history database path. |

## Examples

```bash
# Default table report
python3 subradar.py example.com

# Per-host detail blocks and source logs
python3 subradar.py example.com -v

# JSON on stdout
python3 subradar.py example.com --format json > hasil.json

# JSON written by the tool
python3 subradar.py example.com --format json -o hasil.json

# CSV or Markdown with inferred format
python3 subradar.py example.com -o hasil.csv
python3 subradar.py example.com -o laporan.md

# Hosts first seen in the last 30 days, newest first
python3 subradar.py example.com --new-within 30 --sort first_seen

# Hosts seen across the most sources
python3 subradar.py example.com --sort sources

# Passive sources only
python3 subradar.py example.com --passive

# Selected passive sources
python3 subradar.py example.com --passive -s crt.sh,certspotter,mnemonic

# Active DNS and Shodan without HTTP/TLS
python3 subradar.py example.com --no-http

# Higher concurrency and shorter per-request timeout
python3 subradar.py example.com --threads 120 --timeout 4

# Built-in brute force, then a custom wordlist
python3 subradar.py example.com --brute
python3 subradar.py example.com --wordlist words.txt

# Project-local history database
python3 subradar.py example.com --db ./history.db

# Disable history
python3 subradar.py example.com --no-db

# URL and IDN input
python3 subradar.py https://www.example.com/path
python3 subradar.py bücher.de
```

Made by: voidschema
