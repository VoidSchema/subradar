# Sources and evidence model

Made by: voidschema

## Scan pipeline

1. Passive enumeration and RDAP run concurrently. Each source is isolated: a failure produces `ok: false` with an error message and does not abort the scan.
2. Hosts from all sources are merged into one record per hostname, combining source names, passive IPs, first/last evidence, and certificate data.
3. In active mode (default, disabled by `--passive`):
   1. Wildcard DNS check with a random label.
   2. Optional brute force with `--brute` or `--wordlist`.
   3. DoH resolution for every host: A, AAAA, CNAME, MX, TXT, NS.
   4. Shodan InternetDB enrichment for unique global IPv4 addresses (`--no-shodan` disables).
   5. `active-dns` last-seen evidence at scan time for hosts with A/AAAA records.
   6. HTTP and TLS probing for hosts with A/AAAA records (`--no-http` disables).
4. Local history merges previous local first/last evidence, flags new hosts, and saves the current scan.

## Passive sources

Source names are used in `--sources`, in `sources.<name>` of the JSON report, and in `host.sources` and `host.source_evidence`.

| Source | Aliases | Endpoint | Data extracted | Date evidence |
| --- | --- | --- | --- | --- |
| `crt.sh` | `crt`, `crtsh` | `crt.sh/?q=%.{domain}&output=json` and `crt.sh/?Identity={domain}&output=json` (up to 3 attempts, 1s apart) | Hostnames from `name_value` (newline-separated) and `common_name`; wildcard prefixes removed; filtered to the target domain | `not_before` for first evidence; `not_after` for certificate count and `latest_expiry` |
| `certspotter` | `cert-spotter` | `api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names` | Hostnames from `dns_names` | `not_before` for first evidence; `not_after` for certificate count and `latest_expiry` |
| `mnemonic` | none | `api.mnemonic.no/pdns/v3/{domain}?limit=1000` | `query` names; `answer` for A/AAAA rows as passive IPs | `firstSeenTimestamp` and `lastSeenTimestamp` (epoch milliseconds; `0` means unknown) |
| `rapiddns` | `rapiddns.io` | `rapiddns.io/subdomain/{domain}?full=1` (HTML table) | Host, record value, type, date; IP cells are passive IPs for rows typed `A`, `AAAA`, or unrecognized | Record date for last evidence |
| `hackertarget` | `hackertarget.com` | `api.hackertarget.com/hostsearch/?q={domain}` | `host,ip` lines; IPs as passive IPs | None |
| `subdomain.center` | `subdomaincenter`, `subdomain-center` | `api.subdomain.center/?domain={domain}` | JSON array of hostnames | None |
| `otx` | none | `otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns` | `passive_dns[].hostname`; `address` for A/AAAA rows as passive IPs | `first` and `last` |
| `urlscan` | none | `urlscan.io/api/v1/search/?q=domain:{domain}&size=1000` | `page.domain` or `task.domain` (filtered to the target), `page.ip` | `task.time` for first and last evidence |
| `wayback` | none | `web.archive.org/cdx/search/cdx?url={domain}&matchType=domain&output=json&fl=original,timestamp&collapse=urlkey&limit=20000` | Hostname from each archived `original` URL | Snapshot `timestamp` for first and last evidence |
| `anubis` | `jldc` | `jldc.me/anubis/subdomains/{domain}` | JSON array of hostnames | None |

Behavior:

- Every hostname is normalized (lowercased, trailing dot removed, wildcard `*.` removed, IDN converted to punycode) and must equal the target or end with `.<target>`.
- `crt.sh` retries against three URLs with a 1s pause; repeated identical errors are de-duplicated.
- `urlscan` results are kept only when `page.domain` or `task.domain` belongs to the target.
- `mnemonic` is queried once with `limit=1000`; no further pagination.
- JSON/API sources fail with `ok: false` on HTTP errors, invalid JSON, non-JSON bodies, or error payloads. HTML sources without parseable rows can succeed with 0 hosts.
- Source failures are recorded in `sources.<name>` with `ok: false` and a short `error`.

### Optional tokens

| Environment variable | Source | Header |
| --- | --- | --- |
| `CERTSPOTTER_TOKEN` | `certspotter` | `Authorization: Bearer <token>` |
| `OTX_API_KEY` | `otx` | `X-OTX-API-Key: <token>` |
| `URLSCAN_API_KEY` | `urlscan` | `API-Key: <token>` |

## Active enrichment

Active stages run by default and are skipped with `--passive`. `--no-http` disables HTTP/TLS probing; `--no-shodan` disables InternetDB.

### DNS over HTTPS

- Providers in order: `https://dns.google/resolve`, then `https://cloudflare-dns.com/dns-query` with `Accept: application/dns-json`. The second provider is tried on transport errors or unrecognized responses.
- Record types queried per host: A, AAAA, CNAME, MX, TXT, NS, one request per type.
- An NXDOMAIN response stops queries for the remaining types for that name. Other non-zero statuses count as no data for that type.
- Answers are aggregated per record type. CNAME chains returned in an A response are kept under their own type.
- Normalization: trailing dots removed from CNAME, NS, and PTR targets; MX rendered as `<preference> <host>`; outer quotes removed from TXT strings.
- Results are cached per `(name, type)` for the scan, shared with brute force.
- `host.dns` always contains `a`, `aaaa`, `cname`, `mx`, `txt`, `ns` (lists, possibly empty), plus any additional types returned.

### Wildcard detection

A random label `sr<18 alphanumeric chars>` is resolved as `<label>.<domain>` for A, AAAA, and CNAME.

```json
"wildcard": {"detected": false, "ips": []}
```

```json
"wildcard": {"detected": true, "ips": ["203.0.113.10"]}
```

In `--passive` mode, `wildcard` is `null`. A brute-force host whose resolved IPs are all in the wildcard IP set gets `wildcard_suspect: true`.

### Brute force

- Enabled by `--brute` or `--wordlist FILE`; not available with `--passive`.
- Built-in list: 482 common labels. With `--wordlist`, labels come from the file (one per line, blank lines and lines starting with `#` ignored).
- Candidates are resolved with an A/AAAA check; resolving names are added with source `brute`.
- Already-discovered hosts that resolve by brute force also get `brute` added to `sources`.
- Runs before bulk resolution and shares the resolver cache.

### HTTP probing

- Runs for hosts with at least one A or AAAA record. CNAME-only and unresolved hosts are skipped.
- Tries `https://<host>/` first, then `http://<host>/`, and stops at the first response. Certificates are not verified during probing.
- 4xx and 5xx responses are valid results.
- Reads at most 96 KiB of the body, decodes with the response charset (UTF-8 fallback), extracts the first `<title>` (whitespace collapsed, entities decoded, truncated to 200 characters), and detects technologies from headers and body.

| Result | Shape |
| --- | --- |
| Response received | `{"url", "final_url", "status", "title", "server", "powered_by", "content_type", "tech": [...], "error": null}` |
| Both schemes failed | `{"error": "<message>"}` |
| Not probed | `null` |

Technology detection covers Cloudflare, CloudFront, Amazon S3, Vercel, Netlify, GitHub Pages, Fastly, server tokens for OpenResty, nginx, Apache, IIS, LiteSpeed, Caddy, Gunicorn, Uvicorn, Waitress, Tomcat, Jetty, the `X-Powered-By` value, ASP.NET, Drupal, Shopify, WordPress, Next.js, Nuxt, Angular, React, Django, and Wix, capped at 8 names.

### TLS probing

- Connects to port 443 using the host's first resolved IPv4 address (or first AAAA, or hostname) with the hostname as SNI.
- First attempts a verified handshake with hostname checking disabled, so certificates issued for other names are still inspected. On a certificate verification error it retries without verification, decodes the DER certificate through a temporary PEM file and `ssl._ssl._test_decode_cert`, and reports `verified: false`.
- If the HTTPS attempt in the HTTP probe failed at the TCP level (timeout, refused, unreachable), the TLS probe is skipped and `tls.error` is set to `port 443 unreachable`.
- Fields: `subject`, `issuer`, `not_before`, `not_after`, `days_left`, `san_count`, `version`, `cipher`, `verified`, `self_signed`, `error`.

### Shodan InternetDB

- Endpoint: `https://internetdb.shodan.io/{ip}` for each unique global IPv4 address from active DNS, up to `--max-idb-ips` (default 100).
- IPv6 and non-global IPv4 addresses are never sent.
- Lookup failures and IPs without data are ignored. Data from all matching IPv4 addresses of a host is merged into:

```json
"shodan": {"ips": [...], "ports": [80, 443], "tags": [...], "vulns": [...], "cpes": [...], "hostnames": [...]}
```

`hostnames` is sorted and capped at 20 entries. `shodan` is `null` if no IP returned data or Shodan enrichment is disabled.

### RDAP

- Endpoint: `https://rdap.org/domain/{domain}`.
- Extracted data: `handle`, `status`, `nameservers` (lowercased, no trailing dot), `registration`, `expiration`, and `last_changed` events, and `registrar` from a registrar-role entity vCard `fn`.
- `age_days` is scan time minus registration; `days_to_expiry` is expiration minus scan time. `source` is `rdap.org`. On failure, `error` is added and date fields are usually `null`.

## Evidence model

Each host stores two per-source slots internally:

- `firsts[source]`: earliest date reported by that source for the host.
- `lasts[source]`: latest date reported by that source for the host.

Exported as `hosts[].source_evidence`:

```json
"source_evidence": {
  "active-dns": {"first": null, "last": "2026-12-27T10:17:54Z"},
  "certspotter": {"first": "2025-12-02T00:00:00Z", "last": null},
  "mnemonic": {"first": "2024-10-09T00:00:00Z", "last": "2026-11-01T00:00:00Z"}
}
```

An entry exists when the source provided at least one of `first` or `last`.

| Source or evidence | `first` | `last` |
| --- | --- | --- |
| `crt.sh`, `certspotter` | earliest certificate `not_before` | none (expiry goes to `certificates.latest_expiry`) |
| `mnemonic` | earliest `firstSeenTimestamp` | latest `lastSeenTimestamp` |
| `rapiddns` | none | latest record date |
| `otx` | earliest `first` | latest `last` |
| `urlscan` | earliest `task.time` | latest `task.time` |
| `wayback` | earliest snapshot timestamp | latest snapshot timestamp |
| `hackertarget`, `subdomain.center`, `anubis` | none | none |
| `active-dns` | none | scan time, for hosts with A/AAAA in active mode |
| `history` | local first seen from a previous scan | local last seen from a previous scan |

Aggregation rules:

- `first_seen` is the minimum non-null `first`; `first_seen_source` lists all sources matching that minimum, sorted and joined with `+`.
- `last_seen` is the maximum non-null `last`; `last_seen_source` lists matching sources the same way.
- Active DNS records `active-dns` at scan time for resolved hosts, so their `last_seen` is normally the scan time. Passive-only scans may leave `last_seen` null.
- `age_days` is whole days between `first_seen` and scan time.
- `recent` is `true` only with `--new-within N` when `first_seen` falls inside the window.
- `certificates` aggregates CT data: `count` of certificate entries and `latest_expiry`, or `null` when no CT source saw the host.
- `passive_ips` is the sorted union of valid passive IPs (IPv4 and IPv6). `ips` and `dns` come from active resolution.
- `sources` lists passive sources plus `brute` when applicable. `active-dns` and `history` appear only in `source_evidence`.

### Local history

With history enabled, the previous scan record is loaded before finalizing hosts:

- Existing host: previous local first/last values are added as `history` evidence and `host.history` reports them with `new_since_last_scan: false`.
- New host: `host.history.local_first_seen` and `local_last_seen` are the current scan time; `new_since_last_scan` is `true` if the domain was scanned before, otherwise `null`. New hosts do not receive `history` evidence until a later scan.
- After the scan, all discovered hosts (including unresolved ones) are saved or updated. `history.new_hosts_since_last_scan` lists hosts that were new in this scan.

See [output.md](output.md#local-history-and-sqlite-schema) for the JSON fields and SQLite schema.

Made by: voidschema
