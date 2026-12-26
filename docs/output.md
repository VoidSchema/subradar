# Output formats and JSON schema

Made by: voidschema

## Choosing a format

| Format | Flag | Output |
| --- | --- | --- |
| Table | `-f table` (default) | Summary plus compact table. `-v` switches to detailed per-host blocks. |
| JSON | `-f json` | Complete report object, UTF-8, 2-space indent, trailing newline. |
| CSV | `-f csv` | Header plus one row per displayed host, UTF-8, `\n` line endings. |
| Markdown | `-f md` | Metadata block plus one Markdown table. |

With `-o FILE` and no `--format`, the extension selects the format: `.json` → `json`, `.csv` → `csv`, `.md`/`.markdown` → `md`, anything else → `table`. With `-o`, stdout receives no report; progress always goes to stderr.

JSON and CSV timestamps are ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) or `null`/empty. CSV renders booleans as `true` or `false`.

## Table output

The summary block:

```text
subradar v0.1.0 · example.com · 2026-12-26 12:00:00 UTC
Domain     : registered 1995-08-14 (age 11,457 days) · expires 2027-08-13 (229 days left) · registrar Example Registrar
Nameserver : ns1.example.com
Wildcard   : not detected
Sources    : 1/2 ok · certspotter 2 hosts · otx FAILED (HTTP 403 Forbidden)
Stats      : 3 hosts · 2 resolved · 1 HTTP live · 1 new since last scan

HOST               FIRST SEEN  LAST SEEN   IP        HTTP  TITLE
────────────────────────────────────────────────────────────────────────
api.example.com *  2022-01-21  2026-12-26  1.2.3.4   200   API Gateway
dead.example.com   -           -           -         -     -
fresh.example.com  2026-12-23  2026-12-26  7.8.9.10  -     -

3 hosts shown · * = new since previous scan
```

| Label | Content |
| --- | --- |
| `Domain` | Registration date and age, expiration date and days left, registrar from RDAP. If RDAP fails without data: `RDAP failed: <error>`. |
| `Nameserver` | Domain nameservers from RDAP. |
| `Wildcard` | Wildcard result (`not detected`, or `detected → <ips>` with a brute-force false-positive note). Omitted when `wildcard` is `null`, such as in `--passive` mode. |
| `Sources` | Sources ok / total, then per-source host counts or `FAILED (<error>)`. |
| `Stats` | Host count (or shown of discovered when filtered). In active mode also `resolved` and `HTTP live`; with `--new-within`, recent count; when any, new since last scan. |

Compact table columns: `HOST`, `FIRST SEEN` (date only), `LAST SEEN` (date only), `IP` (first IP plus `+N` when more exist), `HTTP` (status code), `TITLE` (page title, `[server]` when no title, `-` otherwise). Hosts get a trailing ` *` when `recent` is true or `new_since_last_scan` is `true`, with a footer legend.

### Verbose output

`-v` renders one block per host. The bold host line carries bracketed metadata (date range, age in days, `NEW since last scan`, `possible wildcard`, `unresolved`) and a trailing `*` when marked.

| Label | Content |
| --- | --- |
| `sources` | Passive sources plus `brute` when applicable. |
| `dates` | Per-source evidence dates (`first` → `last`), certificate count, and latest expiry. |
| `dns` | Resolved records: A, AAAA, CNAME, MX, TXT, NS, CAA, SOA, and others. |
| `passive ip` | Passive IPs, when present. |
| `http` | Status, URL, final URL, title, server, X-Powered-By, technologies, or `failed: <error>`. |
| `tls` | Subject, issuer, validity dates, days left, SAN count, TLS version, verification, self-signed, or `failed: <error>`. |
| `shodan` | Ports, tags, vulnerabilities, CPEs, hostnames. |
| `history` | Local first and last seen, plus `NEW since last scan` for new hosts. Omitted on a domain's first scan. |

## JSON schema

### Top level

| Key | Type | Description |
| --- | --- | --- |
| `tool` | string | Always `"subradar"`. |
| `version` | string | Tool version, for example `"0.1.0"`. |
| `generated_at` | timestamp | Scan time used for ages, `days_left`, and history timestamps. |
| `domain` | string | Normalized target domain. |
| `domain_info` | object | RDAP data. |
| `wildcard` | object or null | `null` when DNS is disabled (`--passive`); otherwise `{"detected": bool, "ips": [string]}`. |
| `options` | object | Effective options for the scan. |
| `sources` | object | Map of passive source name to result summary. |
| `stats` | object | Aggregate counts. |
| `history` | object | History status and new-host list. |
| `hosts` | array | Host objects, filtered by `--new-within` and sorted. |

### `domain_info`

Always present with these keys; `error` is added only when RDAP failed.

| Key | Type | Description |
| --- | --- | --- |
| `registration` | timestamp or null | RDAP registration event. |
| `expiration` | timestamp or null | RDAP expiration event. |
| `last_changed` | timestamp or null | RDAP last changed event. |
| `registrar` | string or null | Registrar name. |
| `nameservers` | array of strings | Lowercased nameservers without trailing dots. |
| `status` | array of strings | RDAP status values. |
| `handle` | string or null | RDAP handle. |
| `source` | string | `"rdap.org"`. |
| `age_days` | integer or null | Scan time minus registration, in days. |
| `days_to_expiry` | integer or null | Expiration minus scan time, in days. |
| `error` | string | Only present on failure. |

### `options`

| Key | Type | Description |
| --- | --- | --- |
| `sources` | array of strings | Selected passive source names. |
| `active` | bool | `true` unless `--passive`. |
| `http` | bool | `true` when active and not `--no-http`. |
| `shodan` | bool | `true` when active and not `--no-shodan`. |
| `brute` | bool | `true` when brute force ran. |
| `threads` | integer | `--threads` value. |
| `timeout` | number | `--timeout` value. |
| `source_timeout` | number | `--source-timeout` value. |
| `new_within_days` | integer or null | `--new-within` value. |
| `sort` | string | `host`, `first_seen`, `last_seen`, or `sources`. |
| `reverse` | bool | `--reverse`. |
| `db` | string or null | History database path in use, or `null` with `--no-db`. |

### `sources.<name>`

| Key | Type | Description |
| --- | --- | --- |
| `ok` | bool | Whether the source completed without error. |
| `hosts` | integer | Hosts returned by the source. |
| `elapsed_ms` | integer | Fetch and parse time in milliseconds. |
| `error` | string or null | Short error when `ok` is `false`. |

### `stats`

| Key | Description |
| --- | --- |
| `discovered` | Total hosts discovered before `--new-within` filtering. |
| `host_count` | Hosts included in `hosts` after filtering. |
| `resolved` | Included hosts with at least one A/AAAA record. |
| `http_live` | Included hosts with an HTTP response status. |
| `with_first_seen` | Included hosts with non-null `first_seen`. |
| `with_last_seen` | Included hosts with non-null `last_seen`. |
| `recent` | Included hosts with `recent: true`. |
| `new_since_last_scan` | Included hosts with `new_since_last_scan: true`. |

### `history` (top level)

| Key | Type | Description |
| --- | --- | --- |
| `enabled` | bool | Whether history was read and written. |
| `db` | string or null | Database path, or `null` with `--no-db`. |
| `first_scan_at` | timestamp | First recorded scan for this domain. |
| `previous_scan_at` | timestamp or null | Last scan time before this one; `null` on the first scan. |
| `scan_number` | integer | 1 on the first scan, incremented per saved scan. |
| `new_hosts_since_last_scan` | array of strings | Sorted hosts not present in the previous scan; empty on the first scan. |
| `error` | string | Present if loading or saving failed. |

With `--no-db`: `{"enabled": false, "db": null}`. If the database cannot be opened: `{"enabled": false, "db": "<path>", "error": "<message>"}` and every `host.history` is `null`.

### `hosts[]`

| Key | Type | Description |
| --- | --- | --- |
| `host` | string | Full hostname. |
| `resolved` | bool | Has at least one active A/AAAA record. |
| `first_seen` | timestamp or null | Earliest first evidence across sources. |
| `first_seen_source` | string or null | Source name(s) for `first_seen`, joined with `+` on ties. |
| `last_seen` | timestamp or null | Latest last evidence across sources. |
| `last_seen_source` | string or null | Source name(s) for `last_seen`, joined with `+` on ties. |
| `age_days` | integer or null | Whole days between `first_seen` and scan time. |
| `recent` | bool | `first_seen` within the `--new-within` window. |
| `new_since_last_scan` | bool or null | `true` if new relative to a previous scan; `false` if known; `null` on first scan or with history disabled. |
| `wildcard_suspect` | bool | Brute-force host whose resolved IPs are all wildcard IPs. |
| `sources` | array of strings | Passive sources that returned the host, plus `brute` when applicable. |
| `ips` | array of strings | Active A/AAAA addresses, sorted IPv4 then IPv6, deduplicated. |
| `dns` | object | Record type to list of values. Always includes `a`, `aaaa`, `cname`, `mx`, `txt`, `ns`; extra types appear when returned. |
| `passive_ips` | array of strings | Valid passive IPs, sorted IPv4 then IPv6. |
| `certificates` | object or null | `{"count": int, "latest_expiry": timestamp or null}` from CT results. |
| `source_evidence` | object | Source name to `{"first": timestamp or null, "last": timestamp or null}`. |
| `http` | object or null | HTTP probe result. |
| `tls` | object or null | TLS probe result. |
| `shodan` | object or null | Shodan InternetDB aggregate. |
| `history` | object or null | Local history snapshot for the host; `null` when history is disabled. |

#### `http`

On a response:

| Key | Type | Description |
| --- | --- | --- |
| `url` | string | Requested URL (`https://host/` or `http://host/`). |
| `final_url` | string | URL after redirects. |
| `status` | integer | HTTP status code, including 4xx/5xx. |
| `title` | string or null | First `<title>`, up to 200 characters. |
| `server` | string or null | `Server` header. |
| `powered_by` | string or null | `X-Powered-By` header. |
| `content_type` | string | `Content-Type` header value. |
| `tech` | array of strings | Detected technologies, up to 8. |
| `error` | null | Always `null` on success. |

If both HTTPS and HTTP fail: `{"error": "<message>"}`. If probing did not run for the host: `null`.

#### `tls`

Always contains these keys when not `null`; individual fields may be `null` if the handshake or certificate decoding failed.

| Key | Type | Description |
| --- | --- | --- |
| `subject` | string or null | Subject CN or O. |
| `issuer` | string or null | Issuer CN or O. |
| `not_before` | timestamp or null | Certificate validity start. |
| `not_after` | timestamp or null | Certificate validity end. |
| `days_left` | integer or null | Days from scan time until `not_after`. |
| `san_count` | integer or null | Number of subjectAltName entries. |
| `version` | string or null | Negotiated TLS version. |
| `cipher` | string or null | Negotiated cipher name. |
| `verified` | bool or null | Whether the verified handshake succeeded. |
| `self_signed` | bool or null | Subject equals issuer. |
| `error` | string or null | Error message, including `port 443 unreachable` when the TCP connection failed. |

#### `shodan`

`null` unless at least one IPv4 address of the host returned InternetDB data.

| Key | Type | Description |
| --- | --- | --- |
| `ips` | array of strings | Host IPv4 addresses with InternetDB data. |
| `ports` | array of integers | Sorted unique open ports. |
| `tags` | array of strings | Sorted unique tags. |
| `vulns` | array of strings | Sorted unique vulnerability IDs. |
| `cpes` | array of strings | Sorted unique CPE strings. |
| `hostnames` | array of strings | Sorted hostnames, up to 20. |

#### `history` (per host)

`null` when history is disabled. Otherwise:

| Key | Type | Description |
| --- | --- | --- |
| `local_first_seen` | timestamp | First local scan time that recorded this host. |
| `local_last_seen` | timestamp | Last local scan time that recorded this host before the current scan; equals scan time for hosts new in this scan. |
| `new_since_last_scan` | bool or null | `true` for new hosts after a prior scan, `false` for known hosts, `null` on the domain's first scan. |

## CSV output

Header columns, in order:

```text
host, resolved, first_seen, first_seen_source, last_seen, last_seen_source,
age_days, recent, new_since_last_scan, sources, ips, cname,
http_status, http_url, http_title, http_server, http_tech,
tls_issuer, tls_not_after, tls_days_left, open_ports,
shodan_tags, shodan_vulns, passive_ips
```

| Column | Source | Format |
| --- | --- | --- |
| `host` | `host` | string |
| `resolved` | `resolved` | `true` or `false` |
| `first_seen`, `last_seen` | timestamps | ISO UTC or empty |
| `first_seen_source`, `last_seen_source` | same as JSON | string or empty |
| `age_days` | `age_days` | integer or empty |
| `recent` | `recent` | `true` or `false` |
| `new_since_last_scan` | `new_since_last_scan` | `true`, `false`, or empty when `null` |
| `sources` | `sources` | `; `-joined |
| `ips` | `ips` | `; `-joined |
| `cname` | `dns.cname` | `; `-joined |
| `http_status` | `http.status` | integer or empty |
| `http_url` | `http.url` | string or empty |
| `http_title` | `http.title` | string or empty |
| `http_server` | `http.server` | string or empty |
| `http_tech` | `http.tech` | `; `-joined |
| `tls_issuer` | `tls.issuer` | string or empty |
| `tls_not_after` | `tls.not_after` | ISO UTC or empty |
| `tls_days_left` | `tls.days_left` | integer or empty |
| `open_ports` | `shodan.ports` | space-separated integers |
| `shodan_tags` | `shodan.tags` | `; `-joined |
| `shodan_vulns` | `shodan.vulns` | `; `-joined |
| `passive_ips` | `passive_ips` | `; `-joined |

Missing `http`, `tls`, or `shodan` objects produce empty cells.

## Markdown output

```markdown
# Subdomain Report: example.com

- **Scan time**: 2026-12-26 12:00:00 UTC
- **Domain**: registered 1995-08-14 (age 11,457 days) · expires 2027-08-13 (229 days left) · registrar Example Registrar
- **Nameserver**: ns1.example.com
- **Wildcard**: not detected
- **Sources**: certspotter (2 hosts, ok); otx (failed: HTTP 403 Forbidden)
- **Stats**: 3 hosts · 2 resolved · 1 HTTP live · 1 new since last scan

| Host | First seen | Last seen | IP | HTTP | Title | Server / Tech | TLS | Ports | Sources |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| api.example.com * | 2022-01-21 | 2026-12-26 | 1.2.3.4 | 200 | API Gateway | nginx / nginx | Let's Encrypt R11 (until 2027-02-24) | 80 443 | certspotter, mnemonic, rapiddns |
| dead.example.com | - | - | - | - | - | - | - | - | hackertarget |

\* = newly detected (within the time window / since the previous scan).
```

Missing values render as `-`; titles truncate to 60 characters; pipes in cell values are escaped. The footnote appears only when at least one row is marked.

## Local history and SQLite schema

Default path: `$XDG_DATA_HOME/subradar/history.db`, or `~/.local/share/subradar/history.db` when `XDG_DATA_HOME` is unset. Override with `--db FILE`; disable with `--no-db`. Parent directories are created automatically.

```sql
CREATE TABLE IF NOT EXISTS domains (
    domain        TEXT PRIMARY KEY,
    first_scan_at TEXT NOT NULL,
    last_scan_at  TEXT NOT NULL,
    scans         INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hosts (
    domain           TEXT NOT NULL,
    host             TEXT NOT NULL,
    first_seen_local TEXT NOT NULL,
    last_seen_local  TEXT NOT NULL,
    PRIMARY KEY (domain, host)
);
```

Per scan:

1. If the domain exists in `domains`, `previous_scan_at` is the stored `last_scan_at` and `scan_number` is `scans + 1`; otherwise `previous_scan_at` is `null` and `scan_number` is `1`.
2. For each discovered host, previous local first/last values are loaded before finalizing:
   - Existing host: previous values are added as `history` evidence and reported in `host.history` with `new_since_last_scan: false`.
   - New host: `local_first_seen` and `local_last_seen` are the current scan time; `new_since_last_scan` is `true` if the domain had a previous scan, otherwise `null`.
3. All discovered hosts (including unresolved ones) are upserted. New hosts are inserted with the current scan time; existing hosts keep `first_seen_local` and update `last_seen_local`. The domain's `last_scan_at` is updated, `scans` is incremented, and `first_scan_at` is preserved.
4. `history.new_hosts_since_last_scan` lists hosts that were new in this scan, sorted. It is empty on the first scan.
5. `history` evidence takes part in the same min/max aggregation as source evidence, so `first_seen` can come from an earlier local scan and `last_seen` can come from history when no other source has a later date.

Deleting the database file resets local history.

Made by: voidschema
