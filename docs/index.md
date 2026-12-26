# subradar documentation

subradar is a single-file, standard-library-only Python CLI that enumerates subdomains for a domain and enriches them with OSINT metadata.

Made by: voidschema

## Features

- Passive enumeration across Certificate Transparency, passive DNS, web archive, and URL search sources.
- `first_seen` and `last_seen` evidence tracking per source.
- Active DNS over HTTPS for A, AAAA, CNAME, MX, TXT, and NS records.
- Wildcard DNS detection and optional brute force with built-in or custom wordlists.
- HTTP status, URL, title, server, and technology detection.
- TLS certificate details, validity dates, SAN count, and verification state.
- RDAP domain registration data.
- Shodan InternetDB ports, tags, vulnerabilities, and CPEs for IPv4 addresses.
- Local SQLite history with new-host detection between scans.
- Table, verbose, JSON, CSV, and Markdown output.
- Progress and source logs on stderr.

## Quick start

```bash
python3 subradar.py example.com
python3 subradar.py example.com -v
python3 subradar.py example.com --format json -o hasil.json
python3 subradar.py example.com --passive
python3 subradar.py example.com --new-within 30 --sort first_seen
python3 subradar.py --list-sources
```

## Documentation

| Page | Contents |
| --- | --- |
| [Usage and CLI reference](usage.md) | Domain input rules, options and defaults, output routing, progress lines, exit codes, environment variables, examples |
| [Sources and evidence model](sources.md) | Passive sources, active enrichment stages, `first_seen` / `last_seen` aggregation, local history |
| [Output formats and JSON schema](output.md) | Table, verbose, JSON, CSV, and Markdown formats; JSON fields; SQLite history schema |

## Requirements

Python 3.9 or newer. No third-party packages.

## License

MIT. See [LICENSE](../LICENSE).

Made by: voidschema
