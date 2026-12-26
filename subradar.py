#!/usr/bin/env python3
"""subradar - subdomain scanner with OSINT metadata.

Uses only the Python standard library (no external dependencies).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import html
import io
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import sqlite3
import ssl
import string
import sys
import tempfile
import textwrap
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Optional

__version__ = "0.1.0"
USER_AGENT = f"subradar/{__version__} (subdomain OSINT tool)"
DEFAULT_SOURCE_TIMEOUT = 30.0
DEFAULT_TIMEOUT = 6.0
DEFAULT_THREADS = 80
DEFAULT_DNS_THREADS = 40
MAX_TEXT_BYTES = 30 * 1024 * 1024
MAX_HTML_BYTES = 96 * 1024
DOH_PROVIDERS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
DEFAULT_DNS_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")
DNS_TYPE_NAMES = {
    1: "a", 2: "ns", 5: "cname", 6: "soa", 12: "ptr",
    15: "mx", 16: "txt", 28: "aaaa", 33: "srv", 257: "caa",
}


# --------------------------------------------------------------------------
# General utilities
# --------------------------------------------------------------------------

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def date_s(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")


def short_err(e: BaseException) -> str:
    msg = str(e).strip() or type(e).__name__
    return re.sub(r"\s+", " ", msg)[:200]


def parse_dt(value: Any) -> Optional[datetime]:
    """Convert a string/epoch/date to a UTC datetime. Returns None on failure."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, bool):
        return None
    elif isinstance(value, (int, float)):
        if value <= 0:
            return None
        ts = float(value)
        if ts > 1e11:
            ts /= 1000.0
        try:
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    else:
        s = str(value).strip()
        if not s:
            return None
        if s.isdigit():
            if len(s) == 14:  # timestamp Wayback: YYYYMMDDhhmmss
                try:
                    return datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
                except ValueError:
                    return None
            if len(s) in (10, 13):  # epoch seconds / milliseconds
                return parse_dt(int(s))
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
            try:
                return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                return None
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        dt = None
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d", "%d/%m/%Y"):
                try:
                    dt = datetime.strptime(s, fmt)
                    break
                except ValueError:
                    dt = None
            if dt is None:
                return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,63}$")


def normalize_domain(raw: str) -> str:
    """Normalize a domain input (URL, wildcard, port, IDN) into an ASCII hostname."""
    s = (raw or "").strip()
    if not s:
        raise ValueError("empty domain")
    if "://" not in s:
        s = "//" + s
    try:
        host = urllib.parse.urlsplit(s).hostname or ""
    except ValueError:
        raise ValueError(f"invalid domain: {raw!r}")
    host = host.strip().strip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    if not host:
        raise ValueError(f"invalid domain: {raw!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"enter a domain name, not an IP address: {raw!r}")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError(f"invalid domain: {raw!r}")
    if "." not in host or len(host) > 253:
        raise ValueError(f"invalid domain: {raw!r}")
    for label in host.split("."):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise ValueError(f"invalid domain: {raw!r}")
    return host


def clean_host(name: Any, domain: str) -> Optional[str]:
    """Validate a candidate host against the target domain. Return the cleaned host or None."""
    if not isinstance(name, str):
        return None
    s = name.strip().strip(".").lower()
    if not s:
        return None
    if s.startswith("*."):
        s = s[2:]
    if not s or "@" in s or any(c.isspace() for c in s):
        return None
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    s = s.rstrip(".")
    if s != domain and not s.endswith("." + domain):
        return None
    if len(s) > 253:
        return None
    for label in s.split("."):
        if not _LABEL_RE.match(label):
            return None
    return s


def is_ip(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_global_ipv4(value: str) -> bool:
    try:
        a = ipaddress.ip_address(value)
        return isinstance(a, ipaddress.IPv4Address) and a.is_global
    except ValueError:
        return False


def ip_key(ip: str) -> tuple:
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (99, 0)


def sort_ips(ips: Iterable[str]) -> list[str]:
    return sorted(set(ips), key=ip_key)


def eprint(*args: Any) -> None:
    print(*args, file=sys.stderr)


class FetchError(Exception):
    """User-facing HTTP failure for source error reports."""


def http_get(
    url: str,
    timeout: float = 20.0,
    headers: Optional[dict] = None,
    retries: int = 0,
    retry_delay: float = 1.0,
) -> str:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    last: Optional[FetchError] = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read(MAX_TEXT_BYTES)
                charset = r.headers.get_content_charset() or "utf-8"
                try:
                    return raw.decode(charset, "replace")
                except LookupError:
                    return raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read(300).decode("utf-8", "replace").strip()
            except Exception:
                pass
            if body.startswith("<"):
                body = ""  # do not include HTML pages in error messages
            msg = f"HTTP {e.code} {e.reason}"
            if body:
                msg += f": {body[:90]}"
            last = FetchError(msg)
            if e.code not in (429, 500, 502, 503, 504):
                break
        except Exception as e:
            last = FetchError(short_err(e))
        if attempt < retries:
            time.sleep(retry_delay * (attempt + 1))
    raise last or FetchError("request failed")


# --------------------------------------------------------------------------
# Host data model
# --------------------------------------------------------------------------

@dataclass
class Host:
    host: str
    sources: set[str] = field(default_factory=set)
    firsts: dict[str, datetime] = field(default_factory=dict)   # source -> earliest date evidence
    lasts: dict[str, datetime] = field(default_factory=dict)    # source -> latest date evidence
    ips_by_source: dict[str, set[str]] = field(default_factory=dict)
    certs: int = 0
    cert_expiry: Optional[datetime] = None
    dns: dict[str, list[str]] = field(default_factory=dict)
    http: Optional[dict] = None
    tls: Optional[dict] = None
    shodan: Optional[dict] = None
    history: Optional[dict] = None
    brute: bool = False
    wildcard_suspect: bool = False

    def add_first(self, source: str, dt: Optional[datetime]) -> None:
        if dt is None:
            return
        cur = self.firsts.get(source)
        if cur is None or dt < cur:
            self.firsts[source] = dt

    def add_last(self, source: str, dt: Optional[datetime]) -> None:
        if dt is None:
            return
        cur = self.lasts.get(source)
        if cur is None or dt > cur:
            self.lasts[source] = dt

    def add_ips(self, source: str, ips: Iterable[str]) -> None:
        vals = {ip for ip in ips if ip}
        if vals:
            self.ips_by_source.setdefault(source, set()).update(vals)

    def add_cert(self, not_after: Optional[datetime] = None, count: int = 1) -> None:
        self.certs += count
        if not_after is not None and (self.cert_expiry is None or not_after > self.cert_expiry):
            self.cert_expiry = not_after


@dataclass
class SourceResult:
    name: str
    hosts: dict[str, Host]
    ok: bool
    error: Optional[str]
    elapsed: float


def merge_host(dst: Host, src: Host) -> None:
    dst.sources |= src.sources
    for s, d in src.firsts.items():
        dst.add_first(s, d)
    for s, d in src.lasts.items():
        dst.add_last(s, d)
    for s, ips in src.ips_by_source.items():
        dst.add_ips(s, ips)
    dst.certs += src.certs
    if src.cert_expiry is not None and (dst.cert_expiry is None or src.cert_expiry > dst.cert_expiry):
        dst.cert_expiry = src.cert_expiry
    dst.brute = dst.brute or src.brute
    dst.wildcard_suspect = dst.wildcard_suspect or src.wildcard_suspect


def _get_host(hosts: dict[str, Host], name: str, source: str) -> Host:
    h = hosts.get(name)
    if h is None:
        h = Host(host=name, sources={source})
        hosts[name] = h
    else:
        h.sources.add(source)
    return h


# --------------------------------------------------------------------------
# Passive source parsers (pure functions, easy to test)
# --------------------------------------------------------------------------

def parse_crtsh(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("crt.sh response is not a JSON list")
    hosts: dict[str, Host] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        nb = parse_dt(entry.get("not_before"))
        na = parse_dt(entry.get("not_after"))
        names: set[str] = set()
        nv = entry.get("name_value")
        if isinstance(nv, str):
            names.update(nv.splitlines())
        cn = entry.get("common_name")
        if isinstance(cn, str):
            names.add(cn)
        seen: set[str] = set()
        for raw in names:
            name = clean_host(raw, domain)
            if not name or name in seen:
                continue
            seen.add(name)
            h = _get_host(hosts, name, "crt.sh")
            h.add_first("crt.sh", nb)
            h.add_cert(na, 1)
    return hosts


def parse_certspotter(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("Cert Spotter response is not a JSON list")
    hosts: dict[str, Host] = {}
    for item in data:
        if not isinstance(item, dict):
            continue
        nb = parse_dt(item.get("not_before"))
        na = parse_dt(item.get("not_after"))
        seen: set[str] = set()
        for raw in item.get("dns_names") or []:
            name = clean_host(raw, domain)
            if not name or name in seen:
                continue
            seen.add(name)
            h = _get_host(hosts, name, "certspotter")
            h.add_first("certspotter", nb)
            h.add_cert(na, 1)
    return hosts


def parse_rapiddns(text: str, domain: str) -> dict[str, Host]:
    hosts: dict[str, Host] = {}
    m = re.search(r"<tbody[^>]*>(.*?)</tbody>", text, re.S | re.I)
    chunk = m.group(1) if m else text
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", chunk, re.S | re.I):
        cells = [
            html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", c))).strip()
            for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S | re.I)
        ]
        if len(cells) < 3:
            continue
        name = None
        for c in cells:
            cand = clean_host(c, domain)
            if cand:
                name = cand
                break
        if not name:
            continue
        ip = next((c for c in cells if is_ip(c)), None)
        rtype = next((c.upper() for c in cells if c.upper() in ("A", "AAAA", "CNAME", "MX", "TXT", "NS")), None)
        date = next((parse_dt(c) for c in cells if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[ T].*)?", c)), None)
        h = _get_host(hosts, name, "rapiddns")
        h.add_last("rapiddns", date)
        if ip and rtype in (None, "A", "AAAA"):
            h.add_ips("rapiddns", {ip})
    return hosts


def parse_hackertarget(text: str, domain: str) -> dict[str, Host]:
    stripped = text.strip()
    if not stripped:
        return {}
    low = stripped.lower()
    if low.startswith("error") or "api count exceeded" in low or low.startswith("<"):
        raise ValueError(stripped[:120] or "empty response")
    hosts: dict[str, Host] = {}
    for line in stripped.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            continue
        name = clean_host(parts[0], domain)
        if not name:
            continue
        h = _get_host(hosts, name, "hackertarget")
        h.add_ips("hackertarget", {p for p in parts[1:] if is_ip(p)})
    return hosts


def parse_subdomain_center(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("subdomain.center response is not a JSON list")
    hosts: dict[str, Host] = {}
    for raw in data:
        name = clean_host(raw, domain)
        if name:
            _get_host(hosts, name, "subdomain.center")
    return hosts


def parse_anubis(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("Anubis response is not a JSON list")
    hosts: dict[str, Host] = {}
    for raw in data:
        name = clean_host(raw, domain)
        if name:
            _get_host(hosts, name, "anubis")
    return hosts


def parse_mnemonic(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("unrecognized Mnemonic response")
    code = data.get("responseCode")
    if code not in (None, 200):
        raise ValueError(f"Mnemonic responseCode={code}")
    items = data.get("data")
    if not isinstance(items, list):
        raise ValueError("Mnemonic data not found")
    hosts: dict[str, Host] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        name = clean_host(item.get("query") or "", domain)
        if not name:
            continue
        h = _get_host(hosts, name, "mnemonic")
        h.add_first("mnemonic", parse_dt(item.get("firstSeenTimestamp")))
        h.add_last("mnemonic", parse_dt(item.get("lastSeenTimestamp")))
        answer = item.get("answer")
        if str(item.get("rrtype", "")).lower() in ("a", "aaaa") and is_ip(answer):
            h.add_ips("mnemonic", {str(answer).strip()})
    return hosts


def parse_otx(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    items = data.get("passive_dns") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("OTX response does not contain passive_dns")
    hosts: dict[str, Host] = {}
    for rec in items:
        if not isinstance(rec, dict):
            continue
        name = clean_host(rec.get("hostname") or "", domain)
        if not name:
            continue
        h = _get_host(hosts, name, "otx")
        h.add_first("otx", parse_dt(rec.get("first")))
        h.add_last("otx", parse_dt(rec.get("last")))
        address = rec.get("address")
        if is_ip(address) and str(rec.get("record_type", "")).upper() in ("A", "AAAA", ""):
            h.add_ips("otx", {str(address).strip()})
    return hosts


def parse_urlscan(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("unrecognized urlscan response")
    results = data.get("results")
    if not isinstance(results, list):
        raise ValueError("urlscan results not found")
    hosts: dict[str, Host] = {}
    for r in results:
        if not isinstance(r, dict):
            continue
        page = r.get("page") or {}
        task = r.get("task") or {}
        name = None
        for raw in (page.get("domain"), task.get("domain")):
            cand = clean_host(raw or "", domain)
            if cand:
                name = cand
                break
        if not name:
            continue
        h = _get_host(hosts, name, "urlscan")
        t = parse_dt(task.get("time"))
        h.add_first("urlscan", t)
        h.add_last("urlscan", t)
        ip = page.get("ip")
        if is_ip(ip):
            h.add_ips("urlscan", {str(ip).strip()})
    return hosts


def parse_wayback(text: str, domain: str) -> dict[str, Host]:
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("unrecognized Wayback CDX response")
    hosts: dict[str, Host] = {}
    for row in data:
        if not isinstance(row, list) or len(row) < 2:
            continue
        original, ts = row[0], row[1]
        if not re.fullmatch(r"\d{8,14}", str(ts)):
            continue  # header row
        try:
            url = original if "://" in str(original) else "http://" + str(original)
            hostname = urllib.parse.urlsplit(url).hostname
        except ValueError:
            continue
        name = clean_host(hostname or "", domain)
        if not name:
            continue
        h = _get_host(hosts, name, "wayback")
        d = parse_dt(str(ts))
        h.add_first("wayback", d)
        h.add_last("wayback", d)
    return hosts


# --------------------------------------------------------------------------
# Passive source fetchers
# --------------------------------------------------------------------------

def fetch_crtsh(domain: str, timeout: float) -> dict[str, Host]:
    urls = [
        f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json",
        f"https://crt.sh/?Identity={urllib.parse.quote(domain)}&output=json",
        f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json",
    ]
    errors: list[str] = []
    for i, url in enumerate(urls):
        try:
            text = http_get(url, timeout=min(timeout, 20.0), headers={"Accept": "application/json"})
            if text.lstrip().startswith("<"):
                raise FetchError("response is not JSON")
            return parse_crtsh(text, domain)
        except Exception as e:
            errors.append(short_err(e))
            if i + 1 < len(urls):
                time.sleep(1.0)
    raise FetchError("; ".join(dict.fromkeys(errors)))


def fetch_certspotter(domain: str, timeout: float) -> dict[str, Host]:
    params = urllib.parse.urlencode({"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
    url = f"https://api.certspotter.com/v1/issuances?{params}"
    headers = {"Accept": "application/json"}
    token = os.environ.get("CERTSPOTTER_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    text = http_get(url, timeout=timeout, headers=headers, retries=1)
    return parse_certspotter(text, domain)


def fetch_rapiddns(domain: str, timeout: float) -> dict[str, Host]:
    url = f"https://rapiddns.io/subdomain/{urllib.parse.quote(domain)}?full=1"
    text = http_get(url, timeout=timeout, headers={"Accept": "text/html,application/xhtml+xml"})
    return parse_rapiddns(text, domain)


def fetch_hackertarget(domain: str, timeout: float) -> dict[str, Host]:
    url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}"
    text = http_get(url, timeout=timeout, headers={"Accept": "text/plain"})
    return parse_hackertarget(text, domain)


def fetch_subdomain_center(domain: str, timeout: float) -> dict[str, Host]:
    url = f"https://api.subdomain.center/?domain={urllib.parse.quote(domain)}"
    text = http_get(url, timeout=max(timeout, 10.0), headers={"Accept": "application/json"})
    return parse_subdomain_center(text, domain)


def fetch_anubis(domain: str, timeout: float) -> dict[str, Host]:
    url = f"https://jldc.me/anubis/subdomains/{urllib.parse.quote(domain)}"
    text = http_get(url, timeout=timeout, headers={"Accept": "application/json"})
    return parse_anubis(text, domain)


def fetch_mnemonic(domain: str, timeout: float) -> dict[str, Host]:
    url = f"https://api.mnemonic.no/pdns/v3/{urllib.parse.quote(domain)}?limit=1000"
    text = http_get(url, timeout=timeout, headers={"Accept": "application/json"})
    return parse_mnemonic(text, domain)


def fetch_otx(domain: str, timeout: float) -> dict[str, Host]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns"
    headers = {"Accept": "application/json"}
    key = os.environ.get("OTX_API_KEY")
    if key:
        headers["X-OTX-API-KEY"] = key
    text = http_get(url, timeout=timeout, headers=headers)
    return parse_otx(text, domain)


def fetch_urlscan(domain: str, timeout: float) -> dict[str, Host]:
    params = urllib.parse.urlencode({"q": f"domain:{domain}", "size": 1000})
    url = f"https://urlscan.io/api/v1/search/?{params}"
    headers = {"Accept": "application/json"}
    key = os.environ.get("URLSCAN_API_KEY")
    if key:
        headers["API-Key"] = key
    text = http_get(url, timeout=timeout, headers=headers)
    return parse_urlscan(text, domain)


def fetch_wayback(domain: str, timeout: float) -> dict[str, Host]:
    params = urllib.parse.urlencode({
        "url": domain,
        "matchType": "domain",
        "output": "json",
        "fl": "original,timestamp",
        "collapse": "urlkey",
        "limit": "20000",
    })
    url = f"https://web.archive.org/cdx/search/cdx?{params}"
    text = http_get(url, timeout=timeout, headers={"Accept": "application/json"})
    return parse_wayback(text, domain)


SOURCES: dict[str, tuple[str, Callable[[str, float], dict[str, Host]]]] = {
    "crt.sh": ("Certificate Transparency via crt.sh", fetch_crtsh),
    "certspotter": ("Certificate Transparency via Cert Spotter", fetch_certspotter),
    "mnemonic": ("Mnemonic passive DNS (first/last seen)", fetch_mnemonic),
    "rapiddns": ("RapidDNS (IP + record date)", fetch_rapiddns),
    "hackertarget": ("HackerTarget hostsearch (host + IP)", fetch_hackertarget),
    "subdomain.center": ("subdomain.center (ProjectDiscovery)", fetch_subdomain_center),
    "otx": ("AlienVault OTX passive DNS (first/last seen)", fetch_otx),
    "urlscan": ("urlscan.io search (scan time)", fetch_urlscan),
    "wayback": ("Wayback Machine CDX (first snapshot)", fetch_wayback),
    "anubis": ("Anubis jldc.me", fetch_anubis),
}

SOURCE_ALIASES = {
    "crt": "crt.sh",
    "crtsh": "crt.sh",
    "cert-spotter": "certspotter",
    "rapiddns.io": "rapiddns",
    "hackertarget.com": "hackertarget",
    "subdomaincenter": "subdomain.center",
    "subdomain-center": "subdomain.center",
    "jldc": "anubis",
}


def select_sources(spec: str) -> list[str]:
    spec = (spec or "all").strip().lower()
    if spec == "all":
        return list(SOURCES)
    names: list[str] = []
    for part in spec.split(","):
        p = part.strip().lower()
        if not p:
            continue
        if p == "all":
            return list(SOURCES)
        p = SOURCE_ALIASES.get(p, p)
        if p not in SOURCES:
            raise ValueError(f"unknown source: {part.strip()!r} (choices: {', '.join(SOURCES)} or 'all')")
        if p not in names:
            names.append(p)
    if not names:
        raise ValueError("no sources selected")
    return names


def run_source(name: str, domain: str, timeout: float) -> SourceResult:
    _, fn = SOURCES[name]
    t0 = time.monotonic()
    try:
        hosts = fn(domain, timeout) or {}
        return SourceResult(name=name, hosts=hosts, ok=True, error=None, elapsed=time.monotonic() - t0)
    except Exception as e:
        return SourceResult(name=name, hosts={}, ok=False, error=short_err(e), elapsed=time.monotonic() - t0)


# --------------------------------------------------------------------------
# RDAP (domain registration data)
# --------------------------------------------------------------------------

def _vcard_fn(entity: dict) -> Optional[str]:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and item[3]:
                return str(item[3])
    return None


def _find_registrar(entities: list) -> Optional[str]:
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        if "registrar" in (ent.get("roles") or []):
            name = _vcard_fn(ent)
            if name:
                return name
        nested = _find_registrar(ent.get("entities") or [])
        if nested:
            return nested
    return None


def fetch_rdap(domain: str, timeout: float) -> dict:
    url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
    text = http_get(url, timeout=timeout, headers={"Accept": "application/rdap+json, application/json"}, retries=1)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("unrecognized RDAP response")
    info: dict[str, Any] = {"handle": data.get("handle"), "status": data.get("status") or [], "nameservers": []}
    for ns in data.get("nameservers") or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            info["nameservers"].append(str(ns["ldhName"]).lower().rstrip("."))
    for ev in data.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        d = parse_dt(ev.get("eventDate"))
        if action == "registration":
            info["registration"] = iso(d)
        elif action == "expiration":
            info["expiration"] = iso(d)
        elif action == "last changed":
            info["last_changed"] = iso(d)
    info["registrar"] = _find_registrar(data.get("entities") or [])
    info["source"] = "rdap.org"
    return info


def fetch_rdap_safe(domain: str, timeout: float) -> dict:
    try:
        return fetch_rdap(domain, timeout)
    except Exception as e:
        return {"error": short_err(e), "source": "rdap.org"}


def finalize_domain_info(info: dict, now: datetime) -> dict:
    info = info or {}
    out: dict[str, Any] = {
        "registration": info.get("registration"),
        "expiration": info.get("expiration"),
        "last_changed": info.get("last_changed"),
        "registrar": info.get("registrar"),
        "nameservers": info.get("nameservers") or [],
        "status": info.get("status") or [],
        "handle": info.get("handle"),
        "source": info.get("source") or "rdap.org",
        "age_days": None,
        "days_to_expiry": None,
    }
    reg = parse_dt(out["registration"])
    exp = parse_dt(out["expiration"])
    if reg:
        out["age_days"] = (now - reg).days
    if exp:
        out["days_to_expiry"] = (exp - now).days
    if info.get("error"):
        out["error"] = info["error"]
    return out


# --------------------------------------------------------------------------
# DNS-over-HTTPS resolver (no external dependencies)
# --------------------------------------------------------------------------

def normalize_dns_data(rtype: str, data: Any) -> str:
    d = str(data).strip()
    if rtype in ("cname", "ns", "ptr"):
        return d.rstrip(".")
    if rtype == "mx":
        parts = d.split(None, 1)
        if len(parts) == 2:
            return f"{parts[0]} {parts[1].rstrip('.')}"
        return d
    if rtype == "txt":
        if len(d) >= 2 and d[0] == '"' and d[-1] == '"':
            return d[1:-1]
        return d
    return d


def normalize_dns(records: Optional[dict]) -> dict[str, list[str]]:
    base = ("a", "aaaa", "cname", "mx", "txt", "ns")
    records = records or {}
    out: dict[str, list[str]] = {k: list(records.get(k) or []) for k in base}
    for k in sorted(set(records) - set(base)):
        vals = records.get(k) or []
        if vals:
            out[k] = list(vals)
    return out


class Resolver:
    """DoH JSON resolver with caching and provider fallback."""

    def __init__(self, timeout: float = 6.0, providers: Iterable[str] = DOH_PROVIDERS):
        self.timeout = timeout
        self.providers = tuple(providers)
        self._cache: dict[tuple[str, str], tuple[int, list, Optional[str]]] = {}
        self._lock = threading.Lock()

    def query(self, name: str, rtype: str) -> tuple[int, list, Optional[str]]:
        key = (name.lower().rstrip("."), rtype.upper())
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            return cached
        params = urllib.parse.urlencode({"name": key[0], "type": key[1]})
        result: tuple[int, list, Optional[str]] = (-1, [], "no DoH provider available")
        for base in self.providers:
            req = urllib.request.Request(
                f"{base}?{params}",
                headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"},
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = json.loads(r.read().decode("utf-8", "replace"))
            except Exception as e:
                result = (-1, [], short_err(e))
                continue
            if not isinstance(data, dict) or "Status" not in data:
                result = (-1, [], "unrecognized DoH response")
                continue
            result = (int(data.get("Status", -1)), data.get("Answer") or [], None)
            break
        with self._lock:
            self._cache[key] = result
        return result

    def resolve(self, name: str, types: Iterable[str] = DEFAULT_DNS_TYPES) -> dict[str, list[str]]:
        records: dict[str, list[str]] = {}
        for t in types:
            status, answers, err = self.query(name, t)
            if err is not None:
                continue
            if status == 3:  # NXDOMAIN: no records exist for any other type
                break
            if status != 0:
                continue
            for ans in answers:
                if not isinstance(ans, dict):
                    continue
                tn = DNS_TYPE_NAMES.get(ans.get("type"), str(ans.get("type")))
                val = normalize_dns_data(tn, ans.get("data", ""))
                if not val:
                    continue
                lst = records.setdefault(tn, [])
                if val not in lst:
                    lst.append(val)
        return records


def resolve_all(resolver: Resolver, names: Iterable[str], types: Iterable[str], threads: int) -> dict[str, dict]:
    names = list(names)
    out: dict[str, dict] = {}
    if not names:
        return out
    with cf.ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futs = {ex.submit(resolver.resolve, n, types): n for n in names}
        for fut in cf.as_completed(futs):
            name = futs[fut]
            try:
                out[name] = fut.result()
            except Exception:
                out[name] = {}
    return out


def detect_wildcard(domain: str, resolver: Resolver) -> dict:
    label = "sr" + "".join(random.choices(string.ascii_lowercase + string.digits, k=18))
    probe = f"{label}.{domain}"
    rec = resolver.resolve(probe, ("A", "AAAA", "CNAME"))
    ips = sort_ips(set(rec.get("a", [])) | set(rec.get("aaaa", [])))
    detected = bool(rec.get("a") or rec.get("aaaa") or rec.get("cname"))
    return {"detected": detected, "ips": ips, "probe": probe}


COMMON_WORDS = tuple("""
www www2 www3 ww w3 web web1 web2 site sites site1 portal intranet extranet internal admin
administrator panel cpanel whm dashboard manage management console control controlpanel
mail webmail email smtp smtp1 smtp2 mx mx1 mx2 mx3 imap pop pop3 exchange owa autodiscover
autoconfig relay mailer newsletter lists list listserv calendar cal contacts webdisk
ns ns1 ns2 ns3 ns4 dns dns1 dns2 dns3 dns4 resolver
ftp sftp ftps ssh vpn remote rd gateway gw router firewall proxy wpad bastion jump jumpbox
api api1 api2 api3 apis api-dev api-test api-staging api-prod apigw api-gateway gateway-api
app apps application backend frontend api-backend api-internal internal-api graphql rest ws
websocket socket mqtt push notify notification notifications webhook webhooks hooks hook
callback callbacks auth login logout sso oauth oauth2 oidc id identity accounts account
accounts-api keycloak okta token tokens session sessions auth-api sso-api
dev develop development devel staging stage stg test testing tests qa uat sandbox preprod
preview prod production demo alpha beta new old legacy temp tmp lab labs experimental
beta2 staging2 dev2 test1 test2 test3 staging1 dev1 uat2 preprod2
status statuspage health healthcheck healthy monitor monitoring metrics grafana prometheus
kibana elastic elasticsearch elasticsearch1 logs log logger logging analytics stats statistics
jenkins ci cd cicd ci-cd build builds repo repos registry docker k8s kubernetes kube helm
git gitlab gitea bitbucket svn hg jira confluence wiki docs doc documentation help support
helpdesk desk ticket tickets service services servicedesk crm erp hr finance billing invoice
invoices pay payment payments checkout shop store ecommerce cart order orders catalog
blog news media press events event community forum forums talk chat live stream video tv radio
cdn cdn1 cdn2 cdn3 static static1 static2 assets asset img images image imgs upload uploads
files file file1 fileserver nas storage s3 s3-api backup backups bak archive archives old2
download downloads dl mirror mirrors software repo1 packages pkg
m mobile mweb wap touch ios android app-api apps-api
my member members user users client clients partner partners vendor vendors supplier
suppliers affiliate affiliates affiliate-api affiliate-portal ads ad adserver adserver1
track tracking tracker pixel link links go url short shortlink redirect r
map maps geo geo-api gis search query data dataset datasets db database mysql postgres
postgresql redis mongo mongodb mongo1 sql oracle bi report reports tableau metabase
hr2 payroll recruit careers career jobs job apply survey surveys forms form feedback
cms wp wordpress blog2 drupal joomla webflow landing pages page
server server1 server2 server3 srv host host1 host2 node node1 node2 node3 cluster
ops devops infra infrastructure network net vpn1 vpn2 vpn3
dev-api staging-api test-api prod-api admin-api admin-panel adminportal manage2
autoconfig1 pop1 imap1 smtp3 mail1 mail2 mail3 exchange1 mailgw
smtp-relay outbound inbound bounce newsletter2 marketing emailer
remote1 rdp citrix vdi wts terminal
ldap ad dc dc1 dc2 adfs ntp ntp1 syslog zabbix nagios icinga puppet chef ansible
sso1 login1 idp sp saml
crm2 erp2 odoo sap
gateway1 gw1 firewall1 router1 switch
test-api staging-api dev-api
demo1 demo2 showcase sample
beta-api beta1 preview1 rc
""".split())


def load_wordlist(path: Optional[str]) -> list[str]:
    if not path:
        return list(dict.fromkeys(COMMON_WORDS))
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]


def run_brute(domain: str, resolver: Resolver, words: Iterable[str], threads: int) -> dict[str, dict]:
    candidates: list[str] = []
    seen: set[str] = set()
    for w in words:
        w = str(w).strip().lower()
        if not w:
            continue
        cand = clean_host(f"{w}.{domain}", domain)
        if cand and cand != domain and cand not in seen:
            seen.add(cand)
            candidates.append(cand)

    def probe(cand: str):
        rec = resolver.resolve(cand, ("A", "AAAA"))
        if rec.get("a") or rec.get("aaaa") or rec.get("cname"):
            return cand, rec
        return cand, None

    found: dict[str, dict] = {}
    with cf.ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        for cand, rec in ex.map(probe, candidates):
            if rec is not None:
                found[cand] = rec
    return found


# --------------------------------------------------------------------------
# Probing HTTP + TLS
# --------------------------------------------------------------------------

def detect_tech(headers: dict, body: str) -> list[str]:
    tech: list[str] = []

    def add(name: Optional[str]) -> None:
        if name and name not in tech:
            tech.append(name)

    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    srv = h.get("server", "").lower()
    via = h.get("via", "").lower() + " " + h.get("x-cache", "").lower()
    if "cloudflare" in srv or "cf-ray" in h or "cf-cache-status" in h:
        add("Cloudflare")
    if "cloudfront" in via or "cloudfront" in srv or "x-amz-cf-id" in h:
        add("CloudFront")
    if "x-amz-request-id" in h or "x-amz-id-2" in h:
        add("Amazon S3")
    if "x-vercel-id" in h or "x-vercel-cache" in h:
        add("Vercel")
    if "x-nf-request-id" in h:
        add("Netlify")
    if "x-github-request-id" in h:
        add("GitHub Pages")
    if "x-fastly-request-id" in h or "fastly" in srv:
        add("Fastly")
    for token, name in (
        ("openresty", "OpenResty"), ("nginx", "nginx"), ("apache", "Apache"),
        ("microsoft-iis", "IIS"), ("litespeed", "LiteSpeed"), ("caddy", "Caddy"),
        ("gunicorn", "Gunicorn"), ("uvicorn", "Uvicorn"), ("waitress", "Waitress"),
        ("tomcat", "Tomcat"), ("jetty", "Jetty"),
    ):
        if token in srv:
            add(name)
    pb = h.get("x-powered-by", "")
    if pb:
        add(pb.split(",")[0].strip()[:28])
    if "x-aspnet-version" in h or "x-aspnetmvc-version" in h:
        add("ASP.NET")
    gen = h.get("x-generator", "").lower()
    if "x-drupal-cache" in h or "x-drupal-dynamic-cache" in h or "drupal" in gen:
        add("Drupal")
    if "x-shopify-stage" in h:
        add("Shopify")
    lb = (body or "")[:262144].lower()
    if "/wp-content/" in lb or "/wp-includes/" in lb or "wp-json" in lb:
        add("WordPress")
    if "__next_data__" in lb or "/_next/static/" in lb:
        add("Next.js")
    if "__nuxt__" in lb or "/_nuxt/" in lb:
        add("Nuxt")
    if "ng-version=" in lb:
        add("Angular")
    if "data-reactroot" in lb or "react-dom" in lb:
        add("React")
    if "csrfmiddlewaretoken" in lb:
        add("Django")
    if "cdn.shopify.com" in lb or "shopify" in lb[:4096] and "x-shopify" in " ".join(h):
        add("Shopify")
    if "wixstatic.com" in lb or "x-wix-request-id" in h:
        add("Wix")
    if "sites/default/files" in lb and "drupal" in lb:
        add("Drupal")
    return tech[:8]


def _connect_failed(exc: BaseException) -> bool:
    """True if the attempt failed before a TCP connection was established (timeout/refused/unreachable)."""
    if isinstance(exc, urllib.error.URLError):
        return not isinstance(exc.reason, ssl.SSLError)
    if isinstance(exc, ssl.SSLError):
        return False
    return isinstance(exc, (ConnectionRefusedError, socket.gaierror))


def probe_http(host: str, timeout: float = 8.0, meta: Optional[dict] = None) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    last_err = "no response"
    if meta is not None:
        meta["https_connect_failed"] = False
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        req = urllib.request.Request(url, headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })
        resp = None
        try:
            try:
                resp = opener.open(req, timeout=timeout)
            except urllib.error.HTTPError as e:
                resp = e  # 4xx/5xx is still a valid HTTP response
            status = getattr(resp, "status", None) or getattr(resp, "code", None)
            final_url = resp.geturl() if hasattr(resp, "geturl") else url
            headers_obj = resp.headers
            headers = {str(k).lower(): str(v) for k, v in headers_obj.items()}
            content_type = headers.get("content-type", "")
            try:
                raw = resp.read(MAX_HTML_BYTES)
            except Exception:
                raw = b""
            charset = headers_obj.get_content_charset() or "utf-8"
            try:
                body = raw.decode(charset, "replace")
            except LookupError:
                body = raw.decode("utf-8", "replace")
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
            title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip() if m else None
            if title:
                title = title[:200]
            return {
                "url": url,
                "final_url": final_url,
                "status": int(status) if status is not None else None,
                "title": title or None,
                "server": headers.get("server"),
                "powered_by": headers.get("x-powered-by"),
                "content_type": content_type,
                "tech": detect_tech(headers, body),
                "error": None,
            }
        except Exception as e:
            last_err = short_err(e)
            if scheme == "https" and meta is not None:
                meta["https_connect_failed"] = _connect_failed(e)
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass
    return {"error": last_err}


def _cert_field(cert: dict, which: str, key: str) -> Optional[str]:
    for rdn in cert.get(which, ()) or ():
        for k, v in rdn:
            if k == key and v:
                return str(v)
    return None


def _cert_time(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(str(value)), tz=timezone.utc)
    except (ValueError, OverflowError, OSError, TypeError):
        return None


def _decode_der_cert(der: bytes) -> Optional[dict]:
    path = None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(pem)
        mod = getattr(ssl, "_ssl", None)
        decoder = getattr(mod, "_test_decode_cert", None) if mod is not None else None
        if decoder is None:
            return None
        return decoder(path)
    except Exception:
        return None
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def probe_tls(host: str, ip: Optional[str] = None, timeout: float = 8.0, now: Optional[datetime] = None) -> dict:
    now = now or utcnow()
    target = ip or host
    info: dict[str, Any] = {
        "subject": None, "issuer": None, "not_before": None, "not_after": None,
        "days_left": None, "san_count": None, "version": None, "cipher": None,
        "verified": None, "self_signed": None, "error": None,
    }
    cert: Optional[dict] = None
    verified: Optional[bool] = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        with socket.create_connection((target, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                info["version"] = ss.version()
                info["cipher"] = (ss.cipher() or [None])[0]
                cert = ss.getpeercert()
                verified = True
    except ssl.SSLCertVerificationError:
        try:
            ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            der = b""
            with socket.create_connection((target, 443), timeout=timeout) as sock:
                with ctx2.wrap_socket(sock, server_hostname=host) as ss:
                    info["version"] = ss.version()
                    info["cipher"] = (ss.cipher() or [None])[0]
                    der = ss.getpeercert(binary_form=True) or b""
            cert = _decode_der_cert(der) if der else None
            verified = False
        except Exception as e:
            info["error"] = short_err(e)
            return info
    except Exception as e:
        info["error"] = short_err(e)
        return info
    info["verified"] = verified
    if cert:
        subject = _cert_field(cert, "subject", "commonName") or _cert_field(cert, "subject", "organizationName")
        issuer = _cert_field(cert, "issuer", "commonName") or _cert_field(cert, "issuer", "organizationName")
        nb = _cert_time(cert.get("notBefore"))
        na = _cert_time(cert.get("notAfter"))
        info["subject"] = subject
        info["issuer"] = issuer
        info["not_before"] = iso(nb)
        info["not_after"] = iso(na)
        info["san_count"] = len(cert.get("subjectAltName") or [])
        info["self_signed"] = bool(subject is not None and subject == issuer)
        if na is not None:
            info["days_left"] = (na - now).days
    return info


def _tls_error(msg: str) -> dict:
    return {
        "subject": None, "issuer": None, "not_before": None, "not_after": None,
        "days_left": None, "san_count": None, "version": None, "cipher": None,
        "verified": None, "self_signed": None, "error": msg,
    }


def probe_hosts(
    hosts: dict[str, Host],
    timeout: float,
    threads: int,
    now: datetime,
    progress: Optional[Callable[[int, int], None]] = None,
) -> None:
    targets = [h for h in hosts.values() if h.dns.get("a") or h.dns.get("aaaa")]
    if not targets:
        return

    def work(h: Host):
        ip = (h.dns.get("a") or h.dns.get("aaaa") or [None])[0]
        meta: dict = {}
        http = probe_http(h.host, timeout, meta)
        if meta.get("https_connect_failed"):
            # Port 443 is unreachable; a TLS handshake to host:443 would fail too.
            tls = _tls_error("port 443 unreachable")
        else:
            tls = probe_tls(h.host, ip=ip, timeout=timeout, now=now)
        return h.host, http, tls

    total = len(targets)
    done = 0
    with cf.ThreadPoolExecutor(max_workers=max(1, min(threads, total))) as ex:
        futs = [ex.submit(work, h) for h in targets]
        for fut in cf.as_completed(futs):
            host, http, tls = fut.result()
            hosts[host].http = http
            hosts[host].tls = tls
            done += 1
            if progress is not None:
                progress(done, total)


# --------------------------------------------------------------------------
# Enrichment Shodan InternetDB
# --------------------------------------------------------------------------

def internetdb_lookup(ip: str, timeout: float = 6.0) -> Optional[dict]:
    try:
        text = http_get(f"https://internetdb.shodan.io/{urllib.parse.quote(ip)}", timeout=timeout)
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def enrich_shodan(hosts: dict[str, Host], timeout: float, threads: int, max_ips: int) -> None:
    ips: list[str] = []
    for h in hosts.values():
        for ip in h.dns.get("a", []):
            if is_global_ipv4(ip) and ip not in ips:
                ips.append(ip)
    ips = ips[:max(0, max_ips)]
    if not ips:
        return
    results: dict[str, Optional[dict]] = {}
    with cf.ThreadPoolExecutor(max_workers=max(1, min(threads, len(ips)))) as ex:
        futs = {ex.submit(internetdb_lookup, ip, timeout): ip for ip in ips}
        for fut in cf.as_completed(futs):
            results[futs[fut]] = fut.result()
    for h in hosts.values():
        used: set[str] = set()
        ports: set[int] = set()
        tags: set[str] = set()
        vulns: set[str] = set()
        cpes: set[str] = set()
        hostnames: set[str] = set()
        for ip in h.dns.get("a", []):
            data = results.get(ip)
            if not data:
                continue
            used.add(ip)
            for p in data.get("ports") or []:
                if isinstance(p, int):
                    ports.add(p)
            tags.update(str(x) for x in data.get("tags") or [])
            vulns.update(str(x) for x in data.get("vulns") or [])
            cpes.update(str(x) for x in data.get("cpes") or [])
            hostnames.update(str(x) for x in data.get("hostnames") or [])
        if used:
            h.shodan = {
                "ips": sort_ips(used),
                "ports": sorted(ports),
                "tags": sorted(tags),
                "vulns": sorted(vulns),
                "cpes": sorted(cpes),
                "hostnames": sorted(hostnames)[:20],
            }


# --------------------------------------------------------------------------
# Local history (SQLite): local first/last seen + new host detection
# --------------------------------------------------------------------------

def default_db_path() -> str:
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "subradar", "history.db")


class History:
    def __init__(self, path: str):
        self.path = path
        self.conn: Optional[sqlite3.Connection] = None
        self.error: Optional[str] = None
        try:
            parent = os.path.dirname(os.path.abspath(path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            conn = sqlite3.connect(path)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS domains ("
                "domain TEXT PRIMARY KEY, first_scan_at TEXT NOT NULL, "
                "last_scan_at TEXT NOT NULL, scans INTEGER NOT NULL DEFAULT 0)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS hosts ("
                "domain TEXT NOT NULL, host TEXT NOT NULL, "
                "first_seen_local TEXT NOT NULL, last_seen_local TEXT NOT NULL, "
                "PRIMARY KEY (domain, host))"
            )
            conn.commit()
            self.conn = conn
        except Exception as e:
            self.error = short_err(e)

    def load(self, domain: str) -> tuple[Optional[dict], dict[str, tuple[Optional[datetime], Optional[datetime]]]]:
        if self.conn is None:
            return None, {}
        try:
            cur = self.conn.execute(
                "SELECT first_scan_at, last_scan_at, scans FROM domains WHERE domain=?", (domain,)
            )
            row = cur.fetchone()
            meta = None
            if row:
                meta = {
                    "first_scan_at": row[0],
                    "previous_scan_at": row[1],
                    "scans": int(row[2] or 0),
                }
            cur = self.conn.execute(
                "SELECT host, first_seen_local, last_seen_local FROM hosts WHERE domain=?", (domain,)
            )
            prev = {r[0]: (parse_dt(r[1]), parse_dt(r[2])) for r in cur.fetchall()}
            return meta, prev
        except Exception as e:
            self.error = short_err(e)
            return None, {}

    def save(self, domain: str, hosts: Iterable[Host], when: datetime) -> None:
        if self.conn is None or self.error:
            return
        ts = iso(when)
        try:
            self.conn.execute(
                "INSERT INTO domains (domain, first_scan_at, last_scan_at, scans) VALUES (?, ?, ?, 1) "
                "ON CONFLICT(domain) DO UPDATE SET last_scan_at=excluded.last_scan_at, scans=domains.scans+1",
                (domain, ts, ts),
            )
            self.conn.executemany(
                "INSERT INTO hosts (domain, host, first_seen_local, last_seen_local) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(domain, host) DO UPDATE SET last_seen_local=excluded.last_seen_local",
                [(domain, h.host, ts, ts) for h in hosts],
            )
            self.conn.commit()
        except Exception as e:
            self.error = short_err(e)

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None


# --------------------------------------------------------------------------
# Finalizing data + report
# --------------------------------------------------------------------------

def finalize_host(h: Host, now: datetime, window_days: Optional[int] = None) -> dict:
    dns = normalize_dns(h.dns)
    active_ips = sort_ips(set(dns.get("a", [])) | set(dns.get("aaaa", [])))
    resolved = bool(dns.get("a") or dns.get("aaaa"))
    first_candidates = [(d, s) for s, d in h.firsts.items() if d is not None]
    last_candidates = [(d, s) for s, d in h.lasts.items() if d is not None]
    first_dt = min((d for d, _ in first_candidates), default=None)
    last_dt = max((d for d, _ in last_candidates), default=None)
    first_srcs = sorted({s for d, s in first_candidates if d == first_dt}) if first_dt else []
    last_srcs = sorted({s for d, s in last_candidates if d == last_dt}) if last_dt else []
    recent = bool(window_days is not None and first_dt is not None and first_dt >= now - timedelta(days=window_days))
    evidence: dict[str, dict] = {}
    for src in sorted(set(h.firsts) | set(h.lasts)):
        f, l = h.firsts.get(src), h.lasts.get(src)
        if f is None and l is None:
            continue
        evidence[src] = {"first": iso(f), "last": iso(l)}
    passive = sort_ips(ip for ips in h.ips_by_source.values() for ip in ips if is_ip(ip))
    certs = {"count": h.certs, "latest_expiry": iso(h.cert_expiry)} if h.certs else None
    new_since = h.history.get("new_since_last_scan") if isinstance(h.history, dict) else None
    return {
        "host": h.host,
        "resolved": resolved,
        "first_seen": iso(first_dt),
        "first_seen_source": "+".join(first_srcs) if first_srcs else None,
        "last_seen": iso(last_dt),
        "last_seen_source": "+".join(last_srcs) if last_srcs else None,
        "age_days": (now - first_dt).days if first_dt else None,
        "recent": recent,
        "new_since_last_scan": new_since,
        "wildcard_suspect": bool(h.wildcard_suspect),
        "sources": sorted(h.sources),
        "ips": active_ips,
        "dns": dns,
        "passive_ips": passive,
        "certificates": certs,
        "source_evidence": evidence,
        "http": h.http,
        "tls": h.tls,
        "shodan": h.shodan,
        "history": h.history,
    }


def sort_items(items: list[dict], mode: str, reverse: bool) -> None:
    if mode == "sources":
        items.sort(key=lambda i: (-len(i["sources"]), i["host"]))
    elif mode == "first_seen":
        items.sort(key=lambda i: (
            i["first_seen"] is None,
            -(parse_dt(i["first_seen"]).timestamp() if i["first_seen"] else 0.0),
            i["host"],
        ))
    elif mode == "last_seen":
        items.sort(key=lambda i: (
            i["last_seen"] is None,
            -(parse_dt(i["last_seen"]).timestamp() if i["last_seen"] else 0.0),
            i["host"],
        ))
    else:
        items.sort(key=lambda i: i["host"])
    if reverse:
        items.reverse()


def build_report(
    domain: str,
    hosts: dict[str, Host],
    domain_info: dict,
    wildcard: Optional[dict],
    source_results: list[SourceResult],
    history_info: dict,
    options: dict,
    now: datetime,
    window_days: Optional[int] = None,
    sort: str = "host",
    reverse: bool = False,
) -> dict:
    all_items = [finalize_host(h, now, window_days) for h in hosts.values()]
    items = [i for i in all_items if i["recent"]] if window_days is not None else list(all_items)
    sort_items(items, sort, reverse)
    stats = {
        "discovered": len(all_items),
        "host_count": len(items),
        "resolved": sum(1 for i in items if i["resolved"]),
        "http_live": sum(1 for i in items if isinstance(i.get("http"), dict) and i["http"].get("status") is not None),
        "with_first_seen": sum(1 for i in items if i["first_seen"]),
        "with_last_seen": sum(1 for i in items if i["last_seen"]),
        "recent": sum(1 for i in items if i["recent"]),
        "new_since_last_scan": sum(1 for i in items if i["new_since_last_scan"] is True),
    }
    sources_report = {
        r.name: {
            "ok": r.ok,
            "hosts": len(r.hosts),
            "elapsed_ms": int(round(r.elapsed * 1000)),
            "error": r.error,
        }
        for r in source_results
    }
    return {
        "tool": "subradar",
        "version": __version__,
        "generated_at": iso(now),
        "domain": domain,
        "domain_info": finalize_domain_info(domain_info or {}, now),
        "wildcard": wildcard,
        "options": options,
        "sources": sources_report,
        "stats": stats,
        "history": history_info,
        "hosts": items,
    }


# --------------------------------------------------------------------------
# Output: table, verbose, CSV, Markdown
# --------------------------------------------------------------------------

class Style:
    def __init__(self, enabled: bool):
        self.enabled = bool(enabled)

    def _c(self, code: str, s: Any) -> str:
        s = str(s)
        return f"\033[{code}m{s}\033[0m" if self.enabled else s

    def bold(self, s: Any) -> str:
        return self._c("1", s)

    def dim(self, s: Any) -> str:
        return self._c("2", s)

    def cyan(self, s: Any) -> str:
        return self._c("36", s)

    def green(self, s: Any) -> str:
        return self._c("32", s)

    def yellow(self, s: Any) -> str:
        return self._c("33", s)

    def red(self, s: Any) -> str:
        return self._c("31", s)


def _add_wrapped(lines: list[str], label: str, text: str, width: int) -> None:
    prefix = f"{label:<11}: "
    text = str(text) if text else "-"
    wrapped = textwrap.wrap(
        text, width=max(40, width), initial_indent=prefix,
        subsequent_indent=" " * len(prefix), break_long_words=True, break_on_hyphens=False,
    )
    lines.extend(wrapped or [prefix.rstrip()])


def _source_summary_pieces(report: dict) -> list[str]:
    pieces: list[str] = []
    for name, s in report["sources"].items():
        if s["ok"]:
            pieces.append(f"{name} {s['hosts']} hosts")
        else:
            pieces.append(f"{name} FAILED ({s['error']})")
    return pieces


def render_summary(report: dict, st: Style, width: int) -> list[str]:
    opts = report["options"]
    now_s = report["generated_at"].replace("T", " ")[:19] + " UTC"
    lines = [f"{st.bold('subradar')} v{report['version']} · {st.bold(report['domain'])} · {now_s}"]
    d = report["domain_info"]
    parts: list[str] = []
    if d.get("registration"):
        s = f"registered {date_s(parse_dt(d['registration']))}"
        if d.get("age_days") is not None:
            s += f" (age {d['age_days']:,} days)"
        parts.append(s)
    if d.get("expiration"):
        s = f"expires {date_s(parse_dt(d['expiration']))}"
        if d.get("days_to_expiry") is not None:
            s += f" ({d['days_to_expiry']} days left)"
        parts.append(s)
    if d.get("registrar"):
        parts.append(f"registrar {d['registrar']}")
    if d.get("error") and not parts:
        parts.append(f"RDAP failed: {d['error']}")
    _add_wrapped(lines, "Domain", " · ".join(parts) or "-", width)
    if d.get("nameservers"):
        _add_wrapped(lines, "Nameserver", ", ".join(d["nameservers"]), width)
    w = report.get("wildcard")
    if w is not None:
        if w.get("detected"):
            txt = "detected"
            if w.get("ips"):
                txt += f" → {', '.join(w['ips'])}"
            txt += " (brute-force results may be false positives)"
        else:
            txt = "not detected"
        _add_wrapped(lines, "Wildcard", txt, width)
    srcs = report["sources"]
    if srcs:
        ok = sum(1 for s in srcs.values() if s["ok"])
        _add_wrapped(lines, "Sources", f"{ok}/{len(srcs)} ok · " + " · ".join(_source_summary_pieces(report)), width)
    stats = report["stats"]
    sp: list[str] = []
    if stats["host_count"] != stats["discovered"]:
        sp.append(f"{stats['host_count']} of {stats['discovered']} hosts")
    else:
        sp.append(f"{stats['host_count']} hosts")
    if opts.get("active", True):
        sp.append(f"{stats['resolved']} resolved")
        sp.append(f"{stats['http_live']} HTTP live")
    if opts.get("new_within_days"):
        sp.append(f"{stats['recent']} first seen ≤{opts['new_within_days']} days")
    if stats["new_since_last_scan"]:
        sp.append(f"{stats['new_since_last_scan']} new since last scan")
    _add_wrapped(lines, "Stats", " · ".join(sp), width)
    return lines


def _short(s: Any, w: int) -> str:
    s = str(s)
    if w <= 0:
        return ""
    if len(s) <= w:
        return s
    if w <= 1:
        return s[:w]
    return s[: w - 1] + "…"


def _color_status(st: Style, code: str, text: str) -> str:
    if code == "-":
        return st.dim(text)
    try:
        n = int(code)
    except ValueError:
        return text
    if 200 <= n < 300:
        return st.green(text)
    if 300 <= n < 400:
        return st.cyan(text)
    if 400 <= n < 500:
        return st.yellow(text)
    if n >= 500:
        return st.red(text)
    return text


def _bool_s(b: Any) -> str:
    if b is None:
        return ""
    return "true" if b else "false"


CSV_COLUMNS = [
    "host", "resolved", "first_seen", "first_seen_source", "last_seen", "last_seen_source",
    "age_days", "recent", "new_since_last_scan", "sources", "ips", "cname",
    "http_status", "http_url", "http_title", "http_server", "http_tech",
    "tls_issuer", "tls_not_after", "tls_days_left", "open_ports",
    "shodan_tags", "shodan_vulns", "passive_ips",
]


def csv_row(item: dict) -> dict:
    http = item.get("http") or {}
    tls = item.get("tls") or {}
    sh = item.get("shodan") or {}
    dns = item.get("dns") or {}
    return {
        "host": item["host"],
        "resolved": _bool_s(item["resolved"]),
        "first_seen": item.get("first_seen") or "",
        "first_seen_source": item.get("first_seen_source") or "",
        "last_seen": item.get("last_seen") or "",
        "last_seen_source": item.get("last_seen_source") or "",
        "age_days": "" if item.get("age_days") is None else str(item["age_days"]),
        "recent": _bool_s(item.get("recent")),
        "new_since_last_scan": _bool_s(item.get("new_since_last_scan")),
        "sources": "; ".join(item.get("sources") or []),
        "ips": "; ".join(item.get("ips") or []),
        "cname": "; ".join(dns.get("cname") or []),
        "http_status": "" if http.get("status") is None else str(http.get("status")),
        "http_url": http.get("url") or "",
        "http_title": http.get("title") or "",
        "http_server": http.get("server") or "",
        "http_tech": "; ".join(http.get("tech") or []),
        "tls_issuer": tls.get("issuer") or "",
        "tls_not_after": tls.get("not_after") or "",
        "tls_days_left": "" if tls.get("days_left") is None else str(tls.get("days_left")),
        "open_ports": " ".join(str(p) for p in sh.get("ports") or []),
        "shodan_tags": "; ".join(sh.get("tags") or []),
        "shodan_vulns": "; ".join(sh.get("vulns") or []),
        "passive_ips": "; ".join(item.get("passive_ips") or []),
    }


def render_csv(report: dict) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    for item in report["hosts"]:
        w.writerow(csv_row(item))
    return buf.getvalue()


def _empty_msg(report: dict) -> str:
    if report["stats"]["discovered"] == 0:
        return "No subdomains/hosts found."
    return "No hosts match the filter."


def _evidence_text(item: dict) -> str:
    parts: list[str] = []
    for src, d in (item.get("source_evidence") or {}).items():
        if src == "active-dns":
            continue
        label = "local" if src == "history" else src
        f = parse_dt(d.get("first"))
        l = parse_dt(d.get("last"))
        if f and l:
            if date_s(f) == date_s(l):
                parts.append(f"{label} {date_s(f)}")
            else:
                parts.append(f"{label} {date_s(f)} → {date_s(l)}")
        elif f:
            parts.append(f"{label} {date_s(f)}")
        elif l:
            parts.append(f"{label} → {date_s(l)}")
    certs = item.get("certificates")
    if certs and certs.get("count"):
        exp = date_s(parse_dt(certs.get("latest_expiry")))
        parts.append(f"{certs['count']} CT certificates" + (f" (exp {exp})" if exp else ""))
    return "; ".join(parts) or "-"


def _dns_text(dns: dict) -> str:
    labels = [
        ("a", "A"), ("aaaa", "AAAA"), ("cname", "CNAME"), ("mx", "MX"),
        ("txt", "TXT"), ("ns", "NS"), ("caa", "CAA"), ("soa", "SOA"),
    ]
    parts: list[str] = []
    used: set[str] = set()
    for key, label in labels:
        vals = dns.get(key) or []
        if not vals:
            continue
        used.add(key)
        shown = [v if len(v) <= 90 else v[:87] + "..." for v in vals]
        parts.append(f"{label} {', '.join(shown)}")
    for key in sorted(set(dns) - used):
        vals = dns.get(key) or []
        if vals:
            parts.append(f"{key.upper()} " + ", ".join(str(v)[:90] for v in vals))
    return " · ".join(parts) or "-"


def _detail_line(label: str, text: str, width: int) -> str:
    prefix = f"  {label:<8}: "
    return textwrap.fill(
        str(text), width=max(40, width), initial_indent=prefix,
        subsequent_indent=" " * len(prefix), break_long_words=True, break_on_hyphens=False,
    )


def _http_detail(http: dict) -> str:
    if http.get("status") is None:
        return f"failed: {http.get('error')}"
    s = f"{http.get('status')} {http.get('url')}"
    if http.get("final_url") and http["final_url"] != http.get("url"):
        s += f" → {http['final_url']}"
    if http.get("title"):
        s += f' - "{http["title"]}"'
    extras: list[str] = []
    if http.get("server"):
        extras.append(f"server={http['server']}")
    if http.get("powered_by"):
        extras.append(f"x-powered-by={http['powered_by']}")
    if http.get("tech"):
        extras.append("tech=" + ", ".join(http["tech"]))
    if extras:
        s += " · " + " · ".join(extras)
    return s


def _tls_detail(tls: dict) -> str:
    if tls.get("error"):
        return f"failed: {tls['error']}"
    nb = date_s(parse_dt(tls.get("not_before"))) or "?"
    na = date_s(parse_dt(tls.get("not_after"))) or "?"
    s = f"CN={tls.get('subject') or '-'} · issuer={tls.get('issuer') or '-'} · {nb} → {na}"
    if tls.get("days_left") is not None:
        s += f" ({tls['days_left']} days left)"
    if tls.get("san_count") is not None:
        s += f" · SAN {tls['san_count']}"
    if tls.get("version"):
        s += f" · {tls['version']}"
    if tls.get("verified") is not None:
        s += " · verified" if tls["verified"] else " · unverified"
    if tls.get("self_signed"):
        s += " · self-signed"
    return s


def render_verbose(report: dict, st: Style, width: int) -> str:
    lines = render_summary(report, st, width)
    lines.append("")
    items = report["hosts"]
    if not items:
        lines.append(_empty_msg(report))
        return "\n".join(lines) + "\n"
    for idx, it in enumerate(items):
        if idx:
            lines.append("")
        marked = bool(it["recent"] or it.get("new_since_last_scan") is True)
        meta: list[str] = []
        first, last = it.get("first_seen"), it.get("last_seen")
        if first or last:
            meta.append(f"{date_s(parse_dt(first)) if first else '?'} → {date_s(parse_dt(last)) if last else '?'}")
        if it.get("age_days") is not None:
            meta.append(f"{it['age_days']} days")
        if it.get("new_since_last_scan") is True:
            meta.append("NEW since last scan")
        if it.get("wildcard_suspect"):
            meta.append("possible wildcard")
        if not it.get("resolved"):
            meta.append("unresolved")
        head = st.bold(st.cyan(it["host"]))
        if meta:
            head += "  " + st.dim("[" + " · ".join(meta) + "]")
        if marked:
            head += "  " + st.green("*")
        lines.append(head)
        lines.append(_detail_line("sources", ", ".join(it.get("sources") or []) or "-", width))
        lines.append(_detail_line("dates", _evidence_text(it), width))
        lines.append(_detail_line("dns", _dns_text(it.get("dns") or {}), width))
        if it.get("passive_ips"):
            lines.append(_detail_line("passive ip", ", ".join(it["passive_ips"]), width))
        if isinstance(it.get("http"), dict):
            lines.append(_detail_line("http", _http_detail(it["http"]), width))
        if isinstance(it.get("tls"), dict):
            lines.append(_detail_line("tls", _tls_detail(it["tls"]), width))
        sh = it.get("shodan")
        if isinstance(sh, dict):
            parts: list[str] = []
            if sh.get("ports"):
                parts.append("ports " + ", ".join(str(p) for p in sh["ports"]))
            if sh.get("tags"):
                parts.append("tags " + ", ".join(sh["tags"]))
            if sh.get("vulns"):
                parts.append("vulns " + ", ".join(sh["vulns"]))
            if sh.get("cpes"):
                parts.append("cpes " + ", ".join(sh["cpes"]))
            if sh.get("hostnames"):
                parts.append("hostnames " + ", ".join(sh["hostnames"][:6]))
            lines.append(_detail_line("shodan", " · ".join(parts) or "-", width))
        hist = it.get("history")
        if isinstance(hist, dict) and hist.get("new_since_last_scan") is not None:
            s = (f"local first {date_s(parse_dt(hist.get('local_first_seen')))}"
                 f" · last {date_s(parse_dt(hist.get('local_last_seen')))}")
            if hist.get("new_since_last_scan") is True:
                s += " · NEW since last scan"
            lines.append(_detail_line("history", s, width))
    return "\n".join(lines) + "\n"


def render_table(report: dict, verbose: bool = False, color: bool = False, width: int = 150) -> str:
    st = Style(color)
    width = max(80, int(width or 150))
    if verbose:
        return render_verbose(report, st, width)
    lines = render_summary(report, st, width)
    lines.append("")
    items = report["hosts"]
    if not items:
        lines.append(_empty_msg(report))
        return "\n".join(lines) + "\n"
    rows: list[dict] = []
    marked_any = False
    for it in items:
        marked = bool(it["recent"] or it.get("new_since_last_scan") is True)
        marked_any = marked_any or marked
        host_s = it["host"] + (" *" if marked else "")
        first_s = date_s(parse_dt(it["first_seen"])) if it.get("first_seen") else "-"
        last_s = date_s(parse_dt(it["last_seen"])) if it.get("last_seen") else "-"
        ips = it.get("ips") or []
        if ips:
            ip_s = ips[0] + (f" +{len(ips) - 1}" if len(ips) > 1 else "")
        else:
            ip_s = "-"
        http = it.get("http") or {}
        status = http.get("status") if isinstance(http, dict) else None
        if status is not None:
            code_s = str(status)
            title_s = http.get("title") or (f"[{http['server']}]" if http.get("server") else "-")
        else:
            code_s = "-"
            title_s = "-"
        rows.append({
            "host": host_s, "first": first_s, "last": last_s, "ip": ip_s,
            "code": code_s, "title": title_s, "raw": it, "marked": marked,
        })
    host_w = min(max(len("HOST"), max(len(r["host"]) for r in rows)), 46)
    ip_w = min(max(len("IP"), max(len(r["ip"]) for r in rows)), 26)
    title_w = max(14, min(70, width - (host_w + 10 + 10 + ip_w + 4 + 10)))
    header = f"{'HOST':<{host_w}}  {'FIRST SEEN':<10}  {'LAST SEEN':<10}  {'IP':<{ip_w}}  {'HTTP':<4}  TITLE"
    lines.append(st.bold(header))
    lines.append(st.dim("─" * min(width, len(header) + 8)))
    for r in rows:
        host_cell = _short(r["host"], host_w)
        ip_cell = _short(r["ip"], ip_w)
        code_cell = _short(r["code"], 4)
        title_cell = _short(r["title"], title_w)
        if color:
            if r["marked"]:
                host_col = st.green(st.bold(host_cell))
            else:
                host_col = st.cyan(st.bold(host_cell))
            host_col += " " * (host_w - len(host_cell))
            if r["first"] == "-":
                first_col = st.dim(r["first"]) + " " * 9
            elif r["raw"].get("recent"):
                first_col = st.green(r["first"]) + " " * (10 - len(r["first"]))
            else:
                first_col = r["first"] + " " * (10 - len(r["first"]))
            if r["last"] == "-":
                last_col = st.dim(r["last"]) + " " * 9
            else:
                last_col = r["last"] + " " * (10 - len(r["last"]))
            code_col = _color_status(st, r["code"], code_cell) + " " * (4 - len(code_cell))
            title_col = st.dim(title_cell) if title_cell == "-" else title_cell
            lines.append(f"{host_col}  {first_col}  {last_col}  {ip_cell:<{ip_w}}  {code_col}  {title_col}")
        else:
            lines.append(
                f"{host_cell:<{host_w}}  {r['first']:<10}  {r['last']:<10}  "
                f"{ip_cell:<{ip_w}}  {code_cell:<4}  {title_cell}"
            )
    lines.append("")
    foot = f"{len(rows)} hosts shown"
    if marked_any:
        legend: list[str] = []
        if report["stats"]["new_since_last_scan"]:
            legend.append("new since previous scan")
        if report["options"].get("new_within_days"):
            legend.append(f"first seen within the last {report['options']['new_within_days']} days")
        if legend:
            foot += " · * = " + " / ".join(legend)
    lines.append(st.dim(foot))
    return "\n".join(lines) + "\n"


def _md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def render_markdown(report: dict) -> str:
    d = report["domain_info"]
    stats = report["stats"]
    opts = report["options"]
    now_s = report["generated_at"].replace("T", " ")[:19] + " UTC"
    lines = [f"# Subdomain Report: {report['domain']}", ""]
    lines.append(f"- **Scan time**: {now_s}")
    parts: list[str] = []
    if d.get("registration"):
        s = f"registered {date_s(parse_dt(d['registration']))}"
        if d.get("age_days") is not None:
            s += f" (age {d['age_days']:,} days)"
        parts.append(s)
    if d.get("expiration"):
        s = f"expires {date_s(parse_dt(d['expiration']))}"
        if d.get("days_to_expiry") is not None:
            s += f" ({d['days_to_expiry']} days left)"
        parts.append(s)
    if d.get("registrar"):
        parts.append(f"registrar {d['registrar']}")
    lines.append("- **Domain**: " + (" · ".join(parts) if parts else "-"))
    if d.get("nameservers"):
        lines.append("- **Nameserver**: " + ", ".join(d["nameservers"]))
    w = report.get("wildcard")
    if w is not None:
        if w.get("detected"):
            wtxt = "detected" + (f" → {', '.join(w['ips'])}" if w.get("ips") else "")
        else:
            wtxt = "not detected"
        lines.append(f"- **Wildcard**: {wtxt}")
    if report["sources"]:
        src_parts = []
        for name, s in report["sources"].items():
            if s["ok"]:
                src_parts.append(f"{name} ({s['hosts']} hosts, ok)")
            else:
                src_parts.append(f"{name} (failed: {s['error']})")
        lines.append("- **Sources**: " + "; ".join(_md_cell(p) for p in src_parts))
    sp = [f"{stats['host_count']} hosts"]
    if opts.get("active", True):
        sp += [f"{stats['resolved']} resolved", f"{stats['http_live']} HTTP live"]
    if opts.get("new_within_days"):
        sp.append(f"{stats['recent']} first seen ≤{opts['new_within_days']} days")
    if stats["new_since_last_scan"]:
        sp.append(f"{stats['new_since_last_scan']} new since last scan")
    lines.append("- **Stats**: " + " · ".join(sp))
    lines.append("")
    items = report["hosts"]
    if not items:
        lines.append(_empty_msg(report))
        return "\n".join(lines) + "\n"
    lines.append("| Host | First seen | Last seen | IP | HTTP | Title | Server / Tech | TLS | Ports | Sources |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    any_marked = False
    for it in items:
        marked = bool(it["recent"] or it.get("new_since_last_scan") is True)
        any_marked = any_marked or marked
        host = _md_cell(it["host"] + (" *" if marked else ""))
        first = date_s(parse_dt(it["first_seen"])) if it.get("first_seen") else "-"
        last = date_s(parse_dt(it["last_seen"])) if it.get("last_seen") else "-"
        ip = ", ".join(it.get("ips") or []) or "-"
        http = it.get("http") or {}
        status = str(http.get("status")) if http.get("status") is not None else "-"
        title = _short(http.get("title") or "-", 60)
        server_bits = [x for x in (http.get("server"), ", ".join(http.get("tech") or [])) if x]
        server = " / ".join(server_bits) or "-"
        tls = it.get("tls") or {}
        if tls.get("issuer"):
            t_s = f"{tls.get('issuer')} (until {date_s(parse_dt(tls.get('not_after'))) or '?'})"
        else:
            t_s = "-"
        sh = it.get("shodan") or {}
        ports = " ".join(str(p) for p in sh.get("ports") or []) or "-"
        srcs = ", ".join(it.get("sources") or [])
        row = [host, _md_cell(first), _md_cell(last), _md_cell(ip), _md_cell(status),
               _md_cell(title), _md_cell(server), _md_cell(t_s), _md_cell(ports), _md_cell(srcs)]
        lines.append("| " + " | ".join(row) + " |")
    if any_marked:
        lines.append("")
        lines.append("\\* = newly detected (within the time window / since the previous scan).")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

EPILOG = """examples:
  subradar example.com
  subradar example.com -v
  subradar example.com --format json -o hasil.json
  subradar example.com --new-within 30 --sort first_seen
  subradar example.com --passive --sources crt.sh,certspotter,mnemonic
  subradar example.com --brute --wordlist wordlist.txt
  subradar --list-sources
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="subradar",
        description="Find subdomains and OSINT metadata (first/last seen, DNS, HTTP, TLS, RDAP, open ports) from public sources.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("domain", nargs="?", help="target domain, for example example.com or https://example.com/path")
    p.add_argument("-s", "--sources", default="all", metavar="LIST", help="comma-separated passive sources, or 'all' (default: all)")
    p.add_argument("--list-sources", action="store_true", help="list available passive sources and exit")
    p.add_argument("--passive", action="store_true", help="use passive sources only; skip DNS/HTTP/TLS/Shodan")
    p.add_argument("--no-http", action="store_true", help="skip HTTP + TLS probing (DNS + Shodan still run)")
    p.add_argument("--no-shodan", action="store_true", help="skip Shodan InternetDB enrichment")
    p.add_argument("--max-idb-ips", type=int, default=100, metavar="N", help="maximum unique IPs checked against Shodan InternetDB (default: 100)")
    p.add_argument("--brute", action="store_true", help="brute-force common labels over DoH (requires active DNS)")
    p.add_argument("--wordlist", metavar="FILE", help="wordlist file (one label per line); enables --brute")
    p.add_argument("--threads", type=int, default=DEFAULT_THREADS, metavar="N", help=f"threads for HTTP/TLS probing (default: {DEFAULT_THREADS}; DoH/brute/InternetDB capped at {DEFAULT_DNS_THREADS})")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SECONDS", help=f"per-request timeout for HTTP/TLS/DNS in seconds (default: {DEFAULT_TIMEOUT:g})")
    p.add_argument("--source-timeout", type=float, default=DEFAULT_SOURCE_TIMEOUT, metavar="SECONDS", help="per-request timeout for passive sources in seconds (default: 30)")
    p.add_argument("--new-within", type=int, metavar="DAYS", help="only show hosts with first_seen within the last N days")
    p.add_argument("--sort", choices=["host", "first_seen", "last_seen", "sources"], default="host", help="result order (default: host; first_seen/last_seen newest first)")
    p.add_argument("--reverse", action="store_true", help="reverse the result order")
    p.add_argument("--db", metavar="FILE", help="SQLite history database path (default: ~/.local/share/subradar/history.db)")
    p.add_argument("--no-db", action="store_true", help="disable local SQLite history")
    p.add_argument("-f", "--format", choices=["table", "json", "csv", "md"], default=None, help="output format (default: table; inferred from the extension when -o is given)")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to a file")
    p.add_argument("-v", "--verbose", action="store_true", help="detailed per-host output + per-source logs on stderr")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--version", action="version", version=f"subradar {__version__}")
    return p


def format_source_list() -> str:
    lines = ["Available passive sources:"]
    for name, (desc, _) in SOURCES.items():
        lines.append(f"  {name:<17} {desc}")
    lines.append("")
    lines.append("Optional tokens via env: CERTSPOTTER_TOKEN, OTX_API_KEY, URLSCAN_API_KEY")
    lines.append("Other sources: RDAP (rdap.org) for domain registration data, DoH (Google/Cloudflare) for DNS,")
    lines.append("Shodan InternetDB for per-IP ports/tags/vulns, and local SQLite history.")
    return "\n".join(lines) + "\n"


def infer_format(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return {".json": "json", ".csv": "csv", ".md": "md", ".markdown": "md"}.get(ext, "table")


def write_text(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def run(args: argparse.Namespace, domain: str, source_names: list[str], words: Optional[list[str]]) -> int:
    verbose = args.verbose
    do_dns = not args.passive
    do_http = do_dns and not args.no_http
    do_shodan = do_dns and not args.no_shodan
    do_brute = bool(args.brute or args.wordlist) and do_dns

    hist: Optional[History] = None
    prev_meta: Optional[dict] = None
    prev_hosts: dict = {}
    if not args.no_db:
        db_path = args.db or default_db_path()
        hist = History(db_path)
        if hist.error:
            eprint(f"warning: local history could not be opened ({hist.error}); continuing without DB")
        else:
            prev_meta, prev_hosts = hist.load(domain)

    source_results: list[SourceResult] = []
    domain_info: dict = {}
    eprint(f"[src]  scanning {domain} across {len(source_names)} passive sources + RDAP...")
    with cf.ThreadPoolExecutor(max_workers=min(12, len(source_names) + 1)) as ex:
        src_futs = {ex.submit(run_source, name, domain, args.source_timeout): name for name in source_names}
        rdap_fut = ex.submit(fetch_rdap_safe, domain, args.source_timeout)
        results_by_name: dict[str, SourceResult] = {}
        for fut in cf.as_completed(src_futs):
            res = fut.result()
            results_by_name[res.name] = res
            if verbose:
                if res.ok:
                    eprint(f"[ok]   {res.name}: {len(res.hosts)} host ({res.elapsed:.1f}s)")
                else:
                    eprint(f"[fail] {res.name}: {res.error} ({res.elapsed:.1f}s)")
        source_results = [results_by_name[n] for n in source_names]
        try:
            domain_info = rdap_fut.result()
        except Exception as e:
            domain_info = {"error": short_err(e)}

    hosts: dict[str, Host] = {}
    for res in source_results:
        for name, h in res.hosts.items():
            cur = hosts.get(name)
            if cur is None:
                hosts[name] = h
            else:
                merge_host(cur, h)
    if not verbose:
        ok_n = sum(1 for r in source_results if r.ok)
        eprint(f"[src]  {ok_n}/{len(source_results)} sources ok · {len(hosts)} unique hosts")

    wildcard: Optional[dict] = None
    if do_dns:
        resolver = Resolver(timeout=min(args.timeout, 10.0))
        wc = detect_wildcard(domain, resolver)
        wildcard = {"detected": wc["detected"], "ips": wc["ips"]}
        wild_text = ("detected: " + ", ".join(wc["ips"])) if wc["detected"] else "not detected"
        if verbose:
            eprint("[dns]  wildcard " + wild_text)
        else:
            eprint(f"[dns]  wildcard {wild_text} · resolving {len(hosts)} hosts via DoH...")
        if do_brute:
            found = run_brute(domain, resolver, words or [], min(args.threads, DEFAULT_DNS_THREADS))
            for name in found:
                h = hosts.get(name)
                if h is None:
                    h = Host(host=name)
                    hosts[name] = h
                h.sources.add("brute")
                h.brute = True
            eprint(f"[dns]  brute force: {len(found)} candidates resolved")
        records_map = resolve_all(
            resolver, sorted(hosts), DEFAULT_DNS_TYPES, min(args.threads, DEFAULT_DNS_THREADS)
        )
        for name, rec in records_map.items():
            h = hosts[name]
            h.dns = rec
            ips = set(rec.get("a", [])) | set(rec.get("aaaa", []))
            if ips and h.brute and wildcard.get("detected"):
                wips = set(wildcard.get("ips") or [])
                if wips and ips <= wips:
                    h.wildcard_suspect = True
        resolved_total = sum(1 for h in hosts.values() if h.dns.get("a") or h.dns.get("aaaa"))
        eprint(f"[dns]  resolved {len(hosts)} hosts via DoH ({resolved_total} resolved)")
        if do_shodan:
            eprint(f"[idb]  checking Shodan InternetDB (up to {args.max_idb_ips} IPs)...")
            enrich_shodan(hosts, min(args.timeout, 6.0), min(args.threads, DEFAULT_DNS_THREADS), args.max_idb_ips)
            with_idb = sum(1 for h in hosts.values() if h.shodan)
            eprint(f"[idb]  {with_idb} hosts have InternetDB data")

    now = utcnow()
    if do_dns:
        for h in hosts.values():
            if h.dns.get("a") or h.dns.get("aaaa"):
                h.add_last("active-dns", now)
    if do_http:
        n_web = sum(1 for h in hosts.values() if h.dns.get("a") or h.dns.get("aaaa"))
        if n_web:
            eprint(f"[web]  probing HTTP/TLS for {n_web} hosts (threads={args.threads}, timeout={args.timeout:g}s)...")
            step = max(1, n_web // 10)

            def _web_progress(done: int, total: int) -> None:
                if done == total or done % step == 0:
                    eprint(f"[web]  {done}/{total} hosts probed")

            probe_hosts(hosts, args.timeout, args.threads, now, progress=_web_progress)
            live = sum(
                1 for h in hosts.values()
                if isinstance(h.http, dict) and h.http.get("status") is not None
            )
            eprint(f"[web]  {live} HTTP live out of {n_web} hosts probed")

    if hist is not None and not hist.error:
        prior = prev_meta is not None
        new_hosts: list[str] = []
        for name, h in hosts.items():
            if name in prev_hosts:
                pf, pl = prev_hosts[name]
                h.add_first("history", pf)
                h.add_last("history", pl)
                h.history = {"local_first_seen": iso(pf), "local_last_seen": iso(pl), "new_since_last_scan": False}
            else:
                h.history = {
                    "local_first_seen": iso(now), "local_last_seen": iso(now),
                    "new_since_last_scan": True if prior else None,
                }
                if prior:
                    new_hosts.append(name)
        history_info: dict = {
            "enabled": True,
            "db": hist.path,
            "first_scan_at": (prev_meta or {}).get("first_scan_at") or iso(now),
            "previous_scan_at": (prev_meta or {}).get("previous_scan_at"),
            "scan_number": (prev_meta or {}).get("scans", 0) + 1,
            "new_hosts_since_last_scan": sorted(new_hosts),
        }
        hist.save(domain, list(hosts.values()), now)
        if hist.error:
            history_info["error"] = hist.error
    elif hist is not None:
        history_info = {"enabled": False, "db": hist.path, "error": hist.error}
    else:
        history_info = {"enabled": False, "db": None}
    db_path_used = hist.path if hist is not None else None
    if hist is not None:
        hist.close()

    options = {
        "sources": source_names,
        "active": do_dns,
        "http": do_http,
        "shodan": do_shodan,
        "brute": do_brute,
        "threads": args.threads,
        "timeout": args.timeout,
        "source_timeout": args.source_timeout,
        "new_within_days": args.new_within,
        "sort": args.sort,
        "reverse": bool(args.reverse),
        "db": db_path_used,
    }
    report = build_report(
        domain=domain, hosts=hosts, domain_info=domain_info, wildcard=wildcard,
        source_results=source_results, history_info=history_info, options=options,
        now=now, window_days=args.new_within, sort=args.sort, reverse=args.reverse,
    )

    fmt = args.format or (infer_format(args.output) if args.output else "table")
    body: Optional[str] = None
    if fmt == "json":
        body = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    elif fmt == "csv":
        body = render_csv(report)
    elif fmt == "md":
        body = render_markdown(report)

    try:
        if args.output:
            if fmt == "table":
                text = render_table(report, verbose=args.verbose, color=False, width=160)
            else:
                text = body or ""
            write_text(args.output, text)
            eprint(f"[out]  {fmt} report written to {args.output}")
        elif fmt == "table":
            color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
            try:
                term_w = shutil.get_terminal_size((150, 40)).columns
            except Exception:
                term_w = 150
            sys.stdout.write(render_table(report, verbose=args.verbose, color=color, width=term_w))
        else:
            sys.stdout.write(body or "")
    except OSError as e:
        eprint(f"failed to write output: {short_err(e)}")
        return 1
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_sources:
        sys.stdout.write(format_source_list())
        return 0
    if not args.domain:
        parser.error("domain is required (example: subradar example.com)")
    try:
        domain = normalize_domain(args.domain)
        source_names = select_sources(args.sources)
    except ValueError as e:
        parser.error(str(e))
    if args.new_within is not None and args.new_within < 1:
        parser.error("--new-within must be at least 1 day")
    if args.threads < 1:
        parser.error("--threads must be at least 1")
    if args.timeout <= 0 or args.source_timeout <= 0:
        parser.error("--timeout and --source-timeout must be greater than 0")
    if args.passive and (args.brute or args.wordlist):
        parser.error("--brute/--wordlist cannot be combined with --passive")
    words: Optional[list[str]] = None
    if args.brute or args.wordlist:
        try:
            words = load_wordlist(args.wordlist)
        except OSError as e:
            parser.error(f"failed to read wordlist: {e}")
        if not words:
            parser.error("wordlist is empty")
    try:
        return run(args, domain, source_names, words)
    except KeyboardInterrupt:
        eprint("\ncancelled.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
