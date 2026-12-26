import csv
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import subradar as sr  # noqa: E402

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
DOMAIN = "example.com"


class UtilityTests(unittest.TestCase):
    def test_normalize_domain_variants(self):
        self.assertEqual(sr.normalize_domain("Example.COM"), "example.com")
        self.assertEqual(sr.normalize_domain("https://www.Example.com/path?x=1"), "www.example.com")
        self.assertEqual(sr.normalize_domain("example.com:8443"), "example.com")
        self.assertEqual(sr.normalize_domain("*.example.com"), "example.com")
        self.assertEqual(sr.normalize_domain("sub.example.com."), "sub.example.com")
        self.assertEqual(sr.normalize_domain("bücher.de"), "xn--bcher-kva.de")

    def test_normalize_domain_rejects_garbage(self):
        for bad in ["", "   ", "localhost", "1.2.3.4", "bad domain", "-bad.com", "a..b.com", "http://"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sr.normalize_domain(bad)

    def test_clean_host(self):
        self.assertEqual(sr.clean_host("API.Example.com.", DOMAIN), "api.example.com")
        self.assertEqual(sr.clean_host("*.example.com", DOMAIN), "example.com")
        self.assertEqual(sr.clean_host("example.com", DOMAIN), "example.com")
        self.assertEqual(sr.clean_host("a_b.example.com", DOMAIN), "a_b.example.com")
        for bad in [None, "", "other.org", "notexample.com", "example.com.evil.org",
                    "foo bar.example.com", "user@example.com", "x" * 64 + ".example.com"]:
            with self.subTest(bad=bad):
                self.assertIsNone(sr.clean_host(bad, DOMAIN))

    def test_parse_dt(self):
        self.assertEqual(sr.parse_dt("2024-05-01T12:00:00"), datetime(2024, 5, 1, 12, tzinfo=timezone.utc))
        self.assertEqual(sr.parse_dt("2024-05-01T12:00:00Z"), datetime(2024, 5, 1, 12, tzinfo=timezone.utc))
        self.assertEqual(sr.parse_dt("2024-05-01T19:00:00+07:00"), datetime(2024, 5, 1, 12, tzinfo=timezone.utc))
        self.assertEqual(sr.parse_dt("2024-05-01"), datetime(2024, 5, 1, tzinfo=timezone.utc))
        self.assertEqual(sr.parse_dt("20240501120000"), datetime(2024, 5, 1, 12, tzinfo=timezone.utc))
        self.assertEqual(sr.parse_dt(1700000000), datetime.fromtimestamp(1700000000, tz=timezone.utc))
        self.assertEqual(sr.parse_dt(1700000000000), datetime.fromtimestamp(1700000000, tz=timezone.utc))
        self.assertIsNone(sr.parse_dt(0))
        self.assertIsNone(sr.parse_dt("bukan tanggal"))
        self.assertIsNone(sr.parse_dt(""))
        self.assertIsNone(sr.parse_dt(None))

    def test_dns_data_normalization(self):
        self.assertEqual(sr.normalize_dns_data("cname", "lb.example.com."), "lb.example.com")
        self.assertEqual(sr.normalize_dns_data("mx", "10 mail.example.com."), "10 mail.example.com")
        self.assertEqual(sr.normalize_dns_data("txt", '"v=spf1 -all"'), "v=spf1 -all")
        self.assertEqual(sr.normalize_dns_data("a", "1.2.3.4"), "1.2.3.4")

    def test_select_sources(self):
        self.assertEqual(len(sr.select_sources("all")), len(sr.SOURCES))
        self.assertEqual(sr.select_sources("crt,certspotter"), ["crt.sh", "certspotter"])
        with self.assertRaises(ValueError):
            sr.select_sources("crt.sh,tidakada")
        self.assertEqual(sr.select_sources("all,otx"), list(sr.SOURCES))

    def test_detect_tech(self):
        tech = sr.detect_tech(
            {"Server": "cloudflare", "X-Powered-By": "PHP/8.2", "CF-Ray": "abc"},
            "<html><div id='__next'></div><script src='/_next/static/x.js'></script>"
            "<link href='/wp-content/a.css'></html>",
        )
        self.assertIn("Cloudflare", tech)
        self.assertIn("PHP/8.2", tech)
        self.assertIn("Next.js", tech)
        self.assertIn("WordPress", tech)

    def test_load_wordlist_default(self):
        words = sr.load_wordlist(None)
        self.assertIn("www", words)
        self.assertIn("api", words)
        self.assertEqual(len(words), len(set(words)))


class ParserTests(unittest.TestCase):
    def test_parse_crtsh(self):
        data = [
            {
                "common_name": "example.com",
                "name_value": "*.example.com\nwww.example.com",
                "not_before": "2024-01-01T00:00:00",
                "not_after": "2024-04-01T00:00:00",
            },
            {
                "common_name": "api.example.com",
                "name_value": "api.example.com\nother.org",
                "not_before": "2023-06-01T10:00:00Z",
                "not_after": "2023-09-01T10:00:00Z",
            },
            {
                "common_name": "api.example.com",
                "name_value": "api.example.com",
                "not_before": "2024-03-01T00:00:00",
                "not_after": "2024-06-01T00:00:00",
            },
        ]
        hosts = sr.parse_crtsh(json.dumps(data), DOMAIN)
        self.assertEqual(set(hosts), {"example.com", "www.example.com", "api.example.com"})
        self.assertEqual(hosts["example.com"].firsts["crt.sh"], sr.parse_dt("2024-01-01T00:00:00"))
        self.assertEqual(hosts["api.example.com"].firsts["crt.sh"], sr.parse_dt("2023-06-01T10:00:00Z"))
        self.assertEqual(hosts["api.example.com"].certs, 2)
        self.assertEqual(sr.iso(hosts["api.example.com"].cert_expiry), "2024-06-01T00:00:00Z")
        self.assertEqual(hosts["example.com"].sources, {"crt.sh"})
        self.assertEqual(hosts["example.com"].certs, 1)

    def test_parse_crtsh_invalid(self):
        with self.assertRaises(ValueError):
            sr.parse_crtsh(json.dumps({"error": "rate limit"}), DOMAIN)

    def test_parse_certspotter(self):
        data = [
            {
                "dns_names": ["*.example.com", "api.example.com", "evil.org"],
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2025-04-01T00:00:00Z",
            },
            {
                "dns_names": ["api.example.com"],
                "not_before": "2024-01-01T00:00:00Z",
                "not_after": "2024-02-01T00:00:00Z",
            },
        ]
        hosts = sr.parse_certspotter(json.dumps(data), DOMAIN)
        self.assertEqual(set(hosts), {"example.com", "api.example.com"})
        self.assertEqual(hosts["api.example.com"].certs, 2)
        self.assertEqual(sr.iso(hosts["api.example.com"].firsts["certspotter"]), "2024-01-01T00:00:00Z")
        self.assertEqual(sr.iso(hosts["api.example.com"].cert_expiry), "2025-04-01T00:00:00Z")

    def test_parse_rapiddns(self):
        html_text = """
        <table><tbody>
        <tr><th scope="row">1</th><td>api.example.com</td>
            <td><a href="/sameip/1.2.3.4">1.2.3.4</a></td><td>A</td><td>2026-12-25</td></tr>
        <tr><th scope="row">2</th><td>api.example.com</td><td>5.6.7.8</td><td>A</td><td>2024-01-02</td></tr>
        <tr><th scope="row">3</th><td>www.example.com</td><td>cdn.example.net</td><td>CNAME</td><td>2025-05-05</td></tr>
        <tr><th scope="row">4</th><td>other.org</td><td>9.9.9.9</td><td>A</td><td>2026-01-01</td></tr>
        </tbody></table>
        """
        hosts = sr.parse_rapiddns(html_text, DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com", "www.example.com"})
        api = hosts["api.example.com"]
        self.assertEqual(sr.iso(api.lasts["rapiddns"]), "2026-12-25T00:00:00Z")
        self.assertEqual(api.ips_by_source["rapiddns"], {"1.2.3.4", "5.6.7.8"})
        self.assertEqual(api.firsts, {})
        www = hosts["www.example.com"]
        self.assertEqual(www.ips_by_source, {})
        self.assertEqual(sr.iso(www.lasts["rapiddns"]), "2025-05-05T00:00:00Z")

    def test_parse_hackertarget(self):
        hosts = sr.parse_hackertarget("api.example.com,1.2.3.4\nwww.example.com,5.6.7.8\nother.org,9.9.9.9\n", DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com", "www.example.com"})
        self.assertEqual(hosts["api.example.com"].ips_by_source["hackertarget"], {"1.2.3.4"})
        with self.assertRaises(ValueError):
            sr.parse_hackertarget("error check your search parameter", DOMAIN)

    def test_parse_mnemonic(self):
        data = {
            "responseCode": 200,
            "data": [
                {"query": "api.example.com", "answer": "1.2.3.4", "rrtype": "a",
                 "firstSeenTimestamp": 1704067200000, "lastSeenTimestamp": 1735689600000},
                {"query": "www.example.com", "answer": "2606:4700::1", "rrtype": "aaaa",
                 "firstSeenTimestamp": 1704067200000, "lastSeenTimestamp": 1704067200000},
                {"query": "old.example.com", "answer": "x", "rrtype": "txt",
                 "firstSeenTimestamp": 0, "lastSeenTimestamp": 0},
                {"query": "evil.org", "answer": "www.example.com", "rrtype": "cname",
                 "firstSeenTimestamp": 1704067200000, "lastSeenTimestamp": 1704067200000},
            ],
        }
        hosts = sr.parse_mnemonic(json.dumps(data), DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com", "www.example.com", "old.example.com"})
        api = hosts["api.example.com"]
        self.assertEqual(sr.iso(api.firsts["mnemonic"]), "2024-01-01T00:00:00Z")
        self.assertEqual(sr.iso(api.lasts["mnemonic"]), "2025-01-01T00:00:00Z")
        self.assertEqual(api.ips_by_source["mnemonic"], {"1.2.3.4"})
        self.assertEqual(hosts["www.example.com"].ips_by_source["mnemonic"], {"2606:4700::1"})
        self.assertEqual(hosts["old.example.com"].firsts, {})
        with self.assertRaises(ValueError):
            sr.parse_mnemonic('{"responseCode": 400, "data": []}', DOMAIN)

    def test_parse_otx(self):
        data = {"passive_dns": [
            {"hostname": "api.example.com", "first": "2020-01-01T00:00:00", "last": "2026-01-01T00:00:00",
             "record_type": "A", "address": "1.2.3.4"},
            {"hostname": "www.example.com", "first": "2021-01-01T00:00:00", "last": "2021-06-01T00:00:00",
             "record_type": "CNAME", "address": "lb.example.net"},
            {"hostname": "other.org", "first": "2020-01-01T00:00:00", "last": "2020-01-01T00:00:00",
             "record_type": "A", "address": "9.9.9.9"},
        ]}
        hosts = sr.parse_otx(json.dumps(data), DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com", "www.example.com"})
        api = hosts["api.example.com"]
        self.assertEqual(sr.iso(api.firsts["otx"]), "2020-01-01T00:00:00Z")
        self.assertEqual(sr.iso(api.lasts["otx"]), "2026-01-01T00:00:00Z")
        self.assertEqual(api.ips_by_source["otx"], {"1.2.3.4"})
        self.assertEqual(hosts["www.example.com"].ips_by_source, {})

    def test_parse_urlscan(self):
        data = {"results": [
            {"task": {"time": "2026-11-01T00:00:00.000Z", "domain": "api.example.com"},
             "page": {"domain": "api.example.com", "ip": "1.2.3.4"}},
            {"task": {"time": "2026-12-01T00:00:00.000Z", "domain": "api.example.com"},
             "page": {"domain": "api.example.com", "ip": "1.2.3.5"}},
            {"task": {"time": "2026-12-02T00:00:00.000Z", "domain": "unrelated.org"},
             "page": {"domain": "unrelated.org", "ip": "9.9.9.9"}},
        ]}
        hosts = sr.parse_urlscan(json.dumps(data), DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com"})
        api = hosts["api.example.com"]
        self.assertEqual(sr.iso(api.firsts["urlscan"]), "2026-11-01T00:00:00Z")
        self.assertEqual(sr.iso(api.lasts["urlscan"]), "2026-12-01T00:00:00Z")
        self.assertEqual(api.ips_by_source["urlscan"], {"1.2.3.4", "1.2.3.5"})

    def test_parse_wayback(self):
        data = [
            ["original", "timestamp"],
            ["https://api.example.com/login", "20200101000000"],
            ["http://api.example.com/old", "20180101000000"],
            ["www.example.com/", "20220101000000"],
            ["https://other.org/x", "20200101000000"],
        ]
        hosts = sr.parse_wayback(json.dumps(data), DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com", "www.example.com"})
        self.assertEqual(sr.iso(hosts["api.example.com"].firsts["wayback"]), "2018-01-01T00:00:00Z")
        self.assertEqual(sr.iso(hosts["api.example.com"].lasts["wayback"]), "2020-01-01T00:00:00Z")

    def test_parse_json_lists(self):
        hosts = sr.parse_subdomain_center(json.dumps(["api.example.com", "*.www.example.com", "other.org"]), DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com", "www.example.com"})
        hosts = sr.parse_anubis(json.dumps(["api.example.com", "bad.org"]), DOMAIN)
        self.assertEqual(set(hosts), {"api.example.com"})
        with self.assertRaises(ValueError):
            sr.parse_subdomain_center('{"error":"x"}', DOMAIN)

    def test_merge_hosts(self):
        a = sr.parse_hackertarget("api.example.com,1.2.3.4\n", DOMAIN)
        b = sr.parse_certspotter(json.dumps([{"dns_names": ["api.example.com"],
                                             "not_before": "2024-01-01T00:00:00Z",
                                             "not_after": "2024-04-01T00:00:00Z"}]), DOMAIN)
        c = sr.parse_mnemonic(json.dumps({"responseCode": 200, "data": [
            {"query": "api.example.com", "answer": "1.2.3.4", "rrtype": "a",
             "firstSeenTimestamp": 1609459200000, "lastSeenTimestamp": 1704067200000}]}), DOMAIN)
        dst = a["api.example.com"]
        sr.merge_host(dst, b["api.example.com"])
        sr.merge_host(dst, c["api.example.com"])
        self.assertEqual(dst.sources, {"hackertarget", "certspotter", "mnemonic"})
        self.assertEqual(sr.iso(dst.firsts["mnemonic"]), "2021-01-01T00:00:00Z")
        self.assertEqual(dst.certs, 1)
        self.assertEqual(dst.ips_by_source["hackertarget"], {"1.2.3.4"})
        self.assertEqual(dst.ips_by_source["mnemonic"], {"1.2.3.4"})


class FakeResp:
    def __init__(self, payload):
        self.payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def read(self, n=-1):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class ResolverTests(unittest.TestCase):
    def _fake_urlopen(self, route, calls):
        def fake(req, timeout=None):
            url = req.full_url if hasattr(req, "full_url") else req
            parsed = sr.urllib.parse.urlsplit(url)
            params = sr.urllib.parse.parse_qs(parsed.query)
            name = params["name"][0].lower()
            rtype = params["type"][0].upper()
            calls.append((parsed.netloc, name, rtype))
            host = parsed.netloc
            if host in route.get("__fail__", set()):
                raise urllib.error.URLError("blocked")
            payload = route.get((name, rtype))
            if payload is None:
                known = {n for (n, _t) in route if not n.startswith("__")}
                payload = {"Status": 0} if name in known else {"Status": 3}
            return FakeResp(payload)
        return fake

    def test_resolve_aggregates_and_caches(self):
        route = {
            ("api.example.com", "A"): {"Status": 0, "Answer": [
                {"name": "api.example.com", "type": 5, "data": "lb.example.com."},
                {"name": "lb.example.com", "type": 1, "data": "1.2.3.4"},
                {"name": "lb.example.com", "type": 1, "data": "5.6.7.8"},
            ]},
            ("api.example.com", "AAAA"): {"Status": 0, "Answer": [
                {"name": "api.example.com", "type": 28, "data": "2606:4700::1"}]},
            ("api.example.com", "MX"): {"Status": 0, "Answer": [
                {"name": "api.example.com", "type": 15, "data": "10 mail.example.com."}]},
            ("api.example.com", "TXT"): {"Status": 0, "Answer": [
                {"name": "api.example.com", "type": 16, "data": '"v=spf1 -all"'}]},
        }
        calls = []
        with mock.patch.object(sr.urllib.request, "urlopen", self._fake_urlopen(route, calls)):
            r = sr.Resolver(timeout=1)
            rec = r.resolve("api.example.com")
            self.assertEqual(rec["a"], ["1.2.3.4", "5.6.7.8"])
            self.assertEqual(rec["aaaa"], ["2606:4700::1"])
            self.assertEqual(rec["cname"], ["lb.example.com"])
            self.assertEqual(rec["mx"], ["10 mail.example.com"])
            self.assertEqual(rec["txt"], ["v=spf1 -all"])
            self.assertNotIn("ns", rec)
            n = len(calls)
            rec2 = r.resolve("api.example.com")
            self.assertEqual(rec2, rec)
            self.assertEqual(len(calls), n, "hasil kedua harus dari cache")

    def test_nxdomain_stops_other_types(self):
        calls = []
        with mock.patch.object(sr.urllib.request, "urlopen", self._fake_urlopen({}, calls)):
            r = sr.Resolver(timeout=1)
            rec = r.resolve("dead.example.com")
            self.assertEqual(rec, {})
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][2], "A")

    def test_provider_fallback(self):
        route = {
            "__fail__": {"dns.google"},
            ("api.example.com", "A"): {"Status": 0, "Answer": [
                {"name": "api.example.com", "type": 1, "data": "1.2.3.4"}]},
        }
        calls = []
        with mock.patch.object(sr.urllib.request, "urlopen", self._fake_urlopen(route, calls)):
            r = sr.Resolver(timeout=1)
            rec = r.resolve("api.example.com", ("A",))
            self.assertEqual(rec["a"], ["1.2.3.4"])
            self.assertEqual(calls[0][0], "dns.google")
            self.assertEqual(calls[1][0], "cloudflare-dns.com")

    def test_detect_wildcard(self):
        class StubResolver:
            def resolve(self, name, types):
                return {"a": ["10.0.0.1"]}

        wc = sr.detect_wildcard(DOMAIN, StubResolver())
        self.assertTrue(wc["detected"])
        self.assertEqual(wc["ips"], ["10.0.0.1"])

        class NoWildcard:
            def resolve(self, name, types):
                return {}

        wc = sr.detect_wildcard(DOMAIN, NoWildcard())
        self.assertFalse(wc["detected"])
        self.assertEqual(wc["ips"], [])

    def test_run_brute(self):
        class StubResolver:
            def resolve(self, name, types):
                if name in ("api.example.com", "www.example.com"):
                    return {"a": ["1.2.3.4"]}
                return {}

        words = ["api", "www", "tidakada", "API", "bad word", "example.com"]
        found = sr.run_brute(DOMAIN, StubResolver(), words, threads=4)
        self.assertEqual(set(found), {"api.example.com", "www.example.com"})

    def test_connect_failed_classification(self):
        import socket
        import ssl as _ssl
        self.assertTrue(sr._connect_failed(urllib.error.URLError(TimeoutError("timed out"))))
        self.assertTrue(sr._connect_failed(urllib.error.URLError(ConnectionRefusedError("refused"))))
        self.assertTrue(sr._connect_failed(urllib.error.URLError(socket.gaierror("no dns"))))
        self.assertFalse(sr._connect_failed(urllib.error.URLError(_ssl.SSLCertVerificationError("bad cert"))))
        self.assertFalse(sr._connect_failed(_ssl.SSLError("handshake")))
        self.assertTrue(sr._connect_failed(ConnectionRefusedError("refused")))

    def test_probe_hosts_skips_tls_when_443_unreachable(self):
        hosts = {}
        for name in ("api.example.com", "www.example.com"):
            h = sr.Host(host=name)
            h.dns = {"a": ["1.2.3.4"]}
            hosts[name] = h
        seen: list[tuple[int, int]] = []
        tls_calls: list[str] = []

        def fake_http(host, timeout, meta=None):
            if meta is not None:
                meta["https_connect_failed"] = True
            return {"error": "timed out"}

        def fake_tls(host, ip=None, timeout=0.0, now=None):
            tls_calls.append(host)
            return {"subject": "x", "issuer": "y", "error": None}

        with mock.patch.object(sr, "probe_http", fake_http), \
                mock.patch.object(sr, "probe_tls", fake_tls):
            sr.probe_hosts(hosts, 1.0, 4, NOW, progress=lambda d, t: seen.append((d, t)))
        self.assertEqual(tls_calls, [])
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[-1], (2, 2))
        for h in hosts.values():
            self.assertEqual(h.tls["error"], "port 443 unreachable")
            self.assertEqual(h.http, {"error": "timed out"})

    def test_probe_hosts_runs_tls_when_443_reachable(self):
        h = sr.Host(host="api.example.com")
        h.dns = {"a": ["1.2.3.4"]}
        hosts = {h.host: h}
        tls_calls: list[tuple] = []

        def fake_http(host, timeout, meta=None):
            if meta is not None:
                meta["https_connect_failed"] = False
            return {"status": 200, "url": "https://api.example.com/", "tech": []}

        def fake_tls(host, ip=None, timeout=0.0, now=None):
            tls_calls.append((host, ip))
            return {"subject": "api.example.com", "issuer": "CA", "error": None}

        with mock.patch.object(sr, "probe_http", fake_http), \
                mock.patch.object(sr, "probe_tls", fake_tls):
            sr.probe_hosts(hosts, 1.0, 2, NOW)
        self.assertEqual(tls_calls, [("api.example.com", "1.2.3.4")])
        self.assertEqual(hosts["api.example.com"].http["status"], 200)
        self.assertEqual(hosts["api.example.com"].tls["issuer"], "CA")


class HistoryTests(unittest.TestCase):
    def test_history_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "sub", "history.db")
            h = sr.History(db)
            self.assertIsNone(h.error)
            meta, prev = h.load(DOMAIN)
            self.assertIsNone(meta)
            self.assertEqual(prev, {})
            t1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
            h.save(DOMAIN, [sr.Host(host="api.example.com"), sr.Host(host="old.example.com")], t1)
            h.close()

            h = sr.History(db)
            meta, prev = h.load(DOMAIN)
            self.assertEqual(meta["scans"], 1)
            self.assertEqual(sr.iso(sr.parse_dt(meta["first_scan_at"])), "2026-01-01T00:00:00Z")
            self.assertIn("api.example.com", prev)
            self.assertEqual(sr.iso(prev["api.example.com"][0]), "2026-01-01T00:00:00Z")
            t2 = datetime(2026, 2, 1, tzinfo=timezone.utc)
            h.save(DOMAIN, [sr.Host(host="api.example.com"), sr.Host(host="new.example.com")], t2)
            meta, prev = h.load(DOMAIN)
            self.assertEqual(meta["scans"], 2)
            self.assertEqual(sr.iso(sr.parse_dt(meta["first_scan_at"])), "2026-01-01T00:00:00Z")
            self.assertEqual(sr.iso(sr.parse_dt(meta["previous_scan_at"])), "2026-02-01T00:00:00Z")
            self.assertEqual(sr.iso(prev["api.example.com"][0]), "2026-01-01T00:00:00Z")
            self.assertEqual(sr.iso(prev["api.example.com"][1]), "2026-02-01T00:00:00Z")
            self.assertEqual(sr.iso(prev["new.example.com"][0]), "2026-02-01T00:00:00Z")
            h.close()


def _make_hosts():
    api = sr.Host(host="api.example.com")
    api.sources = {"certspotter", "rapiddns", "mnemonic"}
    api.add_first("certspotter", NOW - timedelta(days=1800))
    api.add_first("mnemonic", NOW - timedelta(days=900))
    api.add_last("rapiddns", NOW - timedelta(days=5))
    api.add_last("mnemonic", NOW - timedelta(days=30))
    api.add_last("active-dns", NOW)
    api.add_cert(NOW + timedelta(days=60), 2)
    api.add_ips("rapiddns", {"9.9.9.9"})
    api.dns = {"a": ["1.2.3.4"], "cname": ["lb.example.com"], "mx": ["10 mail.example.com"]}
    api.http = {"url": "https://api.example.com/", "final_url": "https://api.example.com/",
                "status": 200, "title": "API Gateway", "server": "nginx",
                "powered_by": None, "content_type": "text/html", "tech": ["nginx"], "error": None}
    api.tls = {"subject": "api.example.com", "issuer": "Let's Encrypt R11",
               "not_before": sr.iso(NOW - timedelta(days=30)), "not_after": sr.iso(NOW + timedelta(days=60)),
               "days_left": 60, "san_count": 1, "version": "TLSv1.3", "cipher": "X",
               "verified": True, "self_signed": False, "error": None}
    api.shodan = {"ips": ["1.2.3.4"], "ports": [80, 443], "tags": ["cdn"], "vulns": ["CVE-2024-0001"],
                  "cpes": [], "hostnames": ["lb.example.com"]}
    api.history = {"local_first_seen": sr.iso(NOW - timedelta(days=10)),
                   "local_last_seen": sr.iso(NOW - timedelta(days=2)), "new_since_last_scan": True}

    dead = sr.Host(host="dead.example.com")
    dead.sources = {"hackertarget"}
    dead.add_ips("hackertarget", {"5.6.7.8"})

    fresh = sr.Host(host="fresh.example.com")
    fresh.sources = {"certspotter"}
    fresh.add_first("certspotter", NOW - timedelta(days=3))
    fresh.add_last("active-dns", NOW)
    fresh.dns = {"a": ["7.8.9.10"]}
    fresh.http = {"error": "timed out"}
    fresh.tls = {"error": "timed out"}

    return {"api.example.com": api, "dead.example.com": dead, "fresh.example.com": fresh}


def _make_report(hosts=None, window_days=None, sort="host", reverse=False):
    hosts = hosts or _make_hosts()
    results = [
        sr.SourceResult("certspotter", {"api.example.com": sr.Host("api.example.com"), "fresh.example.com": sr.Host("fresh.example.com")}, True, None, 0.5),
        sr.SourceResult("otx", {}, False, "HTTP 403 Forbidden", 0.2),
    ]
    domain_info = {"registration": "1995-08-14T04:00:00Z", "expiration": "2027-08-13T04:00:00Z",
                   "registrar": "Example Registrar", "nameservers": ["ns1.example.com"],
                   "status": ["client transfer prohibited"], "handle": "123", "source": "rdap.org"}
    options = {"sources": ["certspotter", "otx"], "active": True, "http": True, "shodan": True,
               "brute": False, "threads": 4, "timeout": 6.0, "source_timeout": 30.0,
               "new_within_days": window_days, "sort": sort, "reverse": reverse, "db": None}
    history_info = {"enabled": True, "db": "/tmp/x.db", "first_scan_at": "2026-12-01T00:00:00Z",
                    "previous_scan_at": "2026-12-20T00:00:00Z", "scan_number": 2,
                    "new_hosts_since_last_scan": ["api.example.com"]}
    return sr.build_report(DOMAIN, hosts, domain_info, {"detected": False, "ips": []},
                           results, history_info, options, NOW, window_days=window_days,
                           sort=sort, reverse=reverse)


class ReportTests(unittest.TestCase):
    def test_first_last_seen_and_stats(self):
        report = _make_report()
        self.assertEqual(report["domain_info"]["age_days"], (NOW - sr.parse_dt("1995-08-14T04:00:00Z")).days)
        self.assertEqual(report["stats"]["host_count"], 3)
        self.assertEqual(report["stats"]["resolved"], 2)
        self.assertEqual(report["stats"]["http_live"], 1)
        hosts = {h["host"]: h for h in report["hosts"]}
        api = hosts["api.example.com"]
        self.assertEqual(api["first_seen"], sr.iso(NOW - timedelta(days=1800)))
        self.assertEqual(api["first_seen_source"], "certspotter")
        self.assertEqual(api["last_seen"], sr.iso(NOW))
        self.assertEqual(api["last_seen_source"], "active-dns")
        self.assertEqual(api["age_days"], 1800)
        self.assertEqual(api["certificates"]["count"], 2)
        self.assertTrue(api["new_since_last_scan"])
        dead = hosts["dead.example.com"]
        self.assertIsNone(dead["first_seen"])
        self.assertIsNone(dead["last_seen"])
        self.assertEqual(dead["passive_ips"], ["5.6.7.8"])
        self.assertFalse(dead["resolved"])
        fresh = hosts["fresh.example.com"]
        self.assertEqual(fresh["first_seen_source"], "certspotter")
        self.assertFalse(fresh["recent"])
        self.assertEqual(api["dns"]["a"], ["1.2.3.4"])
        json.dumps(report)  # harus JSON-serializable

    def test_window_filter_and_sort(self):
        report = _make_report(window_days=30)
        self.assertEqual([h["host"] for h in report["hosts"]], ["fresh.example.com"])
        self.assertTrue(report["hosts"][0]["recent"])
        self.assertEqual(report["stats"]["discovered"], 3)
        self.assertEqual(report["stats"]["host_count"], 1)
        report = _make_report(sort="first_seen")
        self.assertEqual([h["host"] for h in report["hosts"]], ["fresh.example.com", "api.example.com", "dead.example.com"])
        report = _make_report(sort="first_seen", reverse=True)
        self.assertEqual([h["host"] for h in report["hosts"]], ["dead.example.com", "api.example.com", "fresh.example.com"])

    def test_json_serializable(self):
        out = json.dumps(_make_report(), ensure_ascii=False)
        self.assertIn('"api.example.com"', out)
        self.assertIn('"CVE-2024-0001"', out)

    def test_render_table_and_verbose(self):
        report = _make_report()
        table = sr.render_table(report, verbose=False, color=False, width=140)
        self.assertIn("HOST", table)
        self.assertIn("api.example.com", table)
        self.assertIn("API Gateway", table)
        self.assertIn("200", table)
        self.assertNotIn("\033[", table)
        colored = sr.render_table(report, verbose=False, color=True, width=140)
        self.assertIn("\033[", colored)
        verbose = sr.render_table(report, verbose=True, color=False, width=140)
        self.assertIn("dates", verbose)
        self.assertIn("Let's Encrypt R11", verbose)
        self.assertIn("CVE-2024-0001", verbose)
        self.assertIn("CNAME lb.example.com", verbose)
        self.assertIn("local first", verbose)
        self.assertIn("HTTP 403 Forbidden", verbose)

    def test_render_csv(self):
        text = sr.render_csv(_make_report())
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(list(rows[0].keys()), sr.CSV_COLUMNS)
        self.assertEqual(len(rows), 3)
        api = next(r for r in rows if r["host"] == "api.example.com")
        self.assertEqual(api["http_status"], "200")
        self.assertEqual(api["open_ports"], "80 443")
        self.assertEqual(api["tls_issuer"], "Let's Encrypt R11")
        self.assertEqual(api["resolved"], "true")
        dead = next(r for r in rows if r["host"] == "dead.example.com")
        self.assertEqual(dead["resolved"], "false")
        self.assertEqual(dead["first_seen"], "")

    def test_render_markdown(self):
        md = sr.render_markdown(_make_report())
        self.assertTrue(md.startswith("# Subdomain Report: example.com"))
        self.assertIn("| Host | First seen |", md)
        self.assertIn("| api.example.com * |", md)
        self.assertIn("otx (failed: HTTP 403 Forbidden)", md)
        self.assertIn("| 80 443 |", md)
        self.assertNotIn("\033[", md)

    def test_empty_report(self):
        hosts = {}
        results = [sr.SourceResult("otx", {}, False, "HTTP 403 Forbidden", 0.1)]
        options = {"sources": ["otx"], "active": True, "http": False, "shodan": False, "brute": False,
                   "threads": 1, "timeout": 6.0, "source_timeout": 30.0, "new_within_days": None,
                   "sort": "host", "reverse": False, "db": None}
        report = sr.build_report(DOMAIN, hosts, {}, None, results,
                                 {"enabled": False, "db": None}, options, NOW)
        self.assertEqual(report["stats"]["host_count"], 0)
        self.assertIsNone(report["wildcard"])
        self.assertIn("No subdomains", sr.render_table(report, width=120))
        rows = list(csv.DictReader(io.StringIO(sr.render_csv(report))))
        self.assertEqual(rows, [])
        self.assertIn("No subdomains", sr.render_markdown(report))


if __name__ == "__main__":
    unittest.main()
