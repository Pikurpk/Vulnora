import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from vulnora import bugs, crawler, dnscheck, extra, ports, recon, verify
from vulnora.scanner import NotVerified, compare, scan
from vulnora.web import TOKEN, app

HOME = b"""<html><body><a href="/missing">x</a><a href="/db">db</a><a href="/r1">r</a>
<form method="post" action="/login"><input type="password" name="p"></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        redirects = {"/r1": "/r2", "/r2": "/"}
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            self.end_headers()
            return
        body = {"/": HOME, "/db": b"You have an error in your SQL syntax"}.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=1")
        self.end_headers()
        self.wfile.write(body or b"nope")

    def log_message(self, *args):
        pass


class ScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_full_scan(self):
        report = scan(self.url, delay=0)
        titles = " | ".join(f["title"] for f in report["findings"])
        for expected in ("Database error", "CSRF", "Missing page", "Redirect chain",
                         "Cookie 'sid'", "not using HTTPS", "Content-Security-Policy"):
            self.assertIn(expected, titles)
        self.assertEqual(len(report["owasp"]), 10)
        self.assertEqual(report["errors"], [])

    def test_public_target_needs_verification(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(verify, "KEY_FILE", verify.Path(folder) / "key"), \
                mock.patch.object(verify, "is_local_host", return_value=False), \
                mock.patch.object(verify.Client, "get", side_effect=verify.requests.ConnectionError):
            with mock.patch.object(verify, "query", return_value=[]):
                with self.assertRaises(NotVerified):
                    scan("https://example.com")
            token = verify.token_for("example.com")
            with mock.patch.object(verify, "query", return_value=[token]):
                self.assertTrue(verify.is_verified("https://example.com"))
            self.assertNotEqual(token, verify.token_for("example.org"))

    def test_libraries_expiry_and_compare(self):
        page = mock.Mock(url="http://x/", text='<script src="/js/jquery-1.12.4.min.js"></script>')
        self.assertEqual(extra.check_libraries([page])[0].title, "Outdated jQuery 1.12.4")
        reply = mock.Mock()
        reply.json.return_value = {"events": [{"eventAction": "expiration", "eventDate": "2027-01-10T00:00:00Z"}]}
        with mock.patch.object(extra.requests, "get", return_value=reply):
            f = extra.check_expiry("example.com", now=extra.datetime(2027, 1, 1, tzinfo=extra.timezone.utc))[0]
        self.assertEqual(f.severity, "high")
        item = lambda title: {"module": "m", "title": title, "url": "u"}
        diff = compare({"time": "t", "findings": [item("a")]}, {"findings": [item("b")]})
        self.assertEqual((diff["new"], diff["resolved"]), (["b"], ["a"]))

    def test_accuracy(self):
        found = bugs.check([], [("http://x/a", "s", "HTTP 403"), ("http://x/b", "s", "HTTP 404")], [])
        self.assertEqual([(f.severity, f.confidence) for f in found],
                         [("info", "Needs review"), ("medium", "Confirmed")])
        client = mock.Mock(delay=0)
        client.get.side_effect = [mock.Mock(status=503), mock.Mock(status=200)]
        self.assertEqual(crawler.fetch(client, "http://x/").status, 200)
        report = scan(self.url, delay=0)
        self.assertGreater(report["needs_review"], 0)
        self.assertEqual([f["title"] for f in report["findings"] if not f["bangla"]], [])

    def test_new_tools(self):
        port = self.server.server_port
        titles = [f.title for f in ports.check("127.0.0.1", {port: ("Test", "high")})]
        self.assertEqual(titles, [f"Open port {port} (Test)"])
        reply = mock.Mock()
        reply.json.return_value = [{"name_value": "a.example.com\n*.example.com\nevil.org"}]
        with mock.patch.object(recon.requests, "get", return_value=reply):
            self.assertEqual(recon.subdomains("example.com")[0].detail, "a.example.com")
        report = scan(self.url, ["tech"], delay=0)
        self.assertEqual(report["findings"][0]["module"], "Technology Detector")
        with mock.patch.object(verify, "is_verified", return_value=True), \
                mock.patch.object(verify, "has_file", return_value=False), \
                mock.patch.object(ports, "check") as run:
            report = scan("https://example.com", ["ports"])
        run.assert_not_called()
        self.assertIn("skipped", report["findings"][0]["title"])

    def test_dns_rules(self):
        data = {("example.com", "NS"): ["a.", "b."], ("example.com", "TXT"): ["v=spf1 +all"]}
        with mock.patch.object(dnscheck, "query", lambda n, t: data.get((n, t), [])):
            titles = [f.title for f in dnscheck.check("example.com")[1]]
        self.assertIn("SPF allows any sender", titles)
        self.assertIn("No DMARC record", titles)

    def test_web_needs_token_and_permission(self):
        client = app.test_client()
        self.assertEqual(client.post("/", data={}).status_code, 403)
        r = client.post("/", data={"token": TOKEN, "modules": "vuln", "target": self.url})
        self.assertIn(b"authorized", r.data)

    def test_web_scan_and_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            app.config["REPORT_DIR"] = folder
            client = app.test_client()
            r = client.post("/", data={"token": TOKEN, "modules": ["vuln", "audit"],
                                       "target": self.url, "authorized": "on"})
            self.assertEqual(r.status_code, 302)
            scan_id = r.location.rsplit("/", 1)[1]
            for _ in range(100):
                if client.get(f"/scan/{scan_id}/status").json["state"] != "running":
                    break
                time.sleep(0.1)
            self.assertIn(b"Security Report", client.get(f"/report/{scan_id}").data)
            self.assertIn(b"<style>", client.get(f"/report/{scan_id}.html").data)
            self.assertIn(client.get(f"/report/{scan_id}.json").json["grade"], "ABCDF")
            self.assertIn(self.url.encode(), client.get("/").data)
            self.assertEqual(client.get("/report/not-valid").status_code, 404)


if __name__ == "__main__":
    unittest.main()
