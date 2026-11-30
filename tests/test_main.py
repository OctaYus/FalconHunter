import http.server
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import main  # noqa: E402


class NormalizeDomainsTest(unittest.TestCase):
    def test_strips_urls_ports_wildcards_comments_and_dupes(self):
        lines = ["https://Example.com/path", "example.com", "*.foo.org", "bar.net:8443",
                 "# comment", "", "  baz.io  extra"]
        self.assertEqual(main.normalize_domains(lines), ["example.com", "foo.org", "bar.net", "baz.io"])


class RunToolTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_missing_tool_returns_none(self):
        self.assertIsNone(main.run_tool("definitely-not-a-real-tool-xyz", []))

    def test_stdout_to_file_and_stdin_from_file(self):
        src = os.path.join(self.tmp, "in.txt")
        out = os.path.join(self.tmp, "out.txt")
        with open(src, "w") as f:
            f.write("b\na\n")
        p = main.run_tool("sort", [], stdin=src, stdout=out, log_dir=os.path.join(self.tmp, "logs"))
        self.assertEqual(p.returncode, 0)
        with open(out) as f:
            self.assertEqual(f.read(), "a\nb\n")

    def test_capture(self):
        p = main.run_tool("echo", ["hi"], stdout="capture")
        self.assertEqual(p.stdout, b"hi\n")

    def test_timeout_returns_none(self):
        self.assertIsNone(main.run_tool("sleep", ["5"], timeout=0.5))

    def test_stdin_defaults_to_devnull(self):
        # `cat` with an inherited stdin would block; with /dev/null it exits at once.
        p = main.run_tool("cat", [], stdout="capture", timeout=5)
        self.assertEqual(p.stdout, b"")


class LfiWithParamTest(unittest.TestCase):
    def test_payload_is_not_reencoded(self):
        url = main.LFIScanner._with_param("https://a.com/x?file=a.php&id=1&q=hi+there", "file",
                                          "..%2F..%2Fetc%2Fpasswd%00")
        self.assertEqual(url, "https://a.com/x?file=..%2F..%2Fetc%2Fpasswd%00&id=1&q=hi+there")


class DmarcPolicyTest(unittest.TestCase):
    def setUp(self):
        self.finder = main.DmarcFinder("unused", tempfile.mkdtemp())

    def _policy(self, records):
        with mock.patch.object(main.DmarcFinder, "_txt_records", return_value=records):
            return self.finder.check_dmarc("example.com")

    def test_policies(self):
        self.assertEqual(self._policy(["v=DMARC1; p=reject; rua=mailto:x@y"]), "reject")
        self.assertEqual(self._policy(["v=DMARC1; sp=reject; p=none"]), "none")
        self.assertEqual(self._policy(["v=DMARC1"]), "none")
        self.assertIsNone(self._policy(["v=spf1 -all"]))


class ScanStateTest(unittest.TestCase):
    def test_always_recorded_only_skipped_on_resume(self):
        out = tempfile.mkdtemp()
        main.ScanState(out).mark_done("dirs")
        self.assertTrue(main.ScanState(out, resume=True).is_done("dirs"))
        self.assertFalse(main.ScanState(out, resume=False).is_done("dirs"))


class UrlFilterTest(unittest.TestCase):
    def test_matches_path_extension_only(self):
        out = tempfile.mkdtemp()
        os.makedirs(os.path.join(out, "urls"))
        finder = main.UrlFinder("unused", out)
        with open(finder.all_urls, "w") as f:
            f.write("https://docs.foo.com/a\n"
                    "https://x.com/r.PDF?x=1\n"
                    "https://x.com/a?next=/b.pdf\n"
                    "https://x.com/app.js\r\n"
                    "https://x.com/app.jsx\n")
        dest = os.path.join(out, "docs.txt")
        n = finder._filter_urls_by_regex(r"\.(pdf|docx?)$", dest)
        self.assertEqual(n, 1)
        with open(dest) as f:
            self.assertEqual(f.read(), "https://x.com/r.PDF\n")


class OpenRedirectParseTest(unittest.TestCase):
    """Runs the scanner against a stub `openredirex` that prints canned output."""

    def test_keeps_only_chains_reaching_payload_hosts(self):
        out = tempfile.mkdtemp()
        os.makedirs(os.path.join(out, "urls"))
        os.makedirs(os.path.join(out, "vuln"))
        with open(os.path.join(out, "urls", "gf-redirect.txt"), "w") as f:
            f.write("https://t.com/r?next=/a\nhttps://t.com/r?next=/b\nhttps://t.com/nop\n")

        bin_dir = tempfile.mkdtemp()
        stub = os.path.join(bin_dir, "openredirex")
        seen_input = os.path.join(bin_dir, "stdin.txt")
        with open(stub, "w") as f:
            f.write(f"""#!/bin/sh
cat > {seen_input}
printf 'banner line\\n'
printf '\\033[32m[FOUND]\\033[0m https://t.com/r?next=//google.com redirects to https://t.com/r?next=//google.com --> https://google.com/\\n'
printf '[INFO] https://t.com/login?next=x redirects to https://t.com/login?next=x\\n'
printf '[FOUND] https://t.com/a redirects to https://t.com/a --> https://t.com/b\\n'
""")
        os.chmod(stub, os.stat(stub).st_mode | stat.S_IEXEC)

        with mock.patch.dict(os.environ, {"PATH": bin_dir + os.pathsep + os.environ["PATH"]}):
            main.OpenRedirectScanner(out).scan()

        with open(seen_input) as f:
            self.assertEqual(f.read(), "https://t.com/r?next=/a\n")  # deduped, param-less URL dropped
        with open(os.path.join(out, "vuln", "open-redirects.txt")) as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("--> https://google.com/", lines[0])


class _VulnHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        value = unquote(unquote(parsed.query.partition("=")[2]))
        if parsed.path == "/view" and "etc/passwd" in value and ".." in value:
            body = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
        elif parsed.path == "/docs":
            body = b"<pre>Example passwd line: root:x:0:0:root:/root:/bin/bash</pre>"
        else:
            body = b"<html>not found</html>"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class LfiScannerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _VulnHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def _scan(self, urls):
        out = tempfile.mkdtemp()
        os.makedirs(os.path.join(out, "vuln"))
        with open(os.path.join(out, "vuln", "lfi-urls.txt"), "w") as f:
            f.write("\n".join(urls) + "\n")
        main.LFIScanner(out, threads=4, timeout=5).scan()
        with open(os.path.join(out, "vuln", "lfi-findings.jsonl")) as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_detects_traversal(self):
        hits = self._scan([f"{self.base}/view?file=a.txt", f"{self.base}/view?file=b.txt"])
        self.assertEqual(len(hits), 1)  # same endpoint deduped
        self.assertEqual(hits[0]["confidence"], "high")

    def test_ignores_signature_already_on_page(self):
        self.assertEqual(self._scan([f"{self.base}/docs?page=x"]), [])


if __name__ == "__main__":
    unittest.main()
