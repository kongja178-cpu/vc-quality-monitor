"""Unit tests for vcmon (stdlib only): python -m unittest discover -s tests"""
import json, os, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import vcmon  # noqa: E402

# documentation-only addresses (RFC 5737)
PROF = {"member_gateways": {"203.0.113.1": "ISP-A", "198.51.100.1": "ISP-B"}, "snat": {}}


class PathChange(unittest.TestCase):
    def test_sdwan_switch_at_member_gateway(self):
        t, _ = vcmon.classify_path_change(["192.0.2.1", "203.0.113.1", "203.0.113.9"],
                                          ["192.0.2.1", "198.51.100.1", "198.51.100.9"], PROF)
        self.assertEqual(t, "sdwan_change")

    def test_isp_reroute_after_boundary(self):
        t, _ = vcmon.classify_path_change(["192.0.2.1", "203.0.113.1", "203.0.113.9"],
                                          ["192.0.2.1", "203.0.113.1", "203.0.113.77"], PROF)
        self.assertEqual(t, "isp_path_change")

    def test_lan_change_before_boundary(self):
        t, _ = vcmon.classify_path_change(["192.0.2.1", "203.0.113.1"], ["192.0.2.2", "203.0.113.1"], PROF)
        self.assertEqual(t, "lan_change")

    def test_no_profile(self):
        t, _ = vcmon.classify_path_change(["192.0.2.1"], ["192.0.2.2"], {})
        self.assertEqual(t, "path_change")


class Report(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.d.cleanup()

    def _write(self, lines):
        p = os.path.join(self.d.name, "cap.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return p

    def _embedded(self, out):
        html = open(out, encoding="utf-8").read()
        start = html.index("const RAW = ") + len("const RAW = ")
        end = html.index(";\n", start) if ";\n" in html[start:] else html.index(";", start)
        return html, html[start:end]

    def test_skips_truncated_and_invalid_lines(self):
        p = self._write([json.dumps({"k": "meta", "t": 1.0}), json.dumps({"k": "rtt", "n": "zoom", "ms": 5, "t": 2.0}),
                         '{"k":"rtt","n":"zo', "[1,2]", json.dumps({"k": "rtt", "n": "x"})])
        out = vcmon.report(p)
        _, raw = self._embedded(out)
        recs = json.loads(raw.replace("<\\/", "</"))
        self.assertEqual(len(recs), 2)

    def test_script_breakout_is_neutralised(self):
        evil = "</script><script>alert(1)</script>"
        p = self._write([json.dumps({"k": "meta", "t": 1.0, "host": evil}),
                         json.dumps({"k": "ev", "type": "marker", "detail": evil, "t": 2.0})])
        html, raw = self._embedded(vcmon.report(p))
        self.assertNotIn("</script", raw.lower())         # data cannot close the script element
        self.assertEqual(html.lower().count("</script"), 1)  # only the template's own closing tag

    def test_requested_output_dir_is_used(self):
        self.assertEqual(vcmon.output_dir(self.d.name), self.d.name)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "vcmon.py"), *args],
                              capture_output=True, text=True, timeout=60)

    def test_rejects_bad_numbers(self):
        for a in (["--interval", "0"], ["--interval", "-1"], ["--duration", "-5"], ["--trace-every", "1"]):
            r = self.run_cli(*a)
            self.assertEqual(r.returncode, 2, a)
            self.assertIn("must be", r.stderr)

    def test_report_missing_file(self):
        r = self.run_cli("report", os.path.join(tempfile.gettempdir(), "does-not-exist-vcmon.jsonl"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("file not found", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_unknown_command(self):
        r = self.run_cli("bogus")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown command", r.stderr)


class Dirs(unittest.TestCase):
    def test_default_output_is_app_dir_not_bundle_temp(self):
        self.assertEqual(vcmon.APP_DIR, vcmon.HERE)  # source run
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(vcmon.writable_dir(os.path.join(d, "captures")))
            self.assertEqual(os.listdir(os.path.join(d, "captures")), [])  # write-test file removed

    def test_unwritable_requested_dir_exits(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            bad = os.path.join(f.name, "sub")  # parent is a file -> cannot create
        try:
            with self.assertRaises(SystemExit):
                vcmon.output_dir(bad)
        finally:
            os.remove(f.name)


if __name__ == "__main__":
    unittest.main()
