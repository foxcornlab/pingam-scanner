import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pingam_scanner as s

class Grade(unittest.TestCase):
    def test_affected_edges(self):
        for v in ["7.0.0","7.0.2","7.1.4","7.2.2","7.3.3","7.4.2","7.5.3","8.0.2","8.1.1"]:
            self.assertEqual(s.grade_version(s.parse_version(v))[0], "VULNERABLE", v)
    def test_inferred_fixed(self):
        for v in ["8.0.3","8.0.9","8.1.2","8.1.5"]:
            self.assertEqual(s.grade_version(s.parse_version(v))[0], "FIXED_INFERRED", v)
    def test_75_4_trap_unknown(self):
        # 7.5.4 is a PingIDM build, not a confirmed PingAM fix.
        self.assertEqual(s.grade_version(s.parse_version("7.5.4"))[0], "UNKNOWN")
        self.assertEqual(s.grade_version(s.parse_version("7.5.5"))[0], "UNKNOWN")
    def test_unlisted_train_unknown(self):
        for v in ["6.5.0","8.2.0","9.0.0"]:
            self.assertEqual(s.grade_version(s.parse_version(v))[0], "UNKNOWN", v)
    def test_no_version_unknown(self):
        self.assertEqual(s.assess(None)["verdict"], "UNKNOWN")
        self.assertEqual(s.assess("not-a-version")["verdict"], "UNKNOWN")
    def test_precondition_split(self):
        self.assertEqual(s.assess("8.1.1","yes")["verdict"], "VULNERABLE_EXPOSED")
        self.assertEqual(s.assess("8.1.1","no")["verdict"], "VULNERABLE_NOT_EXPOSED")
        self.assertEqual(s.assess("8.1.1","unknown")["verdict"], "VULNERABLE_PRECONDITION_UNKNOWN")
    def test_not_exposed_never_patched(self):
        r = s.assess("7.5.3","no")
        self.assertIn("NOT patched", r["action"])
    def test_exit_codes(self):
        self.assertEqual(s.exit_code([s.assess("8.1.1","yes")]), 1)
        self.assertEqual(s.exit_code([s.assess("8.1.1","unknown")]), 1)
        self.assertEqual(s.exit_code([s.assess("8.1.1","no")]), 0)
        self.assertEqual(s.exit_code([s.assess("8.1.2","yes")]), 0)
        self.assertEqual(s.exit_code([s.assess("8.2.0","yes")]), 2)

class Files(unittest.TestCase):
    def test_local_version(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("PingAM 8.1.1 release notes\n"); path = f.name
        self.assertEqual(s.read_local_version(path), "8.1.1")
    def test_logs(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("login ok\nself-service registration created identity\nnoise\n"); path = f.name
        hits = s.scan_logs(path)
        self.assertEqual(len(hits), 1); self.assertEqual(hits[0]["line"], 2)

class Url(unittest.TestCase):
    def test_mock_server_markers_only(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html>PingAM login</html>"
                self.send_response(200); self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            r = s.probe_url(f"http://127.0.0.1:{srv.server_port}/")
        finally:
            srv.shutdown()
        self.assertEqual(r["verdict"], "UNKNOWN")
        self.assertIsNone(r["version"])
        self.assertIn("PingAM", r["markers"])

if __name__ == "__main__":
    unittest.main()
