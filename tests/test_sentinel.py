import base64, http.client, json, pathlib, struct, tempfile, threading, os, unittest
from http.server import HTTPServer
from sentinel.agent import Sentinel
from sentinel.approval import ApprovalGate
from sentinel.browser_tool import BrowserTool, validate_url
from sentinel.config import Config
from sentinel.crypto_tools import identify_hash, encode, decode, xor_crypt, jwt_decode, hash_text
from sentinel.forensics import file_report, extract_strings, log_summary
from sentinel.image_input import inspect_image
from sentinel.memory import Memory
from sentinel.policy import check_action
from sentinel.external_tools import check_external_tool, list_tools
from sentinel.reverse import analyze_bytes, hex_view
from sentinel.dashboard import DASHBOARD_HTML
from sentinel.server import make_handler
import io, zipfile

class TestPolicy(unittest.TestCase):
    rules = {"name": "demo", "in_scope": ["*.example.com"], "allowed_techniques": ["idor", "brute_force"],
             "banned_techniques": ["spam"], "rate_limit_per_min": 60}
    def test_allowed_in_scope(self):
        self.assertTrue(check_action("idor", "https://api.example.com/x", self.rules).allowed)
    def test_explicit_brute_force_allowed_with_approval(self):
        d = check_action("brute_force", "https://api.example.com/login", self.rules, rate_per_min=10)
        self.assertTrue(d.allowed); self.assertTrue(d.requires_approval)
    def test_brute_force_without_explicit_allow_blocked(self):
        self.assertFalse(check_action("brute_force", rules={"allowed_techniques": ["idor"]}).allowed)
    def test_out_of_scope_and_banned_and_hard_banned(self):
        self.assertFalse(check_action("idor", "https://evil.test/", self.rules).allowed)
        self.assertFalse(check_action("spam", rules=self.rules).allowed)
        self.assertFalse(check_action("dos", rules={"allowed_techniques": ["dos"]}).allowed)
    def test_scope_matches_host_not_path_query_or_fragment(self):
        # Matching the raw URL let an out-of-scope host borrow an in-scope
        # name from its path/query/fragment; trailing-dot and %-encoded
        # spellings slipped past out-of-scope. Scope is the host (plus
        # scheme/path only when the pattern itself specifies them).
        rules = dict(self.rules, out_of_scope=["admin.example.com"])
        for url in ("https://evil.test/x.example.com",
                    "https://evil.test/?next=.example.com",
                    "https://evil.test#.example.com",
                    "https://api.example.com@evil.test/",
                    "https://admin.example.com./",
                    "https://%61dmin.example.com/"):
            self.assertFalse(check_action("idor", url, rules).allowed, url)
        for url in ("https://api.example.com/x", "https://API.EXAMPLE.COM/x",
                    "api.example.com", "https://api.example.com./x"):
            self.assertTrue(check_action("idor", url, rules).allowed, url)
        # A pattern that pins scheme+path still works, and only there.
        pinned = {"allowed_techniques": ["idor"],
                  "in_scope": ["https://*.example.com/admin/*"]}
        self.assertTrue(check_action(
            "idor", "https://api.example.com/admin/users", pinned).allowed)
        for url in ("http://api.example.com/admin/users",
                    "https://api.example.com/public",
                    "https://evil.test/admin/x.example.com"):
            self.assertFalse(check_action("idor", url, pinned).allowed, url)

    def test_other_user_and_rate(self):
        self.assertFalse(check_action("idor", "https://api.example.com", self.rules, account_owner="other").allowed)
        self.assertFalse(check_action("idor", "https://api.example.com", self.rules, rate_per_min=999).allowed)

class TestMemoryApproval(unittest.TestCase):
    def test_memory(self):
        m = Memory(":memory:"); m.add_message("user", "hello world"); m.set_fact("city", "Exampletown")
        self.assertEqual(m.get_fact("city"), "Exampletown"); self.assertEqual(len(m.search("hello")), 1)
        self.assertEqual(m.forget("hello"), 1)
    def test_memory_wildcards_are_literal_not_delete_all(self):
        m = Memory(":memory:")
        for text in ("100% sure", "plain note", "a_b", "axb", r"back\slash"):
            m.add_message("user", text)
        # '%' and '_' are literal characters, not LIKE wildcards.
        self.assertEqual([r["content"] for r in m.search("%")], ["100% sure"])
        self.assertEqual([r["content"] for r in m.search("a_b")], ["a_b"])
        self.assertEqual([r["content"] for r in m.search(r"back\slash")], [r"back\slash"])
        # forget('%') used to delete every message; empty forget wiped all too.
        self.assertEqual(m.forget(""), 0)
        self.assertEqual(m.forget("%"), 1)
        self.assertEqual(len(m.recent()), 4)
        self.assertEqual(m.forget("a_b"), 1)
        self.assertEqual([r["content"] for r in m.search("ax")], ["axb"])

    def test_approval_one_time(self):
        g = ApprovalGate(); a = g.request("submit_report", "x")
        self.assertTrue(g.consume(a.token, "submit_report"))
        self.assertFalse(g.consume(a.token, "submit_report"))

class TestCryptoForensics(unittest.TestCase):
    def test_hash_and_codecs(self):
        self.assertEqual(identify_hash(hash_text("x")), "SHA256")
        for scheme in ("base64", "base32", "hex", "url", "rot13"):
            self.assertEqual(decode(encode("hello world", scheme), scheme), "hello world")
        self.assertEqual(xor_crypt(xor_crypt(b"secret", b"k"), b"k"), b"secret")
    def test_jwt_unverified(self):
        def p(obj):
            import json; return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
        out = jwt_decode(f"{p({'alg':'none'})}.{p({'sub':'1'})}.sig")
        self.assertFalse(out["verified"]); self.assertEqual(out["payload"]["sub"], "1")
    def test_forensics(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.log")
            pathlib.Path(path).write_text('1.2.3.4 - "GET / HTTP/1.1" 200 10\nhello-string\n')
            self.assertEqual(log_summary(path)["status_codes"], {"200": 1})
            self.assertIn("hello-string", extract_strings(path))
            self.assertEqual(len(file_report(path)["sha256"]), 64)

class TestAgentImageBrowser(unittest.TestCase):
    def test_agent_tools_and_gate(self):
        agent = Sentinel(Config(db_path=":memory:"))
        self.assertEqual(agent.run("remember city=Exampletown")["status"], "ok")
        self.assertEqual(agent.run("recall city")["output"], "Exampletown")
        gated = agent.run("post it", action="public_post")
        self.assertEqual(gated["status"], "approval_required")
        ok = agent.run("post it", action="public_post", approval_token=gated["approval_token"])
        self.assertEqual(ok["status"], "ok")
        blocked = agent.run("test", technique="dos", program_rules={})
        self.assertEqual(blocked["status"], "blocked_by_policy")
    def test_image_and_browser_validation(self):
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8 + struct.pack(">II", 10, 20)
        self.assertEqual(inspect_image(png)["width"], 10)
        with self.assertRaises(ValueError): validate_url("http://127.0.0.1/admin")
        with self.assertRaises(ValueError): validate_url("file:///etc/passwd")
        self.assertEqual(BrowserTool(False).fetch_text("https://example.com")["status"], "disabled")
    def test_browser_blocks_encoded_loopback_and_metadata(self):
        # Chromium decodes these to loopback/metadata even though they are
        # not literal IPs: decimal, hex, octal, short form, %-encoding,
        # trailing-dot and *.localhost names used to slip past validate_url.
        for url in ("http://2130706433/admin", "http://0x7f000001/admin",
                    "http://0177.0.0.1/admin", "http://127.1/admin",
                    "http://%31%32%37.0.0.1/admin", "http://localhost./admin",
                    "http://foo.localhost/admin", "http://2852039166/",
                    "http://0x0a000005/admin"):
            with self.assertRaises(ValueError, msg=url): validate_url(url)
        # Public targets, encoded or not, and numeric subdomains stay allowed.
        for url in ("https://example.com/", "http://0x08080808/",
                    "https://123.example.com/"):
            self.assertEqual(validate_url(url), url)
    def test_config_redacts_secrets(self):
        c = Config(openrouter_api_key="secret-value", api_token="token-value")
        self.assertNotIn("secret-value", str(c.redacted()))


class TestReverseDashboard(unittest.TestCase):
    def test_elf_and_hex(self):
        elf = bytearray(64); elf[:4]=b"\x7fELF"; elf[4]=2; elf[5]=1
        out = analyze_bytes(bytes(elf)+b"hello-string\x00", "a.elf")
        self.assertIn("ELF", out["type"]); self.assertEqual(out["detail"]["class"],"64-bit")
        self.assertIn("hello-string", out["strings"]["ascii"])
        self.assertIn("00000000", hex_view(b"AB"))
    def test_apk_zip(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:
            z.writestr("AndroidManifest.xml", b"manifest"); z.writestr("classes.dex", b"dex\n035\x00")
        out=analyze_bytes(buf.getvalue(),"app.apk")
        self.assertIn("APK", out["detail"]["format"]); self.assertEqual(out["detail"]["dex_files"],["classes.dex"])
    def test_pe_minimal(self):
        data=bytearray(512); data[:2]=b"MZ"
        import struct as st; st.pack_into("<I",data,0x3c,128); data[128:132]=b"PE\x00\x00"
        st.pack_into("<HHIIIHH",data,132,0x8664,1,0,0,0,240,0)
        st.pack_into("<H",data,152,0x20b)
        data[152+240:152+248]=b".text\x00\x00\x00"
        out=analyze_bytes(bytes(data),"a.exe")
        self.assertEqual(out["detail"]["sections"][0]["name"],".text")
    def test_dashboard_and_approval_queue(self):
        for word in ("Chat","Policy","Crypto","Reverse","Memory","Approval","Config"):
            self.assertIn(word,DASHBOARD_HTML)
        g=ApprovalGate(); a=g.request("public_post","hi")
        self.assertEqual(g.pending()[0]["action"],"public_post")
        self.assertNotIn("token",g.pending()[0])
        self.assertEqual(g.approve(a.id)["approval_token"],a.token)
    def test_pending_count_excludes_expired_and_used(self):
        g=ApprovalGate(ttl_seconds=900)
        self.assertEqual(g.pending_count(),0)
        a=g.request("public_post","hi"); g.request("financial","x")
        self.assertEqual(g.pending_count(),2)
        self.assertEqual(g.pending_count(),len(g.pending()))
        a.expires=0  # expired entries neither count nor linger
        self.assertEqual(g.pending_count(),1)
        self.assertEqual(len(g.pending()),1)

class TestServerHardening(unittest.TestCase):
    def test_malformed_post_bodies_get_400_not_a_dropped_connection(self):
        config = Config(db_path=":memory:")
        server = HTTPServer(("127.0.0.1", 0), make_handler(Sentinel(config), config))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            def post(body, headers=None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("POST", "/chat", body=body,
                             headers=headers or {"Content-Type": "application/json"})
                resp = conn.getresponse(); payload = json.loads(resp.read()); conn.close()
                return resp.status, payload
            # Non-object JSON used to crash the handler (data.get on a list).
            self.assertEqual(post(b'["not", "an", "object"]')[0], 400)
            self.assertEqual(post(b'"just a string"')[0], 400)
            self.assertEqual(post(b"{not json")[0], 400)
            # A bogus Content-Length used to raise out of do_POST.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("POST", "/chat"); conn.putheader("Content-Length", "banana")
            conn.endheaders()
            self.assertEqual(conn.getresponse().status, 400); conn.close()
            # ...and a well-formed request still works afterwards.
            status, payload = post(b'{"message": "hash hello"}')
            self.assertEqual(status, 200); self.assertEqual(payload["status"], "ok")
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=5)

    def test_wrong_typed_fields_get_400_not_a_dropped_connection(self):
        config = Config(db_path=":memory:")
        server = HTTPServer(("127.0.0.1", 0), make_handler(Sentinel(config), config))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            def post(path, obj):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("POST", path, body=json.dumps(obj),
                             headers={"Content-Type": "application/json"})
                resp = conn.getresponse(); payload = json.loads(resp.read()); conn.close()
                return resp.status, payload
            # Wrong-typed fields used to raise AttributeError/TypeError/
            # KeyError out of the handler and drop the connection.
            for path, obj in [
                ("/chat", {"message": 123}),
                ("/chat", {"message": "hi", "program_rules": ["not", "a", "dict"]}),
                ("/policy/check", {"technique": "idor", "rate_per_min": "fast"}),
                ("/policy/check", {"technique": "idor",
                                   "program_rules": {"allowed_techniques": [123]}}),
                ("/crypto/run", {"op": "hash", "value": 123}),
                ("/crypto/run", {"op": "encode", "value": "hi", "scheme": "bogus"}),
                ("/reverse/analyze", {"data_base64": 123}),
                ("/memory/fact", {"key": ["k"], "value": "v"}),
                ("/approvals/approve", {"id": 123}),
            ]:
                status, payload = post(path, obj)
                self.assertEqual(status, 400, (path, obj, payload))
                self.assertIn("error", payload)
            # Nulls still mean "absent", and well-formed requests still work.
            status, payload = post("/chat", {"message": "hash hello", "technique": None})
            self.assertEqual(status, 200); self.assertEqual(payload["status"], "ok")
            status, payload = post("/crypto/run", {"op": "encode", "value": "hi"})
            self.assertEqual(status, 200); self.assertEqual(payload["result"], "aGk=")
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=5)

class TestExternalTools(unittest.TestCase):
    rules = {"name": "demo", "in_scope": ["*.example.com"],
             "allowed_techniques": ["idor", "automated_scanning"],
             "banned_techniques": [], "rate_limit_per_min": 60}

    def test_registry_is_metadata_only(self):
        tools = {t["name"]: t for t in list_tools()}
        self.assertEqual(set(tools), {"maigret", "holehe", "shodan", "hexstrike", "shannon"})
        for tool in tools.values():
            self.assertFalse(tool["installed"])
            self.assertFalse(tool["executed_by_sentinel"])
            self.assertTrue(tool["requires_authorization"])
        self.assertEqual(tools["shodan"]["requires_api_key_env"], "SHODAN_API_KEY")

    def test_osint_on_other_people_denied_by_default(self):
        for name in ("maigret", "holehe"):
            result = check_external_tool(name)  # subject_owner defaults to other
            self.assertEqual(result["verdict"], "deny")
            self.assertFalse(result["allowed"])
            self.assertFalse(result["executed"])
        # Even approval cannot unlock another person's data.
        self.assertEqual(
            check_external_tool("maigret", subject_owner="other", approved=True)["verdict"],
            "deny")

    def test_osint_self_check_needs_approval_then_allows(self):
        result = check_external_tool("holehe", subject_owner="own")
        self.assertEqual(result["verdict"], "approval_required")
        self.assertTrue(result["requires_approval"])
        result = check_external_tool("holehe", subject_owner="own", approved=True)
        self.assertEqual(result["verdict"], "allow")

    def test_shodan_needs_env_key_and_in_scope_approved_target(self):
        result = check_external_tool("shodan", target="https://api.example.com",
                                     program_rules=self.rules, env={})
        self.assertEqual(result["verdict"], "deny")
        self.assertIn("SHODAN_API_KEY", result["reason"])
        env = {"SHODAN_API_KEY": "test-only-not-a-real-key"}
        result = check_external_tool("shodan", target="https://evil.test",
                                     program_rules=self.rules, env=env, approved=True)
        self.assertEqual(result["verdict"], "deny")  # out of scope
        result = check_external_tool("shodan", target="https://api.example.com",
                                     program_rules=self.rules, env=env)
        self.assertEqual(result["verdict"], "approval_required")
        result = check_external_tool("shodan", target="https://api.example.com",
                                     program_rules=self.rules, env=env, approved=True)
        self.assertEqual(result["verdict"], "allow")

    def test_pentest_automation_scope_approval_and_hard_bans(self):
        for name in ("hexstrike", "shannon"):
            self.assertEqual(check_external_tool(name)["verdict"], "deny")  # no target
            result = check_external_tool(name, target="https://api.example.com",
                                         program_rules=self.rules)
            self.assertEqual(result["verdict"], "approval_required")
            result = check_external_tool(name, target="https://api.example.com",
                                         program_rules=self.rules, approved=True)
            self.assertEqual(result["verdict"], "allow")
            # Hard-banned techniques stay blocked even in scope + approved.
            result = check_external_tool(name, target="https://api.example.com",
                                         technique="credential_stuffing",
                                         program_rules=self.rules, approved=True)
            self.assertEqual(result["verdict"], "deny")

    def test_unknown_tool_denied(self):
        self.assertEqual(check_external_tool("nmap")["verdict"], "deny")

    def test_external_tools_cli_lists_and_checks_without_running(self):
        import contextlib
        from sentinel.cli import main as cli_main
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli_main(["external-tools"])
        self.assertEqual(len(json.loads(out.getvalue())["tools"]), 5)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli_main(["external-tools", "maigret"])  # other people: denied
        result = json.loads(out.getvalue())
        self.assertEqual(result["verdict"], "deny")
        self.assertFalse(result["executed"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli_main(["external-tools", "holehe", "--subject-owner", "own"])
        self.assertEqual(json.loads(out.getvalue())["verdict"],
                         "approval_required")

    def test_external_tools_http_endpoints(self):
        config = Config(db_path=":memory:")
        server = HTTPServer(("127.0.0.1", 0), make_handler(Sentinel(config), config))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/external-tools")
            resp = conn.getresponse(); payload = json.loads(resp.read()); conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(len(payload["tools"]), 5)
            def post(obj):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("POST", "/external-tools/check", body=json.dumps(obj),
                             headers={"Content-Type": "application/json"})
                resp = conn.getresponse(); payload = json.loads(resp.read()); conn.close()
                return resp.status, payload
            status, payload = post({"tool": "maigret"})
            self.assertEqual(status, 200); self.assertEqual(payload["verdict"], "deny")
            status, payload = post({"tool": "maigret", "subject_owner": "own"})
            self.assertEqual(payload["verdict"], "approval_required")
            status, payload = post({"tool": 123})
            self.assertEqual(status, 400)
            status, payload = post({"tool": "shodan", "approved": "yes"})
            self.assertEqual(status, 400)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=5)

if __name__ == "__main__":
    unittest.main()
