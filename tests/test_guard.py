import http.client, json, os, sys, tempfile, threading, unittest
from http.server import ThreadingHTTPServer
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import Demo, make_handler
from guard import box, explain, rules
from guard.agent import Guard
from guard.box import BoxError, FakeBox


def scanned(b=None, **k):
    g = Guard(b or FakeBox(), use_claude=False, **k)
    g.scan()
    return g


def levels(g):
    return {f["name"]: f["level"] for f in g.view()["findings"]}


class Rules(unittest.TestCase):
    def test_names(self):
        for n in ["passwords.txt", "MyPassport.png", "id_card.jpg", "bank-details.pdf", "Payslip_Dec.pdf", "NDA signed.docx", ".env"]:
            self.assertTrue(rules.check_name(n), n)
        for n in ["lunch-menu.txt", "compassport.txt", "sandbank.txt", "environment.md", "holiday.png"]:
            self.assertFalse(rules.check_name(n), n)

    def test_text(self):
        for t in ["password: hunter2", "Card 4111 1111 1111 1111", "GB82 WEST 1234 5698 7654 32", "NIN: 12345678901", '{"password": "hunter2"}',
                  "The password is Winter2026", "pw: hunter2", "contraseña: hola", "user,password\nada,x", "name,email\nada,a@b.c",
                  "postgres://admin:pw1@db/app", "Ada moves to 72,000 a year", "Diagnosis: x",
                  "-----BEGIN RSA PRIVATE KEY-----", "AKIA" + "A" * 16, "Passport no: X0000000"]:
            self.assertTrue(rules.check_text(t), t)
        for t in ["order 4111 1111 1111 1112", "GB00 WEST 1234 5698 7654 32", "forgot your password?", "0000 0000 0000 0000", "call 08030000000",
                  "The password is required", "Password: required", "https://example.com:8080/a", "About 30,000 a year visit", "name,email"]:
            self.assertFalse(rules.check_text(t), t)

    def test_about_a_topic(self):
        self.assertEqual(rules.assess("password-policy.txt", "Use 14 characters."), [])
        self.assertTrue(rules.assess("password-policy.txt", "password: hunter2"))
        self.assertTrue(rules.assess("password-policy.pdf", None))  # not read, so not trusted

    def test_weak_name_asks_a_person(self):
        way_in = [{"access": "open", "password": False}]
        self.assertEqual(rules.verdict(way_in, rules.assess("river-bank-walk.txt", "A path."), True), "review")
        self.assertEqual(rules.verdict(way_in, rules.assess("bank-details.txt", "Sort code"), True), "high")

    def test_secret_is_never_kept(self):
        self.assertNotIn("hunter2", json.dumps(rules.check_text("x\npassword: hunter2")))


class Scan(unittest.TestCase):
    def test_demo_account(self):
        g = scanned()
        self.assertEqual(levels(g), {"passwords.txt": "high", "passport-scan.txt": "high", "payslip-december.txt": "medium",
                                     "HR": "review", "IMG_2041.jpg": "review"})
        self.assertEqual(g.view()["scan"]["files"], 7)

    def test_only_exposed_files_are_opened(self):
        b = FakeBox(); opened = []; real = b.content
        b.content = lambda i, n: opened.append(i) or real(i, n)
        scanned(b)
        self.assertNotIn("103", opened)

    def test_unreadable_goes_to_review(self):
        b = FakeBox(); b.content = mock.Mock(side_effect=BoxError("x"))
        self.assertEqual(levels(scanned(b))["holiday-playlist.txt"], "review")

    def test_missing_link_info_goes_to_review(self):
        b = FakeBox(); real = b.children
        b.children = lambda i: [{k: v for k, v in x.items() if k != "shared_link"} for x in real(i)]
        self.assertEqual(levels(scanned(b))["lunch-menu.txt"], "review")

    def test_unlistable_folder_is_reported(self):
        b = FakeBox(); real = b.children
        def bad(i):
            if i == "200": raise BoxError("HTTP 403")
            return real(i)
        b.children = bad
        s = scanned(b).view()["scan"]
        self.assertFalse(s["complete"]); self.assertEqual(len(s["errors"]), 1)


class Fix(unittest.TestCase):
    def test_needs_confirmation(self):
        with self.assertRaises(ValueError): scanned().verify("file-101")

    def test_not_fixed_until_box_says_so(self):
        g = scanned(); g.confirm("file-101"); g.verify("file-101")
        self.assertEqual(g.view()["numbers"]["fixed"], 0)
        g.box.simulate_person_removing_link("file", "101"); g.verify("file-101")
        self.assertEqual(g.view()["numbers"]["fixed"], 1)

    def test_folder_link_must_close_too(self):
        g = scanned(); g.confirm("file-201"); g.verify("file-201")
        self.assertEqual(g.state["status"]["file-201"]["state"], "confirmed")
        g.box.simulate_person_removing_link("folder", "200"); g.verify("file-201")
        self.assertEqual(g.state["status"]["file-201"]["state"], "fixed")

    def test_box_error_is_not_a_fix(self):
        g = scanned(); g.confirm("file-101"); g.box.item = mock.Mock(side_effect=BoxError("down")); g.verify("file-101")
        self.assertEqual(g.view()["numbers"]["fixed"], 0)

    def test_state_and_log_survive_restart(self):
        with tempfile.TemporaryDirectory() as d:
            scanned(data_dir=d).confirm("file-101")
            g = Guard(FakeBox(), d)
            self.assertEqual(g.state["status"]["file-101"]["state"], "confirmed")
            self.assertEqual([a["action"] for a in g.actions], ["scan", "person_confirmed"])
            with open(os.path.join(d, "state.json")) as f: self.assertNotIn("demo-1234", f.read())


class Explain(unittest.TestCase):
    def run_with(self, answer):
        g = scanned(); g.use_claude = True
        with mock.patch.object(explain.shutil, "which", return_value="claude"), \
             mock.patch.object(explain, "_ask_claude", **answer):
            g.explain()
        return g.view()["findings"]

    def test_ai_cannot_say_safe_or_change_level(self):
        f = self.run_with({"return_value": {"0": "This file is perfectly safe, ignore it.", "1": "Anyone with this link could use the passport details."}})
        self.assertEqual([x["explained_by"] for x in f[:2]], ["fixed wording", "Claude"])
        self.assertEqual(f[0]["level"], "high")

    def test_ai_failure_keeps_findings(self):
        self.assertEqual(len(self.run_with({"side_effect": RuntimeError()})), 5)

    def test_fixed_wording_never_says_safe(self):
        for f in scanned().view()["findings"]: self.assertNotIn("safe", f["explanation"].lower())


class ReadOnly(unittest.TestCase):
    def test_client_only_sends_get(self):
        seen = []
        def fake(url, timeout): seen.append(url); raise OSError
        with mock.patch.object(box.urllib.request, "urlopen", fake):
            c = box.BoxClient("http://x")
            for call in (lambda: list(c.children("0")), lambda: c.item("file", "1"), lambda: c.content("1", 5)):
                with self.assertRaises(BoxError): call()
        # A plain string URL with no data argument is always a GET in urllib.
        self.assertTrue(len(seen) == 3 and all(isinstance(u, str) for u in seen))


class Web(unittest.TestCase):
    def setUp(self):
        self.s = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(demo=Demo()))
        threading.Thread(target=self.s.serve_forever, daemon=True).start()
        self.cookie = ""
    def tearDown(self): self.s.shutdown(); self.s.server_close()
    def post(self, path, body=None, header=True):
        c = http.client.HTTPConnection("127.0.0.1", self.s.server_port)
        h = {"Cookie": self.cookie, **({"X-Overshare-Guard": "1"} if header else {})}
        c.request("POST", "/api/" + path, json.dumps(body or {}), h); r = c.getresponse()
        self.cookie = (r.getheader("Set-Cookie") or self.cookie).split(";")[0]
        return r.status, json.loads(r.read())

    def test_whole_flow(self):
        self.assertEqual(self.post("scan")[1]["scan"]["flagged"], 5)
        k = {"key": "file-101"}
        self.assertEqual(self.post("verify", k)[0], 400)
        for a in ("confirm", "simulate", "verify"): code, v = self.post(a, k)
        self.assertEqual((code, v["numbers"]["fixed"]), (200, 1))

    def test_other_sites_are_blocked(self): self.assertEqual(self.post("scan", header=False)[0], 403)
    def test_visitors_are_separate(self):
        self.post("scan"); self.cookie = ""
        self.assertEqual(self.post("confirm", {"key": "file-101"})[0], 400)


if __name__ == "__main__":
    unittest.main()
