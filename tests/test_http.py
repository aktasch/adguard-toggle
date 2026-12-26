"""End to end over HTTP: the app's web API and /filter.txt against a fake
AdGuard Home server that downloads the filter list like the real one."""
import base64
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import request as urlreq
from urllib.error import HTTPError

from tests.support import FakeAdGuard, app, messages, profile, reset

USER_RULES = ["||ads.example^"]


def serve(tc, handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
    tc.addCleanup(srv.server_close)
    tc.addCleanup(srv.shutdown)
    return srv


def call(method, url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urlreq.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urlreq.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except HTTPError as e:
        with e:
            return e.code, e.read().decode()


class AdGuardServer(FakeAdGuard):
    """FakeAdGuard behind HTTP at /control. Like AdGuard, it downloads a list
    when it is added or its URL changes, and keeps the old copy on an error."""
    def __init__(self, tc, **kw):
        super().__init__(**kw)
        self.auth, self.downloaded = set(), {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def handle_one(self, body):
                fake.auth.add(self.headers.get("Authorization"))
                path = self.path.removeprefix("/control")
                out = fake(path, body)
                if path in ("/filtering/add_url", "/filtering/set_url"):
                    fake.download(body["data"]["url"] if "data" in body else body["url"])
                data = (out if isinstance(out, str) else json.dumps(out) if out else "").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.handle_one(None)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                self.handle_one(json.loads(self.rfile.read(n)))

            def log_message(self, *a):
                pass

        self.srv = serve(tc, Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/control"

    def download(self, url):
        code, text = call("GET", url)
        if code == 200:
            self.downloaded[url.split("?")[0]] = text

    def rules_in_list(self):
        return [line for text in self.downloaded.values()
                for line in text.splitlines() if "$client=" in line]


class WebApi(unittest.TestCase):
    def setUp(self):
        reset(self)
        self.agh = AdGuardServer(self, rules=USER_RULES)
        self.web = serve(self, app.Handler)
        self.base = f"http://127.0.0.1:{self.web.server_port}"
        app.AGH_URL, app.AGH_USER, app.AGH_PASS = self.agh.url, "admin", "secret"
        app.FILTER_URL = self.base + "/filter.txt"
        app.profiles = [profile("Kid 1", clients=["192.168.1.5"]),
                        profile("TV", clients=["192.168.1.0/28"])]

    def api(self, method, path, body=None):
        code, text = call(method, self.base + path, body,
                          {"Content-Type": "application/json"} if body is not None else None)
        return code, (json.loads(text) if text.startswith(("{", "[")) else text)

    def test_block_and_allow_cycle(self):
        app.tick()
        (f,) = self.agh.filters
        self.assertEqual(f["name"], app.LIST_NAME)
        self.assertEqual(self.agh.rules_in_list(), [])

        self.assertEqual(self.api("POST", "/api/profiles/kid-1/block", {"blocked": True})[0], 200)
        self.assertTrue(app.wake.is_set())  # the worker applies it right away
        app.tick()
        self.assertEqual(self.agh.rules_in_list(), ["||a.example^$client=192.168.1.5",
                                                    "||b.example^$client=192.168.1.5"])
        self.assertIn("b=kid-1", self.agh.filters[0]["url"])
        self.assertEqual(self.agh.rules, USER_RULES)  # custom rules untouched
        code, status = self.api("GET", "/api/status")
        self.assertEqual(code, 200)
        self.assertEqual({p["id"]: p["blocked"] for p in status["profiles"]},
                         {"kid-1": True, "tv": False})

        self.api("POST", "/api/profiles/kid-1/block", {"blocked": False})
        app.tick()
        self.assertEqual(self.agh.rules_in_list(), [])
        self.assertEqual(len(self.agh.filters), 1)
        self.assertIn("Kid 1: allowed manually", messages())
        token = base64.b64encode(b"admin:secret").decode()
        self.assertEqual(self.agh.auth, {f"Basic {token}"})

    def test_filter_txt_waits_while_recovering(self):
        app.recovering = True
        code, _ = self.api("GET", "/filter.txt")
        self.assertEqual(code, 503)
        app.recovering = False
        code, text = self.api("GET", "/filter.txt?v=1&b=")
        self.assertEqual(code, 200)
        self.assertIn(app.LIST_NAME, text)

    def test_filter_txt_only_in_list_mode(self):
        app.FILTER_URL = ""
        self.assertEqual(self.api("GET", "/filter.txt")[0], 404)

    def test_block_validation(self):
        self.assertEqual(self.api("POST", "/api/profiles/kid-1/block", {"blocked": "yes"})[0], 400)
        self.assertEqual(self.api("POST", "/api/profiles/nobody/block", {"blocked": True})[0], 404)

    def test_profile_create_update_delete(self):
        code, new = self.api("POST", "/api/profiles", {"name": "Kid 1", "sites": ["x.example"]})
        self.assertEqual((code, new["id"]), (200, "kid-1-2"))
        bad = {"name": "Bad", "sites": ["no"]}
        self.assertEqual(self.api("POST", "/api/profiles", bad)[0], 400)

        app.rt["in_window"]["kid-1-2"] = True
        code, upd = self.api("PUT", "/api/profiles/kid-1-2", {**new, "schedule": {
            "enabled": True, "windows": [{"days": [0], "start": "21:00", "end": "07:00"}]}})
        self.assertEqual(code, 200)
        self.assertNotIn("kid-1-2", app.rt["in_window"])  # new schedule is evaluated again
        self.assertEqual(self.api("PUT", "/api/profiles/nobody", upd)[0], 404)

        app.rt["blocked"]["kid-1-2"] = True
        self.assertEqual(self.api("DELETE", "/api/profiles/kid-1-2")[0], 200)
        self.assertNotIn("kid-1-2", app.rt["blocked"])
        with open(app.PROFILES_FILE) as f:
            self.assertEqual([p["id"] for p in json.load(f)["profiles"]], ["kid-1", "tv"])

    def test_pages_are_served(self):
        for path in ("/", "/devices", "/history"):
            with self.subTest(path=path):
                code, html = self.api("GET", path)
                self.assertEqual(code, 200)
                self.assertIn("<html", html)
        self.assertEqual(self.api("GET", "/nope")[0], 404)

    def test_device_names_need_openwrt(self):
        code, text = self.api("PUT", "/api/devices/aa:bb:cc:dd:ee:ff", {"name": "laptop"})
        self.assertEqual((code, text), (400, "OPENWRT_URL is not set in .env"))


if __name__ == "__main__":
    unittest.main()
