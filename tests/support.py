"""Shared test helpers. Import `app` from here, never directly: the environment
has to be set before app.py is imported, so a real .env is never read."""
import os
import shutil
import sys
import tempfile
from datetime import datetime

os.environ["ENV_FILE"] = os.devnull
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="adguard-toggle-test-")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app  # noqa: E402

app.log = lambda msg: None  # keep the test output clean


def reset(tc):
    """Fresh data folder, empty state and plain config for one test."""
    d = tempfile.mkdtemp(prefix="adguard-toggle-test-")
    tc.addCleanup(shutil.rmtree, d, True)
    app.DATA_DIR = d
    app.PROFILES_FILE = os.path.join(d, "profiles.json")
    app.STATE_FILE = os.path.join(d, "state.json")
    app.profiles = []
    app.rt.clear()
    app.rt.update(blocked={}, source={}, in_window={}, checked_at=None,
                  owned_rules=[], mac_ips={})
    app.hosts.update(map={}, time=None, error=None)
    app.history.clear()
    app.last_apply, app.recovering, app.startup, app.applied = None, False, True, None
    app.AGH_URL, app.AGH_USER, app.AGH_PASS = "http://agh.invalid/control", "", ""
    app.GLINET_URL = app.OPENWRT_URL = app.FILTER_URL = ""
    app.glinet_sid = app.ubus_sid = None
    app.wake.clear()


def profile(name, clients=(), sites=("a.example", "b.example"), windows=(),
            enabled=True, drop=False):
    return app.validate_profile({
        "name": name, "clients": list(clients), "sites": list(sites),
        "schedule": {"enabled": enabled, "windows": list(windows)},
        "drop_connections": drop}, None)


def messages():
    return [e["message"] for e in app.history]


class FakeAdGuard:
    """In-memory AdGuard Home filtering API, callable like app.agh()."""
    def __init__(self, rules=(), filters=()):
        self.rules = list(rules)
        self.filters = [dict(f) for f in filters]
        self.calls = []
        self.check_reasons = []  # answers for check_host, the last one repeats

    def __call__(self, path, body=None, retry=True):
        self.calls.append((path, body))
        if path == "/filtering/status":
            return {"user_rules": list(self.rules), "filters": [dict(f) for f in self.filters]}
        if path == "/filtering/set_rules":
            self.rules = list(body["rules"])
            return None
        if path == "/filtering/add_url":
            self.filters.append({"name": body["name"], "url": body["url"], "enabled": True})
            return "OK 3 rules"  # AdGuard answers this one in plain text
        if path == "/filtering/set_url":
            f = next(f for f in self.filters if f["url"] == body["url"])
            f.update(body["data"])
            return None
        if path == "/filtering/remove_url":
            self.filters = [f for f in self.filters if f["url"] != body["url"]]
            return None
        if path.startswith("/filtering/check_host"):
            reason = self.check_reasons.pop(0) if len(self.check_reasons) > 1 else \
                (self.check_reasons or ["NotFilteredNotFound"])[0]
            return {"reason": reason}
        raise AssertionError(f"unexpected AdGuard call {path}")

    def writes(self):
        return [p for p, _ in self.calls if p != "/filtering/status"]


def at(*args):
    """A datetime subclass whose now() is fixed, to patch over app.datetime."""
    class FixedDatetime(datetime):
        current = datetime(*args)

        @classmethod
        def now(cls, tz=None):
            return cls.current
    return FixedDatetime
