"""Router device names through a fake OpenWrt uci, and the GL.iNet password hash."""
import unittest
from unittest import mock

from tests.support import app, reset

MAC = "aa:bb:cc:dd:ee:ff"


class FakeUci:
    """OpenWrt dhcp host sections. Changes are staged per session and only
    saved by `uci apply`, like ubus does."""
    def __init__(self, sections, saves=True):
        self.sections = {k: dict(v) for k, v in sections.items()}
        self.saves, self.staged, self.n = saves, [], 0

    def ubus(self, obj, method, params, retry=True):
        assert (obj, method) == ("uci", "get"), (obj, method)
        return {"values": {k: dict(v) for k, v in self.sections.items()}}

    def login(self):
        self.staged = []
        return "sid"

    def raw(self, sid, obj, method, params):
        if (obj, method) == ("uci", "delete"):
            self.staged.append(("delete", params["section"]))
        elif (obj, method) == ("uci", "add"):
            self.staged.append(("add", params["values"]))
        elif (obj, method) == ("uci", "apply") and self.saves:
            for op, arg in self.staged:
                if op == "delete":
                    del self.sections[arg]
                else:
                    self.n += 1
                    self.sections[f"new{self.n}"] = dict(arg)
        return {}

    def names(self):
        return sorted((v["name"], v["mac"], v.get("ip", "")) for v in self.sections.values())


class SetHost(unittest.TestCase):
    def setUp(self):
        reset(self)
        app.OPENWRT_URL = "http://router.invalid"

    def use(self, uci):
        for target, new in (("ubus", uci.ubus), ("ubus_login", uci.login), ("ubus_raw", uci.raw)):
            patcher = mock.patch.object(app, target, new)
            patcher.start()
            self.addCleanup(patcher.stop)
        return uci

    def test_replaces_the_name_of_the_same_mac(self):
        uci = self.use(FakeUci({
            "old": {"name": "laptop", "mac": MAC.upper()},
            "other": {"name": "tv", "mac": "11:22:33:44:55:66", "ip": "192.168.1.20"}}))
        app.set_host("kid-laptop", MAC, "192.168.1.30")
        self.assertEqual(uci.names(), [("kid-laptop", MAC.upper(), "192.168.1.30"),
                                       ("tv", "11:22:33:44:55:66", "192.168.1.20")])
        self.assertEqual(next(v for v in uci.sections.values()
                              if v["name"] == "kid-laptop")["dns"], "1")

    def test_mac_given_as_a_space_separated_option(self):
        uci = self.use(FakeUci({"old": {"name": "laptop",
                                        "mac": f"{MAC.upper()} 11:22:33:44:55:66"}}))
        app.set_host("renamed", MAC)
        self.assertEqual(uci.names(), [("renamed", MAC.upper(), "")])

    def test_name_taken_by_another_mac(self):
        uci = self.use(FakeUci({"tv": {"name": "TV", "mac": "11:22:33:44:55:66"}}))
        with self.assertRaises(LookupError):
            app.set_host("tv", MAC)
        self.assertEqual(uci.names(), [("TV", "11:22:33:44:55:66", "")])
        app.set_host("tv", MAC, move=True)
        self.assertEqual(uci.names(), [("tv", MAC.upper(), "")])

    def test_fixed_ip_taken_by_another_mac(self):
        self.use(FakeUci({"tv": {"name": "tv", "mac": "11:22:33:44:55:66", "ip": "192.168.1.20"}}))
        with self.assertRaisesRegex(ValueError, "already the fixed IP of tv"):
            app.set_host("laptop", MAC, "192.168.1.20")

    def test_rejects_bad_input(self):
        self.use(FakeUci({}))
        for args in (("-bad", MAC), ("has space", MAC), ("ok", "not-a-mac"),
                     ("ok", MAC, "fd00::1"), ("ok", MAC, "192.168.1.300")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                app.set_host(*args)

    def test_unsaved_change_is_an_error(self):
        self.use(FakeUci({}, saves=False))
        with self.assertRaisesRegex(RuntimeError, "did not save"):
            app.set_host("laptop", MAC)

    def test_remove_host(self):
        uci = self.use(FakeUci({"a": {"name": "laptop", "mac": MAC.upper()},
                                "b": {"name": "tv", "mac": "11:22:33:44:55:66"}}))
        self.assertEqual(app.remove_host(MAC), 1)
        self.assertEqual(uci.names(), [("tv", "11:22:33:44:55:66", "")])
        self.assertEqual(app.remove_host(MAC), 0)


class Md5Crypt(unittest.TestCase):
    def test_matches_openssl(self):
        # openssl passwd -1 -salt <salt> <password>
        for pw, salt, expected in (
                ("password", "saltsalt", "$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/"),
                ("a much longer password than sixteen chars", "ab",
                 "$1$ab$Ib0nlJB8DVO0s/I8nkZkW/"),
                ("", "empty", "$1$empty$dcN8YAzH./JGClDgyY17.."),
                ("x", "12345678", "$1$12345678$7y7mHQRucjgVYVF1mZqKC1")):
            with self.subTest(pw=pw):
                self.assertEqual(app.md5crypt(pw, salt), expected)


if __name__ == "__main__":
    unittest.main()
