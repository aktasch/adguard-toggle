"""Rules, the filter list, reconcile() against a fake AdGuard, recovery and
dropping connections."""
import unittest
from unittest import mock
from urllib import parse as urlparse
from urllib.error import URLError

from tests.support import FakeAdGuard, app, messages, profile, reset

MAC = "aa:bb:cc:dd:ee:ff"
USER_RULES = ["@@||allowed.example^", "||ads.example^"]
LIST = "http://app.invalid/filter.txt"


class Base(unittest.TestCase):
    def setUp(self):
        reset(self)
        self.kid1 = profile("Kid 1", clients=["192.168.1.5", "192.168.1.6"])
        self.kid2 = profile("Kid 2", clients=["192.168.1.7"], sites=["c.example"])
        app.profiles = [self.kid1, self.kid2]

    def use(self, fake):
        patcher = mock.patch.object(app, "agh", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        return fake

    def block(self, *ids, on=True):
        for pid in ids:
            app.rt["blocked"][pid] = on


class Rules(Base):
    def test_rule_format(self):
        self.assertEqual(app.rules_for(self.kid1), [
            "||a.example^$client=192.168.1.5|192.168.1.6",
            "||b.example^$client=192.168.1.5|192.168.1.6"])

    def test_macs_resolve_through_the_router_map(self):
        p = profile("A", clients=[MAC, "11:22:33:44:55:66", "192.168.1.0/24"])
        app.hosts["map"] = {MAC: ["192.168.1.9", "fd00::9"]}
        self.assertEqual(app.resolve(p), (["192.168.1.0/24", "192.168.1.9", "fd00::9"],
                                          ["11:22:33:44:55:66"]))

    def test_no_resolved_devices_means_no_rules(self):
        self.assertEqual(app.rules_for(profile("A")), [])
        self.assertEqual(app.rules_for(profile("A", clients=[MAC])), [])


class FilterList(Base):
    def test_body_has_a_section_per_blocked_profile(self):
        body = app.list_body([self.kid1, profile("Empty")])
        self.assertTrue(body.startswith(f"! Title: {app.LIST_NAME}\n"))
        self.assertIn("||adguard-toggle.invalid^", body)  # never an empty list
        self.assertIn("! Kid 1: blocked\n||a.example^$client=192.168.1.5|192.168.1.6\n", body)
        self.assertIn("! Empty: blocked (no resolved devices, no rules)", body)
        self.assertTrue(body.endswith("\n"))

    def test_url_changes_with_the_content_and_names_the_blocked(self):
        app.FILTER_URL = LIST
        u1 = app.list_url(app.list_body([self.kid1]), [self.kid1])
        u2 = app.list_url(app.list_body([self.kid1, self.kid2]), [self.kid1, self.kid2])
        self.assertNotEqual(u1, u2)
        self.assertEqual(app.url_base(u1), LIST)
        q = urlparse.parse_qs(urlparse.urlsplit(u2).query)
        self.assertEqual(q["b"], ["kid-1,kid-2"])
        self.assertEqual(len(q["v"][0]), 12)

    def test_url_with_a_query_of_its_own(self):
        app.FILTER_URL = LIST + "?token=x"
        self.assertTrue(app.list_url("", []).startswith(LIST + "?token=x&v="))


class CustomRulesMode(Base):
    def test_adds_rules_and_keeps_the_users_own(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES))
        self.block("kid-1")
        app.reconcile()
        self.assertEqual(fake.rules, USER_RULES + app.rules_for(self.kid1))
        self.assertEqual(app.rt["owned_rules"], app.rules_for(self.kid1))
        self.assertIn("AdGuard rules: 2 added, 0 removed, 2 active", messages())
        self.assertTrue(messages()[0].startswith("Startup check: 2 profiles, blocked: Kid 1"))

    def test_no_write_when_in_sync(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES))
        self.block("kid-1")
        app.reconcile()
        fake.calls.clear()
        app.reconcile()
        self.assertEqual(fake.writes(), [])

    def test_unblock_removes_only_own_rules(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES))
        self.block("kid-1", "kid-2")
        app.reconcile()
        self.block("kid-1", on=False)
        app.reconcile()
        self.assertEqual(fake.rules, USER_RULES + app.rules_for(self.kid2))

    def test_rules_of_an_edited_profile_are_replaced(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES))
        self.block("kid-1")
        app.reconcile()
        self.kid1["clients"] = ["192.168.1.8"]
        app.reconcile()
        self.assertEqual(fake.rules, USER_RULES + ["||a.example^$client=192.168.1.8",
                                                   "||b.example^$client=192.168.1.8"])

    def test_rules_deleted_in_adguard_come_back(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES))
        self.block("kid-1")
        app.reconcile()
        fake.rules = list(USER_RULES)
        app.reconcile()
        self.assertEqual(fake.rules, USER_RULES + app.rules_for(self.kid1))

    def test_app_rules_left_over_after_lost_state_are_removed(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES + app.rules_for(self.kid2)))
        app.reconcile()  # kid-2 is not blocked and owned_rules is empty
        self.assertEqual(fake.rules, USER_RULES)

    def test_profile_without_devices_never_makes_a_global_rule(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES))
        app.profiles.append(profile("Phone", clients=[MAC]))
        self.block("phone")
        app.reconcile()
        self.assertEqual(fake.rules, USER_RULES)

    def test_old_filter_list_is_removed(self):
        fake = self.use(FakeAdGuard(filters=[
            {"name": app.LIST_NAME, "url": LIST + "?v=1&b=kid-1", "enabled": True},
            {"name": "Other list", "url": "https://lists.example/x.txt", "enabled": True}]))
        app.reconcile()
        self.assertEqual([f["name"] for f in fake.filters], ["Other list"])

    def test_failure_is_reported_once(self):
        fake = mock.Mock(side_effect=URLError("connection refused"))
        self.use(fake)
        app.reconcile()
        app.reconcile()
        self.assertFalse(app.last_apply["ok"])
        self.assertEqual(sum("AdGuard update failed" in m for m in messages()), 1)


class FilterListMode(Base):
    def setUp(self):
        super().setUp()
        app.FILTER_URL = LIST

    def ours(self, fake):
        return [f for f in fake.filters if f["name"] == app.LIST_NAME]

    def test_adds_the_list_and_moves_rules_out_of_custom_rules(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES + app.rules_for(self.kid1)))
        app.rt["owned_rules"] = app.rules_for(self.kid1)
        self.block("kid-1")
        app.reconcile()
        self.assertEqual(fake.rules, USER_RULES)
        (f,) = self.ours(fake)
        self.assertEqual(f["url"], app.list_url(app.list_body([self.kid1]), [self.kid1]))
        self.assertEqual(app.rt["owned_rules"], [])
        self.assertIn("AdGuard filter list updated, 2 rules active; 2 old custom rules removed",
                      messages())

    def test_changes_update_the_url_of_the_same_list(self):
        fake = self.use(FakeAdGuard())
        app.reconcile()
        self.block("kid-2")
        fake.calls.clear()
        app.reconcile()
        self.assertEqual(fake.writes(), ["/filtering/set_url"])
        (f,) = self.ours(fake)
        self.assertIn("b=kid-2", f["url"])

    def test_no_write_when_in_sync(self):
        fake = self.use(FakeAdGuard())
        self.block("kid-1")
        app.reconcile()
        fake.calls.clear()
        app.reconcile()
        self.assertEqual(fake.writes(), [])

    def test_duplicates_removed_and_disabled_list_enabled(self):
        fake = self.use(FakeAdGuard(filters=[
            {"name": app.LIST_NAME, "url": LIST + "?v=1&b=", "enabled": False},
            {"name": "copy added by hand", "url": LIST, "enabled": True}]))
        app.reconcile()
        (f,) = self.ours(fake)
        self.assertTrue(f["enabled"])
        self.assertEqual(len(fake.filters), 1)


class Recovery(Base):
    def setUp(self):
        super().setUp()
        app.recovering = True

    def test_switches_come_from_the_list_url(self):
        app.FILTER_URL = LIST
        self.use(FakeAdGuard(filters=[
            {"name": app.LIST_NAME, "url": LIST + "?v=abc&b=kid-1", "enabled": True}]))
        app.reconcile()
        self.assertFalse(app.recovering)
        self.assertEqual(app.rt["blocked"], {"kid-1": True, "kid-2": False})
        self.assertEqual(app.rt["source"], {"kid-1": "recovered", "kid-2": "recovered"})

    def test_switches_come_from_custom_rules(self):
        fake = self.use(FakeAdGuard(rules=USER_RULES + app.rules_for(self.kid2)))
        app.reconcile()
        self.assertEqual(app.rt["blocked"], {"kid-1": False, "kid-2": True})
        self.assertEqual(fake.rules, USER_RULES + app.rules_for(self.kid2))

    def test_schedule_decision_of_this_tick_wins(self):
        self.use(FakeAdGuard(rules=app.rules_for(self.kid2)))
        app.rt["blocked"]["kid-2"], app.rt["source"]["kid-2"] = False, "schedule"
        app.reconcile()
        self.assertEqual(app.rt["blocked"]["kid-2"], False)
        self.assertEqual(app.rt["source"]["kid-2"], "schedule")


class RunNow:
    """Stands in for threading.Thread: runs the target when started."""
    def __init__(self, target, args=(), daemon=None):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


class DropConnections(Base):
    def setUp(self):
        super().setUp()
        self.fake = self.use(FakeAdGuard())
        self.fake.check_reasons = ["NotFilteredNotFound", "FilteredBlackList"]
        self.exec = mock.Mock(return_value=(
            1, "", "conntrack v1.4.8 (conntrack-tools): 3 flow entries have been deleted.\n"))
        for target, new in (("router_exec", self.exec), ("time", mock.Mock())):
            patcher = mock.patch.object(app, target, new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_waits_for_the_block_then_drops_single_addresses(self):
        app.drop_connections(self.kid1, ["192.168.1.0/24", "192.168.1.5", "fd00::5"])
        checks = [p for p, _ in self.fake.calls if p.startswith("/filtering/check_host")]
        self.assertEqual(checks[0], "/filtering/check_host?name=a.example&client=192.168.1.5")
        self.assertEqual(len(checks), 2)
        self.assertEqual([c.args for c in self.exec.call_args_list], [
            ("/usr/sbin/conntrack", ["-D", "-s", "192.168.1.5"]),
            ("/usr/sbin/conntrack", ["-f", "ipv6", "-D", "-s", "fd00::5"])])
        self.assertIn("Kid 1: dropped 6 open connections of 2 addresses", messages())

    def test_zero_flows_is_not_an_error(self):
        self.exec.return_value = (1, "", "0 flow entries have been deleted.\n")
        app.drop_connections(self.kid2, ["192.168.1.7"])
        self.assertIn("Kid 2: dropped 0 open connections of 1 address", messages())

    def test_conntrack_error_is_reported(self):
        self.exec.return_value = (127, "", "/bin/sh: conntrack: not found\n")
        app.drop_connections(self.kid2, ["192.168.1.7"])
        self.assertIn("could not drop connections", messages()[0])
        self.assertFalse(app.history[0]["ok"])

    def test_gives_up_when_adguard_never_blocks(self):
        self.fake.check_reasons = ["NotFilteredNotFound"]
        app.drop_connections(self.kid2, ["192.168.1.7"])
        self.exec.assert_not_called()
        self.assertIn("did not block c.example for 192.168.1.7 within 30s", messages()[0])

    def test_only_cidrs_does_nothing(self):
        app.drop_connections(self.kid2, ["192.168.1.0/24"])
        self.assertEqual(self.fake.calls, [])

    def test_reconcile_drops_only_newly_blocked_flagged_profiles(self):
        app.OPENWRT_URL = "http://router.invalid"
        self.kid1["drop_connections"] = True
        dropped = mock.Mock()
        with mock.patch.object(app, "drop_connections", dropped), \
                mock.patch.object(app.threading, "Thread", RunNow):
            self.block("kid-1", "kid-2")
            app.reconcile()  # first sync after a start: never drops
            dropped.assert_not_called()
            self.block("kid-1", "kid-2", on=False)
            app.reconcile()
            self.block("kid-1", "kid-2")
            app.reconcile()
            dropped.assert_called_once_with(self.kid1, ["192.168.1.5", "192.168.1.6"])
            app.reconcile()  # still blocked: not again
            dropped.assert_called_once()


if __name__ == "__main__":
    unittest.main()
