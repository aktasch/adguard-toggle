"""Profile validation, schedules, the worker tick and loading data files."""
import json
import os
import unittest
from datetime import datetime
from unittest import mock

from tests.support import app, at, messages, profile, reset

# 2026-01-05 is a Monday
MON, TUE, SAT, SUN = 5, 6, 10, 11
NIGHT = {"days": [0], "start": "21:00", "end": "07:00"}  # Monday night into Tuesday


def d(day, hh, mm=0):
    return datetime(2026, 1, day, hh, mm)


class ValidateProfile(unittest.TestCase):
    def test_normalises_and_dedupes(self):
        p = app.validate_profile({
            "name": "  Kid 1 ", "sites": ["YouTube.com", " youtube.com", ""],
            "clients": ["AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff", "192.168.1.5",
                        "192.168.1.0/24", "fd00::5", " "]}, None)
        self.assertEqual(p["id"], "kid-1")
        self.assertEqual(p["name"], "Kid 1")
        self.assertEqual(p["sites"], ["youtube.com"])
        self.assertEqual(p["clients"], ["aa:bb:cc:dd:ee:ff", "192.168.1.5",
                                        "192.168.1.0/24", "fd00::5"])
        self.assertFalse(p["drop_connections"])
        self.assertEqual(p["schedule"], {"enabled": False, "windows": []})

    def test_keeps_given_id(self):
        self.assertEqual(app.validate_profile({"name": "Renamed"}, "kid-1")["id"], "kid-1")

    def test_slug_fallback(self):
        self.assertEqual(app.slug("!!!"), "profile")

    def test_rejects_bad_input(self):
        bad = [
            {"name": " "},
            {"name": "A", "clients": ["not-a-device"]},
            {"name": "A", "clients": ["192.168.1.300"]},
            {"name": "A", "sites": ["https://example.com/path"]},
            {"name": "A", "sites": ["localhost"]},
        ] + [
            {"name": "A", "schedule": {"windows": [window]}} for window in (
                {"days": [], "start": "21:00", "end": "07:00"},
                {"days": [7], "start": "21:00", "end": "07:00"},
                {"days": [1], "start": "24:00", "end": "07:00"},
                {"days": [1], "start": "9:00", "end": "10:00"})
        ]
        for body in bad:
            with self.subTest(body=body), self.assertRaises(ValueError):
                app.validate_profile(body, None)

    def test_window_days_sorted_and_deduped(self):
        p = app.validate_profile({"name": "A", "schedule": {"enabled": 1, "windows": [
            {"days": [6, "0", 0], "start": "21:00", "end": "07:00"}]}}, None)
        self.assertEqual(p["schedule"]["windows"][0]["days"], [0, 6])
        self.assertIs(p["schedule"]["enabled"], True)


class Schedule(unittest.TestCase):
    def test_overnight_window_belongs_to_its_start_day(self):
        p = profile("A", windows=[NIGHT])
        cases = {
            d(MON, 20, 59): False, d(MON, 21): True, d(TUE, 6, 59): True,
            d(TUE, 7): False, d(TUE, 22): False,  # Tuesday night is not in `days`
            d(SUN, 22): False, d(MON + 7, 0, 30): False, d(MON + 7, 22): True,
        }
        for now, expected in cases.items():
            with self.subTest(now=now):
                self.assertIs(app.in_window(p, now), expected)

    def test_window_from_yesterday_reaches_into_today(self):
        p = profile("A", windows=[{"days": [6], "start": "22:00", "end": "02:00"}])
        self.assertTrue(app.in_window(p, d(MON, 1)))  # Sunday's window, Monday 01:00
        self.assertFalse(app.in_window(p, d(MON, 2)))

    def test_same_day_window(self):
        p = profile("A", windows=[{"days": [5], "start": "10:00", "end": "12:00"}])
        self.assertFalse(app.in_window(p, d(SAT, 9, 59)))
        self.assertTrue(app.in_window(p, d(SAT, 10)))
        self.assertFalse(app.in_window(p, d(SAT, 12)))
        self.assertFalse(app.in_window(p, d(SUN, 11)))

    def test_next_change(self):
        p = profile("A", windows=[NIGHT])
        self.assertEqual(app.next_change(p, d(MON, 12)), d(MON, 21))
        self.assertEqual(app.next_change(p, d(MON, 22)), d(TUE, 7))
        self.assertEqual(app.next_change(p, d(TUE, 8)), d(MON + 7, 21))

    def test_next_change_skips_touching_windows(self):
        p = profile("A", windows=[NIGHT, {"days": [1], "start": "07:00", "end": "09:00"}])
        self.assertEqual(app.next_change(p, d(MON, 22)), d(TUE, 9))

    def test_scheduled_needs_enabled_and_windows(self):
        self.assertTrue(app.scheduled(profile("A", windows=[NIGHT])))
        self.assertFalse(app.scheduled(profile("A", windows=[NIGHT], enabled=False)))
        self.assertFalse(app.scheduled(profile("A")))


class Tick(unittest.TestCase):
    """tick() switches profiles at window edges; reconcile() is stubbed out."""
    def setUp(self):
        reset(self)
        self.clock = at(2026, 1, MON, 12, 0)
        for target, new in (("datetime", self.clock), ("reconcile", mock.Mock())):
            patcher = mock.patch.object(app, target, new)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.p = profile("Kid 1", clients=["192.168.1.5"], windows=[NIGHT])
        app.profiles = [self.p]

    def tick(self, when):
        self.clock.current = when
        app.tick()
        return app.rt["blocked"].get("kid-1"), app.rt["source"].get("kid-1")

    def test_blocks_and_allows_at_the_edges(self):
        self.assertEqual(self.tick(d(MON, 20)), (False, "schedule"))
        self.assertEqual(self.tick(d(MON, 21, 30)), (True, "schedule"))
        self.assertEqual(self.tick(d(TUE, 7, 30)), (False, "schedule"))
        self.assertIn("Kid 1: blocked by schedule", messages())
        self.assertEqual(app.reconcile.call_count, 3)

    def test_manual_toggle_lasts_until_the_next_edge(self):
        self.tick(d(MON, 12))
        app.rt["blocked"]["kid-1"], app.rt["source"]["kid-1"] = True, "manual"
        self.assertEqual(self.tick(d(MON, 13)), (True, "manual"))
        self.assertEqual(self.tick(d(MON, 21, 30)), (True, "schedule"))
        app.rt["blocked"]["kid-1"], app.rt["source"]["kid-1"] = False, "manual"
        self.assertEqual(self.tick(d(MON, 23)), (False, "manual"))
        self.assertEqual(self.tick(d(TUE, 7, 30)), (False, "schedule"))

    def test_window_missed_while_stopped(self):
        self.tick(d(MON, 20))
        app.rt["blocked"]["kid-1"], app.rt["source"]["kid-1"] = True, "manual"
        # stopped from Monday 20:00 to Tuesday 08:00: a whole window passed
        self.assertEqual(self.tick(d(TUE, 8)), (False, "schedule"))
        self.assertIn("Kid 1: allowed by schedule (edge missed while stopped)", messages())

    def test_no_event_without_an_edge(self):
        self.tick(d(MON, 20))
        app.history.clear()
        self.tick(d(MON, 20, 30))
        self.assertEqual(messages(), [])

    def test_disabled_schedule_leaves_the_switch_alone(self):
        self.tick(d(MON, 21, 30))
        self.p["schedule"]["enabled"] = False
        app.rt["blocked"]["kid-1"], app.rt["source"]["kid-1"] = False, "manual"
        self.assertEqual(self.tick(d(MON, 22)), (False, "manual"))
        self.assertNotIn("kid-1", app.rt["in_window"])

    def test_state_is_saved(self):
        self.tick(d(MON, 21, 30))
        with open(app.STATE_FILE) as f:
            saved = json.load(f)
        self.assertEqual(saved["blocked"], {"kid-1": True})
        self.assertEqual(saved["checked_at"], "2026-01-05T21:30:00")


class LoadData(unittest.TestCase):
    def setUp(self):
        reset(self)

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def test_first_start_writes_the_seed(self):
        with mock.patch.object(app, "DEFAULT_SITES", ["x.example"]):
            app.load_data()
        self.assertEqual([p["id"] for p in app.profiles], ["kid-1", "kid-2", "tv"])
        self.assertEqual(app.profiles[0]["sites"], ["x.example"])
        self.assertTrue(os.path.exists(app.PROFILES_FILE))
        self.assertTrue(app.recovering)  # no state.json yet

    def test_invalid_profiles_stop_the_app_and_are_kept(self):
        for text in ('{"profiles": [', '{"profiles": [{"name": ""}]}', '{"other": 1}'):
            with self.subTest(text=text):
                self.write(app.PROFILES_FILE, text)
                with self.assertRaises(SystemExit):
                    app.load_data()
                with open(app.PROFILES_FILE) as f:
                    self.assertEqual(f.read(), text)

    def test_duplicate_ids_stop_the_app(self):
        self.write(app.PROFILES_FILE, json.dumps({"profiles": [
            {"id": "a", "name": "A"}, {"id": "a", "name": "B"}]}))
        with self.assertRaisesRegex(SystemExit, "duplicate"):
            app.load_data()

    def test_unreadable_state_is_moved_aside(self):
        app.profiles = [profile("A")]
        app.save_profiles()
        self.write(app.STATE_FILE, "{broken")
        app.load_data()
        self.assertTrue(app.recovering)
        self.assertFalse(os.path.exists(app.STATE_FILE))
        self.assertTrue(os.path.exists(app.STATE_FILE + ".bad"))

    def test_state_of_removed_profiles_is_pruned(self):
        app.profiles = [profile("A")]
        app.save_profiles()
        self.write(app.STATE_FILE, json.dumps({
            "blocked": {"a": True, "gone": True}, "source": {"gone": "manual"},
            "in_window": {"gone": False}, "mac_ips": {"aa:bb:cc:dd:ee:ff": ["192.168.1.5"]}}))
        app.load_data()
        self.assertFalse(app.recovering)
        self.assertEqual(app.rt["blocked"], {"a": True})
        self.assertEqual(app.rt["source"], {})
        self.assertEqual(app.hosts["map"], {"aa:bb:cc:dd:ee:ff": ["192.168.1.5"]})


if __name__ == "__main__":
    unittest.main()
