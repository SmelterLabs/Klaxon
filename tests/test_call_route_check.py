"""No-dial call route check: classification and alert state transitions."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy" / "probes"))

import call_route_check as c  # noqa: E402


class ClassifyTests(unittest.TestCase):
    def test_webhook_replies(self):
        self.assertEqual(c.classify(400, '{"error": "missing required field: to_number"}'), "ok")
        self.assertEqual(c.classify(400, '{"error": "invalid JSON"}'), "unexpected")
        self.assertEqual(c.classify(410, "retired"), "retired")
        self.assertEqual(c.classify(408, ""), "bridge-down")
        self.assertEqual(c.classify(401, ""), "key-rejected")
        self.assertEqual(c.classify(200, '{"ok": true}'), "unexpected")
        self.assertEqual(c.classify(None, ""), "unreachable")

    def test_twilio_replies(self):
        self.assertEqual(c.classify_twilio(200, '{"sid": "AC123", "status": "active"}'), "ok")
        self.assertEqual(c.classify_twilio(200, '{"sid": "AC123", "status": "suspended"}'), "account-inactive")
        self.assertEqual(c.classify_twilio(200, 'not-json'), "unexpected")
        self.assertEqual(c.classify_twilio(401, '{"message": "Authenticate"}'), "key-rejected")
        self.assertEqual(c.classify_twilio(404, '{"message": "Not found"}'), "account-not-found")
        self.assertEqual(c.classify_twilio(None, ""), "unreachable")

    def test_all_fault_states_have_guidance(self):
        for state in (
            "retired",
            "bridge-down",
            "key-rejected",
            "account-not-found",
            "account-inactive",
            "unreachable",
            "unexpected",
            "not-configured",
        ):
            self.assertIn(state, c.WHAT_TO_DO)

    def test_check_call_config_dispatches_provider(self):
        self.assertEqual(
            c.check_call_config({"provider": "twilio", "to_number": "+15550000100"}),
            ("twilio", None, "not-configured"),
        )
        with patch.object(c, "probe_twilio", return_value=(200, '{"status": "active"}')) as mock_tw:
            res = c.check_call_config({
                "provider": "twilio",
                "account_sid": "AC00000000000000000000000000000000",
                "auth_token": "fake-token",
                "from_number": "+15550000199",
                "to_number": "+15550000100",
            })
            self.assertEqual(res, ("twilio", 200, "ok"))
            mock_tw.assert_called_once()
        with patch.object(c, "probe", return_value=(400, '{"error": "missing to_number"}')) as mock_wh:
            res = c.check_call_config({
                "provider": "webhook",
                "url": "http://127.0.0.1:9999/voice",
                "key": "fake-key",
                "to_number": "+15550000100",
            })
            self.assertEqual(res, ("webhook", 400, "ok"))
            mock_wh.assert_called_once()


class DecideTests(unittest.TestCase):
    def run_states(self, states):
        saved, said = {}, []
        for state in states:
            announce, saved = c.decide(state, saved)
            said.append(announce)
        return said

    def test_refusal_alerts_once_then_recovery(self):
        self.assertEqual(self.run_states(["ok", "retired", "retired", "retired", "ok", "ok"]),
                         [None, "broken", None, None, "recovered", None])

    def test_brief_unreachable_is_silent(self):
        self.assertEqual(self.run_states(["ok", "unreachable", "ok"]), [None, None, None])

    def test_lasting_unreachable_alerts_once(self):
        self.assertEqual(self.run_states(["unreachable", "unreachable", "unreachable", "ok"]),
                         [None, "broken", None, "recovered"])

    def test_a_different_fault_alerts_again(self):
        self.assertEqual(self.run_states(["retired", "bridge-down"]), ["broken", "broken"])


if __name__ == "__main__":
    unittest.main()
