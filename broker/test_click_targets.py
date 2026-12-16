"""Focused tests for Klaxon's alert click-target and URI scheme contract."""

from __future__ import annotations

import unittest

from broker.click_targets import action_target, normalize_schemes, valid_target


class ResolveAlertClickUrlTests(unittest.TestCase):
    def test_missing_url_requests_signed_report_from_broker(self) -> None:
        self.assertEqual(
            action_target("workstation", "Alert", "", None, None, []),
            (None, "View details"),
        )

    def test_disallowed_scheme_falls_back_to_report_unless_allowed(self) -> None:
        custom = "customapp://session/example?view=detail#latest"
        self.assertEqual(
            action_target("workstation", "Alert", "", custom, None, []),
            (None, "View details"),
        )
        schemes = normalize_schemes(["customapp"])
        self.assertIs(
            action_target("workstation", "Alert", "", custom, None, [], schemes)[0],
            custom,
        )

    def test_explicit_https_publisher_url_is_preserved_exactly(self) -> None:
        explicit = "https://status.example.test/events/42"
        self.assertEqual(
            action_target("server", "Quota reset: Primary", "", explicit, None, []),
            (explicit, "Open"),
        )

    def test_route_override_and_replace_url(self) -> None:
        generic = "https://dashboard.example.test/usage"
        routes = [
            {
                "source": "workstation",
                "title_prefix": "Quota reset: Team A",
                "replace_url": generic,
                "url": "https://dashboard.example.test/usage#team-a",
                "label": "Open Team A",
            }
        ]
        self.assertEqual(
            action_target("workstation", "Quota reset: Team A", "", generic, None, routes),
            ("https://dashboard.example.test/usage#team-a", "Open Team A"),
        )
        self.assertEqual(
            action_target("server", "Quota reset: Team A", "", generic, None, routes),
            (generic, "Open"),
        )
        self.assertFalse(valid_target("javascript:alert(1)"))


if __name__ == "__main__":
    unittest.main()
