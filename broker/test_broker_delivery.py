"""Regression tests for Klaxon broker delivery boundaries."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from email.header import decode_header, make_header
from pathlib import Path
from unittest.mock import patch

from broker import klaxon_broker as broker


class _OkResponse:
    status_code = 200
    text = ""


class BrokerDeliveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self._old_db_path = broker.cfg.db_path
        broker.cfg.db_path = Path(self._tmp.name) / "klaxon.db"
        broker.init_db()

    def tearDown(self) -> None:
        broker.cfg.db_path = self._old_db_path
        self._tmp.cleanup()

    def _assert_ntfy_title_round_trips(self, title: str) -> None:
        captured_headers: dict[str, str] = {}

        def fake_post(url, *, content, headers, timeout):
            captured_headers.update(headers)
            return _OkResponse()

        with patch.object(broker.httpx, "post", side_effect=fake_post):
            delivered = broker.publish_ntfy(
                "abc123", 3, title, "body", None, False
            )

        self.assertTrue(delivered)
        encoded_title = captured_headers["Title"]
        self.assertTrue(encoded_title.isascii())
        self.assertEqual(str(make_header(decode_header(encoded_title))), title)

    def test_ntfy_title_preserves_em_dash(self) -> None:
        self._assert_ntfy_title_round_trips("Klaxon — delivery warning")

    def test_ntfy_title_preserves_non_latin_characters(self) -> None:
        self._assert_ntfy_title_round_trips("警報：配送失敗")

    def test_ntfy_encoding_failure_is_audited_without_crashing_request(self) -> None:
        encoding_failure = UnicodeEncodeError(
            "ascii", "—", 0, 1, "ordinal not in range(128)"
        )
        alert = broker.AlertIn(severity=2, title="Audit — this failure", body="body")

        with (
            patch.object(broker, "publish_discord", return_value="https://example.test/log"),
            patch.object(broker.httpx, "post", side_effect=encoding_failure),
        ):
            result = broker.post_alert(alert, {"source": "test", "max_tier": 5})

        self.assertEqual(result["delivered"], ["discord", "ntfy-FAILED"])
        with sqlite3.connect(broker.cfg.db_path) as conn:
            row = conn.execute(
                "SELECT title, delivered FROM alerts WHERE id=?", (result["id"],)
            ).fetchone()
        self.assertEqual(row, (alert.title, "discord,ntfy-FAILED"))


if __name__ == "__main__":
    unittest.main()
