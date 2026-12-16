"""Unit tests for the Klaxon access policy module.

Validates:
1. Least-privilege permission matrix (publish, read, ack, detail, admin).
2. Cross-role enforcement and fail-closed denial.
3. Per-alert expiring scoped tokens with purpose binding and server-only secret.
4. Final tier hard-cap clamping after rule application.
5. Mandatory Tier-5 acknowledgement policy.
6. Startup rules validation.
7. Legacy key inference and backward compatibility.
8. FastAPI HTTP dependency integration with TestClient.

All tests run offline using fake credentials and temp fixtures only.
"""

from __future__ import annotations

import time
import unittest
from typing import Any
from unittest.mock import patch

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.testclient import TestClient

from broker.access_policy import (
    PERM_ACK,
    PERM_ADMIN,
    PERM_DETAIL,
    PERM_PUBLISH,
    PERM_READ,
    PURPOSE_ACK,
    PURPOSE_DETAIL,
    AccessPolicy,
    CallerContext,
    RuleValidationIssue,
    create_scoped_token,
    enforce_admission_policy,
    enforce_t5_ack_policy,
    enforce_tier_hard_cap,
    extract_bearer_token,
    generate_server_secret,
    require_permission,
    validate_rules_config,
    verify_scoped_token,
)


class TestTokenGenerationAndVerification(unittest.TestCase):
    """Tests for purpose-bound, expiring scoped action and detail tokens."""

    def setUp(self):
        self.server_secret = "fake-server-secret-32-chars-long-123456"
        self.alert_id = "test_alert_abc123"

    def test_create_and_verify_valid_token(self):
        token = create_scoped_token(
            server_secret=self.server_secret,
            alert_id=self.alert_id,
            purpose=PURPOSE_DETAIL,
            ttl_seconds=3600,
        )
        self.assertTrue(token.startswith("kx1.detail.test_alert_abc123."))

        res = verify_scoped_token(
            server_secret=self.server_secret,
            token=token,
            expected_alert_id=self.alert_id,
            expected_purpose=PURPOSE_DETAIL,
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.alert_id, self.alert_id)
        self.assertEqual(res.purpose, PURPOSE_DETAIL)
        self.assertIsNone(res.error_reason)

    def test_purpose_binding_denies_wrong_purpose(self):
        # A detail token cannot be used to acknowledge an alert
        detail_token = create_scoped_token(
            server_secret=self.server_secret,
            alert_id=self.alert_id,
            purpose=PURPOSE_DETAIL,
            ttl_seconds=3600,
        )
        res = verify_scoped_token(
            server_secret=self.server_secret,
            token=detail_token,
            expected_alert_id=self.alert_id,
            expected_purpose=PURPOSE_ACK,
        )
        self.assertFalse(res.valid)
        self.assertIn("purpose_mismatch", res.error_reason or "")

    def test_alert_binding_denies_unrelated_alert(self):
        # A token for alert A cannot access or acknowledge alert B
        token = create_scoped_token(
            server_secret=self.server_secret,
            alert_id=self.alert_id,
            purpose=PURPOSE_ACK,
            ttl_seconds=3600,
        )
        res = verify_scoped_token(
            server_secret=self.server_secret,
            token=token,
            expected_alert_id="different_alert_id_999",
            expected_purpose=PURPOSE_ACK,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.error_reason, "alert_id_mismatch")

    def test_token_expiration(self):
        now = 1700000000
        token = create_scoped_token(
            server_secret=self.server_secret,
            alert_id=self.alert_id,
            purpose=PURPOSE_DETAIL,
            ttl_seconds=60,
            now_epoch=now,
        )
        # Exactly at expiration (within tolerance)
        valid_res = verify_scoped_token(
            server_secret=self.server_secret,
            token=token,
            expected_alert_id=self.alert_id,
            expected_purpose=PURPOSE_DETAIL,
            now_epoch=now + 30,
        )
        self.assertTrue(valid_res.valid)

        # Well past expiration plus tolerance
        expired_res = verify_scoped_token(
            server_secret=self.server_secret,
            token=token,
            expected_alert_id=self.alert_id,
            expected_purpose=PURPOSE_DETAIL,
            now_epoch=now + 130,  # 60s ttl + 60s tolerance + 10s past
        )
        self.assertFalse(expired_res.valid)
        self.assertIn("token_expired", expired_res.error_reason or "")

    def test_tampered_token_rejected(self):
        token = create_scoped_token(
            server_secret=self.server_secret,
            alert_id=self.alert_id,
            purpose=PURPOSE_DETAIL,
            ttl_seconds=3600,
        )
        # Tamper payload
        tampered_parts = token.split(".")
        tampered_parts[2] = "another_alert"
        tampered_token = ".".join(tampered_parts)

        res = verify_scoped_token(
            server_secret=self.server_secret,
            token=tampered_token,
            expected_alert_id="another_alert",
            expected_purpose=PURPOSE_DETAIL,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.error_reason, "invalid_signature")

    def test_different_server_secret_invalidates_token(self):
        token = create_scoped_token(
            server_secret=self.server_secret,
            alert_id=self.alert_id,
            purpose=PURPOSE_DETAIL,
            ttl_seconds=3600,
        )
        other_secret = "different-server-secret-which-must-fail-12345"
        res = verify_scoped_token(
            server_secret=other_secret,
            token=token,
            expected_alert_id=self.alert_id,
            expected_purpose=PURPOSE_DETAIL,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.error_reason, "invalid_signature")


class TestAccessPolicyRBAC(unittest.TestCase):
    """Tests for role-based least-privilege permissions and cross-role denial."""

    def setUp(self):
        self.server_secret = "test-secret-for-access-policy-verification-1234"
        self.keys_config = [
            {
                "key": "fake_pc_publish_key",
                "source": "pc",
                "roles": ["publisher"],
                "max_tier": 5,
            },
            {
                "key": "fake_renderer_key",
                "source": "renderer",
                "roles": ["renderer"],
                "max_tier": 1,
            },
            {
                "key": "fake_admin_key",
                "source": "operator",
                "roles": ["admin"],
                "max_tier": 5,
            },
        ]
        self.policy = AccessPolicy(
            keys_config=self.keys_config,
            server_secret=self.server_secret,
        )

    def test_publisher_can_publish_only(self):
        caller = self.policy.authenticate_token("fake_pc_publish_key")
        self.assertEqual(caller.source, "pc")
        self.assertIn(PERM_PUBLISH, caller.permissions)
        self.assertNotIn(PERM_READ, caller.permissions)
        self.assertNotIn(PERM_ACK, caller.permissions)

        # Authorize publish succeeds
        self.policy.authorize(caller, PERM_PUBLISH)

        # Cross-role attempts fail closed with 403 Forbidden
        with self.assertRaises(HTTPException) as ctx:
            self.policy.authorize(caller, PERM_READ)
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx:
            self.policy.authorize(caller, PERM_ACK)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_renderer_can_read_and_ack_but_not_publish(self):
        caller = self.policy.authenticate_token("fake_renderer_key")
        self.assertEqual(caller.source, "renderer")
        self.assertIn(PERM_READ, caller.permissions)
        self.assertIn(PERM_ACK, caller.permissions)
        self.assertNotIn(PERM_PUBLISH, caller.permissions)

        self.policy.authorize(caller, PERM_READ)
        self.policy.authorize(caller, PERM_ACK)

        # Renderer cannot publish alerts
        with self.assertRaises(HTTPException) as ctx:
            self.policy.authorize(caller, PERM_PUBLISH)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_admin_has_full_permissions(self):
        caller = self.policy.authenticate_token("fake_admin_key")
        self.policy.authorize(caller, PERM_PUBLISH)
        self.policy.authorize(caller, PERM_READ)
        self.policy.authorize(caller, PERM_ACK)
        self.policy.authorize(caller, PERM_ADMIN)

    def test_unknown_key_raises_401(self):
        with self.assertRaises(HTTPException) as ctx:
            self.policy.authenticate_token("unknown_unregistered_key")
        self.assertEqual(ctx.exception.status_code, 401)

    def test_scoped_phone_action_token_can_ack_only_its_alert(self):
        alert_id = "alert_99a8b7"
        token = self.policy.create_phone_action_token(alert_id, ttl_seconds=3600)

        caller = self.policy.authenticate_token(token)
        self.assertTrue(caller.is_scoped_token)
        self.assertEqual(caller.scoped_alert_id, alert_id)
        self.assertEqual(caller.scoped_purpose, PURPOSE_ACK)

        # Can ack designated alert
        self.policy.authorize(caller, PERM_ACK, target_alert_id=alert_id)

        # Cannot ack a different alert
        with self.assertRaises(HTTPException) as ctx:
            self.policy.authorize(caller, PERM_ACK, target_alert_id="another_alert_xyz")
        self.assertEqual(ctx.exception.status_code, 403)

        # Cannot read history or publish
        with self.assertRaises(HTTPException) as ctx:
            self.policy.authorize(caller, PERM_READ)
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx:
            self.policy.authorize(caller, PERM_PUBLISH)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_legacy_key_inference_fallback(self):
        # Legacy format without roles or permissions keys
        legacy_keys = [
            {"key": "legacy_pc", "source": "pc", "max_tier": 5},
            {"key": "legacy_renderer", "source": "renderer", "max_tier": 1},
        ]
        legacy_policy = AccessPolicy(keys_config=legacy_keys, allow_legacy_keys=True)

        pc_caller = legacy_policy.authenticate_token("legacy_pc")
        self.assertEqual(pc_caller.permissions, {PERM_PUBLISH})

        renderer_caller = legacy_policy.authenticate_token("legacy_renderer")
        self.assertEqual(renderer_caller.permissions, {PERM_READ, PERM_ACK})


class TestPolicyEnforcement(unittest.TestCase):
    """Tests for final tier hard-caps and mandatory T5 ack policies."""

    def test_final_tier_hard_cap_clamps_rule_raise(self):
        # Source max_tier is 3, but rule-raise elevated severity to 5
        capped, notes = enforce_tier_hard_cap(
            source="test_src",
            max_tier=3,
            effective_severity=5,
            rules_applied=["rule-raise:5"],
            operator_override=False,
        )
        self.assertEqual(capped, 3)
        self.assertIn("hard-cap-enforced:3", notes)

    def test_final_tier_hard_cap_respects_operator_override(self):
        # Explicit operator override allows exceeding source cap
        capped, notes = enforce_tier_hard_cap(
            source="test_src",
            max_tier=3,
            effective_severity=5,
            rules_applied=["rule-raise:5"],
            operator_override=True,
        )
        self.assertEqual(capped, 5)
        self.assertIn("operator-override-allowed:5>3", notes)

    def test_t5_ack_policy_overrides_opt_out(self):
        # Senders cannot opt-out of ack on Tier 5
        ack_req, notes = enforce_t5_ack_policy(
            effective_severity=5,
            requested_ack=False,
            allow_explicit_opt_out=False,
        )
        self.assertTrue(ack_req)
        self.assertIn("t5-ack-mandatory-override", notes)

    def test_t5_ack_defaults_to_true_when_omitted(self):
        ack_req, notes = enforce_t5_ack_policy(
            effective_severity=5,
            requested_ack=None,
        )
        self.assertTrue(ack_req)

    def test_quiet_persistent_requires_ack(self):
        ack_req, notes = enforce_t5_ack_policy(
            effective_severity=3,
            requested_ack=None,
            presentation="quiet-persistent",
        )
        self.assertTrue(ack_req)

    def test_lower_tier_preserves_sender_ack_preference(self):
        ack_req, _ = enforce_t5_ack_policy(effective_severity=4, requested_ack=True)
        self.assertTrue(ack_req)

        ack_req_false, _ = enforce_t5_ack_policy(effective_severity=4, requested_ack=False)
        self.assertFalse(ack_req_false)

        ack_req_none, _ = enforce_t5_ack_policy(effective_severity=4, requested_ack=None)
        self.assertFalse(ack_req_none)

    def test_unified_admission_policy(self):
        # Test combined hard-cap and T5 ack enforcement
        res = enforce_admission_policy(
            source="sub_service",
            max_tier=4,
            declared_severity=3,
            effective_severity=5,  # Attempted promotion to T5
            requested_ack=False,
            presentation="default",
            rules_applied=["rule-raise:5"],
        )
        # Should be clamped to 4 (so not T5, and ack_required reflects T4 default false)
        self.assertEqual(res.effective_severity, 4)
        self.assertFalse(res.ack_required)
        self.assertIn("hard-cap-enforced:4", res.notes)


class TestRulesValidation(unittest.TestCase):
    """Tests for startup validation of rules.yml."""

    def test_valid_rules_pass(self):
        valid_rules = [
            {"match": {"source": "noisy_service"}, "action": {"max_tier": 2}},
            {"match": {"title_contains": "disk"}, "action": {"min_tier": 4}},
            {"match": {"source": "muted_service"}, "action": {"mute": True}},
        ]
        issues = validate_rules_config(valid_rules)
        self.assertEqual([i for i in issues if i.is_error], [])

    def test_invalid_rules_flagged(self):
        invalid_rules = [
            {"match": {}, "action": {"max_tier": 2}},  # empty match
            {"match": {"source": "test"}, "action": {}},  # empty action
            {"match": {"source": "test"}, "action": {"max_tier": 6}},  # tier > 5
            {"match": {"source": "test"}, "action": {"min_tier": "not_an_int"}},  # bad int
        ]
        issues = validate_rules_config(invalid_rules)
        errors = [i for i in issues if i.is_error]
        self.assertEqual(len(errors), 4)

    def test_unauthorized_tier_inflation_detected(self):
        rules = [
            {"match": {"source": "low_priv_service"}, "action": {"min_tier": 5}},
        ]
        known_sources = {
            "low_priv_service": {"max_tier": 2},
        }
        issues = validate_rules_config(rules, known_sources=known_sources)
        warnings = [i for i in issues if not i.is_error]
        self.assertTrue(any("exceeds source max_tier" in w.message for w in warnings))


class TestFastAPIIntegrationSmoke(unittest.TestCase):
    """End-to-end HTTP smoke test using FastAPI TestClient and access policy dependencies."""

    def setUp(self):
        self.server_secret = "test-smoke-server-secret-9876543210"
        self.policy = AccessPolicy(
            keys_config=[
                {"key": "pub_key", "source": "test_publisher", "roles": ["publisher"], "max_tier": 5},
                {"key": "rend_key", "source": "test_renderer", "roles": ["renderer"], "max_tier": 1},
            ],
            server_secret=self.server_secret,
        )

        app = FastAPI()
        app.state.access_policy = self.policy

        @app.post("/v1/alert")
        def mock_publish(caller: CallerContext = Depends(require_permission(PERM_PUBLISH))):
            return {"status": "published", "source": caller.source}

        @app.get("/v1/alerts")
        def mock_list(caller: CallerContext = Depends(require_permission(PERM_READ))):
            return {"status": "alerts_list", "count": 0}

        @app.post("/v1/ack/{alert_id}")
        def mock_ack(alert_id: str, caller: CallerContext = Depends(require_permission(PERM_ACK, alert_id_param="alert_id"))):
            return {"status": "acked", "alert_id": alert_id, "by": caller.source}

        self.client = TestClient(app)

    def test_publish_route_auth_and_permission(self):
        # 1. Missing token -> 401
        r = self.client.post("/v1/alert")
        self.assertEqual(r.status_code, 401)

        # 2. Valid publisher key -> 200
        r = self.client.post("/v1/alert", headers={"Authorization": "Bearer pub_key"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "published")

        # 3. Renderer key attempting publish -> 403 Forbidden
        r = self.client.post("/v1/alert", headers={"Authorization": "Bearer rend_key"})
        self.assertEqual(r.status_code, 403)

    def test_list_alerts_route_auth_and_permission(self):
        # 1. Publisher attempting to list alerts -> 403 Forbidden
        r = self.client.get("/v1/alerts", headers={"Authorization": "Bearer pub_key"})
        self.assertEqual(r.status_code, 403)

        # 2. Renderer key -> 200
        r = self.client.get("/v1/alerts", headers={"Authorization": "Bearer rend_key"})
        self.assertEqual(r.status_code, 200)

    def test_scoped_ack_route(self):
        alert_id = "smoke_alert_001"
        action_tok = self.policy.create_phone_action_token(alert_id)

        # 1. Scoped token can ack its designated alert
        r = self.client.post(
            f"/v1/ack/{alert_id}",
            headers={"Authorization": f"Bearer {action_tok}"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "acked")

        # 2. Scoped token via query parameter (for phone one-tap Action)
        r = self.client.post(f"/v1/ack/{alert_id}?action_token={action_tok}")
        self.assertEqual(r.status_code, 200)

        # 3. Scoped token cannot ack another alert
        r = self.client.post(
            "/v1/ack/another_alert_id",
            headers={"Authorization": f"Bearer {action_tok}"},
        )
        self.assertEqual(r.status_code, 403)


if __name__ == "__main__":
    unittest.main()
