"""Access control and security policy module for Klaxon.

Implements:
1. Reusable least-privilege publish/read/ack permissions and role-based access control (RBAC).
2. Per-alert expiring action and detail tokens with a server-only secret and purpose binding.
3. Final tier hard-cap enforcement and mandatory Tier-5 acknowledgement policy.
4. Fail-closed validation for configuration, tokens, and admission requests.
5. Integration interfaces and dependency factories for FastAPI.

References:
- docs/access-rollout.md
- deploy/CONTRACT.md
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from fastapi import Depends, HTTPException, Request, status

log = logging.getLogger("klaxon.access_policy")

# ---------------------------------------------------------------------------
# Constants and Permissions
# ---------------------------------------------------------------------------

# Canonical permission constants
PERM_PUBLISH = "publish"
PERM_READ = "read"
PERM_ACK = "ack"
PERM_DETAIL = "detail"
PERM_ADMIN = "admin"

ALL_PERMISSIONS = {
    PERM_PUBLISH,
    PERM_READ,
    PERM_ACK,
    PERM_DETAIL,
    PERM_ADMIN,
}

# Purpose bindings for scoped, per-alert expiring tokens
PURPOSE_ACK = "ack"
PURPOSE_DETAIL = "detail"
ALLOWED_PURPOSES = {PURPOSE_ACK, PURPOSE_DETAIL}

# Standard role mapping definitions
STANDARD_ROLE_PERMISSIONS: dict[str, set[str]] = {
    "publisher": {PERM_PUBLISH},
    "renderer": {PERM_READ, PERM_ACK},
    "phone_action": {PERM_ACK},
    "detail_viewer": {PERM_DETAIL},
    "operator": {PERM_PUBLISH, PERM_READ, PERM_ACK, PERM_ADMIN},
    "admin": {PERM_PUBLISH, PERM_READ, PERM_ACK, PERM_ADMIN},
}

# Token format version identifier
TOKEN_VERSION = "kx1"

# Default TTLs (in seconds)
DEFAULT_DETAIL_TTL_SECONDS = 7 * 86400  # 7 days
DEFAULT_ACK_TTL_SECONDS = 2 * 86400     # 48 hours
MAX_TOKEN_TTL_SECONDS = 30 * 86400      # 30 days maximum allowed TTL
CLOCK_SKEW_TOLERANCE_SECONDS = 60       # 60s tolerance for slight clock drift
MIN_SERVER_SECRET_LENGTH = 16

# What a keys.yml entry with no `roles`/`permissions` field could do before
# role-based access existed (any known key could publish, read and ack). The
# broker grants exactly this to such keys while allow_legacy_keys is on.
HISTORIC_KEY_PERMISSIONS = frozenset({PERM_PUBLISH, PERM_READ, PERM_ACK})


def server_secret_problem(server_secret: Optional[str]) -> Optional[str]:
    """Why this token secret cannot sign tokens, or None when it can."""
    if not server_secret:
        return "token secret is empty"
    if len(server_secret) < MIN_SERVER_SECRET_LENGTH:
        return f"token secret is shorter than {MIN_SERVER_SECRET_LENGTH} characters"
    return None


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class CallerContext:
    """Represents an authenticated caller and their verified authorization bounds."""
    source: str
    roles: set[str]
    permissions: set[str]
    max_tier: int = 3
    key_fingerprint: str = ""
    is_scoped_token: bool = False
    scoped_alert_id: Optional[str] = None
    scoped_purpose: Optional[str] = None
    expires_at: Optional[int] = None

    def has_permission(self, permission: str, target_alert_id: Optional[str] = None) -> bool:
        """Evaluates whether this caller holds the permission, respecting alert scoping."""
        if permission not in self.permissions:
            return False
        if self.is_scoped_token:
            if target_alert_id is None or target_alert_id != self.scoped_alert_id:
                return False
        return True


@dataclasses.dataclass(frozen=True)
class TokenValidationResult:
    """Outcome of validating a scoped expiring token."""
    valid: bool
    alert_id: Optional[str] = None
    purpose: Optional[str] = None
    expires_at: Optional[int] = None
    error_reason: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class PolicyEnforcementResult:
    """Outcome of applying final hard-caps and mandatory ack policies."""
    effective_severity: int
    ack_required: bool
    notes: list[str]
    suppressed: bool = False


# ---------------------------------------------------------------------------
# Token Generation and Verification (Purpose-bound, Expiring)
# ---------------------------------------------------------------------------

def _constant_time_compare(val_a: str, val_b: str) -> bool:
    """Constant-time string comparison to prevent timing side channels."""
    return hmac.compare_digest(val_a.encode("utf-8"), val_b.encode("utf-8"))


def generate_server_secret(length_bytes: int = 32) -> str:
    """Generates a cryptographically strong server-only secret hex string."""
    return secrets.token_hex(length_bytes)


def create_scoped_token(
    server_secret: str,
    alert_id: str,
    purpose: str,
    ttl_seconds: int = DEFAULT_DETAIL_TTL_SECONDS,
    now_epoch: Optional[int] = None,
) -> str:
    """Creates a purpose-bound, expiring, tamper-proof token for a single alert.

    Token layout:
      kx1.<purpose>.<alert_id>.<exp_epoch>.<hmac_signature>

    Purpose binding ensures a token minted for 'detail' cannot be used for 'ack',
    and alert binding ensures a token cannot access or silence any other alert.
    """
    if server_secret_problem(server_secret):
        raise ValueError(f"server_secret must be a strong secret of at least "
                         f"{MIN_SERVER_SECRET_LENGTH} characters")
    if not alert_id or not re.match(r"^[A-Za-z0-9_-]{1,64}$", alert_id):
        raise ValueError(f"invalid alert_id format: {alert_id!r}")
    if purpose not in ALLOWED_PURPOSES:
        raise ValueError(f"unknown token purpose {purpose!r}; allowed: {sorted(ALLOWED_PURPOSES)}")

    now = int(now_epoch if now_epoch is not None else time.time())
    ttl = max(1, min(int(ttl_seconds), MAX_TOKEN_TTL_SECONDS))
    exp = now + ttl

    payload = f"{TOKEN_VERSION}.{purpose}.{alert_id}.{exp}"
    signature = hmac.new(
        server_secret.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return f"{payload}.{signature}"


def verify_scoped_token(
    server_secret: str,
    token: str,
    expected_alert_id: str,
    expected_purpose: str,
    now_epoch: Optional[int] = None,
) -> TokenValidationResult:
    """Verifies a scoped expiring token in constant time.

    Fails closed on any structure error, purpose mismatch, alert mismatch,
    expired timestamp, or invalid cryptographic signature.
    """
    if not server_secret:
        return TokenValidationResult(valid=False, error_reason="server_secret_not_configured")
    if not token or not isinstance(token, str):
        return TokenValidationResult(valid=False, error_reason="missing_or_invalid_token")

    parts = token.strip().split(".")
    if len(parts) != 5:
        return TokenValidationResult(valid=False, error_reason="malformed_token_structure")

    version, purpose, alert_id, exp_str, signature = parts
    if version != TOKEN_VERSION:
        return TokenValidationResult(valid=False, error_reason=f"unsupported_token_version:{version}")

    try:
        exp = int(exp_str)
    except ValueError:
        return TokenValidationResult(valid=False, error_reason="malformed_expiration_timestamp")

    # Constant-time signature verification before inspecting contents
    expected_payload = f"{version}.{purpose}.{alert_id}.{exp}"
    expected_sig = hmac.new(
        server_secret.encode("utf-8"),
        expected_payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not _constant_time_compare(signature, expected_sig):
        return TokenValidationResult(valid=False, error_reason="invalid_signature")

    # Purpose binding check
    if purpose != expected_purpose:
        return TokenValidationResult(
            valid=False,
            alert_id=alert_id,
            purpose=purpose,
            expires_at=exp,
            error_reason=f"purpose_mismatch:expected_{expected_purpose}_got_{purpose}",
        )

    # Alert ID binding check
    if alert_id != expected_alert_id:
        return TokenValidationResult(
            valid=False,
            alert_id=alert_id,
            purpose=purpose,
            expires_at=exp,
            error_reason="alert_id_mismatch",
        )

    # Expiration check with bounded clock-skew tolerance
    current_time = int(now_epoch if now_epoch is not None else time.time())
    if current_time > (exp + CLOCK_SKEW_TOLERANCE_SECONDS):
        return TokenValidationResult(
            valid=False,
            alert_id=alert_id,
            purpose=purpose,
            expires_at=exp,
            error_reason=f"token_expired:exp={exp},now={current_time}",
        )

    return TokenValidationResult(
        valid=True,
        alert_id=alert_id,
        purpose=purpose,
        expires_at=exp,
    )


# ---------------------------------------------------------------------------
# Policy Enforcement: Hard-Caps and Mandatory T5 Acknowledgement
# ---------------------------------------------------------------------------

def enforce_tier_hard_cap(
    source: str,
    max_tier: int,
    effective_severity: int,
    rules_applied: list[str],
    operator_override: bool = False,
) -> tuple[int, list[str]]:
    """Enforces source max_tier hard-cap after all routing rules have completed.

    Addresses Review Finding 4: ordinary routing rules (such as rule-raise)
    must NOT elevate severity beyond the source's configured max_tier unless
    an authorized operator override is explicitly set.
    """
    applied = list(rules_applied)
    capped_severity = effective_severity

    if capped_severity > max_tier:
        if operator_override:
            applied.append(f"operator-override-allowed:{capped_severity}>{max_tier}")
        else:
            capped_severity = max_tier
            applied.append(f"hard-cap-enforced:{max_tier}")

    # Safety clamp: severity must remain strictly in [1, 5]
    capped_severity = max(1, min(5, capped_severity))
    return capped_severity, applied


def enforce_t5_ack_policy(
    effective_severity: int,
    requested_ack: Optional[bool],
    presentation: str = "default",
    allow_explicit_opt_out: bool = False,
) -> tuple[bool, list[str]]:
    """Enforces the mandatory acknowledgement policy for critical tiers.

    Addresses Review Finding 4:
    - Tier 5 (emergency siren / call) requires mandatory acknowledgement. Senders
      cannot opt-out unless an explicit, authorized contract override is specified.
    - Quiet-persistent presentation (effective Tier 3) always requires acknowledgement.
    - Lower tiers default to unacknowledged unless explicitly requested.
    """
    notes: list[str] = []

    if effective_severity == 5:
        if requested_ack is False:
            if allow_explicit_opt_out:
                notes.append("t5-ack-opt-out-authorized")
                return False, notes
            else:
                # Fail-closed to mandatory ack for Tier 5
                notes.append("t5-ack-mandatory-override")
                return True, notes
        return True, notes

    if presentation == "quiet-persistent":
        return True, notes

    if requested_ack is not None:
        return bool(requested_ack), notes

    return False, notes


def enforce_admission_policy(
    source: str,
    max_tier: int,
    declared_severity: int,
    effective_severity: int,
    requested_ack: Optional[bool],
    presentation: str = "default",
    rules_applied: Optional[list[str]] = None,
    operator_override: bool = False,
) -> PolicyEnforcementResult:
    """Unified admission policy check executed after rule evaluation.

    Applies:
    1. Hard-cap clamping to source max_tier.
    2. Mandatory acknowledgement on effective Tier 5 and quiet-persistent.
    3. Fail-closed clamping to canonical severity range [1, 5].
    """
    applied = list(rules_applied or [])

    # 1. Enforce hard-cap
    eff_capped, applied = enforce_tier_hard_cap(
        source=source,
        max_tier=max_tier,
        effective_severity=effective_severity,
        rules_applied=applied,
        operator_override=operator_override,
    )

    # 2. Enforce T5 / quiet ack policy
    final_ack, ack_notes = enforce_t5_ack_policy(
        effective_severity=eff_capped,
        requested_ack=requested_ack,
        presentation=presentation,
    )
    applied.extend(ack_notes)

    return PolicyEnforcementResult(
        effective_severity=eff_capped,
        ack_required=final_ack,
        notes=applied,
        suppressed=False,
    )


# ---------------------------------------------------------------------------
# Configuration Validation
# ---------------------------------------------------------------------------

class RuleValidationIssue:
    def __init__(self, index: int, message: str, is_error: bool = False):
        self.index = index
        self.message = message
        self.is_error = is_error

    def __repr__(self) -> str:
        level = "ERROR" if self.is_error else "WARN"
        return f"[{level} rule #{self.index}] {self.message}"


def validate_rules_config(
    rules: list[dict[str, Any]],
    known_sources: Optional[dict[str, dict[str, Any]]] = None,
) -> list[RuleValidationIssue]:
    """Validates rules.yml on startup to catch configuration bugs before admission.

    Checks:
    - Rule structure (dict, match dict, action dict).
    - Tier ranges (integers 1..5).
    - Match specifications (source, title_contains).
    - Unchecked tier escalations above source caps without operator_override.
    """
    issues: list[RuleValidationIssue] = []
    if not isinstance(rules, list):
        issues.append(RuleValidationIssue(-1, "rules configuration root must be a list", is_error=True))
        return issues

    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            issues.append(RuleValidationIssue(idx, f"rule must be a dict, got {type(rule).__name__}", is_error=True))
            continue

        match = rule.get("match")
        action = rule.get("action")

        if not isinstance(match, dict) or not match:
            issues.append(RuleValidationIssue(idx, "rule must have a non-empty 'match' dictionary", is_error=True))

        if not isinstance(action, dict) or not action:
            issues.append(RuleValidationIssue(idx, "rule must have a non-empty 'action' dictionary", is_error=True))
            continue

        for tier_key in ("max_tier", "min_tier"):
            if tier_key in action:
                val = action[tier_key]
                try:
                    int_val = int(val)
                    if int_val < 1 or int_val > 5:
                        issues.append(RuleValidationIssue(idx, f"action.{tier_key} must be 1..5, got {val}", is_error=True))
                except (ValueError, TypeError):
                    issues.append(RuleValidationIssue(idx, f"action.{tier_key} must be an integer, got {val!r}", is_error=True))

        # Check for potential unauthorized source tier inflation
        if known_sources and match and "source" in match and "min_tier" in action:
            src_name = match["source"]
            if src_name in known_sources:
                src_cap = known_sources[src_name].get("max_tier", 3)
                try:
                    rule_min = int(action["min_tier"])
                    if rule_min > src_cap and not action.get("operator_override"):
                        issues.append(
                            RuleValidationIssue(
                                idx,
                                f"rule raises source {src_name!r} to min_tier {rule_min} "
                                f"which exceeds source max_tier {src_cap}; will be clamped unless operator_override=true",
                                is_error=False,
                            )
                        )
                except (ValueError, TypeError):
                    pass

    return issues


# ---------------------------------------------------------------------------
# AccessPolicy Engine
# ---------------------------------------------------------------------------

class AccessPolicy:
    """Manages credentials, least-privilege role permissions, and token validation."""

    def __init__(
        self,
        keys_config: Optional[list[dict[str, Any]]] = None,
        server_secret: Optional[str] = None,
        allow_legacy_keys: bool = True,
        legacy_ack_key: Optional[str] = None,
        legacy_permissions: Optional[Set[str]] = None,
    ):
        self.server_secret: str = server_secret or ""
        self.allow_legacy_keys: bool = allow_legacy_keys
        self.legacy_ack_key: Optional[str] = legacy_ack_key
        # None: infer least privilege from the source name. A set: grant exactly
        # these to keys with no roles/permissions field (rollout compatibility).
        self.legacy_permissions: Optional[Set[str]] = (
            None if legacy_permissions is None else set(legacy_permissions) & ALL_PERMISSIONS)
        self._keys_by_token: dict[str, CallerContext] = {}
        self._sources_meta: dict[str, dict[str, Any]] = {}

        if keys_config:
            self.load_keys(keys_config)

    def load_keys(self, keys_entries: list[dict[str, Any]]) -> None:
        """Parses and indexes API keys with least-privilege roles."""
        self._keys_by_token.clear()
        self._sources_meta.clear()

        for entry in keys_entries:
            key = entry.get("key")
            source = entry.get("source", "unknown")
            max_tier = int(entry.get("max_tier", 3))

            # Store source meta for startup rule cross-validation
            self._sources_meta[source] = {"max_tier": max_tier}

            if not key:
                continue

            # Determine permissions and roles
            roles: set[str] = set()
            permissions: set[str] = set()

            raw_roles = entry.get("roles")
            raw_perms = entry.get("permissions")

            if raw_roles:
                for r in raw_roles:
                    roles.add(str(r))
                    if r in STANDARD_ROLE_PERMISSIONS:
                        permissions.update(STANDARD_ROLE_PERMISSIONS[r])
            if raw_perms:
                for p in raw_perms:
                    if p in ALL_PERMISSIONS:
                        permissions.add(str(p))

            # Legacy fallback only for an entry with NO roles/permissions field.
            # An explicit empty list means "no permissions", never legacy.
            if raw_roles is None and raw_perms is None and self.allow_legacy_keys:
                if self.legacy_permissions is not None:
                    roles = {"legacy"}
                    permissions = set(self.legacy_permissions)
                elif source == "renderer":
                    roles = {"renderer"}
                    permissions = {PERM_READ, PERM_ACK}
                else:
                    roles = {"publisher"}
                    permissions = {PERM_PUBLISH}

            # Create SHA-256 fingerprint for logging without exposing raw secret
            fp = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]

            self._keys_by_token[key] = CallerContext(
                source=source,
                roles=roles,
                permissions=permissions,
                max_tier=max_tier,
                key_fingerprint=fp,
                is_scoped_token=False,
            )

    def authenticate_token(self, supplied_token: str) -> CallerContext:
        """Authenticates a bearer token or scoped token fail-closed."""
        if not supplied_token or not isinstance(supplied_token, str):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing authentication token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        supplied_token = supplied_token.strip()

        # 1. Check if token matches a registered API key in constant time
        for registered_key, context in self._keys_by_token.items():
            if _constant_time_compare(supplied_token, registered_key):
                return context

        # 2. Check if token is a scoped per-alert expiring token
        if supplied_token.startswith(f"{TOKEN_VERSION}."):
            parts = supplied_token.split(".")
            if len(parts) == 5:
                _, purpose, alert_id, exp_str, _ = parts
                if self.server_secret:
                    res = verify_scoped_token(
                        server_secret=self.server_secret,
                        token=supplied_token,
                        expected_alert_id=alert_id,
                        expected_purpose=purpose,
                    )
                    if res.valid:
                        perms = {PERM_ACK} if purpose == PURPOSE_ACK else {PERM_DETAIL}
                        role = "phone_action" if purpose == PURPOSE_ACK else "detail_viewer"
                        return CallerContext(
                            source=f"scoped:{purpose}",
                            roles={role},
                            permissions=perms,
                            max_tier=1,
                            key_fingerprint=f"scoped:{alert_id[:8]}",
                            is_scoped_token=True,
                            scoped_alert_id=alert_id,
                            scoped_purpose=purpose,
                            expires_at=res.expires_at,
                        )
                    else:
                        log.warning("scoped token validation failed: %s", res.error_reason)
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"invalid or expired scoped token: {res.error_reason}",
                        )

        # 3. Deny unknown credential fail-closed
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    def authorize(
        self,
        caller: CallerContext,
        required_permission: str,
        target_alert_id: Optional[str] = None,
    ) -> None:
        """Enforces that the caller holds the required permission fail-closed."""
        if not caller.has_permission(required_permission, target_alert_id):
            log.warning(
                "Access denied for source=%r (roles=%r) attempting %r on alert=%r",
                caller.source,
                sorted(caller.roles),
                required_permission,
                target_alert_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"insufficient permissions: required {required_permission!r}",
            )

    def create_phone_action_token(self, alert_id: str, ttl_seconds: int = DEFAULT_ACK_TTL_SECONDS) -> str:
        """Creates an expiring scoped token for the phone STOP / Dismiss action."""
        if not self.server_secret:
            raise RuntimeError("server_secret is required to generate phone action tokens")
        return create_scoped_token(
            server_secret=self.server_secret,
            alert_id=alert_id,
            purpose=PURPOSE_ACK,
            ttl_seconds=ttl_seconds,
        )

    def create_detail_token(self, alert_id: str, ttl_seconds: int = DEFAULT_DETAIL_TTL_SECONDS) -> str:
        """Creates an expiring scoped token for the /v1/detail/{id} view."""
        if not self.server_secret:
            raise RuntimeError("server_secret is required to generate detail tokens")
        return create_scoped_token(
            server_secret=self.server_secret,
            alert_id=alert_id,
            purpose=PURPOSE_DETAIL,
            ttl_seconds=ttl_seconds,
        )


# ---------------------------------------------------------------------------
# FastAPI Dependency Factories & Integration Interfaces
# ---------------------------------------------------------------------------

_BEARER_PATTERN = re.compile(r"^Bearer\s+(\S+)$", re.IGNORECASE)


def extract_bearer_token(request: Request) -> Optional[str]:
    """Bearer credential from the Authorization header, or a scoped token from
    the 'token'/'action_token' query parameter.

    API keys are accepted only in the header: a URL ends up in access logs,
    browser history and proxies. Only scoped, expiring, single-alert tokens
    (``kx1.``) may travel in a URL.
    """
    header = request.headers.get("authorization", "")
    m = _BEARER_PATTERN.match(header.strip())
    if m:
        return m.group(1)

    query_token = (request.query_params.get("token") or request.query_params.get("action_token") or "").strip()
    if query_token.startswith(f"{TOKEN_VERSION}."):
        return query_token

    return None


def get_policy_from_request(request: Request) -> AccessPolicy:
    """Retrieves or defaults the AccessPolicy instance from application state."""
    policy = getattr(request.app.state, "access_policy", None)
    if policy is None:
        # Fallback to standalone policy initialized from environment
        server_secret = os.environ.get("KLAXON_TOKEN_SECRET", "")
        policy = AccessPolicy(server_secret=server_secret)
        request.app.state.access_policy = policy
    return policy


def require_permission(
    permission: str,
    alert_id_param: Optional[str] = "alert_id",
) -> Callable:
    """FastAPI dependency factory enforcing least-privilege permissions.

    Example:
        @app.post("/v1/alert")
        def post_alert(caller: CallerContext = Depends(require_permission(PERM_PUBLISH))):
            ...

        @app.post("/v1/ack/{alert_id}")
        def ack_alert(alert_id: str, caller: CallerContext = Depends(require_permission(PERM_ACK))):
            ...
    """
    def _dependency(request: Request) -> CallerContext:
        token = extract_bearer_token(request)
        policy = get_policy_from_request(request)
        caller = policy.authenticate_token(token)

        target_alert_id = None
        if alert_id_param:
            target_alert_id = request.path_params.get(alert_id_param) or request.query_params.get(alert_id_param)

        policy.authorize(caller, permission, target_alert_id)
        return caller

    return _dependency


# ---------------------------------------------------------------------------
# Documentation & Integration Examples
# ---------------------------------------------------------------------------

"""
INTEGRATION INTERFACE EXAMPLES
------------------------------

To integrate this module into the central broker (`broker/klaxon_broker.py`):

1. Initialization:
   In `broker/klaxon_broker.py`:
   ```python
   from broker.access_policy import (
       AccessPolicy,
       PERM_PUBLISH,
       PERM_READ,
       PERM_ACK,
       PERM_DETAIL,
       enforce_admission_policy,
       validate_rules_config,
   )

   # Load server-only secret from file or environment
   token_secret = _read_secret(c.get("token_secret_file")) or os.environ.get("KLAXON_TOKEN_SECRET")
   access_policy = AccessPolicy(
       keys_config=_read_yaml(CONFIG_DIR / "keys.yml").get("keys", []),
       server_secret=token_secret,
       allow_legacy_keys=True,
   )
   app.state.access_policy = access_policy

   # Startup validation
   rule_issues = validate_rules_config(cfg.rules, access_policy._sources_meta)
   for issue in rule_issues:
       if issue.is_error:
           log.error("Rule validation issue: %s", issue)
       else:
           log.warning("Rule validation warning: %s", issue)
   ```

2. Scoped Action & Detail Links:
   In `resolved_action`:
   ```python
   # Replace reusable ack_key signing with expiring scoped token
   if cfg.public_ack_base and access_policy.server_secret:
       detail_tok = access_policy.create_detail_token(alert_id, ttl_seconds=7*86400)
       return f"{cfg.public_ack_base}/v1/detail/{alert_id}?token={detail_tok}", "View details"
   ```

   In `publish_ntfy`:
   ```python
   # Phone STOP action carries scoped expiring token limited strictly to this alert_id
   if ack and cfg.public_ack_base and access_policy.server_secret:
       action_tok = access_policy.create_phone_action_token(alert_id, ttl_seconds=2*86400)
       headers["Actions"] = (
           f"http, {'STOP ALARM' if sev == 5 else 'Dismiss'}, "
           f"{cfg.public_ack_base}/v1/ack/{alert_id}?action_token={action_tok}, "
           f"method=POST, clear=true"
       )
   ```

3. Post Alert Endpoint:
   ```python
   @app.post("/v1/alert")
   def post_alert(alert: AlertIn, caller: CallerContext = Depends(require_permission(PERM_PUBLISH))):
       source = caller.source
       eff, muted, applied = apply_rules(source, caller.max_tier, alert.severity, alert.title)

       # Apply final tier hard-cap and T5 mandatory ack policy
       policy_result = enforce_admission_policy(
           source=source,
           max_tier=caller.max_tier,
           declared_severity=alert.severity,
           effective_severity=eff,
           requested_ack=alert.ack_required,
           presentation=presentation,
           rules_applied=applied,
       )
       eff = policy_result.effective_severity
       ack = policy_result.ack_required
       applied = policy_result.notes
       ...
   ```

4. Ack Endpoint:
   ```python
   @app.post("/v1/ack/{alert_id}")
   def ack_alert(alert_id: str, caller: CallerContext = Depends(require_permission(PERM_ACK))):
       ...
   ```

5. Detail Endpoint:
   ```python
   @app.get("/v1/detail/{alert_id}", response_class=HTMLResponse)
   def alert_detail(alert_id: str, token: str = ""):
       # Verify scoped expiring token in constant time
       res = verify_scoped_token(access_policy.server_secret, token, alert_id, "detail")
       if not res.valid:
           raise HTTPException(403, f"invalid or expired detail link: {res.error_reason}")
       ...
   ```
"""
