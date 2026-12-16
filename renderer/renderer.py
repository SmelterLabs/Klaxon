"""Klaxon PC renderer.

Subscribes to the ntfy SSE feed published by the Klaxon broker and renders
alerts per the pinned contract (deploy/CONTRACT.md):

    5  centered topmost window, red header, looping siren until Acknowledge
       (Acknowledge -> POST {broker}/v1/ack/{id}, non-fatal)
    4  bottom-right topmost popup, one chime, persists until Dismiss
    3  Windows toast with sound, or explicitly quiet persistent panel
    2  silent Windows toast

Idle = invisible; tray icon only.  Runs under pythonw (no console; logging
only, no print()).  tkinter windows are created on the main thread only —
the SSE thread and tray thread feed a queue drained by the tk mainloop.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import math
import os
import queue
import threading
import time
import wave
import webbrowser
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote, unquote, urlsplit

import requests
import tkinter as tk

APP_NAME = "Klaxon"
SCRIPT_DIR = Path(__file__).resolve().parent

# Colors / style (fixed dark theme per spec)
BG = "#1e1f24"
BG_ALT = "#26272e"
FG = "#e8e8ea"
FG_DIM = "#9a9aa3"
RED = "#d64545"        # tier 5 accent
AMBER = "#e6a23c"      # tier 4 accent
BLUE = "#7da6c6"       # quiet persistent accent
GREEN = "#2ea043"      # completed action accent
FONT = "Segoe UI"

# Queue sentinel used to shut the mainloop down from another thread.
_EXIT = object()


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #

@dataclass
class Alert:
    severity: int
    title: str
    body: str = ""
    tags: list[str] = field(default_factory=list)
    click: Optional[str] = None
    broker_id: Optional[str] = None
    ack_required: bool = False
    ts: float = field(default_factory=time.time)
    presentation: str = "default"
    action_label: str = "Open"
    group_key: Optional[str] = None
    items: list[dict[str, Any]] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)
    rich_notice: bool = False

    @classmethod
    def from_ntfy(cls, msg: dict[str, Any]) -> "Alert":
        """Build an Alert from an ntfy SSE message JSON object."""
        tags = list(msg.get("tags") or [])
        markers = {"kx-quiet-persistent", "kx-escalated", "kx-rich"}
        broker_id = next((t[3:] for t in tags if t.startswith("kx-") and t not in markers), None)
        # A broker escalation re-publishes an unacked tier 5 at a lower ntfy
        # priority (the phone's audible channel); on the desktop it is still tier 5.
        if "kx-quiet-persistent" in tags:
            severity = 3
        elif "kx-escalated" in tags:
            severity = 5
        else:
            severity = int(msg.get("priority") or 3)
        return cls(
            severity=severity,
            title=str(msg.get("title") or ""),
            body=str(msg.get("message") or ""),
            tags=tags,
            click=msg.get("click") or None,
            broker_id=broker_id,
            ack_required="ack" in tags,
            ts=float(msg.get("time") or time.time()),
            presentation="quiet-persistent" if "kx-quiet-persistent" in tags else "default",
            action_label=next((unquote(t[13:]) for t in tags if t.startswith("action-label-")), "Open"),
            group_key=next((unquote(t[10:]) for t in tags if t.startswith("group-key-")), None),
            rich_notice="kx-rich" in tags,
        )

    @classmethod
    def from_broker(cls, entry: dict[str, Any]) -> "Alert":
        """Build an Alert from a broker /v1/alerts or /v1/events JSON entry."""
        severity = int(entry.get("severity_effective") or entry.get("sev_effective") or 3)
        presentation = str(entry.get("presentation") or "default")
        return cls(
            severity=severity,
            title=str(entry.get("title") or ""),
            body=str(entry.get("body") or ""),
            click=entry.get("click_url") or None,
            broker_id=str(entry.get("id") or "") or None,
            ack_required=bool(entry.get("ack_required")),
            ts=parse_broker_ts(entry.get("ts")),
            presentation=presentation,
            action_label=str(entry.get("action_label") or "Open"),
            group_key=entry.get("group_key") or None,
            items=list(entry.get("items") or []),
            actions=list(entry.get("actions") or []),
        )


# --------------------------------------------------------------------------- #
# Config / logging / data dirs
# --------------------------------------------------------------------------- #

def _program_data_dir() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / APP_NAME


def resolve_data_dir() -> Path:
    """%ProgramData%\\Klaxon if writable, else the script directory."""
    pd = _program_data_dir()
    try:
        (pd / "logs").mkdir(parents=True, exist_ok=True)
        probe = pd / "logs" / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return pd
    except OSError:
        local = SCRIPT_DIR
        (local / "logs").mkdir(parents=True, exist_ok=True)
        return local


def setup_logging(data_dir: Optional[Path] = None) -> tuple[logging.Logger, Path]:
    """Rotating file logger (1 MB x 3). Returns (logger, log_file_path)."""
    data_dir = data_dir or resolve_data_dir()
    log_path = data_dir / "logs" / "renderer.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(APP_NAME)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.handlers.RotatingFileHandler(
            log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        )
        logger.addHandler(handler)
    return logger, log_path


def load_config() -> dict[str, Any]:
    """renderer.yml from %ProgramData%\\Klaxon, else next to the script."""
    import yaml

    for candidate in (_program_data_dir() / "renderer.yml",
                      SCRIPT_DIR / "renderer.yml"):
        if candidate.is_file():
            with open(candidate, "r", encoding="utf-8") as fh:
                cfg = yaml.safe_load(fh) or {}
            cfg["_config_path"] = str(candidate)
            return cfg
    raise FileNotFoundError(
        f"No renderer.yml found in {_program_data_dir()} or {SCRIPT_DIR}"
    )


def resolve_broker_key(cfg: dict[str, Any], data_dir: Optional[Path] = None) -> str:
    """Resolve broker API key from inline config, configured key file, or default data dir."""
    inline = str(cfg.get("broker_key") or "").strip()
    if inline:
        return inline
    candidates: list[Path] = []
    explicit = str(cfg.get("broker_key_file") or "").strip()
    if explicit:
        candidates.append(Path(explicit))
    base_dir = data_dir or _program_data_dir()
    candidates.extend([base_dir / "renderer.key", base_dir / "pc.key", SCRIPT_DIR / "pc.key"])
    for path in candidates:
        if path.is_file():
            val = path.read_text(encoding="utf-8").strip()
            if val:
                return val
    return ""


# --------------------------------------------------------------------------- #
# Sound synthesis (stdlib wave + math)
# --------------------------------------------------------------------------- #

_SAMPLE_RATE = 22050


def _write_wav(path: Path, samples: list[float]) -> None:
    """Write mono 16-bit WAV from floats in [-1, 1]."""
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(_SAMPLE_RATE)
        frames = bytearray()
        for s in samples:
            v = max(-1.0, min(1.0, s))
            frames += int(v * 32767).to_bytes(2, "little", signed=True)
        wf.writeframes(bytes(frames))


def _synth_siren() -> list[float]:
    """Two-tone siren: 800/1100 Hz alternating every 0.25 s, 2 s, loopable."""
    seg_len = 0.25
    total = 2.0
    fade = int(0.005 * _SAMPLE_RATE)  # 5 ms edge fade, avoids clicks on loop
    out: list[float] = []
    n_segs = int(total / seg_len)
    seg_samples = int(seg_len * _SAMPLE_RATE)
    for seg in range(n_segs):
        freq = 800.0 if seg % 2 == 0 else 1100.0
        for i in range(seg_samples):
            amp = 0.6
            if i < fade:
                amp *= i / fade
            elif i > seg_samples - fade:
                amp *= (seg_samples - i) / fade
            out.append(amp * math.sin(2 * math.pi * freq * i / _SAMPLE_RATE))
    return out


def _synth_chime() -> list[float]:
    """Soft two-note ding: 660 Hz then 880 Hz with exponential decay."""
    total = 0.9
    n = int(total * _SAMPLE_RATE)
    out = [0.0] * n
    for start, freq in ((0.0, 660.0), (0.28, 880.0)):
        s0 = int(start * _SAMPLE_RATE)
        dur = int(0.6 * _SAMPLE_RATE)
        for i in range(dur):
            idx = s0 + i
            if idx >= n:
                break
            t = i / _SAMPLE_RATE
            out[idx] += 0.35 * math.exp(-t / 0.18) * math.sin(2 * math.pi * freq * t)
    return [max(-1.0, min(1.0, s)) for s in out]


def ensure_sounds(sound_dir: Optional[Path] = None) -> tuple[Path, Path]:
    """Create sounds/siren.wav and sounds/chime.wav if absent."""
    sound_dir = sound_dir or (SCRIPT_DIR / "sounds")
    sound_dir.mkdir(parents=True, exist_ok=True)
    siren = sound_dir / "siren.wav"
    chime = sound_dir / "chime.wav"
    if not siren.is_file():
        _write_wav(siren, _synth_siren())
    if not chime.is_file():
        _write_wav(chime, _synth_chime())
    return siren, chime


# --------------------------------------------------------------------------- #
# Broker client
# --------------------------------------------------------------------------- #

class BrokerClient:
    """Thin client for the Klaxon broker. Every call is non-fatal."""

    def __init__(self, base_url: str, key: str, logger: logging.Logger,
                 ack_path: Optional[Path] = None) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.key = key or ""
        self.log = logger
        self.ack_path = ack_path
        self._ack_lock = threading.Lock()
        self._pending_acks: set[str] = set()
        if ack_path and ack_path.exists():
            try:
                saved = json.loads(ack_path.read_text(encoding="utf-8"))
                if not isinstance(saved, list) or not all(isinstance(i, str) and i for i in saved):
                    raise ValueError("invalid acknowledgement queue")
                self._pending_acks = set(saved)
            except (OSError, ValueError):
                # A damaged local receipt must not disable every incoming alert.
                # Preserve evidence; broker replay may re-show a dismissed card.
                self.log.exception("acknowledgement queue unreadable; recovering from broker")
                try:
                    ack_path.rename(ack_path.with_name(ack_path.name + f".corrupt-{time.time_ns()}"))
                except OSError:
                    self.log.exception("cannot preserve damaged acknowledgement queue")

    def _save_acks(self) -> None:
        if self.ack_path:
            tmp = self.ack_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(sorted(self._pending_acks)), encoding="utf-8")
            os.replace(tmp, self.ack_path)

    def ack_later(self, broker_id: str) -> bool:
        """Durably queue before removing a persistent card."""
        with self._ack_lock:
            if broker_id in self._pending_acks:
                return True
            self._pending_acks.add(broker_id)
            try:
                self._save_acks()
            except OSError:
                self._pending_acks.discard(broker_id)
                self.log.exception("cannot save pending acknowledgement")
                return False
        return True

    def pending_ack(self, broker_id: str) -> bool:
        with self._ack_lock:
            return broker_id in self._pending_acks

    def flush_acks(self) -> None:
        with self._ack_lock:
            ids = list(self._pending_acks)
        for broker_id in ids:
            if self.ack(broker_id):
                with self._ack_lock:
                    self._pending_acks.discard(broker_id)
                    try:
                        self._save_acks()
                    except OSError:
                        self._pending_acks.add(broker_id)
                        self.log.exception("cannot save acknowledgement receipt")

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.key}"}

    def ack(self, broker_id: str) -> bool:
        """POST /v1/ack/{id}. Logs and swallows every failure."""
        if not self.configured:
            self.log.info("ack skipped (no broker configured): %s", broker_id)
            return False
        url = f"{self.base_url}/v1/ack/{broker_id}"
        try:
            r = requests.post(url, headers=self._headers(), timeout=5)
            if r.ok:
                self.log.info("acked %s", broker_id)
                return True
            else:
                self.log.warning("ack %s failed: HTTP %s %s",
                                 broker_id, r.status_code, r.text[:200])
        except requests.RequestException as exc:
            self.log.warning("ack %s failed: %s", broker_id, exc)
        return False

    def heartbeat(self, renderer_id: str) -> bool:
        """Optional POST /v1/renderer/heartbeat; old brokers may return 404/405.

        Bounded, non-fatal, and carries no alert bodies or credentials in JSON.
        Authorization uses the existing client header. Caller controls cadence.
        """
        if not self.configured:
            return False
        try:
            response = requests.post(f"{self.base_url}/v1/renderer/heartbeat",
                headers=self._headers(), json={"renderer_id": renderer_id, "version": 1}, timeout=5)
            if response.status_code in {404, 405}:
                return False
            response.raise_for_status()
            return True
        except requests.RequestException as exc:
            self.log.warning("renderer heartbeat failed (continuing): %s", exc)
            return False

    def fetch_alert(self, broker_id: str) -> Optional[dict[str, Any]]:
        if not self.configured or not broker_id:
            return None
        try:
            r = requests.get(f"{self.base_url}/v1/alerts/{quote(broker_id, safe='')}",
                             headers=self._headers(), timeout=5)
            r.raise_for_status()
            data = r.json()
            return data if isinstance(data, dict) else None
        except (requests.RequestException, ValueError):
            return None

    def hydrate_alert(self, alert: Alert) -> Alert:
        if not (alert.rich_notice and alert.broker_id and not alert.items and not alert.actions):
            return alert
        record = self.fetch_alert(alert.broker_id)
        if not record:
            return alert
        alert.body = str(record.get("body") or "")
        alert.items = list(record.get("items") or [])
        alert.actions = list(record.get("actions") or [])
        if record.get("click_url"):
            alert.click = record["click_url"]
        if record.get("action_label"):
            alert.action_label = record["action_label"]
        return alert

    def complete_item(self, broker_id: str, item_id: str,
                      result_url: Optional[str] = None) -> bool:
        if not self.configured or not broker_id or not item_id:
            return False
        url = f"{self.base_url}/v1/alerts/{quote(broker_id, safe='')}/items/{quote(item_id, safe='')}"
        try:
            r = requests.post(url, headers=self._headers(),
                              json={"completed": True, "result_url": result_url}, timeout=5)
            return r.ok
        except requests.RequestException as exc:
            self.log.warning("complete_item %s/%s failed: %s", broker_id, item_id, exc)
            return False

    def current_action(self, alert: Alert) -> str | None:
        record = self.fetch_alert(alert.broker_id or "")
        return (record.get("click_url") if record else None) or alert.click

    def fetch_open_alerts_checked(self) -> Optional[list[dict[str, Any]]]:
        """GET /v1/alerts?state=pending (or open). Returns None on transport/HTTP error."""
        if not self.configured:
            return None
        url = f"{self.base_url}/v1/alerts"
        try:
            alerts: list[dict[str, Any]] = []
            params: dict[str, Any] = {"state": "pending", "limit": 500}
            while True:
                r = requests.get(url, headers=self._headers(), params=params, timeout=10)
                # Deploy renderer first: old broker has no pending state.
                if r.status_code == 422 and params["state"] == "pending":
                    params["state"] = "open"
                    continue
                r.raise_for_status()
                page = r.json()
                alerts.extend(page.get("alerts") or [])
                cursor = page.get("next_cursor")
                if not cursor:
                    return alerts
                params["cursor"] = cursor
        except (requests.RequestException, ValueError) as exc:
            self.log.warning("startup backlog fetch failed (continuing): %s", exc)
            return None

    def fetch_open_alerts(self) -> list[dict[str, Any]]:
        """GET /v1/alerts?state=open. Returns [] on any failure."""
        return self.fetch_open_alerts_checked() or []


# --------------------------------------------------------------------------- #
# ntfy SSE listener
# --------------------------------------------------------------------------- #

class SseListener(threading.Thread):
    """Streams {ntfy_base_url}/{topic}/sse and forwards message events."""

    def __init__(
        self,
        base_url: str,
        topic: str,
        on_alert: Callable[[Alert], Any],
        logger: logging.Logger,
        username: str = "",
        password: str = "",
        token: str = "",
        state_path: Optional[Path] = None,
    ) -> None:
        super().__init__(name="klaxon-sse", daemon=True)
        self.base_url = base_url.rstrip("/")
        self.topic = topic
        self.on_alert = on_alert
        self.log = logger
        self.username = username
        self.password = password
        self.token = token
        self._stop = threading.Event()
        # The last ntfy message id we handled. Persisted so a renderer restart
        # (crash, reboot, 5-minute supervisor relaunch) resumes the stream
        # with since=<id> and picks up tier 2/3 toasts published while it was
        # down. The broker backlog only replays tier 4/5 and quiet cards.
        self._state_path = state_path
        self._last_id: Optional[str] = self._load_last_id()

    def stop(self) -> None:
        self._stop.set()

    def _load_last_id(self) -> Optional[str]:
        if not self._state_path:
            return None
        try:
            raw = self._state_path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return None
        except OSError as exc:
            self.log.warning("SSE resume state unreadable (%s); starting live", exc)
            return None
        # ntfy ids are short URL-safe tokens; anything else is damage.
        if raw and len(raw) <= 64 and raw.replace("_", "").replace("-", "").isalnum():
            return raw
        return None

    def _save_last_id(self) -> None:
        if not self._state_path or not self._last_id:
            return
        try:
            tmp = self._state_path.with_suffix(".tmp")
            tmp.write_text(self._last_id, encoding="utf-8")
            os.replace(tmp, self._state_path)
        except OSError as exc:
            self.log.warning("SSE resume state not saved: %s", exc)

    # -- connection loop ---------------------------------------------------- #

    def run(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                self._listen_once()
            except Exception as exc:  # noqa: BLE001 - reconnect on anything
                self.log.warning("SSE connection error: %s", exc)
            if self._stop.is_set():
                break
            # A connection that survived a while means the network is fine;
            # start the backoff ladder over.
            if time.monotonic() - started > 30:
                backoff = 1.0
            wait = min(backoff, 60.0)
            self.log.info("SSE reconnecting in %.0fs", wait)
            self._stop.wait(wait)
            backoff = min(backoff * 2, 60.0)

    def _listen_once(self) -> None:
        url = f"{self.base_url}/{self.topic}/sse"
        params: dict[str, str] = {}
        if self._last_id:
            params["since"] = self._last_id
        headers: dict[str, str] = {}
        auth = None
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        elif self.username:
            auth = (self.username, self.password)

        self.log.info("SSE connecting: %s (since=%s)", url,
                      self._last_id or "-")
        # Read timeout 90 s: ntfy keepalives arrive well inside that window,
        # so a silent-dead connection is detected and reconnected.
        with requests.get(url, stream=True, headers=headers, auth=auth,
                          params=params, timeout=(10, 90)) as r:
            r.raise_for_status()
            r.encoding = "utf-8"
            data_lines: list[str] = []
            for raw in r.iter_lines(decode_unicode=True):
                if self._stop.is_set():
                    return
                if raw is None:
                    continue
                if raw == "":                      # blank line = event boundary
                    self._dispatch("\n".join(data_lines))
                    data_lines = []
                elif raw.startswith(":"):          # SSE comment
                    continue
                elif raw.startswith("data:"):
                    data_lines.append(raw[5:].lstrip())
                # 'event:'/'id:' framing lines are ignored — the ntfy JSON
                # payload carries the authoritative event type and id.

    def _dispatch(self, payload: str) -> None:
        if not payload:
            return
        try:
            msg = json.loads(payload)
        except ValueError:
            self.log.warning("SSE non-JSON data ignored: %.120s", payload)
            return
        event = msg.get("event")
        if event != "message":                     # open / keepalive / etc.
            return
        if msg.get("id"):
            self._last_id = str(msg["id"])
        try:
            alert = Alert.from_ntfy(msg)
        except (TypeError, ValueError, AttributeError) as exc:
            # One malformed message must not drop the stream (which would
            # also reconnect past it and lose nothing more, but it costs the
            # backoff delay and hides the real cause in a "connection error").
            self.log.error("SSE message %s unusable (%s): %.200r",
                           msg.get("id"), exc, msg)
            self._save_last_id()
            return
        self.log.info("received alert tier=%s id=%s title=%r",
                      alert.severity, alert.broker_id, alert.title)
        try:
            self.on_alert(alert)
        finally:
            self._save_last_id()


class BrokerSseListener(threading.Thread):
    """Streams {broker_base_url}/v1/events directly with bearer auth (no separate ntfy port/token)."""

    def __init__(
        self,
        base_url: str,
        key: str,
        on_alert: Callable[[Alert], Any],
        logger: logging.Logger,
        on_ack: Optional[Callable[[str], Any]] = None,
        fallback_factory: Optional[Callable[[], SseListener]] = None,
    ) -> None:
        super().__init__(name="klaxon-broker-sse", daemon=True)
        self.base_url = base_url.rstrip("/")
        self.key = key
        self.on_alert = on_alert
        self.on_ack = on_ack
        self.log = logger
        self.fallback_factory = fallback_factory
        self._fallback: Optional[SseListener] = None
        self._stop = threading.Event()
        self._last_seq: Optional[int] = None

    def stop(self) -> None:
        self._stop.set()
        if self._fallback is not None:
            self._fallback.stop()

    def run(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                if self._listen_once() == "fallback":
                    return
            except Exception as exc:  # noqa: BLE001
                self.log.warning("broker SSE connection error: %s", exc)
            if self._stop.is_set():
                break
            if time.monotonic() - started > 30:
                backoff = 1.0
            wait = min(backoff, 60.0)
            self.log.info("broker SSE reconnecting in %.0fs", wait)
            self._stop.wait(wait)
            backoff = min(backoff * 2, 60.0)

    def _listen_once(self) -> Optional[str]:
        url = f"{self.base_url}/v1/events"
        params: dict[str, str] = {}
        if self._last_seq is not None:
            params["since"] = str(self._last_seq)
        headers = {"Authorization": f"Bearer {self.key}"}
        self.log.info("broker SSE connecting: %s (since=%s)", url, self._last_seq if self._last_seq is not None else "-")
        with requests.get(url, stream=True, headers=headers, params=params, timeout=(10, 90)) as r:
            if r.status_code in (401, 403, 404, 405) and self.fallback_factory is not None:
                log_fn = self.log.warning if r.status_code in (401, 403) else self.log.info
                log_fn("broker /v1/events unavailable (HTTP %s); falling back to ntfy SSE", r.status_code)
                self._fallback = self.fallback_factory()
                self._fallback.start()
                return "fallback"
            r.raise_for_status()
            r.encoding = "utf-8"
            data_lines: list[str] = []
            for raw in r.iter_lines(decode_unicode=True):
                if self._stop.is_set():
                    return None
                if raw is None:
                    continue
                line = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
                if line == "":
                    self._dispatch("\n".join(data_lines))
                    data_lines = []
                elif line.startswith(":"):
                    continue
                elif line.startswith("data:"):
                    data_lines.append(line[5:].lstrip())
        return None

    def _dispatch(self, payload: str) -> None:
        if not payload:
            return
        try:
            msg = json.loads(payload)
        except ValueError:
            self.log.warning("broker SSE non-JSON data ignored: %.120s", payload)
            return
        event = msg.get("event")
        seq_raw = msg.get("seq")
        if event == "open":
            if isinstance(seq_raw, int):
                if self._last_seq is None or seq_raw < self._last_seq:
                    self._last_seq = seq_raw
            return
        if isinstance(seq_raw, int):
            self._last_seq = seq_raw
        if event == "alert" and isinstance(msg.get("alert"), dict):
            try:
                alert = Alert.from_broker(msg["alert"])
            except (TypeError, ValueError, AttributeError) as exc:
                self.log.error("broker SSE alert unusable (%s): %.200r", exc, msg)
                return
            self.log.info("received broker alert tier=%s id=%s title=%r", alert.severity, alert.broker_id, alert.title)
            self.on_alert(alert)
        elif event == "ack" and msg.get("alert_id") and self.on_ack is not None:
            self.on_ack(str(msg["alert_id"]))


# --------------------------------------------------------------------------- #
# Renderer (tkinter, main thread)
# --------------------------------------------------------------------------- #

class RendererApp:
    """Owns the withdrawn tk root, the alert queue, and all rendering."""

    def __init__(
        self,
        siren_path: Path,
        chime_path: Path,
        broker: BrokerClient,
        logger: logging.Logger,
        sound_enabled: bool = True,
        test_auto_close_ms: Optional[int] = None,
        siren_timeout_s: int = 60,
        allowed_schemes: Optional[set[str]] = None,
    ) -> None:
        self.siren_path = siren_path
        self.chime_path = chime_path
        self.broker = broker
        self.log = logger
        self.sound_enabled = sound_enabled
        self.test_auto_close_ms = test_auto_close_ms
        # The siren must never blare unattended forever (nobody home to ack):
        # sound self-stops after this many seconds; the popup stays until acked.
        self.siren_timeout_s = siren_timeout_s
        self._siren_timer: Optional[str] = None
        self.allowed_schemes: set[str] = {"http", "https", "mailto"} | {
            str(s).strip().lower().rstrip(":") for s in (allowed_schemes or set()) if str(s).strip()
        }

        self.queue: "queue.Queue[Any]" = queue.Queue()
        self._tier4_windows: list[tk.Toplevel] = []
        self._tier4_closers: dict[str, Callable[[], None]] = {}
        self._tier5_closers: dict[str, Callable[[], None]] = {}
        self._tier5_open = 0
        self._siren_on = False
        self._toaster: Any = None
        self._seen_ids: set[str] = set()
        self._quiet_alerts: dict[str, Alert] = {}
        self._quiet_window: Optional[tk.Toplevel] = None

        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title(APP_NAME)

    # -- thread-safe entry points ------------------------------------------ #

    def submit(self, alert: Alert) -> bool:
        """Queue an alert for rendering. Safe from any thread."""
        if alert.broker_id and (alert.broker_id in self._seen_ids or self.broker.pending_ack(alert.broker_id)):
            return False
        self.queue.put(alert)
        return True

    def dismiss_remote(self, broker_id: str) -> None:
        """Close an active card already acknowledged on the broker (e.g. via phone). Safe from any thread."""
        if broker_id:
            self.queue.put(lambda bid=broker_id: self._close_remote_ack(bid))

    def reconcile_open_ids(self, open_ids: set[str]) -> None:
        """Close any active persistent cards whose broker_id is no longer open on the broker."""
        def _sync() -> None:
            active_ids = (
                set(self._tier5_closers.keys())
                | set(self._tier4_closers.keys())
                | {bid for bid in self._quiet_alerts.keys() if not bid.startswith(("local-", "kx-test-"))}
            )
            for bid in active_ids:
                if not bid.startswith("kx-test-") and bid not in open_ids:
                    self._close_remote_ack(bid)
        self.queue.put(_sync)

    def _close_remote_ack(self, broker_id: str) -> None:
        t5 = self._tier5_closers.pop(broker_id, None)
        if t5 is not None:
            t5()
        t4 = self._tier4_closers.pop(broker_id, None)
        if t4 is not None:
            t4()
        if broker_id in self._quiet_alerts:
            self._quiet_alerts.pop(broker_id, None)
            self._refresh_quiet()
            self.log.info("quiet alert closed after remote ack: %s", broker_id)

    def request_exit(self) -> None:
        """Ask the mainloop to shut down. Safe from any thread."""
        self.queue.put(_EXIT)

    # -- mainloop ----------------------------------------------------------- #

    def run(self) -> None:
        self.root.after(150, self._poll_queue)
        self.root.mainloop()

    def _poll_queue(self) -> None:
        try:
            while True:
                item = self.queue.get_nowait()
                if item is _EXIT:
                    self._shutdown()
                    return
                if callable(item):
                    item()
                else:
                    self._render(item)
        except queue.Empty:
            pass
        self.root.after(150, self._poll_queue)

    def _shutdown(self) -> None:
        self.log.info("shutting down")
        self._stop_sounds()
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    # -- dispatch ----------------------------------------------------------- #

    def _render(self, alert: Alert) -> None:
        if alert.broker_id and (alert.broker_id in self._seen_ids or
                                self.broker.pending_ack(alert.broker_id)):
            return
        try:
            if alert.severity >= 5:
                self._render_tier5(alert)
            elif alert.severity == 4:
                self._render_tier4(alert)
            elif alert.severity == 3 and alert.presentation == "quiet-persistent":
                self._render_quiet(alert)
            elif alert.severity == 3:
                self._render_toast(alert, silent=False)
            else:
                # Tier 2 (and anything lower, which should never arrive).
                self._render_toast(alert, silent=True)
            if alert.broker_id:
                self._seen_ids.add(alert.broker_id)
        except Exception:  # noqa: BLE001 - one bad alert must not kill the loop
            self.log.exception("render failed for alert %r", alert.title)

    def _screen_size(self) -> tuple[int, int]:
        """Screen size in pixels. A non-numeric mock (tests) falls back to 1920x1080."""
        try:
            width = int(self.root.winfo_screenwidth())
            height = int(self.root.winfo_screenheight())
        except (TypeError, ValueError, tk.TclError):
            return 1920, 1080
        if width < 1 or height < 1:
            return 1920, 1080
        return width, height

    # -- sounds ------------------------------------------------------------- #

    def _play_siren(self) -> None:
        if not self.sound_enabled:
            self.log.info("siren suppressed (sound disabled)")
            return
        import winsound
        winsound.PlaySound(
            str(self.siren_path),
            winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_LOOP,
        )

    def _play_chime(self) -> None:
        if not self.sound_enabled:
            return
        if self._siren_on:
            # winsound plays one sound at a time; a chime would kill the
            # looping siren, which is the higher-priority signal.
            self.log.info("chime skipped: siren active")
            return
        import winsound
        winsound.PlaySound(
            str(self.chime_path),
            winsound.SND_FILENAME | winsound.SND_ASYNC,
        )

    def _stop_sounds(self) -> None:
        if not self.sound_enabled:
            return
        import winsound
        winsound.PlaySound(None, winsound.SND_PURGE)

    # -- shared widgets ----------------------------------------------------- #

    @staticmethod
    def _ts_text(ts: float, now: Optional[float] = None) -> str:
        """Compact local time: "3:42 PM" today, "Oct 27 3:42 PM" otherwise."""
        when = datetime.fromtimestamp(ts)
        today = datetime.fromtimestamp(time.time() if now is None else now).date()
        clock = f"{when.hour % 12 or 12}:{when.minute:02d} {'AM' if when.hour < 12 else 'PM'}"
        if when.date() == today:
            return clock
        return f"{when.strftime('%b')} {when.day} {clock}"

    def _open_click(self, url: str) -> bool:
        """Open a supported web/app destination. Never execute file paths."""
        try:
            allowed = getattr(self, "allowed_schemes", None) or {"http", "https", "mailto"}
            if urlsplit(url).scheme.lower() not in allowed:
                return False
            if url.lower().startswith(("http://", "https://")):
                return bool(webbrowser.open(url))
            else:
                os.startfile(url)  # noqa: S606
                return True
        except Exception as exc:  # noqa: BLE001
            self.log.warning("failed to open click target %s: %s", url, exc)
            return False

    def _open_alert(self, alert: Alert, success: Callable, failure: Callable) -> None:
        """Resolve old links off the UI thread. A rejected launch keeps the card."""
        def launch():
            try:
                url = self.broker.current_action(alert)
                ok = bool(url) and self._open_click(url)
            except Exception:
                self.log.exception("open failed for %s", alert.broker_id)
                ok = False
            self.queue.put(success if ok else failure)
        threading.Thread(target=launch, name="klaxon-open", daemon=True).start()

    def _render_quiet(self, alert: Alert) -> None:
        identity = alert.broker_id or f"local-{id(alert)}"
        self._quiet_alerts[identity] = alert
        self._refresh_quiet()

    def _dismiss_quiet(self, identities: list[str]) -> None:
        for identity in identities:
            alert = self._quiet_alerts.get(identity)
            if alert and alert.broker_id and not self.broker.ack_later(alert.broker_id):
                return
        for identity in identities:
            self._quiet_alerts.pop(identity, None)
        self._refresh_quiet()

    def _refresh_quiet(self) -> None:
        if not self._quiet_alerts:
            if self._quiet_window:
                self._quiet_window.destroy()
                self._quiet_window = None
            return
        fresh = self._quiet_window is None
        if fresh:
            win = self._quiet_window = tk.Toplevel(self.root)
            win.withdraw()
            win.overrideredirect(True)
            win.attributes("-topmost", True)
            win.configure(bg=BG)
        win = self._quiet_window
        for child in win.winfo_children():
            child.destroy()
        groups: dict[str, list[tuple[str, Alert]]] = {}
        for identity, item in self._quiet_alerts.items():
            groups.setdefault(item.group_key or identity, []).append((identity, item))
        noun = "account" if all(key.startswith("usage:") for key in groups) else "alert"
        tk.Label(win, text=f"Waiting for you · {len(groups)} {noun}{'s' if len(groups) != 1 else ''}",
                 bg=BG_ALT, fg=BLUE, font=(FONT, 11, "bold"),
                 anchor="w", padx=12, pady=8).pack(fill="x")
        canvas = tk.Canvas(win, bg=BG, highlightthickness=0, height=min(300, len(groups) * 126))
        scrollbar = tk.Scrollbar(win, command=canvas.yview)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(fill="both", expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        content = tk.Frame(canvas, bg=BG)
        canvas.create_window((0, 0), window=content, anchor="nw", width=396)
        content.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        for items in groups.values():
            identities = [identity for identity, _ in items]
            item = max((item for _, item in items), key=lambda a: a.ts)
            row = tk.Frame(content, bg=BG, padx=12, pady=8)
            row.pack(fill="x")
            title = item.title.removeprefix("Usage reset: ")
            if item.group_key and item.group_key.startswith("usage:"):
                title += " is available again"
            tk.Label(row, text=title, bg=BG, fg=FG, font=(FONT, 10, "bold"),
                     wraplength=370, anchor="w", justify="left").pack(fill="x")
            tk.Label(row, text=self._clip_body(item.body)[:100], bg=BG, fg=FG_DIM,
                     wraplength=370, anchor="w", justify="left", font=(FONT, 9)).pack(fill="x")
            controls = tk.Frame(row, bg=BG)
            controls.pack(fill="x", pady=(6, 0))
            stamp = self._ts_text(item.ts)
            if item.group_key and item.group_key.startswith("usage:"):
                stamp = f"Reset at {stamp}"
            status = tk.Label(controls, text=f"{stamp} · {len(items)} updates" if len(items) > 1 else stamp,
                              bg=BG, fg=FG_DIM, font=(FONT, 8))
            status.pack(side="left")
            tk.Button(controls, text="Dismiss", command=lambda ids=identities: self._dismiss_quiet(ids),
                      bg=BG_ALT, fg=FG, relief="flat", padx=8).pack(side="right")
            if item.click:
                button = tk.Button(controls, text=item.action_label, bg=BG_ALT, fg=FG, relief="flat", padx=8)
                def open_group(a=item, ids=identities, btn=button, lbl=status):
                    btn.configure(state="disabled")
                    def failed():
                        if btn.winfo_exists():
                            btn.configure(state="normal")
                            lbl.configure(text="Could not open — retry")
                    self._open_alert(a, lambda: self._dismiss_quiet(ids), failed)
                button.configure(command=open_group)
                button.pack(side="right", padx=6)
        # One bounded panel on the left; urgent T4 cards retain their right corner.
        height = min(350, max(150, len(groups) * 126 + 42))
        win.geometry(f"420x{height}+12+{max(0, self.root.winfo_screenheight() - height - 56)}")
        if fresh:
            win.update_idletasks()
            if os.name == "nt":
                import ctypes
                from ctypes import wintypes
                user32 = ctypes.windll.user32
                user32.GetParent.argtypes = [wintypes.HWND]
                user32.GetParent.restype = wintypes.HWND
                user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
                user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_long]
                hwnd = user32.GetParent(win.winfo_id())
                # WS_EX_NOACTIVATE: show and update without taking keyboard focus.
                user32.SetWindowLongW(hwnd, -20, user32.GetWindowLongW(hwnd, -20) | 0x08000000)
            win.deiconify()
        self.log.info("quiet persistent panel: %d groups, %d alerts", len(groups), len(self._quiet_alerts))

    # -- tier 5 ------------------------------------------------------------- #

    def _render_tier5(self, alert: Alert) -> None:
        win = tk.Toplevel(self.root)
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        win.configure(bg=BG)

        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        w, h = int(sw * 0.40), int(sh * 0.40)
        win.geometry(f"{w}x{h}+{(sw - w) // 2}+{(sh - h) // 2}")

        header = tk.Frame(win, bg=RED, height=52)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(header, text="\u26a0  CRITICAL ALERT", bg=RED, fg="#ffffff",
                 font=(FONT, 15, "bold")).pack(side="left", padx=18)
        tk.Label(header, text=self._ts_text(alert.ts), bg=RED, fg="#ffd9d9",
                 font=(FONT, 9)).pack(side="right", padx=18)

        # Reserve controls before allocating the expandable message body. A long
        # report must never push Acknowledge outside the critical alert window.
        btn_row = tk.Frame(win, bg=BG)
        btn_row.pack(side="bottom", pady=(0, 22))
        body = tk.Frame(win, bg=BG)
        body.pack(fill="both", expand=True, padx=28, pady=(20, 16))
        tk.Label(body, text=alert.title, bg=BG, fg=FG, justify="left",
                 anchor="w", wraplength=w - 64,
                 font=(FONT, 20, "bold")).pack(fill="x")
        if alert.body:
            tk.Label(body, text=alert.body, bg=BG, fg=FG_DIM, justify="left",
                     anchor="nw", wraplength=w - 64,
                     font=(FONT, 12)).pack(fill="both", expand=True,
                                           pady=(12, 0))

        closed = {"done": False}

        def _close_t5(ack_broker: bool) -> None:
            if closed["done"]:
                return
            if ack_broker and alert.broker_id and not self.broker.ack_later(alert.broker_id):
                return
            closed["done"] = True
            if alert.broker_id:
                self._tier5_closers.pop(alert.broker_id, None)
            try:
                win.destroy()
            except tk.TclError:
                pass
            self._tier5_open -= 1
            if self._tier5_open <= 0:
                self._tier5_open = 0
                self._siren_on = False
                self._stop_sounds()
            self.log.info("tier5 %s: %r (%s)",
                          "acknowledged" if ack_broker else "closed after remote ack",
                          alert.title, alert.broker_id or "no-id")

        def on_ack() -> None:
            _close_t5(True)

        if alert.broker_id:
            self._tier5_closers[alert.broker_id] = lambda: _close_t5(False)

        if alert.click:
            # Open never silences or acks — Acknowledge is the only way out.
            tk.Button(btn_row, text=alert.action_label,
                      command=lambda: self._open_alert(alert, lambda: None, lambda: None),
                      bg=BG_ALT, fg=FG, activebackground="#3a3b44",
                      activeforeground=FG, relief="flat",
                      font=(FONT, 13), padx=24, pady=8,
                      cursor="hand2").pack(side="left", padx=(0, 12))
        tk.Button(btn_row, text="Acknowledge", command=on_ack,
                  bg=RED, fg="#ffffff", activebackground="#b73a3a",
                  activeforeground="#ffffff", relief="flat",
                  font=(FONT, 13, "bold"), padx=30, pady=8,
                  cursor="hand2").pack(side="left")

        win.lift()
        try:
            win.focus_force()
        except tk.TclError:
            pass

        self._tier5_open += 1
        if not self._siren_on:
            self._siren_on = True
            self._play_siren()
            if self._siren_timer is not None:
                try:
                    self.root.after_cancel(self._siren_timer)
                except (tk.TclError, ValueError):
                    pass
            self._siren_timer = self.root.after(
                max(5, self.siren_timeout_s) * 1000, self._siren_timeout
            )
        self.log.info("tier5 rendered: %r", alert.title)

        if self.test_auto_close_ms:
            win.after(self.test_auto_close_ms, on_ack)

    def _siren_timeout(self) -> None:
        """Stop the siren sound after the timeout; the popup stays until acked."""
        self._siren_timer = None
        if self._siren_on:
            self._siren_on = False
            self._stop_sounds()
            self.log.info("siren timeout (%ds) - sound stopped, popup remains",
                          self.siren_timeout_s)

    # -- tier 4 ------------------------------------------------------------- #

    _T4_W, _T4_H, _T4_GAP, _T4_MARGIN = 380, 180, 10, 12
    _T4_RICH_W, _T4_MAX_H = 460, 560
    # Classic tier-4 windows have a FIXED height; multi-item cards auto-fit up to
    # _T4_MAX_H (and scroll beyond it) while keeping the footer bar pinned so
    # Dismiss and Open Triage can never be pushed off-screen.
    _T4_BODY_LINES, _T4_BODY_MAX = 5, 260

    @classmethod
    def _clip_body(cls, text: str, max_lines: Optional[int] = None,
                   max_chars: Optional[int] = None) -> str:
        line_cap = max_lines if max_lines is not None else cls._T4_BODY_LINES
        char_cap = max_chars if max_chars is not None else cls._T4_BODY_MAX
        lines = str(text).splitlines()
        clipped = len(lines) > line_cap
        out = chr(10).join(lines[:line_cap])
        if len(out) > char_cap:
            out = out[: char_cap - 1].rstrip()
            clipped = True
        return out + " …" if clipped else out

    def _invoke_action(
        self,
        alert: Alert,
        action: dict[str, Any],
        on_done: Callable[[bool, Optional[str], bool, str], None],
        item_id: Optional[str] = None,
    ) -> None:
        """Execute an HTTP (POST/GET) or browser (OPEN) button action off the UI thread."""
        method = str(action.get("method") or "POST").upper()
        url = str(action.get("url") or "")

        def worker() -> None:
            if method == "OPEN":
                ok = self._open_click(url)
                self.queue.put(lambda: on_done(ok, None, False, "" if ok else "Could not open link"))
                return
            if urlsplit(url).scheme.lower() not in {"http", "https"}:
                self.queue.put(lambda: on_done(False, None, False, "Invalid action URL"))
                return
            try:
                resp = requests.request(
                    method,
                    url,
                    json={} if method == "POST" else None,
                    timeout=20,
                )
            except requests.RequestException as exc:
                self.log.warning("action %s %s failed: %s", method, url, exc)
                self.queue.put(lambda e=str(exc): on_done(False, None, False, e[:90]))
                return

            data: dict[str, Any] = {}
            if resp.content:
                try:
                    parsed = resp.json()
                    if isinstance(parsed, dict):
                        data = parsed
                except ValueError:
                    pass

            ok = (200 <= resp.status_code < 300) and (data.get("ok") is not False)
            if not ok:
                err = str(data.get("error") or f"HTTP {resp.status_code}")[:90]
                self.queue.put(lambda: on_done(False, None, False, err))
                return

            raw_res = data.get("result_url") or data.get("url") or data.get("task_url")
            result_url = (
                str(raw_res)
                if isinstance(raw_res, str) and urlsplit(raw_res).scheme.lower() in {"http", "https"}
                else None
            )
            already = bool(data.get("already_completed") or data.get("already_promoted") or data.get("already"))
            if item_id and alert.broker_id:
                self.broker.complete_item(alert.broker_id, item_id, result_url)
            if action.get("open_result_url") and result_url:
                self._open_click(result_url)
            self.queue.put(lambda: on_done(True, result_url, already, ""))

        threading.Thread(target=worker, name="klaxon-action", daemon=True).start()

    def _position_tier4(self) -> None:
        """Stack tier-4 popups upward from the bottom-right corner using each card's size."""
        sw, sh = self._screen_size()
        cursor_y = sh - 56  # sit above the taskbar
        for win in self._tier4_windows:
            w, h = getattr(win, "_kx_size", (self._T4_W, self._T4_H))
            x = max(0, sw - w - self._T4_MARGIN)
            y = max(0, cursor_y - h)
            try:
                win.geometry(f"{w}x{h}+{x}+{y}")
            except tk.TclError:
                pass
            cursor_y = y - self._T4_GAP

    def _render_tier4(self, alert: Alert) -> None:
        has_items = bool(alert.items)
        has_actions = bool(alert.actions)
        rich = has_items or has_actions
        card_w = self._T4_RICH_W if has_items else self._T4_W

        win = tk.Toplevel(self.root)
        if rich:
            win.withdraw()
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        win.configure(bg=BG)

        accent = tk.Frame(win, bg=AMBER, height=4)
        accent.pack(fill="x")

        inner = tk.Frame(win, bg=BG)
        inner.pack(fill="both", expand=True, padx=14, pady=(10, 10))

        top = tk.Frame(inner, bg=BG)
        top.pack(fill="x")
        tk.Label(top, text=alert.title, bg=BG, fg=FG, anchor="w",
                 justify="left", wraplength=card_w - 36,
                 font=(FONT, 11, "bold")).pack(fill="x")
        if has_items and alert.body:
            tk.Label(top, text=self._clip_body(alert.body, max_lines=3, max_chars=180),
                     bg=BG, fg=FG_DIM, anchor="w", justify="left",
                     wraplength=card_w - 36, font=(FONT, 9)).pack(fill="x", pady=(3, 0))

        # Pack the action bar BEFORE the body/list. Tk's packer allocates in call
        # order, so an expandable middle section can never push Dismiss off-screen.
        bottom = tk.Frame(inner, bg=BG)
        bottom.pack(fill="x", side="bottom")

        def _status_text() -> str:
            stamp = self._ts_text(alert.ts)
            if not has_items:
                return stamp
            total = len(alert.items)
            done = sum(1 for it in alert.items if it.get("completed"))
            if done:
                return f"{stamp} · {done}/{total} added"
            return f"{stamp} · {total} item{'s' if total != 1 else ''}"

        status_lbl = tk.Label(bottom, text=_status_text(), bg=BG, fg=FG_DIM, font=(FONT, 8))
        status_lbl.pack(side="left")

        if not has_items and alert.body:
            tk.Label(inner, text=self._clip_body(alert.body), bg=BG, fg=FG_DIM,
                     anchor="nw", justify="left", wraplength=card_w - 36,
                     font=(FONT, 9)).pack(fill="both", expand=True, pady=(6, 0))

        closed = {"done": False}
        wheel_cleanup: list[Callable[[], None]] = []

        def _close_t4(ack_broker: bool) -> None:
            if closed["done"]:
                return
            if ack_broker and alert.broker_id and not self.broker.ack_later(alert.broker_id):
                return
            closed["done"] = True
            if alert.broker_id:
                self._tier4_closers.pop(alert.broker_id, None)
            for cleanup in wheel_cleanup:
                cleanup()
            try:
                win.destroy()
            except tk.TclError:
                pass
            if win in self._tier4_windows:
                self._tier4_windows.remove(win)
            self._position_tier4()
            # Dismiss also acks the broker so the alert leaves the open
            # list — otherwise every restart re-renders it (contract:
            # startup replays open tier >= 4).
            self.log.info("tier4 %s: %r (%s)",
                          "dismissed" if ack_broker else "closed after remote ack",
                          alert.title, alert.broker_id or "no-id")

        def on_dismiss() -> None:
            _close_t4(True)

        if alert.broker_id:
            self._tier4_closers[alert.broker_id] = lambda: _close_t4(False)

        tk.Button(bottom, text="Dismiss", command=on_dismiss,
                  bg=BG_ALT, fg=FG, activebackground=AMBER,
                  activeforeground="#1e1f24", relief="flat",
                  font=(FONT, 9, "bold"), padx=14, pady=3,
                  cursor="hand2").pack(side="right")
        if alert.click:
            # A browser/shell handoff acknowledges seeing, not resolving, the issue.
            open_button = tk.Button(bottom, text=alert.action_label,
                      bg=BG_ALT, fg=FG_DIM, activebackground="#3a3b44",
                      activeforeground=FG, relief="flat",
                      font=(FONT, 9), padx=12, pady=3,
                      cursor="hand2")
            def open_action():
                open_button.configure(state="disabled")
                def failed():
                    if open_button.winfo_exists():
                        open_button.configure(state="normal", text="Retry Open")
                self._open_alert(alert, on_dismiss, failed)
            open_button.configure(command=open_action)
            open_button.pack(side="right", padx=(0, 6))

        for act in reversed(alert.actions):
            lbl = str(act.get("label") or "Run")
            f_btn = tk.Button(
                bottom, text=lbl, bg=AMBER, fg="#1e1f24",
                activebackground="#f0b454", activeforeground="#1e1f24",
                relief="flat", font=(FONT, 9, "bold"), padx=12, pady=3,
                cursor="hand2",
            )
            def _bind_footer(a: dict[str, Any] = act, btn: Any = f_btn, base_lbl: str = lbl) -> None:
                def run_footer() -> None:
                    btn.configure(state="disabled", text="Working…")
                    def done(ok: bool, res_url: Optional[str], _already: bool, err: str) -> None:
                        if not win.winfo_exists():
                            return
                        if not ok:
                            btn.configure(state="normal", text=f"Retry {base_lbl}", bg=RED, fg="#ffffff")
                            status_lbl.configure(text=f"Failed: {err}"[:46], fg="#ff8a8a")
                            return
                        status_lbl.configure(text=_status_text(), fg=FG_DIM)
                        if a.get("close_on_success") or str(a.get("method") or "").upper() == "OPEN":
                            on_dismiss()
                            return
                        if res_url:
                            btn.configure(
                                state="normal", text="✓ Open ↗", bg=GREEN, fg="#ffffff",
                                activebackground="#238636", activeforeground="#ffffff",
                                command=lambda u=res_url: self._open_click(u),
                            )
                        else:
                            btn.configure(state="disabled", text="✓ Done", bg=GREEN,
                                          fg="#ffffff", disabledforeground="#ffffff")
                    self._invoke_action(alert, a, done)
                btn.configure(command=run_footer)
            _bind_footer()
            f_btn.pack(side="right", padx=(0, 6))

        if has_items:
            list_wrap = tk.Frame(inner, bg=BG)
            list_wrap.pack(fill="both", expand=True, pady=(8, 8))
            canvas = tk.Canvas(list_wrap, bg=BG, highlightthickness=0, bd=0)
            scrollbar = tk.Scrollbar(list_wrap, orient="vertical", command=canvas.yview)
            rows_frame = tk.Frame(canvas, bg=BG)
            text_wrap = card_w - 190

            for idx, item in enumerate(alert.items):
                row = tk.Frame(rows_frame, bg=BG_ALT, padx=10, pady=8)
                row.pack(fill="x", pady=(0, 6 if idx < len(alert.items) - 1 else 0))
                item_act = item.get("action")
                text_col = tk.Frame(row, bg=BG_ALT)
                meta_text = str(item.get("meta") or "")
                meta_lbl = tk.Label(text_col, text=meta_text, bg=BG_ALT, fg=FG_DIM,
                                    anchor="w", justify="left", wraplength=text_wrap,
                                    font=(FONT, 8))
                if isinstance(item_act, dict) and item_act.get("url"):
                    act_lbl = str(item_act.get("label") or "Add")
                    act_btn = tk.Button(
                        row, text=act_lbl, relief="flat",
                        font=(FONT, 9, "bold"), padx=11, pady=4, cursor="hand2",
                    )
                    act_btn.pack(side="right", padx=(10, 0))

                    def _bind_item(
                        it: dict[str, Any] = item,
                        a: dict[str, Any] = item_act,
                        btn: Any = act_btn,
                        m_lbl: Any = meta_lbl,
                        orig_meta: str = meta_text,
                        fallback_id: str = str(idx + 1),
                    ) -> None:
                        def apply_completed(res_url: Optional[str], already: bool = False) -> None:
                            if res_url:
                                btn.configure(
                                    state="normal", text="✓ Open ↗", bg=GREEN, fg="#ffffff",
                                    activebackground="#238636", activeforeground="#ffffff",
                                    command=lambda u=res_url: self._open_click(u),
                                )
                            else:
                                done_txt = str(a.get("done_label") or ("✓ Already done" if already else "✓ Done"))
                                btn.configure(
                                    state="disabled", text=done_txt, bg=GREEN,
                                    fg="#ffffff", disabledforeground="#ffffff",
                                )

                        def run_item() -> None:
                            btn.configure(state="disabled", text="Working…")
                            iid = str(it.get("id") or fallback_id)
                            def done(ok: bool, res_url: Optional[str], already: bool, err: str) -> None:
                                if not win.winfo_exists():
                                    return
                                if not ok:
                                    btn.configure(
                                        state="normal", text="Retry", bg=RED, fg="#ffffff",
                                        activebackground="#b73a3a", activeforeground="#ffffff",
                                    )
                                    m_lbl.configure(text=f"Failed: {err}", fg="#ff8a8a")
                                    if not m_lbl.winfo_ismapped():
                                        m_lbl.pack(fill="x", pady=(2, 0))
                                    return
                                it["completed"] = True
                                it["result_url"] = res_url
                                if orig_meta:
                                    m_lbl.configure(text=orig_meta, fg=FG_DIM)
                                elif m_lbl.winfo_ismapped():
                                    m_lbl.pack_forget()
                                status_lbl.configure(text=_status_text(), fg=FG_DIM)
                                if a.get("close_on_success"):
                                    on_dismiss()
                                    return
                                apply_completed(res_url, already)
                            self._invoke_action(alert, a, done, item_id=iid)

                        if it.get("completed"):
                            apply_completed(it.get("result_url"))
                        else:
                            btn.configure(
                                state="normal", text=str(a.get("label") or "Add"),
                                bg=AMBER, fg="#1e1f24",
                                activebackground="#f0b454", activeforeground="#1e1f24",
                                command=run_item,
                            )
                    _bind_item()

                text_col.pack(side="left", fill="x", expand=True)
                tk.Label(text_col, text=str(item.get("text") or ""), bg=BG_ALT, fg=FG,
                         anchor="w", justify="left", wraplength=text_wrap,
                         font=(FONT, 9)).pack(fill="x")
                if meta_text:
                    meta_lbl.pack(fill="x", pady=(2, 0))

            inner_w = card_w - 28
            win_item = canvas.create_window((0, 0), window=rows_frame, anchor="nw", width=inner_w)
            win.update_idletasks()
            try:
                rows_h = max(48, int(rows_frame.winfo_reqheight()))
                top_h = int(top.winfo_reqheight())
                bot_h = int(bottom.winfo_reqheight())
            except (TypeError, ValueError, tk.TclError):
                rows_h, top_h, bot_h = len(alert.items) * 64, 34, 30
            _, sh = self._screen_size()
            max_win_h = min(self._T4_MAX_H, max(260, int(sh * 0.68)))
            chrome_h = 4 + 20 + top_h + bot_h + 22
            if chrome_h + rows_h > max_win_h:
                card_h = max_win_h
                canvas_h = max(80, card_h - chrome_h)
                canvas.itemconfigure(win_item, width=inner_w - 17)
                win.update_idletasks()
                try:
                    rows_h = max(rows_h, int(rows_frame.winfo_reqheight()))
                except (TypeError, ValueError, tk.TclError):
                    pass
                scrollbar.pack(side="right", fill="y")
                canvas.configure(height=canvas_h, yscrollcommand=scrollbar.set,
                                 scrollregion=(0, 0, inner_w - 17, rows_h))
                rows_frame.bind(
                    "<Configure>",
                    lambda _e: canvas.configure(scrollregion=canvas.bbox("all")),
                )
                def _on_wheel(event: Any) -> None:
                    if canvas.winfo_exists():
                        raw_delta = getattr(event, "delta", 0)
                        step = -1 if raw_delta > 0 else (1 if raw_delta < 0 else 0)
                        if abs(raw_delta) >= 120:
                            step = int(-raw_delta / 120)
                        if step:
                            canvas.yview_scroll(step, "units")
                def _unbind_wheel() -> None:
                    try:
                        canvas.unbind_all("<MouseWheel>")
                    except tk.TclError:
                        pass
                wheel_cleanup.append(_unbind_wheel)
                win.bind("<Enter>", lambda _e: canvas.bind_all("<MouseWheel>", _on_wheel))
                win.bind("<Leave>", lambda _e: _unbind_wheel())
            else:
                canvas_h = rows_h
                card_h = max(156, chrome_h + canvas_h)
                canvas.configure(height=canvas_h)
            canvas.pack(side="left", fill="both", expand=True)
        else:
            card_h = self._T4_H

        setattr(win, "_kx_size", (card_w, card_h))
        self._tier4_windows.append(win)
        self._position_tier4()
        if rich:
            win.deiconify()
        win.lift()
        self._play_chime()
        self.log.info("tier4 rendered: %r (items=%d actions=%d size=%dx%d)",
                      alert.title, len(alert.items), len(alert.actions), card_w, card_h)

        if self.test_auto_close_ms:
            win.after(self.test_auto_close_ms, on_dismiss)

    # -- tiers 3/2 (toasts) -------------------------------------------------- #

    def _render_toast(self, alert: Alert, silent: bool) -> None:
        from windows_toasts import Toast, ToastAudio, WindowsToaster

        if self._toaster is None:
            self._toaster = WindowsToaster(APP_NAME)
        toast = Toast()
        toast.text_fields = [alert.title, alert.body] if alert.body \
            else [alert.title]
        toast.attribution_text = self._ts_text(alert.ts)
        if silent or not self.sound_enabled:
            toast.audio = ToastAudio(silent=True)
        if alert.click:
            toast.launch_action = alert.click
        self._toaster.show_toast(toast)
        self.log.info("tier%s toast shown (silent=%s): %r",
                      alert.severity, silent or not self.sound_enabled,
                      alert.title)


# --------------------------------------------------------------------------- #
# Tray icon
# --------------------------------------------------------------------------- #

def _tray_image() -> "Any":
    """Small bell glyph drawn with PIL."""
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    gold = (230, 162, 60, 255)
    # dome
    d.pieslice((14, 10, 50, 46), start=180, end=360, fill=gold)
    # skirt
    d.polygon([(14, 28), (50, 28), (56, 46), (8, 46)], fill=gold)
    # clapper
    d.ellipse((27, 48, 37, 58), fill=gold)
    # hanger
    d.ellipse((28, 4, 36, 12), fill=gold)
    return img


def start_tray(app: RendererApp, log_path: Path,
               logger: logging.Logger) -> "Any":
    """Start the pystray icon on its own thread. Returns the icon."""
    import pystray

    def open_log(icon: Any, item: Any) -> None:
        try:
            os.startfile(str(log_path))  # noqa: S606
        except OSError as exc:
            logger.warning("failed to open log: %s", exc)

    def test_popup(icon: Any, item: Any) -> None:
        app.submit(Alert(severity=4, title="Klaxon test popup",
                         body="This is a tray-triggered test alert.",
                         broker_id=None, ack_required=False))

    def do_exit(icon: Any, item: Any) -> None:
        icon.stop()
        app.request_exit()

    icon = pystray.Icon(
        "klaxon",
        _tray_image(),
        APP_NAME,
        menu=pystray.Menu(
            pystray.MenuItem("Open alert log", open_log),
            pystray.MenuItem("Test popup", test_popup),
            pystray.MenuItem("Exit", do_exit),
        ),
    )
    threading.Thread(target=icon.run, name="klaxon-tray", daemon=True).start()
    return icon


# --------------------------------------------------------------------------- #
# Startup backlog
# --------------------------------------------------------------------------- #

def parse_broker_ts(raw: Any) -> float:
    """Broker timestamps arrive as an epoch number or as SQLite's
    datetime('now') string ("YYYY-MM-DD HH:MM:SS", UTC). Return epoch
    seconds either way; fall back to now."""
    if raw is None or raw == "":
        return time.time()
    try:
        return float(raw)
    except (TypeError, ValueError):
        pass
    try:
        dt = datetime.strptime(str(raw), "%Y-%m-%d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return time.time()


def load_backlog(broker: BrokerClient, app: RendererApp,
                 logger: logging.Logger) -> None:
    """Re-render open (unacked) broker alerts with severity >= 4."""
    for entry in broker.fetch_open_alerts():
        try:
            # Broker versions have emitted both spellings; accept either.
            severity = int(entry.get("severity_effective")
                           or entry.get("sev_effective") or 0)
            presentation = entry.get("presentation") or "default"
            if ((severity < 4 and presentation != "quiet-persistent")
                    or entry.get("acked_at")):
                continue
            queued = app.submit(Alert.from_broker({**entry, "severity_effective": severity}))
            if queued:
                logger.info("backlog re-render queued: %s", entry.get("id"))
        except (TypeError, ValueError) as exc:
            logger.warning("bad backlog entry skipped: %s (%r)", exc, entry)


def reconcile_remote_acks(broker: BrokerClient, app: RendererApp) -> None:
    """Close desktop cards acknowledged elsewhere when the open-alerts query succeeds."""
    open_entries = broker.fetch_open_alerts_checked()
    if open_entries is None:
        return
    open_ids = {str(e.get("id")) for e in open_entries if e.get("id") and not e.get("acked_at")}
    app.reconcile_open_ids(open_ids)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main() -> None:
    data_dir = resolve_data_dir()
    logger, log_path = setup_logging(data_dir)
    logger.info("=== Klaxon renderer starting (broker-sse + quiet-persistent) ===")

    try:
        cfg = load_config()
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        raise SystemExit(1) from exc
    logger.info("config loaded from %s", cfg.get("_config_path"))

    broker_url = str(cfg.get("broker_base_url") or "").strip()
    broker_key = resolve_broker_key(cfg, data_dir)
    ntfy_url = str(cfg.get("ntfy_base_url") or "").strip()
    ntfy_topic = str(cfg.get("ntfy_topic") or "").strip()
    stream_mode = str(cfg.get("stream") or "auto").strip().lower()

    has_ntfy = bool(ntfy_url and ntfy_topic)
    has_broker_stream = bool(broker_url and broker_key and stream_mode != "ntfy")
    if not has_broker_stream and not has_ntfy:
        logger.error(
            "config requires either broker_base_url + broker_key (or pc.key) "
            "or ntfy_base_url + ntfy_topic"
        )
        raise SystemExit(1)

    siren, chime = ensure_sounds()
    broker = BrokerClient(broker_url, broker_key, logger,
                          ack_path=data_dir / "pending-acks.json")
    app = RendererApp(
        siren,
        chime,
        broker,
        logger,
        siren_timeout_s=int(cfg.get("siren_timeout_seconds") or 60),
        allowed_schemes=set(cfg.get("allowed_schemes") or []),
    )

    # Startup backlog (non-fatal), then live SSE.
    threading.Thread(target=load_backlog, args=(broker, app, logger),
                     name="klaxon-backlog", daemon=True).start()

    def _make_ntfy_listener() -> SseListener:
        return SseListener(
            base_url=ntfy_url,
            topic=ntfy_topic,
            on_alert=lambda a: app.submit(broker.hydrate_alert(a)),
            logger=logger,
            username=str(cfg.get("ntfy_username") or ""),
            password=str(cfg.get("ntfy_password") or ""),
            token=str(cfg.get("ntfy_token") or ""),
            state_path=data_dir / "sse-last-id",
        )

    sse: BrokerSseListener | SseListener
    if has_broker_stream:
        sse = BrokerSseListener(
            base_url=broker_url,
            key=broker_key,
            on_alert=app.submit,
            on_ack=app.dismiss_remote,
            logger=logger,
            fallback_factory=_make_ntfy_listener if (has_ntfy and stream_mode == "auto") else None,
        )
    else:
        sse = _make_ntfy_listener()
    sse.start()
    stop_maintenance = threading.Event()
    def maintain():
        while not stop_maintenance.is_set():
            try:
                broker.flush_acks()
                load_backlog(broker, app, logger)
                reconcile_remote_acks(broker, app)
                if cfg.get("renderer_heartbeat", True) and broker.configured and broker.key:
                    broker.heartbeat(str(cfg.get("renderer_id") or "desktop"))
            except Exception:
                logger.exception("ack/recovery maintenance failed; will retry")
            stop_maintenance.wait(15)
    threading.Thread(target=maintain, name="klaxon-reconcile", daemon=True).start()

    start_tray(app, log_path, logger)

    try:
        app.run()
    finally:
        stop_maintenance.set()
        sse.stop()
        logger.info("=== Klaxon renderer stopped ===")


if __name__ == "__main__":
    main()
