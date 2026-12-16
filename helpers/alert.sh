#!/bin/bash
# Klaxon publish helper (Linux / macOS). Usage:
#   alert.sh SEVERITY "Title" ["Body"] [click_url]
# SEVERITY: 1=info 2=low 3=notice 4=urgent 5=siren
# Key: ~/.klaxon-key (0600), or KLAXON_KEY_FILE.
# Broker: KLAXON_BROKER, ~/.klaxon-broker, or default http://127.0.0.1:8590.
#
# One request_id is chosen per invocation (KLAXON_REQUEST_ID overrides it)
# and reused on every retry. The JSON payload is the v1 object plus that field.
# Older brokers ignore the extra field.
#
# Exit status:
#   0  confirmed durable acceptance, or a legacy 2xx receipt that has an id
#      and no durable field
#   1  alert NOT accepted (4xx other than 429, or the connection was never
#      established)
#   2  degraded receipt: the broker answered and set durable to false
#   3  ambiguous transport after retries: admission was NOT confirmed and the
#      broker may already have the alert
#
# KLAXON_RETRIES (default 3) is the last attempt number that still retries,
# so the helper tries KLAXON_RETRIES+1 times. KLAXON_TIMEOUT seconds (default
# 15). KLAXON_RETRY_DELAY initial seconds (default 2, doubles, cap 8).
set -euo pipefail
usage="usage: alert.sh SEVERITY TITLE [BODY] [CLICK_URL]"
SEV="${1:?$usage}"
TITLE="${2:?$usage}"
BODY="${3:-}"
CLICK="${4:-}"
KEY_FILE="${KLAXON_KEY_FILE:-$HOME/.klaxon-key}"
if [ -n "${KLAXON_BROKER:-}" ]; then
  BROKER="$KLAXON_BROKER"
elif [ -f "$HOME/.klaxon-broker" ]; then
  BROKER=$(tr -d '\r\n' < "$HOME/.klaxon-broker")
else
  BROKER="http://127.0.0.1:8590"
fi
BROKER="${BROKER:-http://127.0.0.1:8590}"
RETRIES="${KLAXON_RETRIES:-3}"
TIMEOUT="${KLAXON_TIMEOUT:-15}"
delay="${KLAXON_RETRY_DELAY:-2}"

case "$RETRIES" in
  ''|*[!0-9]*) echo "alert.sh: KLAXON_RETRIES must be a non-negative integer" >&2; exit 1 ;;
esac
case "$TIMEOUT" in
  ''|*[!0-9]*) echo "alert.sh: KLAXON_TIMEOUT must be an integer >= 1" >&2; exit 1 ;;
esac
case "$delay" in
  ''|*[!0-9]*) echo "alert.sh: KLAXON_RETRY_DELAY must be a non-negative integer" >&2; exit 1 ;;
esac
if [ "$TIMEOUT" -lt 1 ]; then
  echo "alert.sh: KLAXON_TIMEOUT must be an integer >= 1" >&2
  exit 1
fi
if [ ! -f "$KEY_FILE" ]; then
  echo "alert.sh: key file not found" >&2
  exit 1
fi
KEY=$(tr -d '\r\n' < "$KEY_FILE")
if [ -z "$KEY" ]; then
  echo "alert.sh: key file is empty" >&2
  exit 1
fi

REQ_ID=$(python3 - <<'PY'
import os, re, sys, uuid
sys.stdout.reconfigure(newline="\n")
raw = os.environ.get("KLAXON_REQUEST_ID", "").strip()
if not raw:
    raw = str(uuid.uuid4())
if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", raw) is None:
    sys.stderr.write("alert.sh: request_id must be 1-128 characters from [A-Za-z0-9._:-]\n")
    sys.exit(1)
print(raw)
PY
)

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
payload_file="$tmpdir/payload.json"
# Write UTF-8 bytes to a file. A shell variable would recode them on Windows.
SEV="$SEV" TITLE="$TITLE" BODY="$BODY" CLICK="$CLICK" REQ_ID="$REQ_ID" \
  python3 - "$payload_file" <<'PY'
import json, os, sys
try:
    severity = int(os.environ["SEV"])
except ValueError:
    sys.stderr.write("alert.sh: severity must be an integer\n")
    sys.exit(1)
document = {
    "severity": severity,
    "title": os.environ["TITLE"],
    "body": os.environ.get("BODY", ""),
    "request_id": os.environ["REQ_ID"].strip(),
}
click = os.environ.get("CLICK", "")
if click:
    document["click_url"] = click
action_label = os.environ.get("KLAXON_ACTION_LABEL", "").strip()
if action_label:
    document["action_label"] = action_label
for env_key, field_key in (("KLAXON_ITEMS_JSON", "items"), ("KLAXON_ACTIONS_JSON", "actions")):
    raw_json = os.environ.get(env_key, "").strip()
    if raw_json:
        try:
            parsed_list = json.loads(raw_json)
        except json.JSONDecodeError:
            sys.stderr.write(f"alert.sh: {env_key} must be valid JSON\n")
            sys.exit(1)
        if not isinstance(parsed_list, list):
            sys.stderr.write(f"alert.sh: {env_key} must be a JSON array\n")
            sys.exit(1)
        document[field_key] = parsed_list
with open(sys.argv[1], "wb") as handle:
    handle.write(json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
PY
cat > "$tmpdir/classify.py" <<'PY'
import json, os, sys
sys.stdout.reconfigure(newline="\n")

CURL_NOT_SENT = {1, 3, 5, 6, 7, 35, 58, 60, 77}
CURL_REASON = {
    1: "unsupported protocol",
    3: "malformed URL",
    5: "could not resolve proxy",
    6: "could not resolve host",
    7: "connection refused",
    18: "partial reply",
    28: "timeout",
    35: "TLS connect error",
    52: "empty reply",
    55: "send failed",
    56: "connection reset",
    58: "client certificate error",
    60: "TLS certificate verification failed",
    77: "TLS CA certificate error",
}

def emit(outcome, retry, reason):
    sys.stdout.write(f"{outcome}\t{1 if retry else 0}\t{reason}\n")

def load_body(path):
    try:
        raw = open(path, "rb").read()
    except OSError:
        return ""
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    return raw.decode("utf-8", errors="replace").strip()

def parsed(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None

def complete_durable(obj):
    if not isinstance(obj, dict) or obj.get("durable") is not True:
        return False
    alert_id = obj.get("id")
    delivered = obj.get("delivered")
    return (
        isinstance(alert_id, str) and alert_id != ""
        and isinstance(obj.get("suppressed"), bool)
        and isinstance(delivered, list)
        and all(isinstance(item, str) for item in delivered)
    )

def legacy_receipt(obj):
    if not isinstance(obj, dict) or "durable" in obj:
        return False
    alert_id = obj.get("id")
    return isinstance(alert_id, str) and alert_id != ""

curl_rc = int(os.environ.get("CURL_RC", "1"))
http_code = os.environ.get("HTTP_CODE", "").strip()
obj = parsed(load_body(sys.argv[1] if len(sys.argv) > 1 else ""))
reason = CURL_REASON.get(curl_rc, f"curl exit {curl_rc}")

if http_code.startswith("2") and isinstance(obj, dict) and obj.get("durable") is False:
    emit("degraded", False, "durable false")
elif http_code.startswith("2") and complete_durable(obj):
    emit("durable", False, "ok")
elif http_code.startswith("2") and legacy_receipt(obj):
    emit("legacy", False, "ok")
elif curl_rc in CURL_NOT_SENT:
    emit("not_sent", True, reason)
elif curl_rc != 0:
    emit("ambiguous", True, reason)
elif http_code == "429":
    emit("rejected_retry", True, "HTTP 429")
elif http_code.startswith("4"):
    emit("rejected", False, f"HTTP {http_code}")
elif http_code.startswith("2"):
    emit("ambiguous", True, "incomplete receipt")
elif http_code.startswith("5"):
    emit("ambiguous", True, f"HTTP {http_code}")
else:
    emit("ambiguous", True, f"HTTP {http_code or 'none'}")
PY

emit_ambiguous() {
  REQ_ID="$REQ_ID" python3 - <<'PY'
import json, os, sys
sys.stdout.reconfigure(newline="\n")
print(json.dumps({
    "outcome": "ambiguous",
    "durable": False,
    "id": None,
    "suppressed": False,
    "delivered": [],
    "request_id": os.environ["REQ_ID"].strip(),
}, separators=(",", ":")))
PY
}

attempt=0
saw_ambiguous=0
outcome="not_sent"
reason="curl exit"
body_file="$tmpdir/body"
while :; do
  attempt=$((attempt + 1))
  : > "$body_file"
  set +e
  http_code=$(curl -sS -m "$TIMEOUT" -o "$body_file" -w '%{http_code}' \
    -X POST "$BROKER/v1/alert" \
    -H "Authorization: Bearer $KEY" \
    -H "Content-Type: application/json" \
    -H "Expect:" \
    --data-binary "@$payload_file")
  curl_rc=$?
  # Body path is an argument so a Windows Python started from Git Bash
  # receives a native path. Environment values are not rewritten.
  result=$(CURL_RC="$curl_rc" HTTP_CODE="$http_code" \
    python3 "$tmpdir/classify.py" "$body_file")
  py_rc=$?
  set -e
  if [ "$py_rc" -ne 0 ]; then
    echo "alert.sh: could not classify the broker reply" >&2
    exit 1
  fi
  outcome=${result%%$'\t'*}
  rest=${result#*$'\t'}
  reason=${rest#*$'\t'}
  case "$outcome" in
    durable|legacy)
      cat "$body_file"
      printf '\n'
      exit 0
      ;;
    degraded)
      cat "$body_file"
      printf '\n'
      echo "alert.sh: degraded receipt (durable false); alert NOT durably accepted: [$SEV] $TITLE" >&2
      exit 2
      ;;
    rejected)
      cat "$body_file"
      printf '\n'
      echo "alert.sh: broker returned $reason; alert NOT accepted: [$SEV] $TITLE" >&2
      exit 1
      ;;
  esac
  if [ "$outcome" = "ambiguous" ]; then
    saw_ambiguous=1
  fi
  if [ "$attempt" -gt "$RETRIES" ]; then
    break
  fi
  sleep "$delay"
  if [ "$delay" -lt 8 ]; then
    delay=$((delay * 2))
  fi
done

if [ "$saw_ambiguous" -eq 1 ]; then
  emit_ambiguous
  echo "alert.sh: ambiguous transport after $attempt attempts ($reason); admission NOT confirmed (request_id $REQ_ID): [$SEV] $TITLE" >&2
  exit 3
fi
if [ -s "$body_file" ]; then
  cat "$body_file"
  printf '\n'
fi
echo "alert.sh: could not deliver to broker at $BROKER after $attempt attempts ($reason); alert NOT sent: [$SEV] $TITLE" >&2
exit 1
