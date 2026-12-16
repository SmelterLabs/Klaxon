# Installing Klaxon (Human & AI Agent Runbook)

Klaxon is designed so **either a person or an AI coding agent** (Claude Code, Codex, Cursor, or any CLI coding agent) can stand up the entire system in about 60 seconds with zero manual key generation or YAML hand-editing.

---

## Instructions for AI Agents

If a user asked you to install or set up Klaxon, follow these exact steps:

### Step 1 — Ask at most two quick questions

Before running anything, check what OS you are currently on and ask the user **only what you don't already know**:

1. **Topology:**
   - **All on this Windows PC** *(simplest — runs both the Klaxon broker on `127.0.0.1:8590` and the desktop popup renderer on one Windows workstation; no Linux box needed)*, **OR**
   - **Linux server + Windows PC** *(runs the always-on broker on a Linux host/VPS/homelab over LAN or Tailscale, paired with the Windows desktop renderer)*.
   *(If they choose Linux + Windows, ask for the SSH host/address of the Linux machine if you have SSH access, or give them the single Linux command to run there.)*
2. **Optional extra channels** *(desktop popups work out of the box with zero external services)*:
   - **Mobile phone push** via the free **ntfy** iOS/Android app (`ntfy-sh` creates a private random topic on `https://ntfy.sh` with zero server setup; `local-ntfy` uses a self-hosted `ntfy` daemon on `:2586`; `none` skips mobile push for now).
   - **Discord webhook URL** *(optional durable log of every Tier 1–5 alert)*.
   - **Twilio Voice** *(optional Tier-5 emergency phone call — requires Account SID, Auth Token, Twilio From number, and recipient E.164 phone number; can also be added later in `broker.yml`)*.

### Step 2 — Run the deterministic setup script (non-interactive)

Never hand-craft `keys.yml` or print generated API keys into chat logs unless the user needs to copy a pairing command across machines.

#### Topology A: Single Windows PC (All-in-One)

Run from the repository root on Windows:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1 `
  -Mode local `
  -Mobile none `
  -Yes
```
*(Change `-Mobile none` to `-Mobile ntfy-sh` if the user wants instant mobile push notifications on their phone, and pass `-DiscordWebhook "https://..."` if provided.)*

What this does automatically:
- Creates `%ProgramData%\Klaxon\{broker.yml,rules.yml,keys.yml,token-secret,pc.key,broker.url,renderer.yml}`.
- Builds `renderer\.venv` with all broker + desktop renderer dependencies.
- Installs `~\.local\bin\alert.ps1` and adds `~\.local\bin` to the user `PATH`.
- Copies `skills/klaxon-alert/SKILL.md` into `~\.claude\skills\klaxon-alert\` and `~\.agents\skills\klaxon-alert\` when those agent folders exist (or into `-SkillDir <dir>` if specified).
- Registers and starts the hidden `KlaxonBroker` and `KlaxonRenderer` Windows Scheduled Tasks at logon.
- Verifies `http://127.0.0.1:8590/v1/health` (`healthy: true`) and triggers a live desktop verification toast.

#### Topology B: Linux Server + Windows Workstation

1. **On the Linux broker host**, run from a Klaxon checkout:
   ```bash
   bash deploy/setup-broker.sh \
     --advertise-url "http://<LINUX_LAN_OR_TAILSCALE_HOST>:8590" \
     --mobile ntfy-sh \
     --yes
   ```
   *(Use `--mobile local-ntfy` if the host runs its own `ntfy` server on `127.0.0.1:2586`, `--mobile none` for desktop-only, and add `--discord-webhook "..."` or `--twilio-sid ... --twilio-token ... --twilio-from ... --call-to ...` if requested.)*

   `setup-broker.sh` deploys `/opt/klaxon`, starts `klaxon-broker.service`, installs `~/.local/bin/alert.sh` + `~/.klaxon-broker` + `~/.klaxon-key`, verifies `/v1/health`, and prints a **one-line Windows PowerShell pairing command**.

2. **On the Windows workstation**, run that printed pairing command from a Klaxon checkout:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1 `
     -Mode remote `
     -BrokerUrl "http://<LINUX_LAN_OR_TAILSCALE_HOST>:8590" `
     -Key "<WORKSTATION_KEY>" `
     -Yes
   ```
   Notice that the Windows PC connects **only** to port `8590` using that single workstation key — the desktop renderer streams live alerts and cross-device acknowledgements directly from `GET /v1/events` on the broker.

### Step 3 — Verify end-to-end

1. Confirm `GET <broker_url>/v1/health` returns `"healthy": true`.
2. Confirm the user saw the welcome notification (or pop a Tier-4 card they can click **Dismiss** on):
   ```powershell
   alert.ps1 -Severity 4 -Title "Klaxon setup: test card" -Body "Click Dismiss to confirm two-way acknowledgement."
   ```
3. If mobile push (`ntfy-sh`) was enabled, give the user the printed private `klaxon-<hex>` topic name to add in the iOS/Android **ntfy** app.
4. Tell the user that `klaxon-alert` is installed in their agent skills directory so future monitors and background jobs know how to alert them.

---

## Instructions for Humans (Interactive Wizard)

Prefer an interactive prompt instead of flags? Run the exact same scripts with no arguments:

- **Single Windows PC (Broker + Desktop Popups on one machine):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\deploy\setup-pc.ps1
  ```
- **Linux Server + Windows PC:**
  1. On Linux: `bash deploy/setup-broker.sh`
  2. On Windows: paste the one-line PowerShell command printed at the end of step 1.
