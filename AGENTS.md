# Klaxon — agent instructions

Klaxon sends tiered alerts: desktop popups and phone pushes, with an outbound phone call at tier 5. The broker runs on a Linux host; senders are `alert.sh` (POSIX) and `alert.ps1` (Windows). An alert must never be silently lost.

Read `TECHNICAL-GUIDE.md` first: it is the full briefing (architecture, how to run, deploy, gotchas).

## Public repository

This repository is public: never commit personal names, hostnames, LAN or tailnet addresses, machine paths, credentials, or deployment-specific data. Prose uses generic nouns ("an operator", "an agent"); where syntax requires a literal handle, use `alex` (person) and `my-agent` / `other-agent` (agents), or `agent`, `agent2`, `guest`, `member` in tests. Install Git hooks with `sh scripts/install-hooks.sh` and run `python scripts/check_private_terms.py` before committing.

## Code ownership

This codebase is yours: what it's for and how it's built are your call, and you'll keep building on it.
When code you touch repeats existing code, merge it; when you find a nearby defect, fix it instead of
only reporting it. Two limits: the product rules, gates and out-of-scope lists in this project still win;
and any change to existing user-facing behaviour that nobody asked for is called out explicitly in the
final report and PR, which list every changed file, not just the large changes.

## Start from GitHub, leave the why in the repo (every session, local or cloud)

- **Start from the latest.** Before changing anything, `git fetch` and bring your branch up to date with GitHub (`git pull --ff-only` on a clean branch). Cloud sessions and other local sessions merge work here; a stale folder silently undoes it.
- **Every commit reaches GitHub.** Local commits auto-push their branch (a post-commit hook). If `main` is locked on GitHub, work on a branch and land it through a pull request.
- **Leave the why in the repo, not in the chat.** Each PR or commit message says what changed and why. Record decisions and gotchas in `TECHNICAL-GUIDE.md` (or `docs/`), and add a dated note to `journal/` when the repo keeps one, in the same change. Conversations do not travel between sessions; the repo does.
