# Repository Checks & Private-Terms Guard

Klaxon is a public repository (see "Public repository" in `AGENTS.md`): no personal names, hostnames, private domains, LAN/VPN addresses, local user paths, or deployment-specific identifiers belong in tracked files or commit messages.

## Local Git Hooks

Run once after cloning:

```bash
sh scripts/install-hooks.sh
```

This installs `pre-commit` and `commit-msg` hooks in `.git/hooks/` that block direct commits to `main`/`master` and invoke `scripts/check_private_terms.py`.

## How `scripts/check_private_terms.py` Works

- Maintains a SHA-256 hash list of forbidden single words in `<git-common-dir>/private_terms.sha256` (or the path in `KLAXON_PRIVATE_TERMS_FILE`).
- The `.sha256` file is **never** committed to the repository because short words and hostnames are recoverable from SHA-256 hashes by dictionary guessing.
- In clones without a denylist file, `check_private_terms.py` exits `0` cleanly.
- Add terms locally with:
  ```bash
  python scripts/check_private_terms.py --add myhost myname
  ```
- Scan all tracked files at any time with:
  ```bash
  python scripts/check_private_terms.py
  ```
