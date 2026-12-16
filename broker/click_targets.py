"""Click-target validation and configurable route resolution for Klaxon alerts."""

from __future__ import annotations
from typing import Iterable
from urllib.parse import quote, urlsplit


DEFAULT_ALLOWED_SCHEMES: set[str] = {"http", "https", "mailto"}
ALLOWED_SCHEMES: set[str] = DEFAULT_ALLOWED_SCHEMES


def normalize_schemes(extra: Iterable[str] | None = None) -> set[str]:
    schemes = set(DEFAULT_ALLOWED_SCHEMES)
    for item in extra or ():
        clean = str(item).strip().lower().rstrip(":")
        if clean:
            schemes.add(clean)
    return schemes


def valid_target(url: str | None, schemes: set[str] = DEFAULT_ALLOWED_SCHEMES) -> bool:
    if not url or any(ord(c) < 32 for c in url):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    return scheme in schemes and (scheme not in {"http", "https"} or bool(parsed.netloc))


def _match_route(
    source: str,
    title: str,
    body: str,
    publisher_url: str | None,
    routes: list[dict],
    schemes: set[str],
    *,
    override_only: bool,
) -> tuple[str, str] | None:
    for route in routes:
        route_source = route.get("source")
        if route_source and route_source != source:
            continue
        prefix = route.get("title_prefix")
        if not prefix or not title.startswith(str(prefix)):
            continue
        if override_only:
            replace_url = route.get("replace_url")
            if not (route.get("override") is True or (replace_url and publisher_url == replace_url)):
                continue
        url = route.get("url")
        if not valid_target(url, schemes):
            continue
        assert isinstance(url, str)
        if url.startswith("mailto:") and "?" not in url:
            url += "?subject=" + quote(title, safe="") + "&body=" + quote(
                "Please help address this alert:\n\n" + body, safe=""
            )
        return url, str(route.get("label") or "Open")[:32]
    return None


def action_target(
    source: str,
    title: str,
    body: str,
    publisher_url: str | None,
    label: str | None,
    routes: list[dict],
    schemes: set[str] = DEFAULT_ALLOWED_SCHEMES,
) -> tuple[str | None, str]:
    """Resolve an alert's primary click destination and button label.

    Explicit publisher URLs win unless a matching configured route explicitly
    sets ``override: true`` or ``replace_url`` equal to the generic URL.
    Configured ``mailto:`` routes prepare an email draft and never send mail.
    """
    if valid_target(publisher_url, schemes):
        override = _match_route(
            source, title, body, publisher_url, routes, schemes, override_only=True
        )
        if override is not None:
            return override
        return publisher_url, label or "Open"
    fallback = _match_route(
        source, title, body, publisher_url, routes, schemes, override_only=False
    )
    if fallback is not None:
        return fallback
    return None, "View details"
