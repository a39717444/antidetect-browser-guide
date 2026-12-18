#!/usr/bin/env python3
"""
Proxy Exit IP, Geolocation & Timezone/Locale Alignment Checker.

A zero-dependency CLI utility for verifying that an HTTP/HTTPS/SOCKS5 proxy
routes traffic cleanly, resolving DNS through the proxy when possible, and
checking whether the detected exit country and IANA timezone match your target
browser profile configuration.

Requires Python 3.8+ (uses `curl` for SOCKS5/SOCKS5h support, with `urllib`
fallback for direct or HTTP proxy checks).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


# Common country -> primary language tag hints for quick sanity checks.
COUNTRY_LOCALE_HINTS: Dict[str, Tuple[str, ...]] = {
    "US": ("en-US",),
    "GB": ("en-GB",),
    "CA": ("en-CA", "fr-CA"),
    "AU": ("en-AU",),
    "DE": ("de-DE",),
    "FR": ("fr-FR",),
    "JP": ("ja-JP",),
    "SG": ("en-SG", "zh-SG"),
    "NL": ("nl-NL",),
    "ES": ("es-ES",),
    "IT": ("it-IT",),
    "BR": ("pt-BR",),
    "MX": ("es-MX",),
}


def mask_proxy_url(proxy_url: Optional[str]) -> str:
    """Return a display-safe proxy string with credentials masked."""
    if not proxy_url:
        return "direct (no proxy)"
    parsed = urllib.parse.urlparse(proxy_url)
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    scheme = f"{parsed.scheme}://" if parsed.scheme else ""
    auth = "***@" if (parsed.username or parsed.password) else ""
    return f"{scheme}{auth}{host}{port}"


def fetch_json_via_curl(url: str, proxy_url: Optional[str], timeout: int) -> Dict[str, Any]:
    """Fetch JSON from an endpoint using curl (supports http, https, socks5, socks5h)."""
    cmd = ["curl", "-sS", "--fail", "--max-time", str(timeout)]
    if proxy_url:
        # Prefer remote DNS resolution for socks5:// unless user explicitly chose something else.
        effective_proxy = (
            proxy_url.replace("socks5://", "socks5h://", 1)
            if proxy_url.startswith("socks5://")
            else proxy_url
        )
        cmd.extend(["-x", effective_proxy])
    cmd.append(url)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"curl exited with code {proc.returncode}"
        if proxy_url:
            err = err.replace(proxy_url, mask_proxy_url(proxy_url))
        raise RuntimeError(err)
    return json.loads(proc.stdout)


def fetch_json_via_urllib(url: str, proxy_url: Optional[str], timeout: int) -> Dict[str, Any]:
    """Fallback JSON fetcher using Python stdlib (supports direct and HTTP/HTTPS proxies)."""
    handlers: List[urllib.request.BaseHandler] = []
    if proxy_url:
        scheme = urllib.parse.urlparse(proxy_url).scheme.lower()
        if scheme.startswith("socks"):
            raise RuntimeError(
                "SOCKS proxies require `curl` in PATH when using zero-dependency stdlib mode."
            )
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "proxy-locale-check/1.0"})
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_ip_metadata(proxy_url: Optional[str], timeout: int) -> Dict[str, Any]:
    """Query public IP & timezone metadata with fallback between two providers."""
    endpoints = [
        ("ipinfo.io", "https://ipinfo.io/json"),
        ("ipwho.is", "https://ipwho.is/"),
    ]
    use_curl = shutil.which("curl") is not None
    errors: List[str] = []

    for provider, url in endpoints:
        try:
            raw = (
                fetch_json_via_curl(url, proxy_url, timeout)
                if use_curl
                else fetch_json_via_urllib(url, proxy_url, timeout)
            )
            if provider == "ipwho.is" and raw.get("success") is False:
                raise RuntimeError(raw.get("message", "ipwho.is returned success=false"))

            if provider == "ipinfo.io":
                return {
                    "provider": provider,
                    "ip": raw.get("ip", ""),
                    "country": (raw.get("country") or "").upper(),
                    "region": raw.get("region", ""),
                    "city": raw.get("city", ""),
                    "timezone": raw.get("timezone", ""),
                    "org": raw.get("org", ""),
                }

            tz_obj = raw.get("timezone") or {}
            conn_obj = raw.get("connection") or {}
            return {
                "provider": provider,
                "ip": raw.get("ip", ""),
                "country": (raw.get("country_code") or "").upper(),
                "region": raw.get("region", ""),
                "city": raw.get("city", ""),
                "timezone": tz_obj.get("id", "") if isinstance(tz_obj, dict) else "",
                "org": conn_obj.get("isp", "") if isinstance(conn_obj, dict) else "",
            }
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{provider}: {exc}")

    raise RuntimeError("All IP metadata lookups failed: " + " | ".join(errors))


def get_local_timezone_name() -> str:
    """Best-effort detection of the local OS IANA timezone name or offset label."""
    tz_env = os.environ.get("TZ", "").strip()
    if tz_env:
        return tz_env
    localtime_path = "/etc/localtime"
    if os.path.islink(localtime_path):
        target = os.path.realpath(localtime_path)
        marker = "/zoneinfo/"
        if marker in target:
            return target.split(marker, 1)[1]
    now = datetime.datetime.now().astimezone()
    return str(now.tzinfo or "unknown")


def evaluate_alignment(
    meta: Dict[str, Any],
    expected_country: Optional[str],
    expected_timezone: Optional[str],
    expected_locale: Optional[str],
    compare_local_tz: bool,
) -> Tuple[List[str], List[str]]:
    """Compare observed exit metadata against expected browser profile settings."""
    passes: List[str] = []
    warnings: List[str] = []

    observed_country = (meta.get("country") or "").upper()
    observed_tz = meta.get("timezone") or ""

    if expected_country:
        exp_c = expected_country.strip().upper()
        if observed_country == exp_c:
            passes.append(f"Country matches expected value ({observed_country}).")
        else:
            warnings.append(
                f"Country mismatch: exit IP country is '{observed_country or 'unknown'}', "
                f"expected '{exp_c}'."
            )

    if expected_timezone:
        exp_tz = expected_timezone.strip()
        if observed_tz == exp_tz:
            passes.append(f"Timezone matches exit IP ({observed_tz}).")
        else:
            warnings.append(
                f"Timezone mismatch: exit IP timezone is '{observed_tz or 'unknown'}', "
                f"profile/expected timezone is '{exp_tz}'."
            )

    if expected_locale and observed_country in COUNTRY_LOCALE_HINTS:
        hints = COUNTRY_LOCALE_HINTS[observed_country]
        loc = expected_locale.strip()
        lang_prefix = loc.split("-", 1)[0].lower()
        hint_prefixes = {h.split("-", 1)[0].lower() for h in hints}
        if loc in hints or lang_prefix in hint_prefixes:
            passes.append(
                f"Locale '{loc}' is consistent with exit country {observed_country} "
                f"(common tags: {', '.join(hints)})."
            )
        else:
            warnings.append(
                f"Locale check: '{loc}' is uncommon for exit country {observed_country} "
                f"(expected one of: {', '.join(hints)})."
            )

    if compare_local_tz and observed_tz:
        local_tz = get_local_timezone_name()
        if local_tz != observed_tz:
            warnings.append(
                f"Host OS timezone ({local_tz}) differs from proxy exit timezone ({observed_tz}). "
                "Ensure your browser/profile overrides Intl/Date timezone."
            )
        else:
            passes.append(f"Host OS timezone matches proxy exit timezone ({local_tz}).")

    return passes, warnings


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify proxy exit IP, geolocation, and timezone/locale alignment."
    )
    parser.add_argument(
        "--proxy",
        default=None,
        help="Proxy URL (e.g. http://user:pass@host:port or socks5h://user:pass@host:port).",
    )
    parser.add_argument(
        "--expected-country",
        default=None,
        help="Expected ISO 3166-1 alpha-2 country code (e.g. US, GB, DE).",
    )
    parser.add_argument(
        "--expected-timezone",
        default=None,
        help="Expected IANA timezone configured in the browser profile (e.g. America/New_York).",
    )
    parser.add_argument(
        "--expected-locale",
        default=None,
        help="Expected navigator.language / Accept-Language tag (e.g. en-US, de-DE).",
    )
    parser.add_argument(
        "--compare-local-tz",
        action="store_true",
        help="Warn if the host OS timezone differs from the proxy exit timezone.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="Request timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    try:
        meta = query_ip_metadata(args.proxy, args.timeout)
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "proxy": mask_proxy_url(args.proxy), "error": str(exc)}))
        else:
            print(f"[ERROR] Proxy check failed ({mask_proxy_url(args.proxy)}): {exc}", file=sys.stderr)
        return 2

    passes, warnings = evaluate_alignment(
        meta=meta,
        expected_country=args.expected_country,
        expected_timezone=args.expected_timezone,
        expected_locale=args.expected_locale,
        compare_local_tz=args.compare_local_tz,
    )

    if args.json:
        payload = {
            "ok": len(warnings) == 0,
            "proxy": mask_proxy_url(args.proxy),
            "metadata": meta,
            "passes": passes,
            "warnings": warnings,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"Proxy      : {mask_proxy_url(args.proxy)}")
        print(f"Provider   : {meta.get('provider')}")
        print(f"Exit IP    : {meta.get('ip')}")
        print(f"Location   : {meta.get('city')}, {meta.get('region')}, {meta.get('country')}")
        print(f"Timezone   : {meta.get('timezone')}")
        print(f"Network/Org: {meta.get('org')}")
        for msg in passes:
            print(f"[PASS] {msg}")
        for msg in warnings:
            print(f"[WARN] {msg}")

    return 1 if warnings else 0


if __name__ == "__main__":
    sys.exit(main())
