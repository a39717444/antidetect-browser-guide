#!/usr/bin/env python3
"""
Cookie Jar Hygiene, Format Validator & Cross-Jar Overlap Auditor.

A zero-dependency Python 3 CLI utility for:
1. Auditing Netscape cookies.txt and JSON cookie export files for expired
   entries, invalid __Host- / __Secure- prefix attributes, SameSite=None
   without Secure, millisecond-vs-second timestamp bugs, and duplicate keys.
2. Comparing two cookie jars (--compare) to detect overlapping domains or
   shared cookie values before importing into an isolated browser profile.
3. Safely exporting a cleaned, non-expired cookie jar (--strip-expired --out)
   while keeping raw cookie values redacted in audit reports.

Requires Python 3.8+ (standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple


MAX_REASONABLE_EPOCH = 4102444800  # 2100-01-01T00:00:00Z
MIN_MS_EPOCH = 10_000_000_000      # ~2286 in seconds, or 1970-04-26 in ms


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().upper()
        if norm in {"TRUE", "1", "YES"}:
            return True
        if norm in {"FALSE", "0", "NO", ""}:
            return False
    return default


def _parse_expiry(raw: Any) -> Tuple[Optional[float], Optional[str]]:
    """Parse expiration timestamp; flag millisecond epoch values."""
    if raw is None or raw == "":
        return None, None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None, "invalid_expiry"
    if val <= 0:
        return 0.0, None
    if val > MIN_MS_EPOCH:
        return val / 1000.0, "millisecond_timestamp"
    if val > MAX_REASONABLE_EPOCH:
        return val, "unusually_far_expiry"
    return val, None


def _normalize_samesite(raw: Any) -> str:
    if raw is None:
        return ""
    s = str(raw).strip().lower()
    if s in {"no_restriction", "none"}:
        return "none"
    if s in {"lax"}:
        return "lax"
    if s in {"strict"}:
        return "strict"
    if s in {"unspecified", ""}:
        return "unspecified"
    return s


def _fingerprint_value(value: str) -> str:
    """Return a short non-reversible SHA-256 prefix for safe overlap comparison."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def parse_netscape_cookies(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse Netscape cookies.txt format (supporting #HttpOnly_ prefix)."""
    cookies: List[Dict[str, Any]] = []
    parse_errors: List[str] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue

        http_only = False
        if line.startswith("#HttpOnly_"):
            http_only = True
            line = line[len("#HttpOnly_"):]
        elif line.startswith("#"):
            continue

        parts = line.split("\t")
        if len(parts) < 6:
            parse_errors.append(f"Line {lineno}: expected >=6 tab-separated fields, got {len(parts)}")
            continue
        if len(parts) == 6:
            parts.append("")
        elif len(parts) > 7:
            parts = parts[:6] + ["\t".join(parts[6:])]

        domain, flag, path, secure_raw, exp_raw, name, value = parts
        expiry, exp_issue = _parse_expiry(exp_raw)
        cookies.append({
            "source_line": lineno,
            "format": "netscape",
            "domain": domain.strip(),
            "host_only": not _parse_bool(flag, False),
            "include_subdomains": _parse_bool(flag, False),
            "path": path.strip() or "/",
            "secure": _parse_bool(secure_raw, False),
            "http_only": http_only,
            "same_site": "unspecified",
            "expiry": expiry,
            "expiry_issue": exp_issue,
            "name": name,
            "value": value,
            "raw_record": raw_line,
        })

    return cookies, parse_errors


def parse_json_cookies(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse JSON cookie arrays or {"cookies": [...]} objects."""
    parse_errors: List[str] = []
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [f"Invalid JSON: {exc}"]

    if isinstance(loaded, dict):
        if isinstance(loaded.get("cookies"), list):
            items = loaded["cookies"]
        else:
            return [], ["JSON object must contain a 'cookies' array"]
    elif isinstance(loaded, list):
        items = loaded
    else:
        return [], ["JSON root must be an array of cookie objects or {'cookies': [...]}"]

    cookies: List[Dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            parse_errors.append(f"Entry {idx}: expected JSON object")
            continue

        domain = str(item.get("domain") or item.get("host") or "").strip()
        name = str(item.get("name") or "")
        value = str(item.get("value") or "")
        path = str(item.get("path") or "/").strip() or "/"
        secure = _parse_bool(item.get("secure"), False)
        http_only = _parse_bool(item.get("httpOnly", item.get("http_only")), False)
        host_only = _parse_bool(item.get("hostOnly", item.get("host_only")), not domain.startswith("."))
        same_site = _normalize_samesite(item.get("sameSite", item.get("same_site")))
        exp_raw = item.get("expirationDate", item.get("expires", item.get("expiry")))
        expiry, exp_issue = _parse_expiry(exp_raw)

        cookies.append({
            "source_line": idx + 1,
            "format": "json",
            "domain": domain,
            "host_only": host_only,
            "include_subdomains": domain.startswith(".") if "hostOnly" not in item else not host_only,
            "path": path,
            "secure": secure,
            "http_only": http_only,
            "same_site": same_site,
            "expiry": expiry,
            "expiry_issue": exp_issue,
            "name": name,
            "value": value,
            "raw_record": item,
        })

    return cookies, parse_errors


def load_cookie_jar(path: str, fmt: str = "auto") -> Tuple[str, List[Dict[str, Any]], List[str]]:
    """Read and parse a cookie jar file in auto, netscape, or json mode."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()

    detected = fmt
    if fmt == "auto":
        stripped = content.lstrip()
        if stripped.startswith("[") or stripped.startswith("{"):
            detected = "json"
        else:
            detected = "netscape"

    if detected == "json":
        cookies, errors = parse_json_cookies(content)
    else:
        cookies, errors = parse_netscape_cookies(content)

    return detected, cookies, errors


def audit_cookies(cookies: List[Dict[str, Any]], now_ts: float) -> Dict[str, Any]:
    """Run hygiene, security-prefix, expiration, and duplicate checks."""
    expired: List[Dict[str, Any]] = []
    session_cookies = 0
    persistent_cookies = 0
    issues: List[Dict[str, Any]] = []
    key_counts: Counter = Counter()
    domains: Counter = Counter()

    for c in cookies:
        domain = c["domain"]
        name = c["name"]
        path = c["path"]
        norm_domain = domain.lstrip(".").lower()
        if norm_domain:
            domains[norm_domain] += 1

        key = (norm_domain, path, name)
        key_counts[key] += 1

        loc = f"line/entry {c['source_line']} ({domain or '<empty-domain>'} {name or '<empty-name>'})"

        if not domain:
            issues.append({"severity": "error", "code": "empty_domain", "detail": f"{loc}: missing domain"})
        if not name:
            issues.append({"severity": "error", "code": "empty_name", "detail": f"{loc}: missing cookie name"})
        if not path.startswith("/"):
            issues.append({"severity": "warning", "code": "invalid_path", "detail": f"{loc}: path '{path}' does not start with '/'"})

        if c["format"] == "netscape":
            expected_sub = domain.startswith(".")
            if expected_sub != c["include_subdomains"]:
                issues.append({
                    "severity": "warning",
                    "code": "netscape_flag_mismatch",
                    "detail": (
                        f"{loc}: Netscape subdomain flag ({str(c['include_subdomains']).upper()}) "
                        f"does not match leading dot in domain '{domain}'"
                    ),
                })

        if c["expiry_issue"] == "invalid_expiry":
            issues.append({"severity": "error", "code": "invalid_expiry", "detail": f"{loc}: non-numeric expiration"})
        elif c["expiry_issue"] == "millisecond_timestamp":
            issues.append({
                "severity": "warning",
                "code": "millisecond_expiry",
                "detail": f"{loc}: expiration looks like milliseconds instead of Unix seconds (auto-normalized for expiry check)",
            })
        elif c["expiry_issue"] == "unusually_far_expiry":
            issues.append({"severity": "warning", "code": "far_expiry", "detail": f"{loc}: expiration exceeds year 2100"})

        exp = c["expiry"]
        if exp is None or exp == 0:
            session_cookies += 1
        else:
            persistent_cookies += 1
            if exp < now_ts:
                expired.append({
                    "line": c["source_line"],
                    "domain": domain,
                    "name": name,
                    "expired_at": int(exp),
                })

        if name.startswith("__Host-"):
            if not c["secure"]:
                issues.append({"severity": "error", "code": "host_prefix_not_secure", "detail": f"{loc}: __Host- cookie must have Secure=true"})
            if path != "/":
                issues.append({"severity": "error", "code": "host_prefix_bad_path", "detail": f"{loc}: __Host- cookie must have Path='/'"})
            if domain.startswith(".") or c["include_subdomains"]:
                issues.append({"severity": "error", "code": "host_prefix_domain_attr", "detail": f"{loc}: __Host- cookie must be host-only (no leading dot / subdomain flag)"})
        elif name.startswith("__Secure-"):
            if not c["secure"]:
                issues.append({"severity": "error", "code": "secure_prefix_not_secure", "detail": f"{loc}: __Secure- cookie must have Secure=true"})

        if c["same_site"] == "none" and not c["secure"]:
            issues.append({"severity": "error", "code": "samesite_none_insecure", "detail": f"{loc}: SameSite=None requires Secure=true in modern browsers"})

    duplicates = [
        {"domain": k[0], "path": k[1], "name": k[2], "count": count}
        for k, count in key_counts.items()
        if count > 1
    ]
    for dup in duplicates:
        issues.append({
            "severity": "warning",
            "code": "duplicate_cookie_key",
            "detail": f"Duplicate key ({dup['domain']}, {dup['path']}, {dup['name']}) appears {dup['count']} times",
        })

    return {
        "total_cookies": len(cookies),
        "unique_domains": len(domains),
        "session_cookies": session_cookies,
        "persistent_cookies": persistent_cookies,
        "expired_count": len(expired),
        "expired_sample": expired[:15],
        "duplicate_keys": duplicates,
        "top_domains": [{"domain": d, "count": n} for d, n in domains.most_common(10)],
        "issues": issues,
    }


def compare_jars(primary: List[Dict[str, Any]], secondary: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compare two cookie jars for shared domains and identical cookie values."""
    primary_domains = {c["domain"].lstrip(".").lower() for c in primary if c["domain"]}
    secondary_domains = {c["domain"].lstrip(".").lower() for c in secondary if c["domain"]}
    shared_domains = sorted(primary_domains & secondary_domains)

    by_key_primary: Dict[Tuple[str, str, str], set] = defaultdict(set)
    for c in primary:
        if c["value"]:
            key = (c["domain"].lstrip(".").lower(), c["path"], c["name"])
            by_key_primary[key].add(_fingerprint_value(c["value"]))

    shared_values: List[Dict[str, str]] = []
    for c in secondary:
        if not c["value"]:
            continue
        key = (c["domain"].lstrip(".").lower(), c["path"], c["name"])
        fp = _fingerprint_value(c["value"])
        if key in by_key_primary and fp in by_key_primary[key]:
            shared_values.append({
                "domain": key[0],
                "path": key[1],
                "name": key[2],
                "value_sha256_12": fp,
            })

    return {
        "shared_domain_count": len(shared_domains),
        "shared_domains": shared_domains[:25],
        "identical_value_count": len(shared_values),
        "identical_values": shared_values[:25],
    }


def export_cleaned_jar(
    cookies: List[Dict[str, Any]],
    detected_format: str,
    out_path: str,
    now_ts: float,
    strip_expired: bool,
) -> int:
    """Write cleaned cookies back to disk in Netscape or JSON format."""
    kept: List[Dict[str, Any]] = []
    for c in cookies:
        exp = c["expiry"]
        if strip_expired and exp is not None and exp > 0 and exp < now_ts:
            continue
        kept.append(c)

    if detected_format == "json":
        payload = [c["raw_record"] for c in kept]
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    else:
        lines = ["# Netscape HTTP Cookie File"]
        for c in kept:
            lines.append(c["raw_record"])
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    return len(kept)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit Netscape cookies.txt or JSON cookie exports for hygiene, security-prefix errors, expiry, and cross-profile overlap."
    )
    parser.add_argument("cookie_file", help="Path to the primary Netscape cookies.txt or JSON cookie file")
    parser.add_argument(
        "--format",
        choices=["auto", "netscape", "json"],
        default="auto",
        help="Input cookie jar format (default: auto)",
    )
    parser.add_argument(
        "--compare",
        help="Optional second cookie jar file to check for overlapping domains or identical cookie values",
    )
    parser.add_argument(
        "--compare-format",
        choices=["auto", "netscape", "json"],
        default="auto",
        help="Format of --compare cookie jar (default: auto)",
    )
    parser.add_argument(
        "--strip-expired",
        action="store_true",
        help="When used with --out, remove expired persistent cookies from the exported file",
    )
    parser.add_argument(
        "--out",
        help="Optional output path to write cleaned cookies (requires --strip-expired or writes normalized copy)",
    )
    parser.add_argument(
        "--now",
        type=float,
        default=None,
        help="Override current Unix epoch seconds for deterministic expiration testing",
    )
    parser.add_argument(
        "--fail-on-expired",
        action="store_true",
        help="Exit with code 1 if any expired cookies are found",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    now_ts = args.now if args.now is not None else time.time()

    if not os.path.isfile(args.cookie_file):
        print(f"Error: file not found: {args.cookie_file}", file=sys.stderr)
        return 2

    detected_fmt, cookies, parse_errors = load_cookie_jar(args.cookie_file, args.format)
    if parse_errors and not cookies:
        for err in parse_errors:
            print(f"Parse error: {err}", file=sys.stderr)
        return 2

    report: Dict[str, Any] = {
        "file": args.cookie_file,
        "detected_format": detected_fmt,
        "parse_errors": parse_errors,
        "audit": audit_cookies(cookies, now_ts),
    }

    overlap: Optional[Dict[str, Any]] = None
    if args.compare:
        if not os.path.isfile(args.compare):
            print(f"Error: --compare file not found: {args.compare}", file=sys.stderr)
            return 2
        cmp_fmt, cmp_cookies, cmp_errors = load_cookie_jar(args.compare, args.compare_format)
        if cmp_errors and not cmp_cookies:
            for err in cmp_errors:
                print(f"Compare parse error: {err}", file=sys.stderr)
            return 2
        overlap = compare_jars(cookies, cmp_cookies)
        overlap["compare_file"] = args.compare
        overlap["compare_format"] = cmp_fmt
        overlap["compare_parse_errors"] = cmp_errors
        report["overlap"] = overlap

    if args.out:
        kept_count = export_cleaned_jar(cookies, detected_fmt, args.out, now_ts, args.strip_expired)
        report["exported"] = {
            "path": args.out,
            "kept_cookies": kept_count,
            "removed_expired": len(cookies) - kept_count,
        }

    has_issues = bool(parse_errors or report["audit"]["issues"])
    if args.fail_on_expired and report["audit"]["expired_count"] > 0:
        has_issues = True
    if overlap and overlap["identical_value_count"] > 0:
        has_issues = True

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        a = report["audit"]
        print(f"Cookie Jar Audit ({detected_fmt}): {args.cookie_file}")
        print(
            f"  Total: {a['total_cookies']} | Domains: {a['unique_domains']} | "
            f"Session: {a['session_cookies']} | Persistent: {a['persistent_cookies']} | "
            f"Expired: {a['expired_count']}"
        )
        if parse_errors:
            print(f"  Parse warnings ({len(parse_errors)}):")
            for err in parse_errors[:10]:
                print(f"    - {err}")
        if a["issues"]:
            print(f"  Attribute & hygiene findings ({len(a['issues'])}):")
            for item in a["issues"][:20]:
                print(f"    - [{item['severity'].upper()}] {item['detail']}")
        else:
            print("  Attribute & hygiene findings: none")
        if overlap:
            print(
                f"  Overlap vs {overlap['compare_file']}: "
                f"{overlap['shared_domain_count']} shared domain(s), "
                f"{overlap['identical_value_count']} identical cookie value(s)"
            )
            for item in overlap["identical_values"][:10]:
                print(
                    f"    - [OVERLAP] {item['domain']} {item['path']} {item['name']} "
                    f"(sha256:{item['value_sha256_12']})"
                )
        if "exported" in report:
            exp = report["exported"]
            print(
                f"  Exported: {exp['path']} "
                f"({exp['kept_cookies']} kept, {exp['removed_expired']} expired removed)"
            )

    return 1 if has_issues else 0


if __name__ == "__main__":
    sys.exit(main())
