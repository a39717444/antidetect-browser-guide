#!/usr/bin/env python3
"""
WebRTC ICE Candidate & Direct UDP STUN Exposure Auditor.

A zero-dependency Python 3 CLI utility for:
1. Parsing WebRTC SDP dumps or ICE candidate lines (from browser DevTools or
   webrtc-internals exports) to detect non-mDNS private host IP leaks,
   unexpected server-reflexive (srflx) public IPs, and non-relay UDP candidates.
2. Optionally sending a raw RFC 5389 UDP STUN Binding Request to check whether
   direct host UDP STUN traffic can bypass a proxy and reveal a real public IP.

Requires Python 3.8+ (standard library only).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import struct
import sys
from typing import Any, Dict, List, Optional, Tuple


STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_RESPONSE = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020

CANDIDATE_RE = re.compile(
    r"(?:a=)?candidate:(?P<foundation>\S+)\s+"
    r"(?P<component>\d+)\s+"
    r"(?P<transport>udp|tcp|ssltcp)\s+"
    r"(?P<priority>\d+)\s+"
    r"(?P<address>\S+)\s+"
    r"(?P<port>\d+)\s+"
    r"typ\s+(?P<typ>host|srflx|prflx|relay)"
    r"(?P<rest>.*)",
    re.IGNORECASE,
)

RADDR_RE = re.compile(r"\braddr\s+(\S+)\s+rport\s+(\d+)", re.IGNORECASE)


def classify_address(addr: str) -> str:
    """Classify an ICE candidate address as mdns, loopback, link_local, private, cgnat, documentation, or public."""
    lower = addr.strip().lower()
    if lower.endswith(".local"):
        return "mdns"
    try:
        ip = ipaddress.ip_address(lower)
    except ValueError:
        return "hostname"

    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.IPv4Network("100.64.0.0/10"):
            return "cgnat"
        if any(ip in net for net in (
            ipaddress.IPv4Network("10.0.0.0/8"),
            ipaddress.IPv4Network("172.16.0.0/12"),
            ipaddress.IPv4Network("192.168.0.0/16"),
        )):
            return "private"
        if any(ip in net for net in (
            ipaddress.IPv4Network("192.0.2.0/24"),
            ipaddress.IPv4Network("198.51.100.0/24"),
            ipaddress.IPv4Network("203.0.113.0/24"),
        )):
            return "documentation"
    else:
        if ip in ipaddress.IPv6Network("fc00::/7"):
            return "private"
        if ip in ipaddress.IPv6Network("2001:db8::/32"):
            return "documentation"
    if ip.is_global:
        return "public"
    return "reserved"


def parse_candidates_text(raw_text: str) -> List[Dict[str, Any]]:
    """Extract and parse ICE candidates from SDP, plain lines, or JSON string arrays."""
    lines: List[str] = []
    stripped = raw_text.strip()
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                lines = [str(item) for item in loaded]
        except json.JSONDecodeError:
            lines = raw_text.splitlines()
    else:
        lines = raw_text.splitlines()

    parsed: List[Dict[str, Any]] = []
    for line in lines:
        m = CANDIDATE_RE.search(line.strip())
        if not m:
            continue
        address = m.group("address")
        rest = m.group("rest") or ""
        raddr_match = RADDR_RE.search(rest)
        entry: Dict[str, Any] = {
            "foundation": m.group("foundation"),
            "component": int(m.group("component")),
            "transport": m.group("transport").lower(),
            "priority": int(m.group("priority")),
            "address": address,
            "address_scope": classify_address(address),
            "port": int(m.group("port")),
            "type": m.group("typ").lower(),
        }
        if raddr_match:
            raddr = raddr_match.group(1)
            entry["raddr"] = raddr
            entry["raddr_scope"] = classify_address(raddr)
            entry["rport"] = int(raddr_match.group(2))
        parsed.append(entry)
    return parsed


def evaluate_candidates(
    candidates: List[Dict[str, Any]],
    expected_exit_ip: Optional[str],
    require_relay_only: bool,
) -> Tuple[List[str], List[str]]:
    """Evaluate parsed ICE candidates for common proxy-bypass or LAN IP leak patterns."""
    passes: List[str] = []
    warnings: List[str] = []

    if not candidates:
        warnings.append("No ICE candidate lines were found in the supplied input.")
        return passes, warnings

    types = {c["type"] for c in candidates}
    passes.append(f"Parsed {len(candidates)} ICE candidate(s); types observed: {', '.join(sorted(types))}.")

    non_mdns_private = [
        c for c in candidates
        if c["type"] == "host" and c["address_scope"] in {"private", "link_local", "cgnat"}
    ]
    mdns_hosts = [
        c for c in candidates
        if c["type"] == "host" and c["address_scope"] == "mdns"
    ]

    if non_mdns_private:
        addrs = ", ".join(sorted({c["address"] for c in non_mdns_private}))
        warnings.append(
            f"Raw private/LAN host candidate(s) exposed without mDNS obfuscation: {addrs}."
        )
    elif mdns_hosts:
        passes.append(
            f"Host candidates use mDNS (.local) obfuscation ({len(mdns_hosts)} candidate(s))."
        )

    public_non_relay = [
        c for c in candidates
        if c["type"] in {"host", "srflx", "prflx"}
        and c["address_scope"] in {"public", "documentation"}
    ]
    if public_non_relay:
        observed_ips = sorted({c["address"] for c in public_non_relay})
        if expected_exit_ip:
            mismatches = [ip for ip in observed_ips if ip != expected_exit_ip.strip()]
            if mismatches:
                warnings.append(
                    f"Non-relay public IP mismatch: observed {', '.join(mismatches)}, "
                    f"expected proxy exit IP {expected_exit_ip.strip()}."
                )
            else:
                passes.append(
                    f"Observed srflx/public candidate IP matches expected exit IP ({expected_exit_ip.strip()})."
                )
        else:
            warnings.append(
                f"Direct public IP(s) exposed via non-relay ICE candidates: {', '.join(observed_ips)}. "
                "Verify whether this matches your proxy exit IP or leaks your host WAN IP."
            )

    if require_relay_only:
        non_relay = [c for c in candidates if c["type"] != "relay"]
        if non_relay:
            bad_types = ", ".join(sorted({c["type"] for c in non_relay}))
            warnings.append(
                f"Relay-only policy violated: found non-relay candidate type(s): {bad_types}."
            )
        else:
            passes.append("All observed candidates are TURN relay candidates.")

    return passes, warnings


def _decode_stun_address_attr(value: bytes, tx_id: bytes, xor_masked: bool) -> Optional[Tuple[str, int]]:
    if len(value) < 8:
        return None
    family = value[1]
    raw_port = struct.unpack("!H", value[2:4])[0]
    port = raw_port ^ (STUN_MAGIC_COOKIE >> 16) if xor_masked else raw_port

    if family == 0x01 and len(value) >= 8:
        raw_ip = value[4:8]
        if xor_masked:
            cookie_bytes = struct.pack("!I", STUN_MAGIC_COOKIE)
            ip_bytes = bytes(b ^ c for b, c in zip(raw_ip, cookie_bytes))
        else:
            ip_bytes = raw_ip
        return str(ipaddress.IPv4Address(ip_bytes)), port

    if family == 0x02 and len(value) >= 20:
        raw_ip = value[4:20]
        if xor_masked:
            mask = struct.pack("!I", STUN_MAGIC_COOKIE) + tx_id
            ip_bytes = bytes(b ^ c for b, c in zip(raw_ip, mask))
        else:
            ip_bytes = raw_ip
        return str(ipaddress.IPv6Address(ip_bytes)), port

    return None


def probe_udp_stun(stun_host: str, stun_port: int, timeout: float) -> Dict[str, Any]:
    """Send a minimal RFC 5389 UDP STUN Binding Request directly from the host network."""
    tx_id = os.urandom(12)
    header = struct.pack("!HHI", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE) + tx_id

    infos = socket.getaddrinfo(stun_host, stun_port, type=socket.SOCK_DGRAM)
    if not infos:
        raise RuntimeError(f"Could not resolve STUN host: {stun_host}")

    last_err: Optional[Exception] = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.sendto(header, sockaddr)
            data, _ = sock.recvfrom(2048)
            if len(data) < 20:
                raise RuntimeError("STUN response shorter than 20-byte header")
            msg_type, msg_len, cookie = struct.unpack("!HHI", data[:8])
            resp_tx_id = data[8:20]
            if msg_type != STUN_BINDING_RESPONSE or cookie != STUN_MAGIC_COOKIE or resp_tx_id != tx_id:
                raise RuntimeError("Unexpected STUN response header or transaction ID")

            offset = 20
            end = min(20 + msg_len, len(data))
            mapped: Optional[Tuple[str, int]] = None
            while offset + 4 <= end:
                attr_type, attr_len = struct.unpack("!HH", data[offset:offset + 4])
                val_start = offset + 4
                val_end = val_start + attr_len
                if val_end > end:
                    break
                attr_val = data[val_start:val_end]
                if attr_type == ATTR_XOR_MAPPED_ADDRESS:
                    mapped = _decode_stun_address_attr(attr_val, tx_id, xor_masked=True)
                    if mapped:
                        break
                elif attr_type == ATTR_MAPPED_ADDRESS and mapped is None:
                    mapped = _decode_stun_address_attr(attr_val, tx_id, xor_masked=False)
                padded_len = (attr_len + 3) & ~3
                offset = val_start + padded_len

            if not mapped:
                raise RuntimeError("STUN response did not contain a mapped address attribute")

            return {
                "stun_server": f"{stun_host}:{stun_port}",
                "direct_udp_reachable": True,
                "mapped_ip": mapped[0],
                "mapped_port": mapped[1],
            }
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        finally:
            sock.close()

    return {
        "stun_server": f"{stun_host}:{stun_port}",
        "direct_udp_reachable": False,
        "error": str(last_err) if last_err else "unknown error",
    }


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit WebRTC SDP/ICE candidates for leaks and test direct UDP STUN reachability."
    )
    parser.add_argument(
        "--sdp-file",
        default=None,
        help="Path to a text/SDP/JSON file containing WebRTC ICE candidate lines.",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read SDP or ICE candidate lines from standard input.",
    )
    parser.add_argument(
        "--expected-exit-ip",
        default=None,
        help="Expected proxy exit IP to compare against observed srflx/public candidates or STUN result.",
    )
    parser.add_argument(
        "--require-relay-only",
        action="store_true",
        help="Warn if any non-relay (host/srflx/prflx) candidate is present.",
    )
    parser.add_argument(
        "--stun-probe",
        action="store_true",
        help="Send a direct host UDP STUN Binding Request to check if outbound UDP bypasses proxies.",
    )
    parser.add_argument(
        "--stun-host",
        default="stun.l.google.com",
        help="STUN server hostname for --stun-probe (default: stun.l.google.com).",
    )
    parser.add_argument(
        "--stun-port",
        type=int,
        default=19302,
        help="STUN server UDP port for --stun-probe (default: 19302).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="UDP STUN probe timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if not args.sdp_file and not args.stdin and not args.stun_probe:
        print(
            "[ERROR] Provide --sdp-file, --stdin, and/or --stun-probe. Run with --help for usage.",
            file=sys.stderr,
        )
        return 2

    raw_text = ""
    if args.sdp_file:
        try:
            with open(args.sdp_file, "r", encoding="utf-8") as fh:
                raw_text += fh.read() + "\n"
        except OSError as exc:
            print(f"[ERROR] Failed to read {args.sdp_file}: {exc}", file=sys.stderr)
            return 2
    if args.stdin:
        raw_text += sys.stdin.read()

    all_passes: List[str] = []
    all_warnings: List[str] = []
    candidates: List[Dict[str, Any]] = []

    if args.sdp_file or args.stdin:
        candidates = parse_candidates_text(raw_text)
        c_passes, c_warnings = evaluate_candidates(
            candidates=candidates,
            expected_exit_ip=args.expected_exit_ip,
            require_relay_only=args.require_relay_only,
        )
        all_passes.extend(c_passes)
        all_warnings.extend(c_warnings)

    stun_result: Optional[Dict[str, Any]] = None
    if args.stun_probe:
        try:
            stun_result = probe_udp_stun(args.stun_host, args.stun_port, args.timeout)
        except Exception as exc:  # noqa: BLE001
            if args.json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"[ERROR] STUN probe failed: {exc}", file=sys.stderr)
            return 2

        if stun_result.get("direct_udp_reachable"):
            mapped_ip = stun_result.get("mapped_ip")
            if args.expected_exit_ip and mapped_ip != args.expected_exit_ip.strip():
                all_warnings.append(
                    f"Direct host UDP STUN succeeded and returned {mapped_ip}, which differs from "
                    f"expected exit IP {args.expected_exit_ip.strip()}. "
                    "Set WebRTC IP handling policy to disable_non_proxied_udp."
                )
            else:
                all_warnings.append(
                    f"Direct host UDP STUN reached {stun_result['stun_server']} (mapped IP: {mapped_ip}). "
                    "Browsers without disable_non_proxied_udp can bypass HTTP/SOCKS5 proxies via UDP STUN."
                )
        else:
            all_passes.append(
                f"Direct host UDP STUN to {stun_result['stun_server']} did not succeed "
                f"({stun_result.get('error', 'blocked')})."
            )

    if args.json:
        payload: Dict[str, Any] = {
            "ok": len(all_warnings) == 0,
            "candidates_count": len(candidates),
            "candidates": candidates,
            "stun_probe": stun_result,
            "passes": all_passes,
            "warnings": all_warnings,
        }
        print(json.dumps(payload, indent=2))
    else:
        if candidates:
            print(f"Candidates parsed: {len(candidates)}")
            for idx, c in enumerate(candidates, start=1):
                print(
                    f"  [{idx}] typ={c['type']} transport={c['transport']} "
                    f"addr={c['address']}:{c['port']} scope={c['address_scope']}"
                )
        if stun_result is not None:
            print(f"STUN server          : {stun_result['stun_server']}")
            print(f"Direct UDP reachable : {stun_result['direct_udp_reachable']}")
            if stun_result.get("mapped_ip"):
                print(f"STUN mapped endpoint : {stun_result['mapped_ip']}:{stun_result['mapped_port']}")
        for msg in all_passes:
            print(f"[PASS] {msg}")
        for msg in all_warnings:
            print(f"[WARN] {msg}")

    return 1 if all_warnings else 0


if __name__ == "__main__":
    sys.exit(main())
