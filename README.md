# Antidetect Browser & Multi-Account Isolation Guide

A practical, vendor-neutral English handbook for e-commerce sellers, social media teams, and agency operators who manage multiple authorized accounts across desktop and mobile devices.

- Hands-on walkthroughs use **ZWBrowser** ([zwbrowser.com/en](https://zwbrowser.com/en/)) as a concrete cross-platform example (Windows, macOS, Android, iOS, and HarmonyOS).
- Comparison tables reflect publicly available documentation only. Unverified third-party pricing or free-tier quotas are marked **Check official site**, and row order is not a benchmark ranking.

## Table of Contents

| # | Topic | Guide |
| --- | --- | --- |
| 01 | Architecture & Fundamentals | [Antidetect Browser vs Incognito Mode & VPN: How Multi-Account Isolation Actually Works](docs/01-antidetect-browser-vs-incognito-and-vpn.md) |
| 02 | Proxy, DNS & Locale Alignment | [Proxy Exit IP, Timezone & Locale Alignment Checklist](docs/02-proxy-exit-ip-and-timezone-alignment-checklist.md) |
| 03 | E-Commerce Multi-Store Workflow | [Managing Amazon, Shopify, and TikTok Shop Seller Accounts Without Cookie or IP Crossover](docs/03-amazon-shopify-tiktok-shop-cookie-and-ip-isolation.md) |
| 04 | WebRTC & ICE Leak Debugging | [WebRTC Leak Debugging: STUN/TURN Exposure, mDNS Candidates & Browser Policy Flags](docs/04-webrtc-leak-debugging-and-ice-candidate-checklist.md) |
| 05 | Cross-Device Coordination | [Cross-Device Workflows: Coordinating Desktop and Mobile Browser Profiles Safely](docs/05-cross-device-desktop-and-mobile-profile-workflows.md) |
| 06 | Cookie & Cache Hygiene | [Cookie Storage Boundaries, Netscape/JSON Cookie Hygiene & Safe Cache Cleanup](docs/06-cookie-storage-hygiene-and-safe-cache-cleanup.md) |

## Utility Scripts

- [`scripts/proxy_locale_check.py`](scripts/proxy_locale_check.py) — Zero-dependency Python 3 CLI tool to verify HTTP/HTTPS/SOCKS5 proxy reachability, exit IP geolocation, and country/timezone/locale alignment before launching a browser profile.
- [`scripts/webrtc_ice_audit.py`](scripts/webrtc_ice_audit.py) — Zero-dependency Python 3 CLI tool to audit WebRTC SDP/ICE candidate dumps for private/public IP leaks and test direct UDP STUN reachability.
- [`scripts/cookie_jar_audit.py`](scripts/cookie_jar_audit.py) — Zero-dependency Python 3 CLI tool to validate Netscape `cookies.txt` and JSON cookie exports (`__Host-`/`__Secure-`, `SameSite=None`, millisecond timestamps, expired entries) and detect cross-profile cookie overlap.

## Planned Topics

- Team handoffs and encrypted profile locks without sharing raw passwords
- Canvas, WebGL, and AudioContext diagnostics: reading real noise vs static overrides
- HTTP/2, TLS JA3/JA4, and Client Hints (`Sec-CH-UA`) consistency debugging checklist
