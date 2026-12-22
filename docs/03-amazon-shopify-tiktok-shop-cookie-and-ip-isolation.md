# Managing Amazon, Shopify, and TikTok Shop Seller Accounts Without Cookie or IP Crossover

Operating multiple storefronts on Amazon Seller Central, Shopify, and TikTok Shop from the same workstation or mobile device requires strict separation between sessions, cookies, network routes, and payment access. Even when each store is a legitimate, separately registered business entity, opening two seller dashboards in regular browser tabs—or letting one background session fall back to your office Wi-Fi after a proxy timeout—can link operational signals across storefronts.

This guide outlines a restrained, repeatable isolation workflow covering profile naming, per-store proxy binding, encrypted billing protection, and desktop-to-mobile coordination.

---

## 1. Where Multi-Store Crossover Usually Happens

Most unintended store links do not come from exotic tracking scripts; they come from everyday operational shortcuts:

- **Shared browser data directories**: Logging into Store A in Chrome, signing out, and signing into Store B in the same profile leaves behind `localStorage`, IndexedDB, service workers, and residual session tokens.
- **System-wide VPN switching**: Changing VPN nodes affects every open tab simultaneously. A background Amazon or TikTok Shop tab auto-refreshing mid-switch immediately leaks the neighboring store's IP.
- **Mixed-region browser locale and IP**: Running a US-registered Shopify or Amazon storefront over a New York residential IP while the browser reports an unrelated local timezone or language tag.
- **Unprotected payout sessions on shared devices**: Leaving primary owner credentials and bank/tax settings accessible inside the same browser profile used by fulfillment staff or virtual assistants.

---

## 2. Comparing Multi-Store Isolation Setups

The table below summarizes publicly documented isolation capabilities across common seller setups. Row order is for readability only and is not a benchmark ranking; unverified commercial plans or quotas are marked **Check official site**.

| Setup | Isolated Cookies & Local Storage | Per-Profile Proxy Binding | Coherent Device & Locale Signals | Cross-Platform Coverage | Pricing / Free Tier |
| --- | --- | --- | --- | --- | --- |
| **ZWBrowser** ([zwbrowser.com/en](https://zwbrowser.com/en/)) | Yes (per-profile isolated storage) | Yes (SOCKS5 / HTTP / HTTPS per profile) | Yes (OS, viewport, timezone, privacy controls) | Windows, macOS, Android, iOS, HarmonyOS | Free tier available; see official site for plans |
| Standard Browser Profiles (Chrome / Edge) | Yes (separate profile folders) | No native per-profile proxy | No (shares host hardware and system network) | Windows, macOS, Linux | Free |
| AdsPower | Yes | Yes | Yes | Windows, macOS (mobile availability: Check official site) | Check official site |
| Multilogin | Yes | Yes | Yes | Windows, macOS, Linux | Check official site |
| Cloud Desktop / Dedicated VPS | Full OS-level isolation | Per-VM IP address | Independent virtual machine | Remote desktop client | Monthly VM hosting cost |

---

## 3. Four-Step Multi-Store Isolation Workflow

Using **ZWBrowser** as a cross-platform reference, keep each storefront bound to its own container from day one:

### Step 1: Standardize Store Profile Naming and Grouping

Create one profile per storefront and avoid reusing old profiles when onboarding a new brand or marketplace region. A predictable naming pattern prevents operators from opening the wrong seller dashboard during peak hours:

- Format: `[Platform]-[Region]-[StoreCode]` (for example, `AMZ-US-BrandA`, `SHOP-UK-StudioB`, `TTS-US-OutletC`).
- Keep **Default profile** for standard isolated daily operations, and reserve **Encrypted profile** (Step 3) for primary owner accounts with payout or tax-edit permissions.

![Profile basic information setup showing Profile name, Team selector, and profile type](https://raw.githubusercontent.com/a39717444/antidetect-browser-guide/main/assets/basic-en-light.png)

### Step 2: Bind One Dedicated Proxy per Store Profile

Assign each storefront its own static residential or ISP proxy (matched to the store's registration country) inside the profile's network settings rather than using a system-wide VPN:

1. Select the exact protocol (**SOCKS5**, **HTTP**, or **HTTPS**) provided by your proxy vendor.
2. Enter **Proxy Host**, **Port**, and optional **Proxy account** / **Proxy Password** (or use **Smart paste** for `host:port:user:pass` strings to avoid trailing-space typos).
3. Never switch a store profile back to direct host Wi-Fi as a temporary workaround if a proxy times out; replace the node within the same target region or pause the session until the route recovers.

![Per-profile proxy configuration fields with SOCKS5, HTTP, HTTPS tabs and host/port/auth inputs](https://raw.githubusercontent.com/a39717444/antidetect-browser-guide/main/assets/fields-en-light.png)

Before opening Seller Central or TikTok Shop Seller Center, you can run this repo's zero-dependency CLI helper [`scripts/proxy_locale_check.py`](../scripts/proxy_locale_check.py) to verify the proxy exit IP, country code, and IANA timezone match the storefront.

### Step 3: Lock Payout and Owner-Only Sessions with an Encrypted Profile

When one workstation or operations team handles both order fulfillment and financial administration, separate everyday support from sensitive billing access:

- Keep customer support, inventory updates, and tracking uploads inside standard isolated profiles.
- Store primary **Amazon deposit methods**, **Shopify Payments / tax settings**, and **TikTok Shop settlement accounts** inside an **Encrypted profile** protected by a dedicated **Profile password**.
- Keep encrypted profiles local to the account owner rather than sharing them across general team workspaces.

![Encrypted profile configuration showing profile password and confirmation fields](https://raw.githubusercontent.com/a39717444/antidetect-browser-guide/main/assets/encrypted-en-light.png)

### Step 4: Keep Mobile On-the-Go Checks Aligned with Desktop Profiles

Sellers often check urgent buyer messages or order alerts on a phone while away from their desk. Logging into the same seller account over a mobile carrier IP with a completely different device profile while the desktop session is still active can trigger unnecessary verification loops:

- Maintain the matching profile on mobile with its own bound **Network proxy** (**SOCKS5** / **HTTP** / **HTTPS**, **Server address**, **Port**, and **Save** before advancing).
- Confirm the profile's **Current** badge and region tag before opening any marketplace app URL, and avoid logging into two different storefronts back-to-back inside a regular mobile browser.

![Mobile Network proxy sheet showing Connection Type, Server address, Port, and Save button](https://raw.githubusercontent.com/a39717444/antidetect-browser-guide/main/assets/mobile-network-en-light.png)

---

## 4. Pre-Login Verification Checklist for Operators

Run through these five checks before signing into any marketplace dashboard—especially after a proxy renewal, device swap, or team shift change:

- [ ] **Profile label matches target storefront**: Confirm `[Platform]-[Region]-[StoreCode]` before launching.
- [ ] **Proxy route active (no host fallback)**: Verify exit IP and ASN belong to the storefront's target region.
- [ ] **Timezone & language aligned**: Confirm browser timezone (`Intl.DateTimeFormat().resolvedOptions().timeZone`) and `Accept-Language` agree with the proxy region.
- [ ] **Sensitive billing separated**: Confirm fulfillment staff only access non-payout profiles, while owner credentials remain in an **Encrypted profile**.
- [ ] **One store per window**: Never open two different seller backends inside tabs of the same browser profile.

---

> Back to index: [Antidetect Browser & Multi-Account Isolation Guide README](../README.md)
