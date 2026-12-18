# Proxy Exit IP, Timezone & Locale Alignment Checklist

Even when an HTTP or SOCKS5 proxy routes traffic cleanly, websites routinely cross-check the IP's geolocation against browser-level clock, language, and DNS signals. A New York residential exit IP paired with an `Asia/Shanghai` `Intl` timezone, mismatched Daylight Saving Time offset, or a host-side DNS leak is one of the fastest ways to trigger automated risk checks.

This technical reference covers the signals that must align for any isolated browser profile, common pitfalls, quick verification snippets, and a zero-dependency CLI script in [`scripts/proxy_locale_check.py`](../scripts/proxy_locale_check.py).

---

## 1. The Four Signals That Must Align

| Layer | Browser / Network API | What Anti-Fraud Systems Compare | Common Misconfiguration |
| --- | --- | --- | --- |
| **Exit IP & ASN** | Remote peer IP, reverse DNS, ASN type | Country, city/region, ISP vs datacenter classification | Proxy outage falls back to direct local ISP IP |
| **DNS Resolution** | DNS queries for target & subresource domains | Whether DNS resolver ASN/country matches exit IP | Using `socks5://` (local DNS) instead of `socks5h://` (remote DNS) |
| **Timezone & Clock** | `Intl.DateTimeFormat().resolvedOptions().timeZone`, `new Date().getTimezoneOffset()` | IANA zone name and UTC offset (including DST) vs IP location | Spoofing `timeZone` string while leaving `getTimezoneOffset()` on host UTC offset |
| **Language & Locale** | `navigator.language`, `navigator.languages`, `Accept-Language` HTTP header | Primary locale tag vs exit country and UI language | `en-US` `navigator.language` paired with `zh-CN` `Accept-Language` |

---

## 2. Why `socks5://` vs `socks5h://` Matters for DNS Leaks

When configuring a SOCKS5 client or automation runner:

- **`socks5://`**: The client resolves hostnames locally using your host OS or local ISP DNS servers, then connects to the resolved IP through the proxy. If your IP sits in London (`GB`) while DNS lookups originate from an ISP resolver in another country, DNS-based correlation can flag the mismatch—and CDN geo-routing may return edge nodes from the wrong region.
- **`socks5h://`** (or enabling "remote DNS" / proxy-side DNS resolution): The client passes the domain name over the SOCKS5 handshake so the proxy node performs DNS resolution in the target region.

For `curl`, always prefer `socks5h://` (or `--socks5-hostname`) when testing proxy nodes:

```bash
curl -sS -x "socks5h://user:pass@proxy-host:port" https://ipinfo.io/json
```

---

## 3. Timezone, UTC Offset, and Daylight Saving Time (DST) Traps

Many naive browser setups only override one half of JavaScript's date APIs or hardcode a fixed numeric offset. That breaks quickly across regions:

1. **IANA zone vs numeric offset**: Always store and apply standard IANA timezone identifiers (for example `America/New_York`, `Europe/London`, `Europe/Berlin`, `Asia/Tokyo`) rather than static offsets like `UTC-5`.
2. **DST transitions**: `America/New_York` is `-300` minutes (`UTC-5`) in winter and `-240` minutes (`UTC-4`) during Daylight Saving Time, while `America/Phoenix` stays `-420` (`UTC-7`) year-round. `getTimezoneOffset()` returns **positive** values for west of UTC and **negative** values for east of UTC (e.g., Tokyo `UTC+9` returns `-540`).
3. **`Intl` vs `Date` consistency**: Verify that `Intl.DateTimeFormat().resolvedOptions().timeZone`, `new Date().toString()`, and `new Date().getTimezoneOffset()` agree on the exact same zone and DST state.

### Quick Browser DevTools Console Check

Paste this one-liner in DevTools inside any isolated browser profile to inspect all client-side locale and timezone signals at once:

```javascript
(() => {
  const d = new Date();
  const intl = Intl.DateTimeFormat().resolvedOptions();
  return {
    timeZone: intl.timeZone,
    intlLocale: intl.locale,
    timezoneOffsetMinutes: d.getTimezoneOffset(),
    dateString: d.toString(),
    navigatorLanguage: navigator.language,
    navigatorLanguages: navigator.languages,
    hardwareConcurrency: navigator.hardwareConcurrency,
    deviceMemory: navigator.deviceMemory ?? "unsupported"
  };
})();
```

Check that:
- `timeZone` matches the city/region of your proxy's exit IP.
- `timezoneOffsetMinutes` matches the expected sign and DST state for that IANA zone on today's date.
- `navigatorLanguage` and `navigatorLanguages[0]` match `intlLocale` (e.g. `en-US` with `en-US,en`).

---

## 4. Language & `Accept-Language` Header Consistency

Sites read language preferences in two ways:
1. **HTTP request headers**: `Accept-Language: en-US,en;q=0.9`
2. **DOM properties**: `navigator.language` and `navigator.languages`

Keep these rules in mind:
- Never set `Accept-Language` in a custom request interceptor without updating `navigator.languages` to match.
- Avoid mixing conflicting regional variants (e.g., `en-GB` IP + `en-GB` header + `en-US` spellcheck/Intl locale) unless that matches a realistic bilingual setup.
- Common baseline mappings:

| Target Region | Example IANA Timezones | Baseline `navigator.language` | Baseline `Accept-Language` |
| --- | --- | --- | --- |
| United States (East / West) | `America/New_York`, `America/Los_Angeles` | `en-US` | `en-US,en;q=0.9` |
| United Kingdom | `Europe/London` | `en-GB` | `en-GB,en;q=0.9` |
| Germany | `Europe/Berlin` | `de-DE` | `de-DE,de;q=0.9,en;q=0.8` |
| France | `Europe/Paris` | `fr-FR` | `fr-FR,fr;q=0.9,en;q=0.8` |
| Japan | `Asia/Tokyo` | `ja-JP` | `ja-JP,ja;q=0.9,en;q=0.8` |

---

## 5. Automated Pre-Flight Check with `proxy_locale_check.py`

Before launching a profile or running an automated browser session, you can run [`scripts/proxy_locale_check.py`](../scripts/proxy_locale_check.py) (Python 3.8+, zero third-party packages required) to validate proxy reachability, exit IP geolocation, and alignment with your target profile settings.

### Examples

Check a SOCKS5 proxy against an expected US East profile:

```bash
python3 scripts/proxy_locale_check.py \
  --proxy "socks5://user:pass@proxy.example.com:1080" \
  --expected-country US \
  --expected-timezone America/New_York \
  --expected-locale en-US \
  --compare-local-tz
```

Check an HTTP proxy and emit machine-readable JSON (exits with code `0` when aligned, `1` on mismatch warnings, `2` on connection failure):

```bash
python3 scripts/proxy_locale_check.py \
  --proxy "http://user:pass@proxy.example.com:8080" \
  --expected-country DE \
  --expected-timezone Europe/Berlin \
  --expected-locale de-DE \
  --json
```

> **Note:** Credentials in `--proxy` are masked in terminal and JSON output (`***@host:port`). Keep proxy URLs in environment variables or untracked local secret files rather than committing them to git history.

---

## 6. Pre-Session Pass/Fail Checklist

- [ ] **No direct fallback**: Confirm the browser profile fails closed if the proxy goes offline instead of silently falling back to the host connection.
- [ ] **Remote DNS enabled**: Verify `socks5h://` or remote DNS resolution is active for SOCKS proxies.
- [ ] **Exit IP country & region verified**: Confirm the current exit IP belongs to the expected country/region and clean ASN.
- [ ] **IANA timezone & DST offset match**: Confirm `Intl.DateTimeFormat().resolvedOptions().timeZone` and `getTimezoneOffset()` match the exit IP.
- [ ] **Language tags aligned**: Confirm `Accept-Language`, `navigator.language`, and `navigator.languages` agree.

---

> Back to index: [Antidetect Browser & Multi-Account Isolation Guide README](../README.md)
