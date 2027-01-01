# Cookie Storage Boundaries, Netscape/JSON Cookie Hygiene & Safe Cache Cleanup

When troubleshooting broken logins, unexpected session logouts, or failed cookie imports between isolated browser profiles, the root cause is usually one of two things: **cleaning the wrong storage bucket** (wiping `Local Storage`, `IndexedDB`, or `Service Worker` state alongside the HTTP cache) or **importing malformed cookie records** (`__Host-` prefix violations, `SameSite=None` without `Secure`, or millisecond-vs-second expiration timestamps).

This neutral technical reference explains how modern Chromium and Firefox browsers partition cookies and site data on disk, which caches are safe to purge without invalidating active logins, how to validate Netscape `cookies.txt` and JSON cookie exports before importing them, and how to audit jars locally using [`scripts/cookie_jar_audit.py`](../scripts/cookie_jar_audit.py).

---

## 1. Storage Buckets Inside a Browser Profile: What Breaks Logins vs. Safe Cache

Deleting "browsing data" blindly can destroy active OAuth/SPA sessions even when the `Cookies` database itself is untouched. Modern web applications split authentication state across multiple browser storage APIs:

| Storage Bucket | Typical Disk Location (Chromium / Firefox) | Holds Login / Session State? | Safe to Purge While Keeping Logins? |
| --- | --- | --- | --- |
| **HTTP Disk Cache & Media Cache** | `Cache/Cache_Data/`, `Code Cache/`, `cache2/entries/` | No (only cached JS/CSS/images/fonts) | **Yes** — safe to delete anytime to reclaim disk space |
| **GPU / Shader / Dawn Caches** | `GPUCache/`, `GrShaderCache/`, `DawnCache/`, `shader-cache/` | No (compiled graphics shaders) | **Yes** — safe to delete anytime |
| **Cookies Database** | `Network/Cookies` (SQLite) / `cookies.sqlite` | **Yes** (session IDs, CSRF tokens, SSO flags) | **No** — deleting invalidates server sessions immediately |
| **Local Storage & Session Storage** | `Local Storage/leveldb/`, `webappsstore.sqlite` | **Often yes** (JWT access/refresh tokens, tenant IDs) | **No** — wiping often forces immediate re-authentication |
| **IndexedDB** | `IndexedDB/`, `storage/default/<origin>/idb/` | **Often yes** (encrypted WebCrypto keys, offline tokens) | **No** — modern SPAs and messaging apps store session keys here |
| **Service Workers & CacheStorage** | `Service Worker/CacheStorage/` | **Sometimes** (push tokens, offline auth state) | **Caution** — test on a staging profile before bulk cleanup |

Key takeaway: if you only need to free disk space or force fresh static assets, purge **HTTP `Cache`**, **`Code Cache`**, and **`GPUCache`**—leave `Cookies`, `Local Storage`, `IndexedDB`, and `Extension State` intact.

---

## 2. Partitioned Cookies (CHIPS) and `HttpOnly` Visibility Limits

Two browser security mechanisms frequently confuse developers inspecting or exporting cookies via JavaScript:

1. **`HttpOnly` cookies cannot be read from `document.cookie`**:
   Running `document.cookie` in DevTools only returns non-`HttpOnly` cookies. Authentication cookies (`__Host-session`, `SID`, `connect.sid`) are almost always `HttpOnly`, so a `document.cookie` copy misses the actual session token. Export through the browser's cookie store or profile-level export instead.
2. **Partitioned Cookies (CHIPS — Cookies Having Independent Partitioned State)**:
   In Chromium 114+ and modern Firefox, cookies set with the `Partitioned` attribute are keyed by `(top-level site, cookie domain, path, name)` rather than `(cookie domain, path, name)` alone. Legacy Netscape `cookies.txt` has no column for `partitionKey`, which means exporting and re-importing a partitioned third-party embed cookie into a flat jar can silently lose its partition scope.

---

## 3. Netscape `cookies.txt` vs. JSON Cookie Exports: Common Failure Modes

Most CLI tools (`curl`, `yt-dlp`) and browser automation workflows exchange cookies in either **Netscape `cookies.txt`** or **JSON array** format.

### Netscape `cookies.txt` 7-Column Layout

Each non-comment line uses **tab characters** (`\t`, not spaces) across 7 fields:

```text
#HttpOnly_.example.com	TRUE	/	TRUE	1893456000	session_id	REDACTED_VALUE
```

| Column | Meaning | Common Mistake |
| --- | --- | --- |
| 1. `domain` | Domain or host (leading `.` enables subdomains) | Leading `.` on a `__Host-` cookie (invalid) |
| 2. `flag` | `TRUE` if `domain` starts with `.`, else `FALSE` | Setting `FALSE` when `domain` starts with `.` (or vice versa) |
| 3. `path` | URL path scope (typically `/`) | Missing leading `/` or non-`/` path on `__Host-` |
| 4. `secure` | `TRUE` (HTTPS only) or `FALSE` | `FALSE` on `__Secure-` / `__Host-` cookies |
| 5. `expiration` | Unix epoch **in seconds** (`0` = session cookie) | Exporting 13-digit **milliseconds** (e.g. `1798761600000`) |
| 6. `name` | Cookie name (optional `#HttpOnly_` prefix on column 1) | Stripping `#HttpOnly_` during text sanitization |
| 7. `value` | Raw cookie value | Splitting on spaces instead of tabs when values contain whitespace |

### Attribute Rules That Cause Silent Import Rejection

Modern browsers strictly enforce RFC 6265bis cookie prefixes and `SameSite` rules:

1. **`__Host-` prefix cookies**: MUST have `Secure=true`, `Path=/`, and be **host-only** (no `Domain` attribute / no leading `.` / Netscape subdomain flag `FALSE`).
2. **`__Secure-` prefix cookies**: MUST have `Secure=true`.
3. **`SameSite=None`**: MUST have `Secure=true`; Chromium and Firefox reject `SameSite=None; Secure=false`.
4. **Millisecond timestamps**: JavaScript `Date.now()` produces 13-digit milliseconds, whereas Netscape and WebDriver/CDP cookie specs expect **Unix seconds** (`int`). Importing milliseconds can either overflow parser bounds or behave inconsistently across tools.
5. **Duplicate `(domain, path, name)` rows**: Merging two exports without deduplication can leave an older stale token overriding or racing with a newer token.

---

## 4. Auditing & Cleaning Cookie Jars with `scripts/cookie_jar_audit.py`

Before importing a cookie file into an isolated profile—or when debugging why an exported session fails to restore—audit the jar locally with [`scripts/cookie_jar_audit.py`](../scripts/cookie_jar_audit.py) (Python 3.8+, standard library only). The script never prints raw cookie values in its report and uses truncated SHA-256 hashes when comparing jars.

### Audit a Netscape or JSON cookie file

```bash
python3 scripts/cookie_jar_audit.py /path/to/cookies.txt
```

For machine-readable CI/automation output:

```bash
python3 scripts/cookie_jar_audit.py /path/to/cookies.json --format json --fail-on-expired --json
```

### Check two cookie jars for domain or token overlap

Verify that a cookie export intended for Profile B does not accidentally contain shared domains or identical session token values from Profile A:

```bash
python3 scripts/cookie_jar_audit.py profile_a_cookies.json --compare profile_b_cookies.json
```

### Strip expired persistent cookies into a clean export

```bash
python3 scripts/cookie_jar_audit.py cookies.txt --strip-expired --out cookies.clean.txt
```

Exit codes:
- `0`: Valid format with no hygiene issues, attribute violations, or cross-jar token overlap.
- `1`: One or more attribute violations, duplicate keys, parse warnings, expired cookies (with `--fail-on-expired`), or identical cookie values across `--compare` jars.
- `2`: Invalid CLI arguments, missing file, or unparseable JSON/cookie input.

---

## 5. Pre-Import & Cleanup Checklist

- [ ] **Only safe caches purged**: Disk cleanup targets `Cache/`, `Code Cache/`, and `GPUCache/` while preserving `Cookies`, `Local Storage`, and `IndexedDB`.
- [ ] **No `__Host-` / `__Secure-` / `SameSite=None` violations**: `cookie_jar_audit.py` reports zero attribute errors.
- [ ] **Seconds, not milliseconds**: Persistent `expirationDate` / Netscape epoch values are 10-digit Unix seconds.
- [ ] **Zero cross-profile token overlap**: `--compare` confirms two separate accounts do not share identical session cookie hashes.
- [ ] **Secrets never committed**: Raw `cookies.txt`, JSON cookie exports, and SQLite `Cookies` files stay out of version control and shared issue trackers.

---

> Back to index: [Antidetect Browser & Multi-Account Isolation Guide README](../README.md)
