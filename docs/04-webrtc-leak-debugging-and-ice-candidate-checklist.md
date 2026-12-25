# WebRTC Leak Debugging: STUN/TURN Exposure, mDNS Candidates & Browser Policy Flags

Even when a browser profile routes all HTTP/HTTPS requests and DNS lookups cleanly through a residential HTTP or `socks5h://` proxy, **WebRTC** can still expose your host WAN IP or local RFC1918 LAN addresses. Because WebRTC Interactive Connectivity Establishment (ICE) gathers UDP network candidates directly through OS sockets unless restricted by browser policy, a single `RTCPeerConnection` call from any visited webpage can bypass standard TCP/HTTP proxy settings.

This neutral technical guide explains how WebRTC ICE candidates work, how to distinguish `.local` mDNS obfuscation from real IP leaks, which Chromium and Firefox policy settings prevent non-proxied UDP leaks, and how to audit candidate dumps using [`scripts/webrtc_ice_audit.py`](../scripts/webrtc_ice_audit.py).

---

## 1. Why WebRTC Bypasses Standard Browser Proxies

Standard browser proxy settings (`HTTP`, `HTTPS`, `SOCKS5`) handle TCP streams for page navigation, `fetch()`, XHR, and WebSockets. WebRTC media and data channels work differently:

1. A script instantiates `new RTCPeerConnection({ iceServers: [{ urls: "stun:..." }] })` and creates an offer (`createOffer()` / `setLocalDescription()`).
2. The browser's ICE agent enumerates local network interfaces (`host` candidates) and sends **UDP STUN Binding Requests** to the configured STUN server to discover the NAT-mapped public IP and port (`srflx` candidates).
3. Most HTTP proxies do not carry arbitrary UDP packets, and many SOCKS5 setups only relay TCP unless `UDP ASSOCIATE` is both supported and explicitly enabled. If the browser falls back to direct OS UDP sockets, the STUN server sees your **real ISP WAN IP** and returns it in the `XOR-MAPPED-ADDRESS` attribute—which the page JavaScript can immediately read from `onicecandidate` or `pc.localDescription.sdp`.

---

## 2. Reading ICE Candidates in SDP (`host`, `srflx`, `prflx`, `relay`)

Every ICE candidate line follows RFC 8839 / RFC 5245 syntax:

```text
a=candidate:<foundation> <component> <transport> <priority> <address> <port> typ <type> [raddr <addr> rport <port>]
```

| Candidate Type | Meaning | What It Can Reveal | Risk Behind an HTTP/SOCKS5 Proxy |
| --- | --- | --- | --- |
| **`typ host`** (`.local` mDNS) | Obfuscated local interface address (`a3f1...local`) | Only an opaque per-session UUID | **Low** — modern browsers mask LAN IPs via mDNS unless `host` permissions are granted |
| **`typ host`** (raw IPv4/IPv6) | Unmasked local adapter IP (`192.168.1.42`, `10.0.0.5`, `fd00::...`) | LAN subnet topology, VPN tunnel interface, or VM bridge | **Medium–High** — correlates profiles running on the same physical host or LAN |
| **`typ srflx`** | Server-reflexive public IP learned from STUN | Public WAN IP & NAT port seen by the STUN server | **Critical** if it shows your real ISP IP instead of your proxy exit IP |
| **`typ prflx`** | Peer-reflexive IP discovered during connectivity checks | Public NAT IP seen by the remote peer | **Critical** if direct UDP packets reach the peer outside the proxy |
| **`typ relay`** | TURN server relay IP (`turn:` / `turns:`) | Only the TURN relay address | **Low** — traffic is relayed via TURN (`TCP`/`TLS` over proxy is supported) |

---

## 3. mDNS Obfuscation vs. Split-Tunnel & Virtual Adapter Leaks

Modern Chromium and Firefox hide raw LAN IPv4/IPv6 `host` candidates by replacing them with multicast DNS hostnames such as:

```text
a=candidate:2999745851 1 udp 2113937151 9b4c2d1e-7a11-4f29-9c01-8c4f1d2e3a4b.local 54321 typ host generation 0
```

However, raw private or public IPs can still appear in three common cases:

1. **Granted media permissions**: Once a site holds `camera` or `microphone` permission, browsers may stop masking `host` candidates with `.local` and emit real LAN/VPN interface IPs.
2. **VPN or virtual network adapters without proxy enforcement**: A host VPN or corporate split-tunnel adapter can expose a `10.x` / `100.64.x` CGNAT IP or an unintended secondary WAN IP via `srflx`.
3. **Browser policy set to `default` or `default_public_interface_only`**: Neither setting blocks direct UDP STUN traffic by itself; only **`disable_non_proxied_udp`** prevents WebRTC from sending UDP packets outside the configured proxy.

---

## 4. Browser Policy & Configuration Reference

### Chromium / Chrome / Edge / Electron

Chromium exposes four `WebRTCIPHandlingPolicy` modes (configurable via Enterprise Policy `WebRtcIPHandling`, browser extension `chrome.privacy.network.webRTCIPHandlingPolicy`, or profile engine settings):

| Policy Value | Behavior | Proxy Leak Risk | Notes |
| --- | --- | --- | --- |
| `default` | Enumerates all interfaces and sends direct UDP STUN | **High** | Leaks both LAN (if unmasked) and real WAN IP |
| `default_public_and_private_interfaces` | Uses default route public + private interfaces | **High** | Still sends direct non-proxied UDP |
| `default_public_interface_only` | Hides private LAN IPs, uses default public route | **High** | Does **not** force WebRTC through HTTP/SOCKS5 proxies |
| `disable_non_proxied_udp` | Disables all UDP that cannot traverse the active proxy; allows TCP/TLS TURN over proxy | **Safe baseline** | Recommended when running profiles through HTTP or SOCKS5 proxies |

CLI / policy debugging notes for Chromium-based builds:
- Launch flag `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` (supported in Chromium builds that honor the flag) or `--enforce-webrtc-ip-permission-check` can be verified at runtime via `chrome://webrtc-internals` and DevTools candidate inspection.
- Note that `disable_non_proxied_udp` preserves WebRTC support over **TURN over TCP/TLS** (`turns:...` on port `443`) while blocking raw UDP proxy bypasses. If your workflow never needs real-time audio/video calls, blocking UDP outside the proxy eliminates the most common STUN leak vector without breaking normal web pages.

### Firefox (`about:config` / `policies.json`)

For isolated Firefox profiles, verify these preferences:

| Preference | Recommended Value (Leak-Safe Proxy Profile) | Effect |
| --- | --- | --- |
| `media.peerconnection.ice.proxy_only_if_behind_proxy` | `true` | Forces ICE traffic through the configured proxy when a proxy is active |
| `media.peerconnection.ice.default_address_only` | `true` | Uses only the default route IP instead of enumerating secondary adapters |
| `media.peerconnection.ice.no_host` | `true` | Suppresses local `host` ICE candidate emission |
| `media.peerconnection.enabled` | `false` *(optional)* | Completely disables `RTCPeerConnection` when WebRTC is not required |

---

## 5. Quick Browser DevTools ICE Candidate Inspector

Run this snippet in the DevTools Console of any browser profile to capture all locally generated ICE candidates and verify whether any non-mDNS private IP or unexpected public `srflx` IP appears:

```javascript
(async () => {
  const pc = new RTCPeerConnection({
    iceServers: [{ urls: "stun:stun.l.google.com:19302" }]
  });
  const candidates = [];
  pc.createDataChannel("ice-probe");
  pc.onicecandidate = (ev) => {
    if (ev.candidate && ev.candidate.candidate) {
      candidates.push(ev.candidate.candidate);
    }
  };
  await pc.setLocalDescription(await pc.createOffer());
  await new Promise((r) => setTimeout(r, 1500));
  pc.close();
  console.log(JSON.stringify(candidates, null, 2));
  return candidates;
})();
```

What you want to see on a properly locked-down HTTP/SOCKS5 proxy profile:
- Either **0 candidates** (or `relay`-only TCP/TLS candidates if a TURN server is configured), **or**
- Only `typ host` candidates ending in `.local` (mDNS obfuscated), with **zero** `typ srflx` lines showing your real ISP WAN IP.

---

## 6. Automated Audit with `scripts/webrtc_ice_audit.py`

You can pipe the JSON array printed by the DevTools snippet (or save a `chrome://webrtc-internals` SDP dump to a file) into [`scripts/webrtc_ice_audit.py`](../scripts/webrtc_ice_audit.py) (Python 3.8+, standard library only):

### Audit an exported SDP or DevTools candidate JSON file

```bash
python3 scripts/webrtc_ice_audit.py \
  --sdp-file /path/to/candidates.json \
  --expected-exit-ip 203.0.113.45
```

### Pipe candidates directly from stdin

```bash
cat <<'EOF' | python3 scripts/webrtc_ice_audit.py --stdin --expected-exit-ip 203.0.113.45
a=candidate:1 1 udp 2113937151 9b4c2d1e-7a11-4f29-9c01-8c4f1d2e3a4b.local 54321 typ host generation 0
a=candidate:2 1 udp 1677729535 198.51.100.22 61234 typ srflx raddr 0.0.0.0 rport 0 generation 0
EOF
```

### Probe whether direct host UDP STUN reaches the internet

```bash
python3 scripts/webrtc_ice_audit.py --stun-probe --expected-exit-ip 203.0.113.45 --json
```

Exit codes:
- `0`: No leak patterns or mismatches detected.
- `1`: One or more warnings detected (raw private IP, unexpected `srflx` IP, non-relay candidate when `--require-relay-only` is set, or direct UDP STUN reachability).
- `2`: Invalid CLI arguments, unreadable input file, or STUN socket/DNS error.

---

## 7. Pre-Session WebRTC Verification Checklist

- [ ] **Non-proxied UDP disabled**: Chromium `WebRTCIPHandlingPolicy` is set to `disable_non_proxied_udp` (or Firefox `media.peerconnection.ice.proxy_only_if_behind_proxy = true`).
- [ ] **No raw LAN IP exposure**: DevTools candidate probe emits `.local` mDNS hostnames or no host candidates—never unmasked `192.168.x.x` / `10.x.x.x` / `100.64.x.x` addresses.
- [ ] **No `srflx` ISP IP mismatch**: No `typ srflx` candidate reveals your host WAN IP when routing through an HTTP/SOCKS5 proxy.
- [ ] **Camera/microphone permissions audited**: Sites do not hold persistent media permissions that bypass mDNS `host` obfuscation.
- [ ] **Re-checked after proxy or VPN changes**: Re-run the DevTools snippet and `webrtc_ice_audit.py` whenever switching proxy protocols, VPN clients, or host network adapters.

---

> Back to index: [Antidetect Browser & Multi-Account Isolation Guide README](../README.md)
