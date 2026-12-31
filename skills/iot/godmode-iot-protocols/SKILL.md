---
name: godmode-iot-protocols
description: "IoT application/messaging protocol testing for authorized engagements: MQTT (unauthenticated brokers, topic enumeration and subscription, message sniffing, ACL bypass, retained/last-will abuse, payload injection to actuators), CoAP (resource discovery via /.well-known/core, unauthenticated GET/PUT/POST, DTLS posture, amplification exposure), AMQP, and local discovery/service protocols mDNS/DNS-SD, SSDP/UPnP (device enumeration, exposed SOAP control actions, IGD port-mapping abuse) plus IoT cloud/REST backend APIs. Focuses on consumer/IIoT device-to-cloud and LAN messaging, not industrial fieldbus (see godmode-ics-ot). Load for MQTT/CoAP/UPnP/mDNS testing, smart-device backend recon, or IoT message-layer assessment."
version: "1.2.0"
last_verified: "2026-12-25"
category: iot
surface: "IoT messaging & discovery protocols (MQTT/CoAP/mDNS/SSDP-UPnP)"
severity: high
difficulty: intermediate
triggers:
  - "mqtt pentest"
  - "mqtt broker"
  - "coap"
  - "upnp"
  - "ssdp"
  - "mdns dns-sd"
  - "iot protocol"
  - "smart device backend"
  - "iot messaging"
tags:
  - iot
  - mqtt
  - coap
  - upnp
  - network
mitre:
  - T1557
  - T1046
  - T1602
cwe:
  - CWE-306
  - CWE-319
  - CWE-284
  - CWE-406
owasp:
  - "OWASP IoT Top 10 I2 Insecure Network Services"
  - "OWASP IoT Top 10 I3 Insecure Ecosystem Interfaces"
  - "OWASP IoT Top 10 I7 Insecure Data Transfer and Storage"
tools:
  - mosquitto-clients
  - mqtt-explorer
  - coap-client
  - nmap
  - upnp-inspector
  - wireshark
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-firmware-analysis
  - godmode-ics-ot
  - godmode-ssrf
  - godmode-rce
authorization: required
sources:
  - title: "Trend Micro — M2M technology: design issues and implementation vulnerabilities (MQTT/CoAP)"
    url: "https://www.trendmicro.com/en_us/research/18/l/machine-to-machine-m2m-technology-design-issues-and-implementation-vulnerabilities.html"
    date: "2018-12"
    kind: research
  - title: "Large-Scale Security Analysis of Real-World IoT-Protocol Backends (MQTT/CoAP/XMPP)"
    url: "https://arxiv.org/pdf/2405.09662"
    date: "2024-05"
    kind: research
  - title: "OASIS — MQTT 5.0 specification"
    url: "https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html"
    kind: standard
  - title: "Eclipse Mosquitto — clients and broker docs"
    url: "https://mosquitto.org/documentation/"
    kind: docs
  - title: "RFC 7252 — The Constrained Application Protocol (CoAP)"
    url: "https://datatracker.ietf.org/doc/html/rfc7252"
    kind: standard
  - title: "RFC 6762 / 6763 — Multicast DNS and DNS-Based Service Discovery"
    url: "https://datatracker.ietf.org/doc/html/rfc6763"
    kind: standard
  - title: "HackTricks — Pentesting MQTT / CoAP / UPnP"
    url: "https://book.hacktricks.xyz/network-services-pentesting/1883-pentesting-mqtt-mosquitto"
    kind: research
  - title: "CISA — UPnP / SSDP exposure and reflection guidance"
    url: "https://www.cisa.gov/news-events/alerts"
    kind: advisory
  - title: "Eclipse Mosquitto GHSA-6j8m-r32v-4h38 (CVE-2026-110486, WebSocket empty-frame heap OOB write)"
    url: "https://github.com/eclipse-mosquitto/mosquitto/security/advisories/GHSA-6j8m-r32v-4h38"
    date: "2026-11-18"
    kind: advisory
  - title: "MQTTX / MQTT Explorer — broker enumeration clients"
    url: "https://mqttx.app/"
    kind: tool
  - title: "aiocoap — Python CoAP client/library"
    url: "https://github.com/chrysn/aiocoap"
    kind: tool
  - title: "EMQX GHSA-cp9x-5qwc-fj6r (CVE-2026-44725, stale plugin grants)"
    url: "https://github.com/emqx/emqx/security/advisories/GHSA-cp9x-5qwc-fj6r"
    date: "2026-08-20"
    kind: advisory
  - title: "runZero — Meari MQTT broker missing per-device subscribe ACL (CVE-2026-33356)"
    url: "https://www.runzero.com/advisories/meari-mqtt-broker-missing-per-device-subscribe-acl-cve-2026-33356/"
    date: "2026-05-11"
    kind: advisory
  - title: "Acer KB article (CVE-2026-49186, Connect M6E MQTT ACLs)"
    url: "https://community.acer.com/en/kb/articles/19707"
    date: "2026-06-04"
    kind: advisory
---

# IoT Messaging & Discovery Protocol Testing

Consumer and IIoT devices talk over a handful of lightweight protocols — **MQTT** and **CoAP** to the cloud/hub, **mDNS/DNS-SD** and **SSDP/UPnP** on the LAN. Historically these shipped with authentication **optional or off**: Trend Micro's landmark 2018 study pulled ~210M MQTT messages from ~78k brokers and ~19M CoAP responses, and a 2024 arXiv backend study found ~9.4% of reachable IoT backends still leaked data to an unauthenticated outsider and that auth is frequently omitted. So the common finding is not a clever exploit — it's **"the broker/endpoint has no auth and you can read or control everything."**

> **Authorization:** Test only brokers, devices, and backends you own or are authorized in writing to assess. Subscribing to `#` on someone else's broker, or sending a PUT to a CoAP actuator, can expose third-party data or move physical things — stay in scope, use test topics/devices, and never touch production actuators without sign-off. Internet-wide scanning of brokers you don't own is out of scope. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Discover** the protocol surface: port scan (1883/8883 MQTT, 5683/5684 CoAP, 1900 SSDP, 5353 mDNS, 5672 AMQP) and passive LAN capture.
2. **MQTT** — connect unauth, enumerate topics via `#`/`$SYS`, assess ACLs, inspect retained/LWT, then (if authorized) test payload injection to actuators.
3. **CoAP** — discover resources via `/.well-known/core`, test unauth GET/PUT/POST, check DTLS, note amplification exposure.
4. **mDNS/DNS-SD** — enumerate services/devices advertised on the LAN.
5. **SSDP/UPnP** — enumerate devices, pull the device/service XML, test exposed SOAP control actions and IGD port mapping.
6. **IoT cloud/REST backend** — treat device-to-cloud APIs as a web/API target (authz, IDOR, SSRF).
7. **Prove impact safely** (read a benign topic, map the attack surface), write up with remediation.

---

## Discovery

```bash
# Port sweep the usual IoT message/discovery ports
nmap -sSU -p T:1883,8883,5672,T:5683,U:5683,U:5353,U:1900 --open <target-or-cidr>
# Passive LAN capture surfaces mDNS/SSDP chatter and unencrypted MQTT/CoAP
tshark -i wlan0 -Y 'mqtt || coap || mdns || ssdp || http' -T fields -e ip.src -e _ws.col.Info
```

Cleartext MQTT (1883) / CoAP (5683) vs. TLS/DTLS (8883/5684) is itself a transport-security finding (CWE-319).

---

## MQTT

### Connect & enumerate (the money step)

```bash
# Anonymous connect + subscribe to EVERYTHING (wildcard). If this works, auth is off.
mosquitto_sub -h <broker> -p 1883 -t '#' -v            # all topics, verbose (topic + payload)
mosquitto_sub -h <broker> -p 1883 -t '$SYS/#' -v       # broker stats: version, clients, uptime
```

`#` is the multi-level wildcard; `$SYS/#` exposes broker internals (Mosquitto/EMQX version → CVE lookup, connected client count, bytes). A successful anonymous subscribe to `#` means missing authentication (CWE-306) and usually missing topic ACLs — report immediately.

### ACL / authorization assessment

```bash
# Can an authenticated (or anon) client read/write topics it shouldn't?
mosquitto_sub -h <broker> -u test -P test -t 'other-tenant/#' -v   # cross-tenant read?
mosquitto_pub -h <broker> -t 'devices/light1/set' -m '{"on":true}' # write to a control topic?
```

Test both directions: read isolation (can you see other devices/tenants?) and write authorization (can you publish to command/`set` topics?). Many deployments authenticate the connection but never restrict **topics** (CWE-284) — the firepwn lesson from Firebase applies here too.

### Retained messages, Last Will, and actuator injection

- **Retained** messages persist on a topic and are delivered to new subscribers — often hold last state, credentials, or config. `mosquitto_sub -t '#' -v` shows them immediately on connect.
- **Last Will & Testament (LWT)** reveals device liveness logic.
- **Payload injection (authorized only):** if command topics (`.../set`, `.../cmd`) accept your publishes, you can change device state (lights, locks, thermostats). Prove with a benign, reversible change on a **test device you control**, never a production actuator.

GUI alternative: **MQTT Explorer** / **MQTTX** give a live topic tree — fast for mapping an unfamiliar broker.

### Broker version → CVEs

Pull the broker product/version from `$SYS/broker/version` and the banner; map to NVD. The 2024 backend study found many brokers running versions >5 years old. Never assume a version — read it, then look it up on the vendor advisory.

---

## CoAP

CoAP is REST-like over UDP (RFC 7252). Resource discovery and unauth methods are the core tests.

```bash
# Resource discovery — the CoAP "sitemap"
coap-client -m get coap://<target>/.well-known/core
# Read a resource (unauthenticated GET)
coap-client -m get coap://<target>/sensors/temp
# Write/actuate (authorized only — changes state)
coap-client -m put coap://<target>/actuators/relay -e '0'
```

Checks:

- **No DTLS** (plain `coap://` on 5683 vs. `coaps://` on 5684) → cleartext, spoofable (CWE-319).
- **Unauthenticated GET/PUT/POST** → data exposure / actuation without auth (CWE-306).
- **Amplification exposure:** CoAP can be abused for reflection/amplification (Trend Micro estimated up to ~32x — between DNS and SSDP). An internet-exposed CoAP server is a DDoS-reflector risk; report it, don't weaponize it.

---

## mDNS / DNS-SD (LAN discovery)

```bash
# Browse advertised services on the local segment (RFC 6762/6763)
avahi-browse -art                                   # all service types, resolve
dns-sd -B _services._dns-sd._udp                    # enumerate service types (macOS)
nmap -sU -p 5353 --script dns-service-discovery <target>
```

mDNS freely advertises device names, models, IPs, and services (`_http._tcp`, `_ipp._tcp`, `_googlecast._tcp`, `_hap._tcp` HomeKit, etc.) — a rich, zero-auth LAN inventory and often a privacy leak (hostnames, usernames). No exploitation needed; the exposure is the finding.

---

## SSDP / UPnP

```bash
# 1. Discover UPnP devices via SSDP multicast (M-SEARCH)
nmap -sU -p 1900 --script upnp-info <target>
# or send M-SEARCH and read the LOCATION header pointing at the device description XML
# 2. Pull the device description, then each service's SCPD
curl -s http://<device>:<port>/rootDesc.xml         # device + service list + controlURLs
curl -s http://<device>:<port>/<service>.xml        # actions + arguments (SCPD)
```

Attack surface:

- **Exposed SOAP control actions:** UPnP services expose actions via `controlURL`; unauthenticated SOAP calls can change device config. Classic example: **IGD `AddPortMapping`** on a router lets a LAN (or, if WAN-exposed, remote) attacker open inbound port forwards — pivot into the network (CWE-284).

```bash
# SOAP action example (authorized testing) — enumerate, then invoke a benign action
curl -s -X POST http://<device>/ctl/IPConn \
  -H 'SOAPAction: "urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress"' \
  -H 'Content-Type: text/xml' \
  --data '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddress xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>'
```

- **WAN-exposed UPnP** (CallStranger-class SUBSCRIBE abuse, SSDP reflection/amplification for DDoS) → report exposure; UPnP must never be reachable from the internet (CISA guidance). Prove with a read-only action (`GetExternalIPAddress`), not a port-mapping change on production.

---

## IoT Cloud / REST Backends

Device-to-cloud APIs (recovered from firmware/traffic) are often the richest surface — treat them as a normal web/API target: broken object authorization/IDOR across device IDs, SSRF via device-registration callbacks (`godmode-ssrf`), injection, and weak device-identity/claim flows (can you claim/control a device you don't own?). The 2024 study's leaks were largely backend misconfig, not protocol bugs.

---

## Command Arsenal

Curated high-signal commands below. The **exhaustive, copy-paste arsenal** — MQTT enumeration/ACL/retained/LWT + actuator injection, CoAP discovery/DTLS/amplification checks, mDNS/DNS-SD, SSDP/UPnP SOAP + IGD, Zigbee/BLE-bridge and RTSP notes, and IoT cloud-API testing — is in [`arsenal.md`](arsenal.md).

```bash
# --- Discover ---
nmap -sSU -p T:1883,8883,5672,T:5683,U:5683,U:5353,U:1900 --open <target-or-cidr>
tshark -i wlan0 -Y 'mqtt||coap||mdns||ssdp' -T fields -e ip.src -e _ws.col.Info

# --- MQTT (the money step: anon subscribe to everything) ---
mosquitto_sub -h <broker> -p 1883 -t '#' -v              # all topics (auth off if this returns data)
mosquitto_sub -h <broker> -p 1883 -t '$SYS/#' -v         # broker version/clients/uptime -> CVE lookup
mosquitto_pub -h <broker> -t 'devices/x/set' -m '{"test":1}'   # authorized actuator test on YOUR device only

# --- CoAP ---
coap-client -m get coap://<target>/.well-known/core      # resource "sitemap"
coap-client -m get coap://<target>/sensors/temp          # unauth read
# PUT/actuate is state-changing: authorized + reversible + test device only

# --- mDNS / SSDP-UPnP ---
avahi-browse -art                                        # LAN service inventory (zero-auth)
nmap -sU -p 1900 --script upnp-info <target>
curl -s http://<device>:<port>/rootDesc.xml             # device + service controlURLs/SCPD
```

Actuator writes (MQTT `set`, CoAP PUT, UPnP SOAP) move real things — only on test devices you control, reversible, never production.

---

## Current Techniques & Recent CVEs

| Date | Technique / Finding | Applies to | Notes / Source |
|---|---|---|---|
| 2024-05 | **~9.4% of reachable IoT backends leak to an unauth outsider; auth often omitted; brokers >5yr old** | MQTT/CoAP/XMPP backends | arXiv large-scale backend study |
| 2018-12 | **Mass unauth MQTT/CoAP exposure** (~78k brokers, ~210M messages); **CoAP ~32x amplification** | Internet-exposed MQTT/CoAP | Trend Micro M2M research |
| ongoing | **MQTT topic-ACL bypass** — connection authenticated but topics unrestricted (cross-tenant read, actuator write) | Misconfigured brokers | test full read/write per topic |
| ongoing | **UPnP IGD `AddPortMapping` / WAN-exposed SOAP + SSDP reflection** | Routers/consumer IoT | CWE-284; never expose UPnP to WAN (CISA) |
| ongoing | **Retained-message / `$SYS` info leak** — credentials/config/version on connect | MQTT brokers | subscribe `#` and `$SYS/#` |
| 2026-11 | **Eclipse Mosquitto empty-WebSocket-frame bug (CVE-2026-110486, CVSS 3.1 9.8)** — a zero-length WS data frame makes the reader trust a bad byte count: uninitialised heap is leaked and `to_process` underflows into a heap OOB write reachable from CONNECT **before authentication** (crash even with `allow_anonymous false`); leak + write chain to RCE as the broker user | Mosquitto 2.1 through 2.1.2, only listeners with `protocol websockets` (GHSA-6j8m-r32v-4h38) | read `$SYS/broker/version`, check for a websockets listener, patch; safe proof = version + config, not the overflow |
| 2026-08 | **EMQX stale plugin grants → code execution (CVE-2026-44725)** — `emqx ctl plugins allow` grants never expired and were not bound to a SHA-256, so an attacker **holding an admin dashboard login or a plugin-install API key** can upload different bytes under an allowed name/version and the broker runs that Erlang code | EMQX before 5.8.11, 5.9.3, 5.10.4, 6.0.3, 6.1.2, 6.2.1 (GHSA-cp9x-5qwc-fj6r) | protect dashboard/API keys; upgrade; audit allowed plugins |
| 2026-06 | **Acer Connect M6E local MQTT broker without topic ACLs (CVE-2026-49186)** — any client can subscribe with `#`/`+` to enumerate hidden devices or publish rogue control commands | Acer Connect M6E 5G portable router, firmware M6E_AI_1.00.000007 | CNA maps it to CWE-287; require auth + per-client topic ACLs |
| 2026-05 | **Meari IoT cloud broker wildcard subscribe (CVE-2026-33356)** — any authenticated low-privilege account subscribes to global wildcards and receives other users' device telemetry; publish was restricted, subscribe was not (CWE-639) | Meari IoT Cloud MQTT broker on EMQX 4.x (runZero advisory) | enforce per-client subscribe ACLs, not just publish ACLs |

Verify any CVE number and affected versions against the vendor advisory / NVD before citing — never invent CVE IDs. (The CVEs above were surfaced in late-2026 reporting with differing CWE/severity across trackers — confirm each against NVD/Eclipse before quoting specifics.)

---

## Detection / Defender View

- **MQTT:** broker logs showing anonymous CONNECT, subscriptions to `#`/`$SYS/#`, a single client subscribing to an unusually broad topic set, or publishes to command topics from unexpected client IDs; connection spikes.
- **CoAP:** bursts of `/.well-known/core` discovery; unauth PUT/POST to actuator resources; large response-to-small-request ratios (amplification abuse) from your server.
- **UPnP/SSDP:** inbound `M-SEARCH`/`SUBSCRIBE` from the WAN; unexpected `AddPortMapping` actions; SSDP responses to spoofed sources (reflection).
- **mDNS:** unexpected cross-subnet mDNS (should be link-local only) indicates misconfiguration/reflection.
- **Hunt:** any of these protocols reachable from the internet; device command topics/resources accepting writes without per-client authorization; cleartext (non-TLS/DTLS) on sensitive data.

## Remediation

- **MQTT:** require authentication (username/password or mutual TLS), enforce **per-client topic ACLs** (not just connection auth), use TLS (8883), disable anonymous access, and avoid putting secrets in retained messages; keep the broker patched.
- **CoAP:** use DTLS (`coaps://`), authenticate/authorize methods (especially PUT/POST to actuators), disable or rate-limit/ingress-filter internet exposure to prevent amplification.
- **mDNS/DNS-SD:** keep multicast link-local; don't advertise sensitive hostnames/usernames; segment IoT VLANs.
- **SSDP/UPnP:** never expose UPnP to the WAN (block 1900/UDP + device HTTP at the perimeter); disable UPnP/IGD where not needed; authenticate control actions; patch CallStranger-class issues.
- **Backends:** per-object authorization on device IDs, robust device-claim flows, SSRF-safe callbacks; default-deny.
- **Transport:** TLS/DTLS everywhere for device data (CWE-319).

## Engagement Cheatsheet

```bash
# discover
nmap -sSU -p T:1883,8883,5672,U:5683,U:5353,U:1900 --open <target>
# MQTT: connect anon + enumerate (auth off if this returns data)
mosquitto_sub -h <b> -t '#' -v ; mosquitto_sub -h <b> -t '$SYS/#' -v
mosquitto_pub -h <b> -t 'devices/x/set' -m '{"test":1}'   # authorized actuator test
# CoAP
coap-client -m get coap://<t>/.well-known/core
# mDNS / UPnP
avahi-browse -art ; nmap -sU -p 1900 --script upnp-info <t>
curl -s http://<dev>:<port>/rootDesc.xml                  # SOAP controlURLs/SCPD
# backend APIs -> web/API methodology (IDOR, SSRF, authz)
```

## Pitfalls & OPSEC

- Subscribing to `#` on a shared/production broker pulls **everyone's** data — scope it, prefer a test topic, and document that you minimized exposure.
- UDP protocols (CoAP/SSDP/mDNS) are spoofable and can be used for reflection — never generate amplification traffic toward third parties; report exposure, don't weaponize.
- Actuator writes (MQTT `set`, CoAP PUT, UPnP SOAP) move real things — only on test devices you control, reversible, never production.
- "Authenticated" ≠ "authorized" — a broker may accept your creds but still leak via missing topic ACLs; test both.
- Read broker/server versions from the wire before citing any CVE; don't assume from a product name.
- This skill is message/LAN protocols — industrial fieldbus (Modbus/DNP3/S7) is safety-critical and lives in `godmode-ics-ot`.

## Key References

- CWE-306 (missing auth), CWE-319 (cleartext transmission), CWE-284 (improper access control), CWE-406 (insufficient control of network message volume — amplification); OWASP IoT Top 10 I2/I3/I7; ATT&CK T1557 (AiTM), T1046 (network service discovery), T1602 (data from config repo).
- Trend Micro — M2M (MQTT/CoAP) research (2018) — https://www.trendmicro.com/en_us/research/18/l/machine-to-machine-m2m-technology-design-issues-and-implementation-vulnerabilities.html
- Large-scale IoT backend study (2024) — https://arxiv.org/pdf/2405.09662
- OASIS MQTT 5.0 — https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html ; Mosquitto — https://mosquitto.org/documentation/
- RFC 7252 (CoAP) — https://datatracker.ietf.org/doc/html/rfc7252 ; RFC 6763 (DNS-SD) — https://datatracker.ietf.org/doc/html/rfc6763
- Eclipse Mosquitto GHSA-6j8m-r32v-4h38 (CVE-2026-110486) — https://github.com/eclipse-mosquitto/mosquitto/security/advisories/GHSA-6j8m-r32v-4h38
- aiocoap — https://github.com/chrysn/aiocoap ; MQTTX — https://mqttx.app/
- Full command set: [`arsenal.md`](arsenal.md) in this folder
- HackTricks — MQTT/CoAP/UPnP pentesting — https://book.hacktricks.xyz/network-services-pentesting/1883-pentesting-mqtt-mosquitto
- EMQX GHSA-cp9x-5qwc-fj6r (CVE-2026-44725, stale plugin grants) — https://github.com/emqx/emqx/security/advisories/GHSA-cp9x-5qwc-fj6r
- runZero — Meari MQTT broker missing per-device subscribe ACL (CVE-2026-33356) — https://www.runzero.com/advisories/meari-mqtt-broker-missing-per-device-subscribe-acl-cve-2026-33356/
- Acer KB article (CVE-2026-49186, Connect M6E MQTT ACLs) — https://community.acer.com/en/kb/articles/19707
