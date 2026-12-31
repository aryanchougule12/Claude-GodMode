---
name: godmode-ios
description: "iOS app penetration testing for authorized engagements: IPA acquisition and decryption (frida-ios-dump), static analysis with class-dump/otool/Hopper/Ghidra and Info.plist review, Frida & Objection dynamic instrumentation, SSL/TLS pinning bypass (NSURLSession, TrustKit, AFNetworking, Flutter/BoringSSL), keychain dumping and Data Protection class review, URL scheme and Universal Link abuse, jailbreak-detection bypass, pasteboard/clipboard leakage, insecure local storage (NSUserDefaults, plists, Core Data, Realm), and binary protections (PIE/stack-canary/ARC). Maps to OWASP MASVS/MASTG. Load when testing an IPA, a jailbroken/simulator device, iOS app API traffic, or triaging an iOS finding."
version: "1.2.0"
last_verified: "2026-12-25"
category: mobile
surface: "iOS application"
severity: high
difficulty: advanced
triggers:
  - "ios pentest"
  - "ipa analysis"
  - "frida ios"
  - "objection ios"
  - "ssl pinning bypass ios"
  - "jailbreak detection bypass"
  - "class-dump"
  - "keychain dump"
  - "universal links"
  - "masvs mastg ios"
tags:
  - mobile
  - ios
  - frida
  - masvs
  - ipa
mitre:
  - T1626
  - T1406
  - T1409
  - T1634
cwe:
  - CWE-295
  - CWE-312
  - CWE-316
  - CWE-522
  - CWE-939
owasp:
  - "MASVS-STORAGE-1"
  - "MASVS-NETWORK-1"
  - "MASVS-PLATFORM-1"
  - "MASVS-RESILIENCE-1"
tools:
  - frida
  - objection
  - class-dump
  - otool
  - hopper
  - frida-ios-dump
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-android
  - godmode-firmware-analysis
  - godmode-rce
  - godmode-sqli
authorization: required
sources:
  - title: "OWASP Mobile Application Security Testing Guide (MASTG)"
    url: "https://mas.owasp.org/MASTG/"
    kind: standard
  - title: "OWASP MASVS 2.x — Mobile Application Security Verification Standard"
    url: "https://mas.owasp.org/MASVS/"
    kind: standard
  - title: "HackTricks — iOS Pentesting"
    url: "https://book.hacktricks.xyz/mobile-pentesting/ios-pentesting"
    kind: research
  - title: "Frida 17.4.0 — CoreSimulator backend for Apple simulators"
    url: "https://frida.re/news/2025/10/12/frida-17-4-0-released/"
    date: "2025-10"
    kind: tool
  - title: "Objection — runtime mobile exploration"
    url: "https://github.com/sensepost/objection"
    kind: tool
  - title: "Cobalt — iOS pentesting 101"
    url: "https://www.cobalt.io/blog/ios-pentesting-101"
    kind: blog
  - title: "Appknox — iOS jailbreak detection bypass"
    url: "https://www.appknox.com/blog/ios-jailbreak-detection-bypass"
    kind: blog
  - title: "Apple — Keychain data protection / accessibility classes"
    url: "https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web"
    kind: docs
  - title: "CyberCX — Flutter restrictions / pinning bypass"
    url: "https://cybercx.com.au/blog/flutter-restrictions-bypass/"
    date: "2026"
    kind: research
  - title: "frida-ios-dump — decrypt and pull IPAs"
    url: "https://github.com/AloneMonkey/frida-ios-dump"
    kind: tool
  - title: "Approov — How to defeat Apple DeviceCheck and App Attest (device-farm token abuse)"
    url: "https://approov.io/knowledge/how-to-defeat-apple-devicecheck-and-appattest"
    kind: research
  - title: "Guardsquare — Remove constraints of iOS App Attest"
    url: "https://www.guardsquare.com/blog/remove-constraints-of-ios-app-attest"
    date: "2025-07"
    kind: research
  - title: "palera1n — checkm8-based jailbreak for modern iOS"
    url: "https://github.com/palera1n/palera1n"
    kind: tool
  - title: "Frida 17.0.0 release notes (API removals, bridges split out)"
    url: "https://frida.re/news/2025/05/17/frida-17-0-0-released/"
    date: "2025-05-17"
    kind: docs
  - title: "objection CLI source (1.12: -n/start replace -g/explore)"
    url: "https://github.com/sensepost/objection/blob/master/objection/console/cli.py"
    date: "2025-11"
    kind: tool
  - title: "uikittools-ng (uiopen, uicache)"
    url: "https://github.com/ProcursusTeam/uikittools-ng"
    kind: tool
---

# iOS Application Penetration Testing

iOS raises the bar versus Android: App Store binaries are **FairPlay-encrypted**, the sandbox is tighter, and most dynamic work needs a jailbroken device or a simulator build. The impact surfaces are the same four MASVS pillars — network, storage, platform interaction, resilience — but the tooling is Darwin-specific (class-dump, otool, `frida-ios-dump`, Objection's keychain/plist helpers). Expect jailbreak detection and pinning to gate everything else.

> **Authorization:** Test only apps you own, a written-scope engagement, or an authorized bug-bounty program. Decrypting an App Store IPA, jailbreaking, and intercepting traffic are fine on your own device/test account but may breach ToS or law otherwise. Use burner Apple IDs and test accounts, never real user data. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Acquire & decrypt** the IPA (`frida-ios-dump` on a jailbroken device, or client-provided `.ipa`/simulator build).
2. **Static triage** — `class-dump`/Hopper/Ghidra for the Objective-C/Swift surface; `otool` for binary protections; `Info.plist` for URL schemes, ATS exceptions, `UIFileSharingEnabled`.
3. **Set up dynamic lab** — jailbroken device + `frida-server` (via Cydia/Sileo), or the iOS Simulator (Frida 17.4 CoreSimulator backend).
4. **Defeat resilience** — jailbreak-detection bypass, then SSL pinning bypass, so traffic is interceptable.
5. **Attack the backend** over the now-visible channel (web/API methodology).
6. **Attack platform surfaces** — custom URL schemes, Universal Links, pasteboard, inter-app.
7. **Audit storage** — keychain (+ accessibility class), NSUserDefaults, plists, Core Data/Realm, caches, snapshots.
8. **Prove impact safely**, map to MASVS/MASTG, report with remediation.

---

## IPA Acquisition & Decryption

App Store binaries are encrypted at rest; you must dump the **decrypted** Mach-O from memory on a jailbroken device.

```bash
# Decrypt + repackage a running/installed app to a .ipa (needs frida-server on device)
python3 dump.py com.target.app            # frida-ios-dump
# Inspect the IPA
unzip -o target.ipa -d ipa_out
ls ipa_out/Payload/Target.app/            # main binary, Info.plist, frameworks, assets
```

Confirm decryption before static analysis — an encrypted binary yields garbage in class-dump:

```bash
otool -l ipa_out/Payload/Target.app/Target | grep -A5 LC_ENCRYPTION_INFO
# cryptid 1 = still encrypted; cryptid 0 = decrypted and analyzable
```

---

## Static Analysis

### Binary surface & protections

```bash
# Objective-C class/method/property dump (Swift partially via demangling)
class-dump -H ipa_out/Payload/Target.app/Target -o headers/
# Binary hardening checks
otool -hv Target | grep PIE                 # PIE/ASLR present?
otool -Iv Target | grep -i stack_chk        # stack canaries?
otool -Iv Target | grep -i objc_release     # ARC?
# Strings + linked libs for crypto/pinning/jailbreak hints
otool -L Target ; strings -a Target | egrep -i 'pinn|TrustKit|jailbreak|Cydia|/bin/sh'
```

Use **Hopper** or **Ghidra** for deeper reversing (pinning logic, jailbreak checks, crypto). Swift symbols are mangled — use `swift-demangle`.

### Info.plist & capabilities

```bash
plutil -p ipa_out/Payload/Target.app/Info.plist | egrep -i \
  'CFBundleURLSchemes|NSAppTransportSecurity|NSAllowsArbitraryLoads|UIFileSharingEnabled|associated'
```

- `CFBundleURLSchemes` → custom URL schemes you can invoke from another app/Safari.
- `NSAppTransportSecurity` / `NSAllowsArbitraryLoads: true` → weakened TLS (ATS exceptions).
- `UIFileSharingEnabled: true` / `LSSupportsOpeningDocumentsInPlace` → files exposed via Files app / iTunes share.
- `com.apple.developer.associated-domains` (in entitlements) → Universal Links to test.

---

## Dynamic Lab Setup

```bash
# Jailbroken device: install frida via Sileo/Cydia (repo: https://build.frida.re), then over USB:
frida-ps -Uai
objection -n com.target.app start
# Non-jailbroken: Frida 17.4+ can talk to the iOS Simulator via CoreSimulator.framework
# or sideload an IPA repackaged with the Frida gadget (requires a signing identity)
objection patchipa --source target.ipa --codesign-signature <ID>
```

Pin `frida` (host) and `frida-server`/gadget (device) to the same version. On recent iOS, use a current jailbreak (e.g. palera1n for checkm8 devices) appropriate to the version — match tooling to the device.

---

## Resilience Bypass (do this first)

### Jailbreak-detection bypass

```bash
objection -n com.target.app start -s "ios jailbreak disable"
frida -U -f com.target.app -l jb_bypass.js
```

Common checks to hook (Appknox): `fileExistsAtPath:` for `/Applications/Cydia.app`, `/bin/bash`, `/etc/apt`; `canOpenURL:` for `cydia://`; `fork()`/`sandbox` escape tests; `stat`/`access` on jailbreak paths; libraries like `IOSSecuritySuite`, `DTTJailbreakDetection`. Note: Frida-based bypasses only hold while instrumentation is attached — for persistence use a tweak (Liberty Lite / A-Bypass) on device.

### SSL/TLS pinning bypass

```bash
objection -n com.target.app start -s "ios sslpinning disable"
frida -U -f com.target.app -l frida-ios-pinning-bypass.js
```

Layers: `NSURLSession`/`URLSessionDelegate` `didReceiveChallenge:` custom validation, **TrustKit**, **AFNetworking** `AFSecurityPolicy`, and native `SecTrustEvaluate*`. **Flutter** apps pin in BoringSSL and ignore the system proxy — hook `ssl_verify_peer_cert` / use reFlutter and force a proxy (CyberCX). Confirm success by seeing traffic in Burp/mitmproxy with your CA installed and trusted on-device (Settings → General → About → Certificate Trust Settings).

## Bypass Playbook

The quick set covers common stacks; the **full bypass playbook** — ordered jailbreak-detection and pinning hooks per stack (NSURLSession/TrustKit/AFNetworking/`SecTrustEvaluate`, Flutter/BoringSSL), anti-Frida/anti-debug defeats (`ptrace(PT_DENY_ATTACH)`, `sysctl` process-flags), persistence tweaks, and App Attest/DeviceCheck server-side verdict testing — is in [`bypasses.md`](bypasses.md).

```bash
# Jailbreak detection, then pinning (do in this order)
objection -n com.target.app start -s "ios jailbreak disable"
objection -n com.target.app start -s "ios sslpinning disable"
frida -U -f com.target.app -l frida-ios-pinning-bypass.js
# Flutter (BoringSSL + ignores system proxy):
reflutter target.ipa      # patch verify fn; then transparent proxy / mitmproxy on-device
# Persistence (Frida bypass dies on detach) — on-device tweaks:
#   Liberty Lite / A-Bypass (jailbreak detection), SSL Kill Switch 3 (pinning)
```

A Frida bypass only holds while attached, so reproduce findings and use an on-device tweak for persistence. App Attest/DeviceCheck verify the environment, not in-app hooking, and are enforced server-side — a client bypass only matters if the backend accepts weak/missing/replayed verdicts (see `bypasses.md`).

---

## Exploitation — Platform Interaction

### Custom URL schemes

```bash
# Invoke a scheme from Safari or another app; test for unauth actions / injection
# e.g. open  target://transfer?to=attacker&amount=1  or  target://webview?url=//evil
xcrun simctl openurl booted 'target://reset?token=x&next=//evil'   # Simulator build
uiopen 'target://reset?token=x&next=//evil'                         # jailbroken device (uikittools-ng)
```

URL schemes are **not** namespaced — any app can register and receive them, so schemes must not carry trust. Hunt `application:openURL:options:` / `application:handleOpenURL:` and the SwiftUI `onOpenURL` sink for parameters flowing into privileged actions, WebViews, or deep state changes without validation.

### Universal Links

Universal Links are HTTPS and validated via the server's `apple-app-site-association` (AASA) file, so they're stronger than schemes — but test the handler (`continueUserActivity`) for the same param-injection/open-redirect bugs, and check the AASA for overly broad path patterns that let unexpected URLs into the app.

### Pasteboard & inter-app leakage

- General pasteboard (`UIPasteboard.general`) is readable by any app and historically synced across devices (Universal Clipboard) — flag apps copying secrets/OTP/tokens to it.
- Check for data leaking via app extensions, `Handoff`, and share sheets.

### WebView (WKWebView)

Hunt `WKScriptMessageHandler` bridges exposing native functionality to loaded content, `allowFileAccessFromFileURLs`, loading untrusted/remote origins, and user-controlled URLs from schemes/links reaching the WebView (XSS → bridge abuse).

---

## Exploitation — Storage & Backend

### Keychain & Data Protection class

```bash
objection -n com.target.app start -s "ios keychain dump"
# or on a jailbroken device: keychain-dumper
```

For each item note the accessibility class (`kSecAttrAccessible...`) — this is a first-class finding (Apple docs):

- `kSecAttrAccessibleAlways` / `...AlwaysThisDeviceOnly` → readable without passcode (deprecated, weak).
- `...WhenUnlocked` is the sensible default; `...WhenPasscodeSetThisDeviceOnly` is strongest.
- Secrets in the keychain without `ThisDeviceOnly` migrate via encrypted backup → exfil path.

### Local storage

```bash
# On jailbroken device, the app's data container:
objection -n com.target.app start -s "env"     # prints container paths
# Inspect:
#   Library/Preferences/*.plist   (NSUserDefaults — tokens often land here, wrongly)
#   Documents/, Library/Caches/   (Core Data .sqlite, Realm, cached API responses)
#   Snapshots/                    (backgrounding screenshots may capture sensitive screens)
plutil -p Library/Preferences/com.target.app.plist
sqlite3 Documents/db.sqlite .tables
```

Flag: tokens/PII in NSUserDefaults/plists, unencrypted Core Data/Realm, sensitive data in `Caches`, and secrets captured in the backgrounding snapshot (`applicationDidEnterBackground` should blank the UI).

### Backend

Once pinning is bypassed, treat decrypted API traffic as a normal web/API target: authorization/IDOR, injection (`godmode-sqli`), token handling. iOS clients frequently embed API keys/secrets in the binary — recover via `strings`/class-dump and test server-side restrictions.

---

## Command Arsenal

Curated high-signal commands below. The **exhaustive, copy-paste arsenal** — IPA decryption, binary protection checks, full Frida/Objection hook set, keychain/Data-Protection dumping, class-dump/Hopper workflow, URL-scheme + Universal Link abuse, and local-storage extraction — is in [`arsenal.md`](arsenal.md).

```bash
# --- Decrypt + unpack ---
frida-ios-dump com.target.app                      # dump decrypted .ipa from a running app (jailbroken)
unzip -o target.ipa -d ipa_out ; B=ipa_out/Payload/Target.app/Target
otool -l "$B" | grep -A5 LC_ENCRYPTION_INFO        # cryptid 0 = decrypted, 1 = still encrypted

# --- Static ---
class-dump -H "$B" -o headers/                     # ObjC class/method surface
otool -hv "$B" | grep PIE ; otool -Iv "$B" | grep -iE 'stack_chk|objc_release'   # PIE/canary/ARC
strings -a "$B" | egrep -i 'pinn|TrustKit|jailbreak|Cydia|/bin/sh|AIza|secret'
plutil -p ipa_out/Payload/Target.app/Info.plist | egrep -i 'URLSchemes|ArbitraryLoads|FileSharing|associated'

# --- Dynamic ---
frida-ps -Uai ; objection -n com.target.app start
frida-trace -U -f com.target.app -m '-[* *Pinning*]' -m '-[* *jailbreak*]'

# --- Platform + storage ---
xcrun simctl openurl booted 'target://reset?token=x&next=//evil'   # or uiopen on a jailbroken device
objection -n com.target.app start -s "ios keychain dump"      # + accessibility class per item
objection -n com.target.app start -s "env"                    # container paths -> plists/sqlite/Realm
```

Pull API keys and pinning/jailbreak logic from the static pass, then target those exact functions dynamically.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2025-10 | **Frida 17.4 CoreSimulator backend** — instrument apps in the iOS Simulator without a jailbroken device | Simulator-run builds | frida.re release notes |
| 2025 | **Flutter pinning/proxy bypass on iOS** — Flutter ignores system proxy + pins in BoringSSL | Flutter apps | reFlutter + `ssl_verify_peer_cert` hook (CyberCX) |
| ongoing | **Pasteboard / Universal Clipboard leakage** — secrets copied to general pasteboard readable cross-app/cross-device | Apps copying OTP/tokens | flag + recommend `UIPasteboard` expiry/local-only |
| ongoing | **URL-scheme confused deputy** — unprivileged app invokes privileged scheme action | Apps trusting custom schemes | schemes aren't namespaced; validate caller + params |
| ongoing | **Keychain items without `ThisDeviceOnly`** — migrate via encrypted backup | Apps storing long-lived secrets | set correct accessibility class |
| 2025 | **App Attest / DeviceCheck device-farm abuse** — hundreds of real iPhones generate genuine attestation tokens sold via API, defeating server-side attestation | Backends relying on App Attest as the sole anti-automation/anti-tamper control | Approov; combine with per-request integrity + anomaly detection |
| 2025-07 | **App Attest constraints are bypassable client-side** — attestation verifies environment, not in-app RE/hooking; weak server verdict handling makes a client bypass sufficient | Apps gating on App Attest client-side or with loose server verification | Guardsquare; enforce nonce binding + strict verdict server-side |

Verify any CVE number and affected versions against the vendor advisory / NVD before citing — do not cite from memory.

---

## Detection / Defender View

- **Jailbreak/instrumentation:** failed on-device integrity/attestation (DeviceCheck/App Attest); Frida artifacts (default port tcp 27042, `frida-server`/gadget in process memory, `FridaGadget` load commands); presence of `/Applications/Cydia.app`, `/private/var/lib/apt`, abnormal dyld images.
- **Pinning bypass:** backend observes requests with a non-pinned/proxy CA; emulator/simulator fingerprints; anomalous TLS client characteristics.
- **URL-scheme/Universal-Link abuse:** unexpected inbound URLs triggering privileged flows; AASA requests from unusual sources.
- **Hunt:** enforce App Attest / DeviceCheck server-side; log authentication context per request (catches pinning bypass + token replay); alert on jailbreak/hook signals from RASP.

## Remediation

- **Network:** enforce ATS (no `NSAllowsArbitraryLoads`); pin to a backup-inclusive key set via `URLSessionDelegate`/TrustKit; treat pinning as defense-in-depth, not the only control.
- **Storage:** secrets only in the keychain with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` (or `...WhenUnlockedThisDeviceOnly`); never tokens/PII in NSUserDefaults/plists; encrypt Core Data/Realm; blank sensitive UI on backgrounding; keep secrets out of `Caches`.
- **Platform:** don't trust custom URL schemes — validate caller and parameters; prefer Universal Links with tight AASA paths; sanitize all inbound URL params; don't expose privileged native methods to WebView content; set pasteboard items to expire / `localOnly`.
- **Binary/backend:** ship with PIE, stack canaries, ARC; don't embed exploitable secrets in the binary; enforce authorization server-side on every object.
- **Resilience:** App Attest / DeviceCheck + RASP for jailbreak/hook detection, enforced server-side.

## Engagement Cheatsheet

```bash
# 1. decrypt + static
python3 dump.py com.app ; class-dump -H Payload/App.app/App -o h/
otool -l App | grep LC_ENCRYPTION_INFO ; plutil -p Payload/App.app/Info.plist
# 2. dynamic lab
frida-ps -Uai ; objection -n com.app start
# 3. beat resilience
objection -n com.app start -s "ios jailbreak disable"
objection -n com.app start -s "ios sslpinning disable"
# 4. intercept + attack backend in Burp (web/API methodology)
# 5. platform + storage
uiopen 'app://x'      # or: xcrun simctl openurl booted 'app://x'
objection -n com.app start -s "ios keychain dump"
objection -n com.app start -s "env"   # container paths -> inspect plists/sqlite
# 6. map to MASVS, prove safely, report
```

## Pitfalls & OPSEC

- A `cryptid 1` binary is still encrypted — class-dump/strings are useless until you dump the decrypted Mach-O.
- Frida jailbreak/pinning bypass lasts only while attached — findings must be reproduced, and persistence needs a tweak.
- Version skew between `frida` and `frida-server`/gadget silently breaks everything — match them.
- Your Burp CA must be installed **and trusted** in iOS Certificate Trust Settings, or interception fails even after a pinning bypass.
- Frida 17 removed the static `Module.findExportByName()`/`getExportByName()` helpers and `Memory.read*()`; port old scripts to `Process.getModuleByName('Security').findExportByName(...)`, `Module.findGlobalExportByName(...)` and `ptr.readU32()`. The `frida` CLI already resumes spawned apps (no `--no-pause`).
- objection 1.12 renamed the entry point: `objection -n <bundle-id> start` (old `-g ... explore` is a deprecated alias). Its REPL has no URL-opening command: use `uiopen` on a jailbroken device or `xcrun simctl openurl` on the Simulator.
- Objection's built-in bypasses cover common stacks; Flutter/native/custom pinning and jailbreak checks need targeted hooks.
- Simulator builds (x86_64/arm64) differ from device IPAs (FairPlay, entitlements) — validate findings on real devices where it matters.
- Keep backend tampering within scope/rate; writes to shared infra affect others.

## Key References

- CWE-295 (improper cert validation), CWE-312 (cleartext storage), CWE-316 (cleartext in memory), CWE-522 (insufficiently protected creds), CWE-939 (improper URL authorization); MASVS-STORAGE/NETWORK/PLATFORM/RESILIENCE; ATT&CK mobile T1626, T1406, T1409, T1634.
- OWASP MASTG / MASVS — https://mas.owasp.org/
- HackTricks — iOS Pentesting — https://book.hacktricks.xyz/mobile-pentesting/ios-pentesting
- Cobalt — iOS pentesting 101 — https://www.cobalt.io/blog/ios-pentesting-101
- Appknox — iOS jailbreak detection bypass — https://www.appknox.com/blog/ios-jailbreak-detection-bypass
- Apple — Keychain data protection — https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web
- CyberCX — Flutter pinning bypass — https://cybercx.com.au/blog/flutter-restrictions-bypass/
- Approov — Defeating DeviceCheck / App Attest (device farms) — https://approov.io/knowledge/how-to-defeat-apple-devicecheck-and-appattest
- Guardsquare — Remove constraints of iOS App Attest (2025) — https://www.guardsquare.com/blog/remove-constraints-of-ios-app-attest
- Companion files in this folder: [`arsenal.md`](arsenal.md) (full command set), [`bypasses.md`](bypasses.md) (full resilience-bypass playbook)
- frida-ios-dump — https://github.com/AloneMonkey/frida-ios-dump ; Objection — https://github.com/sensepost/objection ; Frida — https://frida.re/news/ ; palera1n — https://github.com/palera1n/palera1n
- Frida 17.0.0 release notes (API removals, bridges split out) — https://frida.re/news/2025/05/17/frida-17-0-0-released/
- objection CLI source (1.12: -n/start replace -g/explore) — https://github.com/sensepost/objection/blob/master/objection/console/cli.py
- uikittools-ng (uiopen, uicache) — https://github.com/ProcursusTeam/uikittools-ng
