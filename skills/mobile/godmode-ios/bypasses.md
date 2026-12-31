# iOS Resilience-Bypass Playbook — `godmode-ios`

Jailbreak-detection, SSL/TLS-pinning, and anti-tamper defeats for authorized testing. Each technique is paired with the defense it defeats and what it leaves observable. A Frida bypass holds **only while attached** — reproduce findings and use an on-device tweak for persistence.

Order on a hardened app: (1) jailbreak + anti-debug detection → (2) SSL pinning → then intercept and attack the backend.

---

## 1. Jailbreak detection

| Defeats | Technique |
|---|---|
| `fileExistsAtPath:` for `/Applications/Cydia.app`, `/bin/bash`, `/etc/apt`, `/private/var/lib/apt` | Objection `ios jailbreak disable`; hook `NSFileManager fileExistsAtPath:` to return NO for jb paths |
| `canOpenURL:` for `cydia://`, `sileo://` | Hook `UIApplication canOpenURL:` |
| `fork()`/`system()` sandbox-escape probe | Hook `fork`/`system` to return failure |
| `stat`/`access` on jailbreak paths | Hook the libc calls |
| `IOSSecuritySuite`, `DTTJailbreakDetection` | Hook the library's `amIJailbroken`/check methods |

```bash
objection -n com.target.app start -s "ios jailbreak disable"
frida -U -f com.target.app -l jb_bypass.js
```
```javascript
// jb_bypass.js — common path checks
var FM = ObjC.classes.NSFileManager;
Interceptor.attach(FM['- fileExistsAtPath:'].implementation, {
  onEnter: function (a) { this.p = new ObjC.Object(a[2]).toString(); },
  onLeave: function (r) { if (/Cydia|\/bin\/|\/etc\/apt|lib\/apt|Sileo/.test(this.p)) r.replace(0x0); }
});
```
**Persistence:** on-device tweaks (Liberty Lite, A-Bypass, Shadow) hide jailbreak system-wide so the app passes checks without an attached Frida session. Observable: on-device RASP/App Attest still sees the abnormal dyld image set.

## 2. Anti-debug / anti-Frida

| Defeats | Technique |
|---|---|
| `ptrace(PT_DENY_ATTACH)` | Hook `ptrace` to no-op (early, via `MSHookFunction`/`Interceptor.replace`); or patch the call in the binary |
| `sysctl` `P_TRACED` flag read | Hook `sysctl` to clear the traced bit in the returned `kinfo_proc` |
| `getppid`/`exit` on debugger detect | Hook to normal values |
| Frida port 27042 / `FridaGadget` image scan | Use `frida-server` over USB (not gadget), rename images; `fridantiroot`-style patches |

```javascript
// kill PT_DENY_ATTACH (Frida 17+: Module.findExportByName(null, ...) became findGlobalExportByName)
var ptrace = Module.findGlobalExportByName('ptrace');
Interceptor.replace(ptrace, new NativeCallback(function(){return 0;}, 'int', ['int','int','int','int']));
```

## 3. SSL/TLS pinning — layered

### 3a. App-level (NSURLSession / TrustKit / AFNetworking / SecTrust)
```bash
objection -n com.target.app start -s "ios sslpinning disable"
frida -U -f com.target.app -l frida-ios-pinning-bypass.js
# On-device persistence: SSL Kill Switch 3 (nabla-c0d3) tweak
```
Hooks: `URLSession:didReceiveChallenge:completionHandler:` (force `.useCredential` with server trust), `TrustKit`'s `pinningValidator`, `AFSecurityPolicy evaluateServerTrust:forDomain:`, and the native `SecTrustEvaluateWithError`/`SecTrustEvaluate`.

### 3b. Native `SecTrustEvaluate*`
```javascript
var security = Process.getModuleByName('Security');   // Frida 17+ module-instance API
['SecTrustEvaluate','SecTrustEvaluateWithError'].forEach(function(n){
  var a = security.findExportByName(n);
  if (a) Interceptor.attach(a, { onLeave: function(r){ r.replace(0x1); } });   // 1 = proceed
});
```

### 3c. Flutter (BoringSSL + ignores the system proxy)
```bash
reflutter target.ipa      # patch ssl_x509_session_verify_cert_chain -> true, repackage + resign
# Flutter ignores the iOS proxy, so interception needs a transparent/VPN proxy on-device:
#   mitmproxy --mode transparent  (route the device's traffic through the mitm host)
```
When offset hooks fail on a new engine build, reverse the Flutter framework and hook the verify fn by signature (SensePost 2025). Recompute offsets per engine version.

**Confirm success:** traffic appears in Burp/mitmproxy with your CA, which must be installed **and trusted** on-device (Settings → General → About → Certificate Trust Settings). If not, you are on the wrong layer.

## 4. App Attest / DeviceCheck (concept — server-side enforced)

App Attest/DeviceCheck verify the *environment* and app identity, not in-app RE/hooking, and are validated **server-side**. A client-side "bypass" only matters when the backend trusts the verdict weakly. Test the backend, not just the device:

- Does the API serve data when the attestation assertion is **absent** or **replayed**?
- Is the server-issued **nonce/challenge** bound to the specific request and single-use?
- Is a failed/soft attestation downgraded to "allow"?
- Known abuse: **device farms** of real iPhones generate genuine tokens sold via API (Approov, 2025), so even hardware-backed attestation fails against industrial automation — the defensible posture layers attestation with per-request integrity, rate/behaviour anomaly detection, and strict nonce binding (Guardsquare, 2025). Report *weak server-side verdict handling* as the finding.

## 5. Signature / integrity self-check

Apps may verify their own code signature or bundle hash (defeats repackaging/gadget). Prefer the USB `frida-server` path (binary unmodified) over a repackaged gadget IPA; or hook the hash/`SecCode`/`csops` check. Observable: a server attesting the bundle hash via App Attest catches the modified build regardless.

---

## Detection note (for the report)
Each bypass is observable: the hooking runtime and abnormal dyld images are visible to on-device RASP, the backend sees a non-pinned/proxy CA and jailbreak/simulator signals, and repackaging breaks the code signature. A bypass that succeeds **silently** against the client's RASP/attestation *is* the finding — tie it to what their controls caught, and recommend strict server-side attestation verdict handling and authenticated per-request context.
