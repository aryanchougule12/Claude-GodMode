# Android Resilience-Bypass Playbook — `godmode-android`

Root-detection, SSL/TLS-pinning, and anti-tamper defeats for authorized testing. Each technique is paired with the defense it defeats and the observable it leaves. **Identify the TLS stack and the detection library first** — a "failed" bypass is almost always the wrong layer, not a broken script.

Order of operations on a hardened app: (1) root/emulator/debug detection → (2) anti-Frida/anti-hook → (3) SSL pinning → then intercept and attack the backend.

---

## 1. Root / environment detection

| Defeats | Technique |
|---|---|
| RootBeer, `su`/`busybox` path checks, Magisk package checks | Objection `android root disable`; Frida hook on `RootBeer.isRooted()`, `File.exists`, `Runtime.exec("which su")` |
| `getprop ro.debuggable` / `ro.secure` reads | Hook `android.os.SystemProperties.get` to normalize values |
| Mount/`/proc` inspection for Magisk | Prefer **Magisk + Zygisk + DenyList/Shamiko** to hide root rather than patching each check |

```bash
objection -n com.target.app start -s "android root disable"
frida -U -f com.target.app -l root_bypass.js
```

```javascript
// root_bypass.js — blunt-force common checks
Java.perform(function () {
  var File = Java.use('java.io.File');
  File.exists.implementation = function () {
    var p = this.getAbsolutePath();
    if (/su|magisk|supersu|busybox|xposed|frida/i.test(p)) return false;
    return this.exists();
  };
  try { var RB = Java.use('com.scottyab.rootbeer.RootBeer');
        RB.isRooted.implementation = function(){ return false; }; } catch(e){}
});
```

**Best-practice:** hiding root at the OS layer (Zygisk/Shamiko/DenyList) beats per-check hooking because it also defeats checks you did not enumerate. Observable: on-device RASP sees the hooking library in memory even when the check returns clean.

## 2. Anti-Frida / anti-debug / anti-emulator

| Defeats | Technique |
|---|---|
| Port-27042 / `frida-server` string scan | Rename the server binary, run `frida-server -l 127.0.0.1:<rand>` and `frida -H 127.0.0.1:<rand>` |
| `/proc/self/maps` scan for `frida`/`gadget` | Use a gadget renamed in the packaged lib; `fridantiroot`/`strongR-frida` patched builds |
| `TracerPid` in `/proc/self/status` | Hook the file read to zero `TracerPid` |
| Emulator fingerprint (`ro.kernel.qemu`, Build.FINGERPRINT) | Hook `SystemProperties.get`/`Build` fields, or test on a real device |

Observable: RASP flags a renamed server by behaviour (ptrace, mapped anon RWX pages), not just name.

## 3. SSL/TLS pinning — layered, defeat the one that is biting you

### 3a. Network Security Config / user-CA trust (static)
```bash
# Trust user CAs + strip pins, then rebuild + resign
apktool d base.apk -o nsc && \
  printf '%s' '<network-security-config><base-config><trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors></base-config></network-security-config>' \
  > nsc/res/xml/network_security_config.xml
# remove any <pin-set>, then:
apktool b nsc -o patched.apk && apksigner sign --ks my.ks patched.apk
# OR install Burp CA as a SYSTEM CA (survives NSC that trusts only system):
openssl x509 -inform DER -in burp.der -out burp.pem   # hash-name it: <subject_hash>.0
adb root; adb remount; adb push <hash>.0 /system/etc/security/cacerts/   # emulator -writable-system
```

### 3b. App-level pinning (OkHttp / TrustManager / Conscrypt / TrustKit) — runtime
```bash
objection -n com.target.app start -s "android sslpinning disable"
frida -U -f com.target.app -l frida-multiple-unpinning.js        # @httptoolkit / @WithSecure universal
```
Hooks: `okhttp3.CertificatePinner.check`, `javax.net.ssl.X509TrustManager`, `X509TrustManagerExtensions.checkServerTrusted`, `com.datatheorem.android.trustkit`. The httptoolkit `frida-interception-and-unpinning` set is actively maintained and covers Conscrypt + native.

### 3c. Flutter (ignores system proxy + user CA; pins in BoringSSL)
```bash
reflutter base.apk          # patches ssl_x509_session_verify_cert_chain -> return true, repackage + resign
# force traffic through the proxy (Flutter does not honour the system proxy):
adb shell "su -c 'iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to <burp-ip>:8080'"
# or ProxyDroid / a VPN-mode proxy (e.g. PCAPdroid, mitmproxy transparent)
```
When `reflutter`/offset hooks fail (engine version drift), reverse `libflutter.so` and hook the verify function by signature — SensePost (2025) and `universal-flutter-ssl-pinning` (headless Ghidra → Frida script) walk this. Offsets shift per Flutter engine build; recompute per build.

### 3d. React Native / Xamarin / native NDK
```bash
# Hook the BoringSSL / OpenSSL verify entrypoints directly (covers custom native pinning):
#   SSL_CTX_set_custom_verify, SSL_set_custom_verify, ssl_crypto_x509_session_verify_cert_chain
frida -U -f com.target.app -l boringssl_hook.js
```
```javascript
// boringssl_hook.js — neutralize native cert verification
// Frida 17+: static Module.findExportByName() is gone; look the module up first.
['libssl.so','libflutter.so','libmonosgen-2.0.so'].forEach(function(name){
  var m = Process.findModuleByName(name);              // null until the library is loaded
  var a = m ? m.findExportByName('SSL_set_custom_verify') : null;
  if (a) Interceptor.replace(a, new NativeCallback(function(ssl, mode, cb){}, 'void', ['pointer','int','pointer']));
});
```

**Confirm success:** traffic appears in Burp with your CA. If not, you are on the wrong layer — re-check the stack (`strings libflutter.so`, linked libs, bundle format).

## 4. Play Integrity / SafetyNet attestation (concept — server-side enforced)

Attestation verifies the *environment*, not in-app RE/hooking, and is checked **server-side**, so a purely client-side "bypass" only helps when the backend trusts the verdict weakly (accepts missing/`BASIC` verdicts, no nonce/replay binding, or the gate is client-side). Test the backend's verdict handling, not just the device:

- Does the API still serve data when the Integrity token is absent / `MEETS_BASIC_INTEGRITY` only / replayed?
- Is the nonce bound to the request and single-use?
- Published verdict-spoofing tools exist, but the finding to report is *weak server-side verdict handling* (Guardsquare, 2025). Hardware-backed attestation + strict server verdict + nonce binding is the fix.

## 5. Signature / integrity self-check

Some apps verify their own APK signature (defeats repackaging). Options: hook `PackageManager.getPackageInfo(...GET_SIGNATURES)` / `getSigningInfo` to return the original signature, or prefer the **Frida gadget via a non-repackaging path** (frida-server over USB) so the APK is unmodified. Observable: signing-scheme v2/v3 verification failure server-side if they attest the APK hash.

---

## Detection note (for the report)
Every bypass leaves tells: the hooking runtime is visible in process memory (RASP), the backend sees a non-pinned/proxy CA and emulator/root device signals, and repackaging breaks the signature. The bypass succeeding *silently* against the client's RASP/attestation **is itself the finding** — tie each bypass to what the client's controls did or did not catch, and recommend server-side enforcement (authenticated context per request, strict attestation verdict handling).
