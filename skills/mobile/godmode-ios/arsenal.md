# iOS Command Arsenal — `godmode-ios`

Exhaustive, copy-paste command set for authorized iOS app testing. Pick by surface; every block notes what it gives you. `SKILL.md` carries the curated subset and methodology — this is the long tail. Resilience bypasses (jailbreak/pinning/anti-tamper) live in [`bypasses.md`](bypasses.md).

Legend: `com.target.app` = bundle ID; `$B` = decrypted main binary path. Use a burner Apple ID and an in-scope/own device only.

---

## 1. IPA acquisition & decryption

```bash
# Jailbroken device — dump the DECRYPTED Mach-O from memory
frida-ios-dump com.target.app                      # AloneMonkey; produces target.ipa
# or the classic: python3 dump.py com.target.app
# Non-jailbroken: client-provided .ipa / simulator build, or repackage with the Frida gadget:
objection patchipa --source target.ipa --codesign-signature <SIGNING-ID>

# Unpack + confirm decryption (garbage class-dump if still encrypted)
unzip -o target.ipa -d ipa_out
B=ipa_out/Payload/Target.app/Target
otool -l "$B" | grep -A5 LC_ENCRYPTION_INFO        # cryptid 1 = encrypted, 0 = decrypted
```

## 2. Static analysis

```bash
# ObjC surface (Swift partially; demangle with swift-demangle)
class-dump -H "$B" -o headers/
nm "$B" | c++filt ; swift-demangle < symbols.txt
# Binary hardening
otool -hv "$B" | grep PIE                          # PIE/ASLR
otool -Iv "$B" | grep -i stack_chk                 # stack canary
otool -Iv "$B" | grep -i objc_release              # ARC
otool -L "$B"                                       # linked libs (TrustKit/AFNetworking/Flutter?)
# Strings + Info.plist capabilities
strings -a "$B" | egrep -i 'pinn|TrustKit|jailbreak|Cydia|/bin/sh|http|AIza|secret|token'
plutil -p ipa_out/Payload/Target.app/Info.plist | egrep -i \
  'CFBundleURLSchemes|NSAppTransportSecurity|NSAllowsArbitraryLoads|UIFileSharingEnabled|associated'
# Entitlements (associated-domains -> Universal Links; keychain-access-groups)
codesign -d --entitlements :- "$B" 2>/dev/null
# Deep reversing: Hopper / Ghidra (import the Mach-O) for pinning/jailbreak/crypto logic
```

## 3. Dynamic lab

```bash
# Jailbroken device: install Frida via Sileo/Cydia (repo https://build.frida.re), then over USB:
frida-ps -Uai
objection -n com.target.app start
# Non-jailbroken: Frida 17.4+ CoreSimulator backend talks to the iOS Simulator; or sideload gadget build.
# Modern jailbreak for checkm8 devices:
palera1n -f                                        # tether/rootless per device+iOS
```

## 4. Frida / Objection

```bash
objection -n com.target.app start
# inside the REPL:
#   ios hooking list classes
#   ios hooking search <keyword>                 # objection 1.12: one 'search' (--only-classes)
#   ios hooking watch "-[LoginVC doLogin:]" --dump-args --dump-backtrace --dump-return
#   ios keychain dump            # + accessibility class per item (kSecAttrAccessible...)
#   ios nsurlcredentialstorage dump   # credentials cached in NSURLCredentialStorage
#   ios cookies get
#   ios pasteboard monitor       # flag secrets copied to UIPasteboard.general
#   ios plist cat Library/Preferences/com.target.app.plist
#   env                          # app container paths

# Frida traces
frida-trace -U -f com.target.app -m '-[* *Pinning*]' -m '-[* *certificate*]'
frida-trace -U -f com.target.app -m '-[* *jailbr*]' -m '-[NSFileManager fileExistsAtPath:]'
```

## 5. Platform interaction — URL schemes & Universal Links

```bash
# Invoke a custom scheme (schemes are NOT namespaced — any app can send them)
xcrun simctl openurl booted 'target://transfer?to=attacker&amount=1'   # Simulator build
uiopen 'target://webview?url=//evil.com'           # jailbroken device shell (uikittools-ng); or tap a link in Safari/Notes
# Sinks to hunt in class-dump/Hopper:
#   application:openURL:options:  application:handleOpenURL:  SwiftUI onOpenURL
#   application:continueUserActivity:restorationHandler:  (Universal Links)
# Pull + review the server AASA for over-broad paths:
curl -s https://<domain>/.well-known/apple-app-site-association | jq .
```

## 6. Storage & keychain

```bash
objection -n com.target.app start -s "ios keychain dump"      # review accessibility class = finding
# On jailbroken device:
keychain_dumper                                                  # ptoomey3/keychain-dumper
objection -n com.target.app start -s "env"                     # -> container paths, then:
plutil -p <container>/Library/Preferences/com.target.app.plist   # NSUserDefaults (tokens wrongly here)
sqlite3 <container>/Documents/db.sqlite .tables                  # Core Data
strings <container>/Documents/default.realm | head              # Realm (unencrypted?)
ls <container>/Library/Caches/                                   # cached API responses
ls <container>/Library/SplashBoard/Snapshots/                    # backgrounding screenshots (sensitive UI?)
```

## 7. Backend

```bash
# After pinning bypass, intercept in Burp/mitmproxy and treat as web/API:
#   IDOR across object IDs, broken object authz, injection (godmode-sqli), token handling.
# Recover embedded keys and test server-side restriction:
strings -a "$B" | egrep -i 'AIza|sk_live|api[_-]?key|Bearer'
```

## 8. Anti-debug / anti-tamper observation (see bypasses.md to defeat)

```bash
# Spot the common iOS anti-debug primitives in the binary:
strings -a "$B" | egrep -i 'ptrace|sysctl|PT_DENY_ATTACH|P_TRACED'
# These are defeated at runtime (hook ptrace/sysctl) — full method in bypasses.md.
```
