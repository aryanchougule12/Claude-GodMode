# Deserialization Bypass Playbook — `godmode-deserialization`

Each bypass is paired with the defense it defeats and the observable it leaves. Authorized testing only. Two defense layers matter: the **WAF/signature** in front, and the **runtime's own hardening** (ObjectInputFilter/JEP290, Json.NET `TypeNameHandling`/`SerializationBinder`, PHP `allowed_classes`, ViewState MAC). Identify which is blocking before crafting.

---

## 1. Encoding / compression layering — defeats signature WAFs

Signature WAFs key on `rO0AB`/`AC ED 00 05` (Java), `AAEAAAD` (.NET BinaryFormatter), `_$$ND_FUNC$$_` (node-serialize), `!!python/object` (YAML), `O:`/`a:` (PHP).

| Defeats | Technique |
|---|---|
| raw-byte signature | **gzip the stream** then base64 — many cookie/header sinks gunzip first, so `rO0AB` never appears on the wire |
| base64 signature | hex, URL-encode, or double-URL-encode to match what the app decodes |
| `O:`/`s:` PHP signature | the app may `base64_decode` the cookie first → wrap your `O:` blob so only base64 shows |
Observable: compressed/opaque blobs in fields that previously held plaintext; size spikes.

## 2. ViewState MAC/encryption blind spot — defeats signature WAFs entirely

A MAC'd+encrypted `__VIEWSTATE` is ciphertext — no signature matches it. The control that matters is the **machineKey secrecy**, not the WAF. So:
- If MAC is enforced and keys are secret → you cannot forge; pivot to **key disclosure** (web.config LFI, dropped key-leaker ASPX, sample/default keys).
- First test the harvested `__VIEWSTATE` + `__VIEWSTATEGENERATOR` against public-key corpora (`badsecrets <viewstate> <generator> <url>`): Microsoft counted 3,000+ machine keys disclosed in docs and repos and saw them used for ViewState code injection (2025-02-06).
- If keys are leaked/default (Sitecore CVE-2025-53690) → forge freely; the WAF never sees a signature. A ViewState with MAC disabled is a legacy case: patched ASP.NET has refused `enableViewStateMac=false` since 2014 unless a registry override is set.
Observable: a valid ViewState from an unexpected client; `w3wp.exe` spawning a shell.

## 3. Classname-allowlist bypass — defeats ObjectInputFilter / JEP290 / SerializationBinder

When a resolver filters by classname allowlist, find a **permitted class that itself reaches a gadget**:
```text
Java  ObjectInputFilter allow-list  -> use an allowed class whose fields deserialize nested objects
                                        (e.g. a permitted Map/collection that still triggers a chain)
.NET  Json.NET SerializationBinder   -> an allowed $type that wraps ObjectDataProvider / DataSet,
                                        or split/obfuscate the $type token the binder matches on
.NET  allow-listed wrapper -> second, blocklist binder: Veeam B&R allowed a wrapper class whose
                                        constructor deserialized again under a blocklist; each fix added
                                        one gadget (ObjRef for CVE-2024-40711) and DataSet-derived classes
                                        bypassed it again (CVE-2025-23120, watchTowr 2025-03-20)
PHP   unserialize(['allowed_classes'=>[A]]) -> if A's __wakeup/__destruct reaches another unserialize
                                        or a filesystem function (phar), you still win
```
Observable: an allowed class resolving unexpected nested types; type-name-handling JSON parsers resolving odd classes.

## 4. phar:// — sidesteps `unserialize` WAF rules entirely

No `unserialize()` call appears in the request, so rules keyed on `unserialize`/`O:` never fire. On **PHP <= 7.x** the deserialize happens inside a filesystem function touching a `phar://` path. Deliver as an image upload (polyglot), then trigger a path-touching function. On **PHP 8.0+** wrapper access no longer unserializes metadata; only code that calls `getMetadata()` on the archive is a sink.

| Defeats | Technique |
|---|---|
| WAF rule on `unserialize`/`O:` in body | `phar://` metadata deserialization via `getimagesize`/`md5_file`/`file_exists` |
| upload filter that checks magic bytes | JPEG/PHAR polyglot (`phpggc -pj /path/to/real.jpg -o evil.jpg ...`) |
Observable: image uploads followed by `php-fpm` spawning a shell; `phar://` in app logs.

## 5. JNDI codebase-restriction workaround — defeats `trustURLCodebase=false`

Recent JDKs block loading a remote class factory (`com.sun.jndi.ldap/rmi.object.trustURLCodebase=false`). Bypass by serving a **local-classpath gadget** instead of remote bytecode:
```text
LDAP/RMI referral -> a factory/bean that already exists on the target classpath:
  Tomcat BeanFactory + ELProcessor   |  Groovy  |  C3P0 WrapperConnectionPoolDataSource  |  Hibernate
```
rogue-jndi (veracode-research) serves these local-factory references (`ldap://<you>:1389/o=tomcat`, `o=groovy`); marshalsec `LDAPRefServer`/`RMIRefServer` serve *remote-codebase* references, which this restriction blocks. Observable: outbound LDAP/RMI from the app to an unfamiliar host, then a local class instantiation.

## 6. Version-fallback chain swap — defeats "we patched the known chain"

Patching one gadget library (e.g. removing commons-collections) rarely closes the sink. Enumerate the *current* classpath (GadgetProbe) and pick a surviving chain; automated mining (FLASH, USENIX'25) keeps producing new ones. On Java 17+, drop chains broken by module restrictions (`CommonsBeanutils1`) and choose ones that still reach an open `Runtime.exec`/template sink.

## 7. Oversized/opaque body — defeats inspection limits

Large or compressed payloads can exceed WAF body-inspection caps; the runtime still fully deserializes them. Caution: oversized/compressed graphs can **DoS** the target during deserialization (billion-laughs-style) — don't fuzz blindly on production.

## 8. Transport confusion — defeats Content-Type-scoped WAFs

Send the blob where the WAF isn't modelling it: a serialized object in a header/cookie when the WAF only inspects bodies, in a multipart upload, or in a message-queue payload the front-end WAF never sees (JMS/AMQP/RMI backends).

## Detection note (for the report)
Tells: inbound blobs with deser magic bytes or their compressed/encoded forms; 500s with `ObjectInputStream`/`readObject`/`unserialize`/`pickle`/`Marshal.load` frames; outbound DNS/LDAP/RMI right after a deserialize (gadget callbacks); `w3wp.exe`/`java`/`php-fpm` spawning `cmd`/`sh`/`powershell`/`nslookup`; new ASPX in SharePoint/IIS webroots (ToolShell). A chain that executes with no matching WAF alert *is* the finding — tie it to what the client's controls caught.
