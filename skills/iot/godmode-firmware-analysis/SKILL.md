---
name: godmode-firmware-analysis
description: "Embedded/IoT firmware security analysis for authorized engagements: firmware acquisition (vendor downloads, OTA capture, flash dump), identification and extraction with binwalk, unblob and EMBA, filesystem reconstruction (SquashFS/JFFS2/UBIFS/CramFS/ext), hunting hardcoded secrets/keys/certs/backdoor accounts, bootloader and NVRAM analysis, binary triage of ELF services, and full/partial emulation with QEMU, FirmAE and EMBA to reach a runnable attack surface, plus re-packing modified images. Maps to OWASP FSTM and OWASP IoT Top 10. Load when you have a firmware blob/image, a router/camera/embedded device to analyze, or need to extract and emulate firmware."
version: "1.2.0"
last_verified: "2026-12-25"
category: iot
surface: "Embedded / IoT firmware"
severity: high
difficulty: advanced
triggers:
  - "firmware analysis"
  - "firmware extraction"
  - "binwalk"
  - "unblob"
  - "firmware emulation"
  - "squashfs extract"
  - "hardcoded credentials firmware"
  - "router firmware"
  - "emba firmae"
tags:
  - iot
  - firmware
  - embedded
  - reverse-engineering
  - emulation
mitre:
  - T1195
  - T1542
  - T1552
cwe:
  - CWE-798
  - CWE-321
  - CWE-259
  - CWE-494
  - CWE-912
owasp:
  - "OWASP IoT Top 10 I1 Weak/Guessable Passwords"
  - "OWASP IoT Top 10 I7 Insecure Data Transfer and Storage"
  - "OWASP FSTM"
tools:
  - binwalk
  - unblob
  - emba
  - firmae
  - qemu
  - firmwalker
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-hardware-interfaces
  - godmode-iot-protocols
  - godmode-rce
  - godmode-ios
authorization: required
sources:
  - title: "OWASP Firmware Security Testing Methodology (FSTM)"
    url: "https://github.com/scriptingxss/owasp-fstm"
    kind: standard
  - title: "EMBA — the firmware security analyzer"
    url: "https://github.com/e-m-b-a/emba"
    kind: tool
  - title: "EMBA Wiki — Feature overview (extraction, emulation modules)"
    url: "https://github.com/e-m-b-a/emba/wiki/Feature-overview"
    kind: docs
  - title: "unblob — accurate extraction of any firmware"
    url: "https://unblob.org/"
    kind: tool
  - title: "binwalk — firmware analysis tool"
    url: "https://github.com/ReFirmLabs/binwalk"
    kind: tool
  - title: "FirmAE — scalable firmware emulation"
    url: "https://github.com/pr0v3rbs/FirmAE"
    kind: tool
  - title: "heise — EMBA 2.0: firmware analyzer achieves ~95% emulation success"
    url: "https://heise.de/-11119751"
    date: "2025"
    kind: blog
  - title: "HackTricks — Firmware Analysis"
    url: "https://book.hacktricks.xyz/hardware-physical-access/firmware-analysis"
    kind: research
  - title: "INL — SOHO router firmware forensics (binwalk/unblob extraction study)"
    url: "https://inldigitallibrary.inl.gov/sites/sti/sti/Sort_129141.pdf"
    date: "2024"
    kind: research
  - title: "firmwalker — sensitive-file sweep of extracted firmware"
    url: "https://github.com/craigz28/firmwalker"
    kind: tool
  - title: "sasquatch — patched unsquashfs for vendor SquashFS variants"
    url: "https://github.com/devttys0/sasquatch"
    kind: tool
---

# Firmware Security Analysis

Firmware is where IoT/embedded security is won or lost: a single image usually contains the full OS, every service, the web UI, default/backdoor credentials, private keys, and the bugs that get you RCE as root. The workflow is **acquire → identify → extract → analyze → emulate → exploit**. The hard parts are extraction (odd/nested/encrypted containers) and emulation (making a device-less image actually run so you can attack it dynamically). Modern tooling — unblob, EMBA, FirmAE — has made both dramatically more reliable.

> **Authorization:** Analyze only firmware you are authorized to test — your own device, a client's images under written scope, or a bug-bounty program that permits it. Redistributing vendor firmware or extracted proprietary code may breach copyright/license. Keep images and extracted secrets in your controlled lab. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Acquire** the image: vendor download, OTA/update-server capture, or flash dump (see `godmode-hardware-interfaces`).
2. **Identify** format/entropy: packed? encrypted? known container? (`binwalk`, `unblob`, entropy graph).
3. **Extract** the filesystem(s) and bootloader (`unblob`/`binwalk`, then mount/carve).
4. **Static analysis** — hardcoded creds/keys/certs, startup scripts, web root, SUID/network binaries, versions → known CVEs.
5. **Emulate** — user-mode QEMU for a single binary, full-system via FirmAE/EMBA for the web UI and services.
6. **Dynamic attack** the emulated (or physical) device: web UI, exposed services, injection, auth bypass → RCE.
7. **Prove impact safely**, optionally re-pack a modified image for a persistence/PoC demo, write up with remediation.

---

## Acquisition

```bash
# 1. Vendor download / OTA — fetch the update, often a .bin/.img/.trx/.chk
# 2. Intercept the device's update check (mitmproxy) to grab the real OTA URL + image
# 3. Flash dump over hardware (SPI NOR/NAND, eMMC) — see godmode-hardware-interfaces
#    e.g. flashrom -p <programmer> -r dump.bin   (read the chip twice, compare hashes)
sha256sum dump1.bin dump2.bin                 # confirm a clean, repeatable dump
```

Prefer a flash dump when the online image is encrypted/signed or unavailable — it's ground truth.

---

## Identification

```bash
binwalk firmware.bin                           # signatures: filesystems, kernels, compression
binwalk -E firmware.bin                        # entropy: flat ~0.9+ regions suggest encryption/compression
```

Decision tree from entropy/signatures:

- **High, uniform entropy, no signatures** → likely **encrypted**. Look for the key in a bootloader/companion image, a prior unencrypted version, or dump via hardware. Don't waste hours carving noise.
- **Known container signatures** (SquashFS, JFFS2, UBI, CramFS, uImage, CPIO, TRX) → extract directly.
- **Mixed/nested** → let unblob/EMBA recurse.

---

## Extraction

`unblob` is now the most reliable general extractor (higher success rate than legacy binwalk v2; EMBA uses it as a primary engine per the EMBA team); modern `binwalk` (v3, Rust) is fast for the first pass.

```bash
unblob -e extracted/ firmware.bin              # recursive, format-accurate extraction
binwalk -Me firmware.bin                       # modern binwalk, recursive matryoshka extract
```

Manual carving when a container is known but tools choke:

```bash
# e.g. a SquashFS at offset 0x1A0000
dd if=firmware.bin of=rootfs.squashfs bs=1 skip=$((0x1A0000))
unsquashfs -d rootfs rootfs.squashfs           # handles LZMA/XZ/LZO/GZIP variants
# JFFS2 / UBIFS
jefferson rootfs.jffs2 -d rootfs_jffs2
ubireader_extract_files firmware.ubi
```

Verify you have a real root filesystem: `ls extracted/.../` should show `/bin /etc /sbin /www /usr` etc.

---

## Static Analysis

### Hardcoded secrets, keys, and backdoors

```bash
# Credentials & hashes
grep -rInE 'password|passwd|admin|root:' extracted/etc/{passwd,shadow} 2>/dev/null
grep -rInE 'api[_-]?key|secret|token|BEGIN (RSA|EC|PRIVATE)|-----BEGIN CERT' extracted/
# Firmwalker automates the common sensitive-file sweep
firmwalker extracted/
```

High-value targets (OWASP FSTM / IoT Top 10):

- `/etc/shadow` / `/etc/passwd` — crack hashes (`hashcat`/`john`); **non-unique default root passwords** are I1.
- **Private keys/certs** baked into firmware (TLS server keys, SSH host keys, code-signing keys) — reused across every device of a model → mass impersonation/decryption (CWE-321/798).
- **Backdoor/undocumented accounts** and magic-value auth in binaries (CWE-912).
- Web root (`/www`, `/web`, `/html`) — CGI/Lua/PHP that shells out → command injection; client-side secrets.
- `/etc/init.d`, `rcS`, `inittab` — what starts at boot, what listens, debug services (telnetd on magic trigger).

### Versions → known CVEs

```bash
# Enumerate component versions to map to public CVEs
find extracted -name 'busybox' -exec {} 2>/dev/null \; | head -1   # busybox version
strings extracted/usr/sbin/httpd | egrep -i 'version|lighttpd|boa|GoAhead|uhttpd'
```

Map BusyBox/dropbear/openssl/lighttpd/uhttpd/GoAhead versions to NVD. **EMBA** automates this (SBOM + CVE correlation) and flags hardcoded creds, weak binaries, and emulation candidates in one run:

```bash
sudo ./emba -f firmware.bin -l logs/ -p ./scan-profiles/default-scan.emba
```

### Binary triage

Load network-facing/SUID ELF binaries into Ghidra/radare2. Prioritize `httpd`/CGI handlers, auth routines, and anything calling `system()`/`popen()`/`exec*` with request-derived input (command injection → RCE).

---

## Emulation

### User-mode (single binary)

```bash
# Run one foreign-arch binary via qemu-user + the extracted rootfs libs
cp $(which qemu-mipsel-static) extracted/
sudo chroot extracted ./qemu-mipsel-static ./usr/sbin/httpd   # fix up nvram/libs as needed
```

Good for fuzzing a specific service; you'll often need to stub NVRAM (`libnvram`/`nvram-faker`) so the binary finds expected config values.

### Full-system (the web UI and the real attack surface)

FirmAE and EMBA re-implement the Firmadyne approach (Firmadyne/FirmAE upstream are largely unmaintained; EMBA ships its own modules). Full-system emulation boots the whole image under QEMU so you can hit the actual web/management interface.

```bash
# FirmAE one-shot: extract, infer network, boot, and report reachability
sudo ./run.sh -r <brand> firmware.bin          # 'run' mode brings the device up on a tap iface
# then browse to the emulated device's IP and attack the UI
# EMBA full-system emulation module (L10) does the same within an EMBA scan
sudo ./emba -f firmware.bin -l logs/ -p ./scan-profiles/default-scan-emulation.emba
```

EMBA 2.x reports high full-system emulation success on common Linux-based router/camera images (vendor benchmarks ~76–87% on historical test sets; marketing cites ~95% on its current corpus). Emulation fails on proprietary bootloaders, signed/encrypted images, and exotic peripherals → fall back to user-mode or physical testing.

---

## Dynamic Attack (emulated or physical)

Once the device/service is running, treat it like any networked target:

- Web/management UI: auth bypass, command injection in CGI params, path traversal, CSRF, default creds (pair with `godmode-rce`).
- Exposed services: telnet/ssh with recovered creds, UPnP, custom TCP protocols, IoT messaging (`godmode-iot-protocols`).
- Use the static findings as a map — you already know the endpoints, the `system()` sinks, and the creds.

## Re-packing (for persistence/PoC)

```bash
# Rebuild a modified SquashFS (match the original compression!) and re-insert it
mksquashfs rootfs/ new-rootfs.squashfs -comp xz -b 131072   # match orig block size/comp
# splice back at the original offset, fix headers/checksums (TRX/uImage CRC), re-flash or re-emulate
```

Re-packing is for demonstrating persistence or testing update integrity (unsigned updates = CWE-494 Download of Code Without Integrity Check). Flashing a modified image to a physical device can brick it — do it only on sacrificial lab hardware with recovery (UART/JTAG) available.

---

## Command Arsenal

Curated high-signal commands below. The **exhaustive, copy-paste arsenal** — every extraction path (SquashFS/JFFS2/UBIFS/CramFS/CPIO/TRX/uImage, encrypted-image key hunting), secret/key/backdoor sweeps, bootloader/NVRAM analysis, user-mode and full-system emulation (QEMU/FirmAE/EMBA), and re-packing — is in [`arsenal.md`](arsenal.md).

```bash
# --- Identify + extract ---
binwalk -E firmware.bin                           # entropy: flat ~0.95+ = encrypted/compressed
unblob -e ext/ firmware.bin                       # most reliable recursive extractor
binwalk -Me firmware.bin                          # modern binwalk (v3, Rust) matryoshka extract
# vendor SquashFS variants that stock unsquashfs chokes on:
sasquatch -d rootfs rootfs.squashfs

# --- Secret / key / backdoor hunt ---
firmwalker ext/                                   # automated sensitive-file sweep
grep -rInE 'BEGIN (RSA|EC|OPENSSH|PRIVATE)|-----BEGIN CERT|api[_-]?key|password|passwd=' ext/
cat ext/**/etc/shadow 2>/dev/null                 # crack: hashcat -m 1800 / john
grep -rInE 'telnetd|dropbear|backdoor|debug|factory' ext/etc/init.d ext/etc/rc* 2>/dev/null

# --- Versions -> CVEs (or let EMBA do SBOM+CVE) ---
sudo ./emba -f firmware.bin -l logs/ -p ./scan-profiles/default-scan.emba

# --- Emulate the real attack surface ---
sudo ./run.sh -r <brand> firmware.bin             # FirmAE: boot + bring up the web UI
```

Use static findings (the `system()`/CGI sinks, creds, endpoints) as the map before you emulate.

---

## Current Techniques & Recent CVEs

| Date | Technique / CVE | Applies to | Notes / Source |
|---|---|---|---|
| 2025 | **unblob as primary extractor** — higher success rate than legacy binwalk v2 on nested/odd containers | Any firmware | EMBA adopted unblob; modern binwalk v3 for speed |
| 2025 | **EMBA 2.x full-system emulation** — re-implemented Firmadyne/FirmAE approach, high emulation success | Linux-based routers/cameras | heise / EMBA wiki; auto SBOM+CVE correlation |
| ongoing | **Reused private keys/certs across a device model** — one extracted key impersonates/decrypts all units | TLS/SSH host keys, signing keys in firmware | CWE-321/798 |
| ongoing | **Unsigned OTA update accepted** → malicious firmware install | Devices without signature verification | CWE-494; re-pack PoC |
| 2026-01 | **SBOM-driven static CVE mapping** — extract (binwalk) then correlate components with Syft/Grype/OSV for offline vuln discovery without emulation | Any extractable Linux firmware | arXiv 2601.01308; complements EMBA's built-in SBOM/CVE |
| 2024 | **Per-vendor extractor selection** — binwalk for most SOHO routers, unblob for ASUS-style containers; try both before concluding "encrypted" | SOHO routers | INL firmware-forensics study |

Confirm any CVE number and affected versions/models against the vendor PSIRT or NVD before citing — never invent CVE IDs or affected versions.

---

## Detection / Defender View

- **For the device vendor/blue team:** detect unsigned/modified firmware via secure-boot and signed OTA verification (a re-pack attack fails here); monitor for debug services (telnet/ssh) enabled on production units; alert on management-plane access from unexpected networks.
- **Network signals of an emulated-target-derived exploit:** the same web-UI command-injection / auth-bypass requests you'd see against the physical device — CGI params with shell metacharacters, path-traversal sequences, default-credential logins.
- **Supply-chain signal:** firmware with embedded private keys/backdoor accounts is a build-process failure — SBOM + secret-scanning in CI catches it before release.

## Remediation

- **No hardcoded secrets:** unique per-device credentials provisioned at manufacture; no shared private keys/certs across a model; no backdoor/debug accounts; secret-scan firmware images in CI.
- **Secure boot + signed updates:** verify firmware signatures on boot and before OTA apply (kills re-pack/malicious-update attacks; CWE-494).
- **Harden the running system:** disable telnet/debug services in production; drop privileges for network services; use parameterized exec (no `system()` on request input); patch BusyBox/openssl/web-server to current versions.
- **Encrypt firmware at rest where appropriate** (raises the bar for analysis, but is not a substitute for the above — a flash dump + bootloader key often defeats it).
- **Credential hygiene:** force password change on first boot; no default `admin/admin`.

## Engagement Cheatsheet

```bash
# 1. identify + extract
binwalk -E firmware.bin ; unblob -e ext/ firmware.bin
# 2. find the rootfs, sweep secrets
firmwalker ext/ ; grep -rInE 'BEGIN (RSA|EC|PRIVATE)|password|api[_-]?key' ext/
cat ext/**/etc/shadow 2>/dev/null   # crack with hashcat/john
# 3. versions -> CVEs (or let EMBA do it all)
sudo ./emba -f firmware.bin -l logs/ -p ./scan-profiles/default-scan.emba
# 4. emulate + attack
sudo ./run.sh -r <brand> firmware.bin   # FirmAE -> browse to device, hit the web UI
# 5. prove safely; optionally re-pack for persistence PoC on sacrificial HW
```

## Pitfalls & OPSEC

- Flat high entropy = encrypted/compressed; don't carve noise — find the key (bootloader, old version) or dump hardware.
- `unsquashfs` needs the matching compression build (vendors ship patched/non-standard SquashFS) — use sasquatch/firmware-mod-kit variants if the stock tool fails.
- NVRAM/hardware dependencies are the top cause of emulation failure — stub with `libnvram`/nvram-faker; some peripherals simply can't be emulated.
- Re-packing: wrong block size/compression/CRC = a bricked device or a non-booting image — match the original exactly and keep a recovery path (UART/JTAG).
- Flashing experiments belong on sacrificial hardware only; keep the original dump as a golden restore image.
- Extracted keys/creds are live secrets — store in your controlled lab, never commit to a repo or paste into external services.

## Key References

- CWE-798 (hardcoded creds), CWE-321 (hardcoded crypto key), CWE-259 (hardcoded password), CWE-494 (download of code without integrity check; e.g. unsigned updates), CWE-912 (hidden functionality/backdoor); OWASP IoT Top 10 I1/I7; ATT&CK T1195 (supply chain), T1542 (pre-OS boot), T1552 (unsecured credentials).
- OWASP Firmware Security Testing Methodology (FSTM) — https://github.com/scriptingxss/owasp-fstm
- EMBA — https://github.com/e-m-b-a/emba (wiki: https://github.com/e-m-b-a/emba/wiki/Feature-overview)
- unblob — https://unblob.org/ ; binwalk — https://github.com/ReFirmLabs/binwalk
- FirmAE — https://github.com/pr0v3rbs/FirmAE
- firmwalker — https://github.com/craigz28/firmwalker ; sasquatch — https://github.com/devttys0/sasquatch
- INL — SOHO router firmware forensics (2024) — https://inldigitallibrary.inl.gov/sites/sti/sti/Sort_129141.pdf
- Full command set: [`arsenal.md`](arsenal.md) in this folder
- HackTricks — Firmware Analysis — https://book.hacktricks.xyz/hardware-physical-access/firmware-analysis
