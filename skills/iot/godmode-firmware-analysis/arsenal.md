# Firmware Analysis Command Arsenal — `godmode-firmware-analysis`

Exhaustive, copy-paste command set for authorized embedded/IoT firmware analysis. Pick by stage; every block notes what it gives you and the gotchas. `SKILL.md` carries the curated subset and methodology. Store all images and extracted secrets in your controlled lab only.

---

## 1. Acquisition

```bash
# Vendor download / OTA capture
# intercept the device's update check to grab the real OTA URL + image:
mitmproxy --mode transparent        # or wireshark on a span port; look for .bin/.img/.trx/.chk
# Flash dump over hardware (ground truth when the online image is encrypted/signed) — see godmode-hardware-interfaces
flashrom -p ch341a_spi -c "W25Q128.V" -r dump1.bin
flashrom -p ch341a_spi -c "W25Q128.V" -r dump2.bin
sha256sum dump1.bin dump2.bin        # identical = trustworthy dump
```

## 2. Identification

```bash
binwalk firmware.bin                 # signatures: filesystems, kernels, compression, certs
binwalk -E firmware.bin              # entropy graph; flat ~0.95+ regions = encrypted/compressed
binwalk -A firmware.bin              # scan for CPU opcodes (arch ID for emulation)
file firmware.bin ; hexdump -C firmware.bin | head          # magic bytes
# Encrypted? look for the key before carving noise:
strings firmware.bin | egrep -i 'aes|key|iv|openssl|encrypt'   # sometimes key mgmt is in-band
# compare with an older, unencrypted release of the same model if available
```

Decision: high uniform entropy + no signatures → encrypted (find the key via bootloader/old version/hardware dump, don't carve). Known container → extract. Mixed/nested → let unblob/EMBA recurse.

## 3. Extraction

```bash
unblob -e extracted/ firmware.bin                 # recursive, format-accurate (most reliable)
binwalk -Me firmware.bin                          # modern binwalk v3 (Rust), recursive
# Manual carve when a container is known but tools choke (e.g. SquashFS at 0x1A0000):
dd if=firmware.bin of=rootfs.squashfs bs=1 skip=$((0x1A0000))
unsquashfs -d rootfs rootfs.squashfs              # stock
sasquatch -d rootfs rootfs.squashfs               # patched for vendor LZMA/non-standard SquashFS
# Other filesystems
jefferson rootfs.jffs2 -d rootfs_jffs2            # JFFS2
ubireader_extract_files firmware.ubi              # UBIFS
ubidump.py firmware.ubi
7z x rootfs.cramfs                                # CramFS
cpio -idv < initramfs.cpio                        # CPIO initramfs
# Verify you have a real rootfs:
ls extracted/.../  # expect /bin /etc /sbin /www /usr /lib
```

## 4. Static analysis — secrets, keys, backdoors

```bash
firmwalker extracted/                             # automated sensitive-file sweep
# Credentials + hashes
cat extracted/**/etc/passwd extracted/**/etc/shadow 2>/dev/null
hashcat -m 1800 shadow.txt rockyou.txt            # sha512crypt; -m 500 md5crypt; or john
# Keys / certs (reused across a model = mass impersonation/decryption)
grep -rInE 'BEGIN (RSA|EC|OPENSSH|DSA|PRIVATE) KEY|-----BEGIN CERTIFICATE' extracted/
find extracted -name '*.pem' -o -name '*.key' -o -name '*.crt' -o -name '*_rsa' -o -name 'authorized_keys'
# API keys / tokens / backend URLs
grep -rInE 'api[_-]?key|secret|token|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}' extracted/
# Boot / startup / listening services + backdoor triggers
cat extracted/**/etc/init.d/* extracted/**/etc/rc* extracted/**/etc/inittab 2>/dev/null
grep -rInE 'telnetd|utelnetd|dropbear|backdoor|factory|debug|magic' extracted/etc extracted/sbin 2>/dev/null
# Web root (shell-out -> command injection)
grep -rInE 'system\(|popen\(|exec[lv]|eval\(|`' extracted/www extracted/web extracted/html 2>/dev/null
```

## 5. Versions → CVEs (SBOM)

```bash
# Component versions
find extracted -name busybox -exec {} 2>/dev/null \; | head -1
strings extracted/usr/sbin/httpd | egrep -i 'version|lighttpd|boa|GoAhead|uhttpd|mini_httpd'
strings extracted/usr/lib/libssl.so* | egrep -i 'OpenSSL [0-9]'
strings extracted/usr/sbin/dropbear | grep -i dropbear
# SBOM + CVE correlation (offline)
syft dir:extracted -o cyclonedx-json > sbom.json
grype sbom:sbom.json                              # or: osv-scanner --sbom sbom.json
# EMBA does extraction + SBOM + CVE + hardcoded-secret + emulation candidates in one run:
sudo ./emba -f firmware.bin -l logs/ -p ./scan-profiles/default-scan.emba
```

## 6. Binary triage

```bash
# Network-facing / SUID ELF binaries first (httpd, CGI handlers, auth routines)
find extracted -perm -4000 -type f 2>/dev/null    # SUID
file extracted/usr/sbin/* | grep ELF
# Load into Ghidra / radare2; find request-derived input reaching system()/exec*
r2 -A extracted/usr/sbin/httpd
# > axt sym.imp.system      # xrefs to system()
```

## 7. Emulation

```bash
# User-mode (single binary)
cp $(which qemu-mipsel-static) extracted/
sudo chroot extracted ./qemu-mipsel-static ./usr/sbin/httpd     # stub NVRAM as needed
# NVRAM stubbing (top cause of failure)
LD_PRELOAD=./libnvram.so ./httpd                                # firmadyne libnvram / nvram-faker
# Full-system (the real web/mgmt attack surface)
sudo ./run.sh -r <brand> firmware.bin             # FirmAE 'run' mode -> tap iface + device IP
sudo ./emba -f firmware.bin -l logs/ -p ./scan-profiles/default-scan-emulation.emba   # EMBA L10
# then browse to the emulated device IP and attack the UI (godmode-rce)
```

## 8. Re-packing (persistence / update-integrity PoC — sacrificial HW only)

```bash
# Rebuild matching the ORIGINAL compression + block size (mismatch = brick/non-boot)
mksquashfs rootfs/ new-rootfs.squashfs -comp xz -b 131072 -noappend
# splice back at the original offset, then fix container headers/CRC (TRX/uImage):
dd if=new-rootfs.squashfs of=firmware.bin bs=1 seek=$((0x1A0000)) conv=notrunc
mkimage ...                                       # rebuild uImage header/CRC if applicable
# re-flash (recovery path ready) or re-emulate. Keep the golden dump as restore image.
```
