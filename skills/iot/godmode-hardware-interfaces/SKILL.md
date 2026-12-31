---
name: godmode-hardware-interfaces
description: "Embedded hardware debug/bus interface attacks for authorized engagements: identifying and interacting with UART, JTAG, SWD, SPI, and I2C on PCBs; pinout discovery (multimeter, logic analyzer/sigrok-PulseView, JTAGulator); getting a root UART console and interrupting the bootloader (U-Boot); SPI/eMMC flash dumping (flashrom, CH341A, SOIC-8 clip, Bus Pirate); JTAG/SWD debug access and flash read/write (OpenOCD, J-Link, ST-Link); and an introduction to fault-injection/voltage glitching for secure-boot bypass. Produces a firmware dump and/or an interactive root shell on the device. Load for PCB-level hardware hacking, chip-off/flash extraction, serial console access, or JTAG/SWD debugging of an embedded target."
version: "1.2.0"
last_verified: "2026-12-25"
category: iot
surface: "Embedded hardware (PCB debug/bus interfaces)"
severity: high
difficulty: expert
triggers:
  - "hardware hacking"
  - "uart console"
  - "jtag swd"
  - "spi flash dump"
  - "flashrom"
  - "bus pirate"
  - "jtagulator"
  - "logic analyzer"
  - "voltage glitching"
  - "chip-off"
tags:
  - iot
  - hardware
  - embedded
  - uart
  - jtag
mitre:
  - T1542
  - T1200
  - T0874
cwe:
  - CWE-1191
  - CWE-1244
  - CWE-1263
  - CWE-1299
owasp:
  - "OWASP IoT Top 10 I6 Insufficient Privacy Protection"
  - "OWASP IoT Top 10 I9 Insecure Default Settings"
  - "OWASP FSTM"
tools:
  - bus-pirate
  - flashrom
  - openocd
  - jtagulator
  - sigrok-pulseview
  - jlink
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-firmware-analysis
  - godmode-iot-protocols
  - godmode-ics-ot
authorization: required
sources:
  - title: "OWASP Firmware Security Testing Methodology (FSTM)"
    url: "https://github.com/scriptingxss/owasp-fstm"
    kind: standard
  - title: "Rapid7 — IoT Security: Introduction to Embedded Hardware Hacking"
    url: "https://www.rapid7.com/blog/post/2019/02/20/iot-security-introduction-to-embedded-hardware-hacking/"
    kind: blog
  - title: "Eclypsium — Bus Pirate 5: the Swiss army knife of hardware hacking"
    url: "https://eclypsium.com/blog/bus-pirate-5-the-swiss-arrrmy-knife-of-hardware-hacking/"
    date: "2024"
    kind: blog
  - title: "Bus Pirate — official hardware documentation"
    url: "https://docs.buspirate.com/docs/overview/hardware/"
    kind: docs
  - title: "flashrom — supported programmers and usage"
    url: "https://www.flashrom.org/"
    kind: tool
  - title: "OpenOCD — Open On-Chip Debugger user guide"
    url: "https://openocd.org/doc/html/index.html"
    kind: docs
  - title: "sigrok / PulseView — logic analyzer and protocol decoders"
    url: "https://sigrok.org/wiki/PulseView"
    kind: tool
  - title: "SrecureLayer7 / RedFox — Getting started with hardware hacking"
    url: "https://www.redfoxsec.com/blog/getting-started-with-hardware-hacking/"
    kind: blog
  - title: "HackTricks — Hardware Hacking"
    url: "https://book.hacktricks.xyz/todo/hardware-hacking"
    kind: research
  - title: "SEC Consult — SECGlitcher (Part 1): reproducible voltage glitching on STM32 MCUs"
    url: "https://sec-consult.com/blog/detail/secglitcher-part-1-reproducible-voltage-glitching-on-stm32-microcontrollers/"
    kind: research
  - title: "PT SWARM — GigaVulnerability: readout-protection bypass on GigaDevice GD32 MCUs"
    url: "https://swarm.ptsecurity.com/gigavulnerability-readout-protection-bypass-on-gigadevice-gd32-mcus/"
    kind: research
  - title: "NewAE ChipWhisperer — fault injection / side-channel platform"
    url: "https://github.com/newaetech/chipwhisperer"
    kind: tool
  - title: "U-Boot docs — env command (env save / saveenv writes persistent storage)"
    url: "https://github.com/u-boot/u-boot/blob/master/doc/usage/cmd/env.rst"
    kind: docs
---

# Hardware Debug & Bus Interface Attacks

Physical access to a PCB usually collapses a device's security: a UART header gives a root console, a SPI flash chip gives the firmware, and JTAG/SWD gives full CPU control (read protected flash, bypass secure boot, patch RAM). The job is to **find the interface, identify its pins, talk to it with the right adapter, and extract firmware or a shell** — which then feeds `godmode-firmware-analysis`. This is destructive-capable work: wrong wiring or voltage can brick hardware.

> **Authorization:** Only open, probe, desolder, or glitch hardware you own or are authorized in writing to test. Physical modification voids warranties and can be irreversible; chip-off/glitching can destroy the device. Work on client-provided or sacrificial units, keep a golden flash dump before any write, and document chain of custody. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Visual recon** — identify chips (flash, SoC, RAM) by markings; find headers/test pads (unpopulated 4-pin = likely UART, 2x5/2x7 = likely JTAG).
2. **Identify interfaces & pinout** — multimeter (GND/VCC), logic analyzer for live signals, JTAGulator to brute pin roles.
3. **UART first** (cheapest win): find baud, attach a 3.3V USB-TTL adapter, get console; interrupt U-Boot for a root shell/boot args.
4. **Dump flash** — in-circuit SPI with flashrom + SOIC-8 clip, or chip-off; dump twice and compare hashes.
5. **JTAG/SWD** when UART is locked — OpenOCD to halt the CPU, read protected flash, bypass auth.
6. **(Advanced) fault injection** — voltage/clock glitch to bypass secure boot / read-out protection.
7. Feed the firmware dump to `godmode-firmware-analysis`; use the console/shell for live testing.

---

## Interface Identification

### Visual & electrical recon

```text
# Header/pad heuristics (confirm with a meter — never assume):
UART : 3-4 pads/pins       -> GND, VCC(3.3V), TX, RX
JTAG : 2x5 / 2x7 / 2x10    -> TCK, TMS, TDI, TDO, TRST, (GND, VCC)
SWD  : 2-4 pins            -> SWDIO, SWCLK, (GND, VCC)  (ARM Cortex-M)
SPI flash : 8-pin SOIC/WSON (25xx series, e.g. W25Q, MX25, GD25)
I2C EEPROM: 8-pin (24xx series)
```

```bash
# Multimeter (power OFF): continuity to chip GND pin -> that pad is GND.
# Power ON, DC volts: steady 3.3V = VCC; idle-high line that pulses on boot = UART TX.
```

### Logic analyzer (sigrok / PulseView)

Capture the header during boot and decode to confirm roles and parameters:

```bash
# Capture 8 channels at 24 MHz for 5s with a cheap fx2lafw clone, then decode UART
sigrok-cli -d fx2lafw --channels D0=TX,D1=RX --config samplerate=24m \
           --samples 120M -o boot.sr
# In PulseView: add the UART decoder, sweep baud until ASCII resolves (common: 115200,57600,38400,9600)
```

### JTAGulator (automatic pinout discovery)

Wire every candidate pin to the JTAGulator channels; it walks all permutations to identify JTAG (IDCODE/BYPASS scan) or UART automatically — invaluable on unlabeled headers. Set the target voltage correctly (measure first) to avoid damage.

---

## UART — Console & Bootloader

```bash
# 3.3V USB-TTL adapter: adapter GND<->board GND, adapter RX<->board TX, adapter TX<->board RX.
# Do NOT connect VCC (power the board from its own supply). Confirm 3.3V, not 5V, logic.
screen /dev/ttyUSB0 115200          # or: picocom -b 115200 /dev/ttyUSB0
```

What you're looking for and what it means:

- **Root shell at boot** (no auth) → full access, dump firmware with on-device tools (`dd`, `cat /dev/mtd*`).
- **Login prompt** → try default/recovered creds (from a firmware dump); or interrupt the bootloader.
- **U-Boot countdown** → press a key to drop to the U-Boot prompt:

```bash
# At the U-Boot prompt — enumerate and alter boot for a root shell:
printenv                              # boot args, bootcmd, security vars
setenv bootargs "${bootargs} init=/bin/sh"   # RAM-only change for this boot: shell, no login
boot                                  # do NOT run saveenv: it writes the env to flash permanently
# if bootcmd rebuilds bootargs itself, run its steps by hand (print bootcmd, then the load + bootm/booti lines)
# Or dump flash from U-Boot over the console / tftp:
md.b 0x9f000000 0x100                 # memory display (read flash-mapped region)
```

Interrupting U-Boot to inject `init=/bin/sh` is the classic no-tools-needed root path on Linux IoT. Keep the change in RAM (`setenv` + `boot`): `saveenv` persists the environment to flash, changes the client's device after you leave, and a bad env can leave it unbootable. If you ever must persist, `printenv` to a file first so the original can be restored.

---

## SPI / eMMC Flash Dumping

### In-circuit SPI (SOIC-8 clip — no desolder)

```bash
# Clip a SOIC-8 test clip onto the flash chip; wire to a CH341A / Bus Pirate / FT2232 programmer.
# Often you must hold the SoC in reset (or desolder) so it doesn't contend for the bus.
flashrom -p ch341a_spi -c "W25Q128.V" -r dump1.bin
flashrom -p ch341a_spi -c "W25Q128.V" -r dump2.bin
sha256sum dump1.bin dump2.bin         # identical = trustworthy dump
```

Bus Pirate works as the programmer too (`flashrom -p buspirate_spi:dev=/dev/ttyUSB0`); Bus Pirate 5/6 (2024, RP2350) added a follow-along logic analyzer and robust SPI/flash support (Eclypsium/BP docs). If auto-detect fails, specify the chip with `-c` from the flashrom supported-devices list.

### Chip-off / eMMC

When in-circuit fails (bus contention, BGA): desolder with hot air and read in a dedicated SOIC/BGA socket, or for **eMMC** wire the DAT0/CLK/CMD/VCC/VCCQ lines to an SD reader ("in-system programming") and image with `dd`. Chip-off risks destroying the part — last resort, sacrificial units.

---

## JTAG / SWD Debug Access

When UART is disabled/authenticated and flash is read-protected, the debug port — if left enabled — gives full control.

```bash
# OpenOCD: pick an interface cfg (jlink/stlink/ftdi) + target cfg
openocd -f interface/jlink.cfg -f target/<soc>.cfg
# In another terminal:
telnet localhost 4444
> halt                                # stop the CPU
> flash banks                         # enumerate
> dump_image fw.bin 0x08000000 0x100000   # read internal flash (if RDP allows)
> reg                                 # inspect/patch registers (bypass auth checks live)
```

- **ARM Cortex-M (SWD)**: J-Link/ST-Link + OpenOCD. Check the **RDP/readout-protection** level — RDP1/RDP2 (STM32) may block flash reads; that's where glitching comes in.
- **MIPS/ARM-A (JTAG)**: J-Link, or FT2232-based adapters; use the SoC's OpenOCD target config.
- If the port responds to `halt`/IDCODE but flash reads are blocked, you've confirmed JTAG is enabled but protected → note it and consider fault injection.

---

## Fault Injection / Glitching (introduction)

Voltage/clock glitching briefly corrupts CPU execution to skip a check — e.g. a secure-boot signature verification or a readout-protection gate — so you can read flash or run unsigned code.

```text
# Concept (ChipWhisperer / PicoEMP / custom):
#   target a known decision point (RDP check, signature compare)
#   inject a precise voltage dip/EM pulse at the right clock cycle
#   sweep timing+width until the check is skipped (a "glitch win")
```

This is iterative, hardware-specific, and can corrupt/brick the target — use dedicated gear (ChipWhisperer-Husky, PicoEMP), characterize on a sacrificial identical unit, and treat a success as a serious finding (secure-boot/RDP bypass; CWE-1299/1263). Deep glitching methodology is its own discipline — this section only orients you. Reproducible public methodology exists for the common MCUs: SEC Consult's **SECGlitcher** drives a ChipWhisperer to downgrade STM32 readout protection (sweeping glitch *offset* and *width* against the bootloader's UART read-memory path), and PT SWARM's **GigaVulnerability** chains a debug-interface RDP1 bypass with a voltage glitch on GigaDevice GD32 parts. Key parameters are always glitch offset (when) and width (how long); probe position matters for EM.

---

## Command Arsenal

Curated high-signal commands below. The **exhaustive, copy-paste arsenal** — pinout discovery (multimeter/PulseView/JTAGulator), full UART/U-Boot interaction, SPI/eMMC/NAND dumping across programmers, OpenOCD/J-Link/ST-Link flows per core, and glitching-rig setup — is in [`arsenal.md`](arsenal.md).

```bash
# --- UART console (3.3V TTL; cross TX/RX; share only GND, NEVER VCC) ---
screen /dev/ttyUSB0 115200          # sweep baud if garbled: 115200/57600/38400/9600
#   at U-Boot countdown: press a key -> printenv ; setenv bootargs "${bootargs} init=/bin/sh" ; boot

# --- SPI flash dump in-circuit (SOIC-8 clip; hold SoC in reset to avoid bus contention) ---
flashrom -p ch341a_spi -c "W25Q128.V" -r dump1.bin
flashrom -p ch341a_spi -c "W25Q128.V" -r dump2.bin ; sha256sum dump*.bin   # dump twice, compare
#   Bus Pirate as programmer: flashrom -p buspirate_spi:dev=/dev/ttyUSB0 -r dump.bin

# --- JTAG/SWD (when UART is locked) ---
openocd -f interface/jlink.cfg -f target/stm32f4x.cfg
#   telnet localhost 4444 -> halt ; flash banks ; dump_image fw.bin 0x08000000 0x100000 ; reg

# --- Logic analyzer / pinout discovery ---
sigrok-cli -d fx2lafw --channels D0=TX,D1=RX --config samplerate=24m --samples 120M -o boot.sr
#   PulseView: add UART decoder, sweep baud. JTAGulator: BYPASS/IDCODE scan to ID pins.
```

Feed every firmware dump to `godmode-firmware-analysis`; use the live console/shell for dynamic testing.

---

## Current Techniques & Recent CVEs

| Date | Technique | Applies to | Notes / Source |
|---|---|---|---|
| 2024 | **Bus Pirate 5/6** — modern single-tool SPI/UART/JTAG-SWD discovery + flash R/W; BP6 adds logic analyzer | Most low-voltage buses | Eclypsium / Bus Pirate docs |
| ongoing | **U-Boot `init=/bin/sh` boot-arg injection** — root shell with no credentials | Linux IoT with an open U-Boot console | classic; disable console / password U-Boot to fix |
| ongoing | **In-circuit SPI dump via SOIC-8 clip + flashrom** — firmware extraction without desoldering | 25xx SPI NOR flash | hold SoC in reset to avoid bus contention |
| ongoing | **Voltage/EM glitch of RDP/secure-boot** — skip the protection check to read flash / run unsigned code | MCUs relying only on RDP/secure-boot | ChipWhisperer/PicoEMP; CWE-1299 |
| 2024 | **SECGlitcher — reproducible STM32 RDP downgrade** via ChipWhisperer voltage glitch on the bootloader read-memory path (offset+width sweep) | STM32 relying on RDP1 | SEC Consult; CWE-1299/1263 |
| ongoing | **GigaVulnerability — GD32 readout-protection bypass** chaining a debug-interface RDP1 bypass with a voltage glitch | GigaDevice GD32 MCUs | PT SWARM; cite vendor advisory for the specific part |

These are methodology items, not CVEs — device-specific glitch/JTAG findings should cite the vendor advisory for the affected model. Never invent CVE numbers.

---

## Detection / Defender View

- **For the vendor/blue team:** physical-access attacks are largely out of network telemetry's reach — defense is design-time: disable/lock debug ports in production, enable flash readout protection + secure boot, use epoxy/tamper-evident enclosures and tamper switches that zeroize keys.
- **Observable leftovers:** a device returning from service with a modified U-Boot env, enabled telnet, or an altered flash hash indicates physical tampering — maintain golden-image hashes and attest firmware on boot.
- **Supply-chain angle:** an attacker with physical access can implant persistence in flash; signed-boot + measured boot (TPM/secure element attestation) detects modified images.

## Remediation

- **Lock debug interfaces in production:** disable/fuse off JTAG/SWD, or gate behind authenticated debug (ARM Authenticated Debug); set max flash readout protection (STM32 RDP2, equivalent elsewhere).
- **Secure the bootloader:** disable the U-Boot interactive console, password-protect it, and remove `init=`/env override on production units; verify signed boot images (kills `init=/bin/sh` and modified-flash attacks).
- **Protect flash contents:** encrypt firmware at rest and bind decryption to a secure element/OTP key so a raw flash dump is useless; no plaintext secrets in flash.
- **Anti-tamper:** tamper switches that wipe key material; EM/voltage glitch countermeasures (redundant checks, randomized timing) on secure-boot/RDP paths.
- **Secure boot + measured boot** so modified or re-flashed firmware fails verification.

## Engagement Cheatsheet

```bash
# 1. find pins (meter for GND/VCC; PulseView/JTAGulator for roles)
# 2. UART console (3.3V TTL, cross TX/RX, no VCC)
screen /dev/ttyUSB0 115200      # interrupt U-Boot -> setenv bootargs "... init=/bin/sh" ; boot
# 3. dump SPI flash in-circuit (SOIC-8 clip), verify
flashrom -p ch341a_spi -c "W25Q128.V" -r dump1.bin
flashrom -p ch341a_spi -c "W25Q128.V" -r dump2.bin ; sha256sum dump*.bin
# 4. JTAG/SWD if UART locked
openocd -f interface/jlink.cfg -f target/<soc>.cfg   # telnet 4444 -> halt; dump_image fw.bin 0x... len
# 5. feed dump to godmode-firmware-analysis
```

## Pitfalls & OPSEC

- **Voltage matters:** 3.3V vs 5V logic — using the wrong level damages pins/chips. Measure before connecting; never connect two power sources.
- **Never connect the adapter's VCC to a self-powered board** — power from the board's own supply and share only GND.
- **Bus contention:** in-circuit SPI reads fail if the SoC is driving the bus — hold it in reset, or desolder.
- **Always dump twice and compare hashes** — a single dump can be corrupt (bad clip contact).
- **Keep a golden dump before any write/re-flash** — it's your only recovery if you brick the device.
- Chip-off and glitching are destructive-capable; rehearse on sacrificial identical units and keep recovery paths.
- Correct the UART baud by sweeping — garbled output usually means wrong baud, not a dead line.

## Key References

- CWE-1191 (exposed debug interface), CWE-1244 (improper debug access), CWE-1263 (improper physical protection), CWE-1299 (insufficient fault-injection protection); OWASP IoT Top 10 I9; OWASP FSTM; ATT&CK T1542 (pre-OS boot), T1200 (hardware additions), ICS T0874.
- OWASP FSTM — https://github.com/scriptingxss/owasp-fstm
- Rapid7 — Intro to embedded hardware hacking — https://www.rapid7.com/blog/post/2019/02/20/iot-security-introduction-to-embedded-hardware-hacking/
- Eclypsium — Bus Pirate 5 — https://eclypsium.com/blog/bus-pirate-5-the-swiss-arrrmy-knife-of-hardware-hacking/ ; Bus Pirate docs — https://docs.buspirate.com/
- flashrom — https://www.flashrom.org/ ; OpenOCD — https://openocd.org/doc/html/index.html ; sigrok/PulseView — https://sigrok.org/wiki/PulseView
- SEC Consult — SECGlitcher (STM32 voltage glitching) — https://sec-consult.com/blog/detail/secglitcher-part-1-reproducible-voltage-glitching-on-stm32-microcontrollers/
- PT SWARM — GigaVulnerability (GD32 RDP bypass) — https://swarm.ptsecurity.com/gigavulnerability-readout-protection-bypass-on-gigadevice-gd32-mcus/
- ChipWhisperer — https://github.com/newaetech/chipwhisperer ; full command set: [`arsenal.md`](arsenal.md)
- HackTricks — Hardware Hacking — https://book.hacktricks.xyz/todo/hardware-hacking
- U-Boot docs — env command (env save / saveenv writes persistent storage) — https://github.com/u-boot/u-boot/blob/master/doc/usage/cmd/env.rst
