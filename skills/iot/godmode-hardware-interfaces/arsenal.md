# Hardware Interface Command Arsenal — `godmode-hardware-interfaces`

Exhaustive, copy-paste command set for authorized PCB-level hardware testing. Pick by interface; every block notes the wiring/voltage gotchas. `SKILL.md` carries the curated subset and methodology. **Destructive-capable work** — own/sacrificial units only, keep a golden dump before any write, measure voltage before connecting.

Universal safety: 3.3V vs 5V logic matters — measure first; share only GND; never connect an adapter's VCC to a self-powered board; dump twice and compare hashes.

---

## 1. Pinout discovery

```bash
# Header/pad heuristics (confirm with a meter):
#   UART: 3-4 pads -> GND, VCC(3.3V), TX, RX
#   JTAG: 2x5/2x7/2x10 -> TCK TMS TDI TDO TRST (+GND/VCC)
#   SWD : 2-4 pins -> SWDIO SWCLK (+GND/VCC)  (ARM Cortex-M)
#   SPI flash: 8-pin SOIC/WSON 25xx (W25Q/MX25/GD25) ; I2C EEPROM: 8-pin 24xx
# Multimeter: power OFF, continuity to chip GND -> GND pad. Power ON, DC volts: steady 3.3V = VCC;
# idle-high line that pulses on boot = UART TX.

# Logic analyzer capture + decode (cheap fx2lafw clone)
sigrok-cli -d fx2lafw --channels D0,D1,D2,D3 --config samplerate=24m --samples 120M -o boot.sr
#   PulseView GUI: add UART/SPI/I2C/JTAG protocol decoders; sweep UART baud until ASCII resolves.
pulseview boot.sr

# JTAGulator — automatic pin-role discovery on unlabeled headers (set target voltage = measured!)
#   serial menu: 'J' (JTAG IDCODE/BYPASS scan), 'U' (UART scan)
screen /dev/ttyUSB0 115200
```

## 2. UART — console & bootloader

```bash
# 3.3V USB-TTL: adapter GND<->board GND, adapter RX<->board TX, adapter TX<->board RX. No VCC.
screen /dev/ttyUSB0 115200          # or: picocom -b 115200 /dev/ttyUSB0 ; minicom -D /dev/ttyUSB0
# baud sweep if garbled:
for b in 115200 57600 38400 19200 9600; do echo "== $b"; timeout 3 screen /dev/ttyUSB0 $b; done

# U-Boot: interrupt the countdown (press a key), then:
printenv                                        # bootargs, bootcmd, security vars
setenv bootargs "${bootargs} init=/bin/sh"      # RAM-only, this boot only: root shell (bypass login)
boot                                            # avoid saveenv: it writes the env to flash persistently
# Dump flash-mapped memory from U-Boot over console/tftp:
md.b 0x9f000000 0x100                           # memory display
tftpboot 0x80000000 ... ; or sf probe; sf read ...   # SPI flash read via U-Boot
# On a root shell at boot, dump MTD partitions on-device:
cat /proc/mtd ; dd if=/dev/mtd0 of=/tmp/mtd0.bin ; nc / tftp off the device
```

## 3. SPI NOR flash dumping

```bash
# In-circuit via SOIC-8 test clip (no desolder). Hold the SoC in reset to avoid bus contention.
flashrom -p ch341a_spi -c "W25Q128.V" -r dump1.bin
flashrom -p ch341a_spi -c "W25Q128.V" -r dump2.bin
sha256sum dump1.bin dump2.bin                    # identical = trustworthy
flashrom -p ch341a_spi                           # auto-detect chip (if -c unknown)
# Alternate programmers
flashrom -p buspirate_spi:dev=/dev/ttyUSB0 -r dump.bin         # Bus Pirate
flashrom -p ft2232_spi:type=2232H,port=A -r dump.bin           # FT2232H
flashrom -p linux_spi:dev=/dev/spidev0.0,spispeed=5000 -r dump.bin   # Raspberry Pi SPI
# Read-only verify (never -w unless intentionally re-flashing a sacrificial unit):
flashrom -p ch341a_spi -c "W25Q128.V" -v dump1.bin
```

## 4. eMMC / NAND

```bash
# eMMC "in-system programming": wire DAT0/CLK/CMD/VCC/VCCQ to an SD reader, then image:
sudo dd if=/dev/mmcblk0 of=emmc.img bs=4M status=progress
sudo dd if=/dev/mmcblk0boot0 of=boot0.img          # boot partitions hold bootloader
# Raw NAND (has OOB/ECC — use a dedicated reader + nanddump)
nanddump -f nand.bin /dev/mtd0
# Chip-off (last resort, destructive): hot-air desolder -> SOIC/BGA socket/reader. Sacrificial only.
```

## 5. JTAG / SWD debug access

```bash
openocd -f interface/jlink.cfg -f target/<soc>.cfg      # or stlink.cfg / ftdi/*.cfg
#   interfaces: interface/jlink.cfg, interface/stlink.cfg, interface/ftdi/ft2232h.cfg
telnet localhost 4444
> halt                                           # stop the CPU
> targets ; flash banks                          # enumerate
> dump_image fw.bin 0x08000000 0x100000          # read internal flash (if RDP permits)
> mdw 0x08000000 16                              # memory read
> reg                                            # inspect/patch registers (bypass checks live)
> flash write_image erase patched.bin 0x08000000 # (sacrificial write)
# Check readout protection first — if halt/IDCODE works but reads are blocked, RDP is on -> glitch.
# STM32 RDP level:
> stm32f4x options_read 0
```

## 6. I2C / SPI peripheral access (Bus Pirate / flashrom)

```bash
# Bus Pirate terminal modes: 'm' to pick I2C/SPI, 'W' power on, '(1)' macro = bus scan
# I2C EEPROM read via Linux i2c-tools:
i2cdetect -y 1 ; i2cdump -y 1 0x50                # scan bus, dump 24xx EEPROM
# SPI EEPROM via flashrom chip list (-c), as in section 3.
```

## 7. Fault injection / glitching rig (ChipWhisperer / PicoEMP)

```python
# ChipWhisperer voltage-glitch sweep (concept — characterize on a sacrificial identical unit)
import chipwhisperer as cw
scope = cw.scope()
scope.glitch.clk_src = "clkgen"
for offset in range(0, 500):          # WHEN: cycles after the trigger (RDP check / sig compare)
    for width in range(1, 50):        # HOW LONG: glitch pulse width
        scope.glitch.ext_offset = offset
        scope.glitch.width = width
        # arm, trigger on the decision point, read result; log "glitch wins" (check skipped)
# SECGlitcher (STM32) targets the bootloader UART read-memory path; GigaVulnerability (GD32)
# chains a debug-interface RDP1 bypass + voltage glitch. Offset+width are the primary knobs; for EM,
# probe position too. Treat a success (RDP/secure-boot bypass) as a serious finding (CWE-1299/1263).
```

Feed every firmware dump to `godmode-firmware-analysis`. Keep the golden dump as your only brick-recovery image.
