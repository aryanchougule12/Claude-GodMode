# ICS/OT Command Arsenal — `godmode-ics-ot`

> # SAFETY-CRITICAL — READ BEFORE ANY COMMAND
> Priority order is **Safety → Availability → Integrity → Confidentiality**. On **live production OT**, run ONLY the commands in sections 1–3 (passive + read-only identity), and only with: asset-owner written sign-off, a named control-room/engineering contact with authority to halt, agreed abort triggers, a rehearsed safe-state procedure, and a maintenance window. A single probe has crashed fragile PLCs — passive first, throttle active reads to a trickle. **Everything in section 6 is LAB-ONLY** (digital twin / spare device / vendor rig) and must NEVER touch a live process controller. "Read-only" tool claims must be verified in a lab before pointing at production.

`SKILL.md` carries the methodology; this is the command long tail.

---

## 1. Passive discovery (always safe — zero injected packets)

```bash
tshark -i eth0 -w ot.pcap                                   # capture off a span port / network TAP
# Inventory talkers + protocols actually in use
tshark -r ot.pcap -q -z conv,tcp
tshark -r ot.pcap -q -z conv,ip
tshark -r ot.pcap -Y 'modbus||s7comm||s7comm-plus||dnp3||enip||cip||bacnet||opcua||profinet' \
       -T fields -e ip.src -e ip.dst -e _ws.col.Protocol | sort -u
# Extract Modbus function codes seen (which reads/writes are normal on this segment)
tshark -r ot.pcap -Y modbus -T fields -e modbus.func_code | sort | uniq -c
# S7 / DNP3 / CIP service breakdown
tshark -r ot.pcap -Y 's7comm' -T fields -e s7comm.param.func | sort | uniq -c
tshark -r ot.pcap -Y 'dnp3' -T fields -e dnp3.al.func | sort | uniq -c
# Zeek with ICS parsers for a structured log inventory
zeek -r ot.pcap   # + spicy/ICS analyzers (modbus.log, dnp3.log, etc.)
```

Passive capture usually builds the full asset inventory (PLCs, HMIs, EWS, polling intervals, function codes) with no risk.

## 2. External exposure mapping (recon only, no direct probe of the target)

```text
# Shodan / Censys — find internet-exposed OT via their datasets
Shodan:  port:502 product:Modbus        port:102              port:44818 (EtherNet/IP)
         port:47808 (BACnet)            port:20000 (DNP3)     port:4840 (OPC-UA)
         port:1911,4911 (Niagara Fox)   port:9600 (OMRON FINS)
         tag:ics   "Schneider Electric"  "Siemens, SIMATIC"  "Rockwell"  "CODESYS"
# Internet-exposed ICS is itself a critical finding — report from dataset, don't scan the live device.
```

## 3. Read-only identity enumeration (authorized + throttled + windowed ONLY)

```bash
# ICS-aware port sweep: TCP SYN + UDP, ICS ports only, very low rate, slowest timing (rate-limit = safety control)
#   BACnet/IP 47808 and EtherNet/IP implicit I/O 2222 are UDP -> -sU with U: port specs
sudo nmap -sS -sU -Pn --max-rate 10 -T1 \
  -p T:102,502,789,1911,4840,9600,20000,44818,U:2222,44818,47808 <target>

# Read-only identity via NSE (Nmap core + Digital Bond / Redpoint scripts)
nmap -sV -p 502   --script modbus-discover <target>   # Modbus FC 43 Read Device ID — READ-ONLY
nmap -sV -p 102   --script s7-info         <target>   # S7 module/firmware — READ-ONLY
sudo nmap -sU -p 44818 --script enip-info <target>     # EtherNet/IP Identity object — READ-ONLY (UDP per script usage)
sudo nmap -sU -p 47808 --script bacnet-info <target>   # BACnet device name/vendor/model — READ-ONLY (UDP)
nmap -sV -p 20000 --script dnp3-info       <target>   # DNP3 — prefer passive; reads only

# OPC-UA: endpoints, security policies, and whether anonymous/None is allowed (read-only browse)
python3 -m asyncua.tools.uals -u opc.tcp://<target>:4840          # browse address space
python3 -m asyncua.tools.uaclient -u opc.tcp://<target>:4840      # inspect endpoints/security
# plcscan (reads CPU/firmware identity) — verify its behaviour in a lab first
plcscan.py <target>
```

Protocol read-only vs. control notes:
- **Modbus/TCP (502):** FC 43 (Read Device ID) and FC 1–4 reads are read-only; **FC 5/6/15/16 WRITE coils/registers = control (LAB-ONLY).**
- **S7comm (102):** read CPU/firmware is safe; **STOP/START CPU = control (LAB-ONLY).**
- **EtherNet/IP + CIP (44818 TCP/UDP explicit, 2222/UDP implicit I/O):** Identity object read is safe; **forward-open to I/O affects the process (LAB-ONLY).**
- **DNP3 (20000):** reads safe; **operate / direct-operate ACTUATE (LAB-ONLY).**
- **BACnet (47808/UDP):** Who-Is/I-Am and reads safe; **present-value writes affect building systems (LAB-ONLY).**
- **OPC-UA (4840):** address-space browse read-only; many allow `SecurityPolicy#None`/anonymous — a read-only browse is a strong, low-risk finding.

## 4. PCAP / protocol analysis (offline, always safe)

```bash
# Confirm no authentication / anti-replay from a capture (design finding, no live interaction)
tshark -r ot.pcap -Y 'modbus.func_code==6 || modbus.func_code==16'   # writes observed in traffic
# Verify OPC-UA session security policy in the handshake
tshark -r ot.pcap -Y 'opcua.transport.type=="MSG"' -T fields -e opcua.security.policy
```

## 5. Known-CVE mapping (report, don't exploit live)

```bash
# From passive+identity data: vendor/model/firmware -> advisory.
# Authoritative: https://www.cisa.gov/news-events/ics-advisories  and the vendor PSIRT.
# Demonstrate reachability + version match only; prove exploitation ONLY on a lab/vendor rig.
```

## 6. LAB-ONLY — write / operate / fuzz (digital twin / spare / vendor rig; NEVER live process)

```python
# These CHANGE PHYSICAL STATE or can crash devices. Lab only. Capture pcap + before/after state.
from pymodbus.client import ModbusTcpClient
c = ModbusTcpClient('<LAB-plc>')                 # LAB target only
c.write_coil(0, True)                            # FC5  — demonstrate no-auth control (CWE-306)
c.write_register(0, 1234)                        # FC6
# DNP3 operate (LAB): use opendnp3 / dnp3-master test harness to send a control-relay-output block.
# S7 (LAB): snap7 client -> plc.stop() / plc.start() to show denial of control.
# Replay (LAB): tcpreplay a captured command sequence to prove missing anti-replay.
# Fuzzing (LAB): Scapy-crafted malformed frames / vendor test suites to find crashers.
```

Map lab PoCs to ATT&CK for ICS (T1692.001 Command Message (replaces revoked T0855 Unauthorized Command Message), T0831 Manipulation of Control, T0814 Denial of Service, T0843 Program Download) for the report. Frame most findings as **architecture/segmentation risk** — unauthenticated-by-design protocols mean a lab "attack" often just proves the protocol's design.
