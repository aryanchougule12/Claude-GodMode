# Anti-Forensics — Technique → Survival → Detection Catalog (`godmode-anti-forensics`)

**Detection-mapped catalog, not a wiping toolkit.** This is the exhaustive companion to the inline catalog in `SKILL.md`. Every row names an indicator-removal / anti-forensic technique class, its MITRE ATT&CK ID, **what an attacker tries to destroy**, **what survives anyway**, and **how DFIR catches it**. It contains no turnkey wiper, anti-recovery, or log-surgery tooling by design — the deliverable of this skill is a *detection-and-recoverability coverage result*, so the value is in the "survives" and "detection" columns.

Authorized, consented, restorable-host testing only. Simulate one technique at a time, timestamped in your own activity log, and record whether the mapped detection fired. **A technique that ran where its detection should have fired is the finding — report the telemetry/recovery gap, not a reusable destructive tool.**

Legend: **Win** = Windows, **Lin** = Linux/Unix, **mac** = macOS, **X** = cross-platform / cloud.

---

## 1. Log manipulation (T1070 — Indicator Removal)

| Technique class | ATT&CK | What it destroys | What survives | How DFIR catches it |
|---|---|---|---|---|
| Clear Windows event log (`wevtutil cl`, `Clear-EventLog`, EventLog API, WMI) | T1685.005 | Prior Security/System/App records | **Security 1102** + **System 104** ("log cleared") fire *after* the clear; forwarded copies (WEF/WEC, UF) already off-host; `$MFT`/carving of old `.evtx` in unallocated | SIEM alert on 1102/104 (near-universal high-fidelity rule); forwarded-vs-local divergence; EDR process lineage for `wevtutil.exe`/API caller |
| Selective `.evtx` record surgery | T1685.005 | Individual records | Chunk CRC/ElfChnk checksums, record-ID gaps, file-size vs record-count mismatch; most commodity tooling just clears instead | EVTX structure validation (record-ID discontinuity), EVTX carving; detect *inability* to parse as tamper |
| Disable / reconfigure logging before acting (`auditpol /set`, stop EventLog svc, registry) | T1685.001 | Future records | The config-change event itself; Sysmon service-state; forwarded baseline shows audit coverage drop | Alert on `auditpol` changes, EventLog service stop, Sysmon config churn; monitor audit-policy GPO drift |
| Clear Linux logs / truncate (`: > /var/log/auth.log`, `rm`, `logrotate` abuse) | T1685.006 | auth/syslog/secure history | `journald` binary journals, `auditd` (if on/forwarded), `utmp/wtmp/btmp`, process accounting (`acct`/`pacct`), remote syslog; inode mtime jump on truncate | Remote-syslog local-vs-forwarded diff (the tell); `auditd` watch on `/var/log`; AIDE/Tripwire FIM; `last`/`lastb` from wtmp/btmp |
| Clear shell history (`unset HISTFILE`, `HISTSIZE=0`, `history -c`, `rm ~/.bash_history`) | T1070.003 | Command history | `auditd`/execve, `journald`, process accounting, other TTY sessions' histories, `.*_history` in backups, memory | Command-line/execve auditing (auditd, Sysmon-for-Linux), shell-history forwarding, EDR process telemetry |
| Clear cloud / SaaS audit trail (disable CloudTrail, delete log bucket/stream, `StopLogging`) | T1685.002 / T1070 | Cloud API audit records | **CloudTrail records its own `StopLogging`/`DeleteTrail`**; Config timeline; org-trail in a separate account; GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` | Alert on `StopLogging`/`DeleteTrail`/`PutEventSelectors`; multi-account org trail the workload account can't reach; immutable log bucket (Object Lock) |

## 2. Timestamp & metadata manipulation

| Technique class | ATT&CK | What it destroys | What survives | How DFIR catches it |
|---|---|---|---|---|
| Timestomp via API (`SetFileTime`, PowerShell `.CreationTime=`) | T1070.006 | Visible `$STANDARD_INFORMATION` times | **`$FILE_NAME` times in `$MFT`** usually unchanged (kernel-set); USN `BASIC_INFO_CHANGE`; `$LogFile`; VSS copies; sub-second `.0000000` truncation is itself a tell | `$SI` vs `$FN` comparison (MFTECmd/plaso/Autopsy); USN review; VSS retains originals; nanosecond-zeroing heuristic |
| Timestomp via `$FN` too (SetMACE-class, double-stomp) | T1070.006 | Both `$SI` and `$FN` | `$LogFile` transaction records, `$UsnJrnl`, VSS, `$MFT` sequence/record-number ordering vs creation order, carved prior MFT entries | `$LogFile` replay, record-number vs timeline inconsistency, VSS diff; "too clean" (identical $SI/$FN) is suspicious |
| `touch -r` / `-t` reference copy (Lin/mac) | T1070.006 | ext4/APFS mtime/atime | ext4 **crtime** (via `debugfs`/`stat` inode), inode change-time **ctime** cannot be set by `touch` and reveals tampering; journal; backups | Compare ctime vs mtime/atime (ctime > mtime after a stomp is anomalous); `debugfs -R 'stat <inode>'` crtime |
| Registry key timestomp / LastWrite manipulation | T1070.006 | Reg key LastWrite | Transaction logs (`.LOG1/.LOG2`), VSS hives, carved hive fragments, forwarded Sysmon reg events | Reg transaction-log replay, VSS hive comparison, Sysmon 12-14 reg telemetry |

## 3. File / artifact hiding (T1564 — Hide Artifacts)

| Technique class | ATT&CK | What it hides | What survives / reveals it | How DFIR catches it |
|---|---|---|---|---|
| NTFS Alternate Data Streams (`file.txt:hidden`) | T1564.004 | Payload/data in a `$DATA` stream | `dir /r`, PowerShell `-Stream *`, Sysinternals **Streams**, `$MFT` `$DATA`-attr enumeration; Sysmon **EID 15** on stream create | EDR alert on **execution from an ADS** (the high-signal event, not creation); Sysmon 15; MFT `$DATA` sweep |
| NTFS Extended Attributes (EA) abuse | T1564.004 | Data in `$EA`/`$EA_INFORMATION` | `$MFT` EA attributes carvable; rarer so less tooling, but fsutil/forensic parsers enumerate | `$MFT` EA-attribute parsing; baseline which files legitimately use EAs |
| Hidden/attrib files, `$Extend`, reserved names, Unicode/RTLO filename tricks | T1564.001 | Files from casual listing | FS parsers ignore the hidden bit; RTLO visible in hex; `$Extend` metafiles parsed by forensic tools | Full MFT enumeration ignores attrib; flag RTLO (U+202E), trailing-space/dot names |
| Hidden partitions / slack space / inter-partition gaps | T1564.001 | Data outside the filesystem | Full-disk imaging reads all sectors; carving finds content in slack/unallocated; partition-table vs physical-size diff | Image the whole physical disk, not the volume; carve slack & unpartitioned space |
| Steganography (data in images/media) | T1027.003 | Data inside carrier files | Carrier file still on disk; stego tools / entropy & chi-square analysis; known-tool signatures | Entropy anomalies on media, stego-detection tooling, size/structure outliers |
| VSS deletion to kill rollback (`vssadmin delete shadows`, `wmic shadowcopy delete`) | T1490 | Shadow copies (recovery path) | **The deletion command is high-signal telemetry**; residual VSS blocks may be carvable; backups off-host | Alert on `vssadmin delete`/`Resize`, `wmic shadowcopy delete`, `Win32_ShadowCopy` API, `bcdedit` recovery disable — classic ransomware precursor |

## 4. Data & file destruction (concept + detection only — DO NOT execute wiping)

> These are destructive. This skill **does not** carry wiping/anti-recovery tooling. Simulate only on benign canary files you created, or describe the detection and move on. The point is to confirm the client can *detect the attempt* and *recover*, not to destroy data.

| Technique class | ATT&CK | Intent | What survives / reveals it | How DFIR catches it |
|---|---|---|---|---|
| Secure-delete single file (`sdelete`, `shred`, `cipher /w`) | T1070.004 | Overwrite file content | `$MFT` residual entry + metadata; USN `FILE_DELETE`; parent-dir index `$I30` slack; the tool's own execution (EDR); VSS pre-delete copy | USN/`$I30` carving; EDR process telemetry for `sdelete.exe`/`shred`; MFT entry survives even when content is gone |
| Bulk file deletion / recycle-bin bypass | T1070.004 | Remove many files | `$MFT`, USN journal (`FILE_DELETE_CLOSE` burst), `$LogFile`, `$I30`, VSS, carving of unallocated | USN-burst analytics, `$MFT`/carving recovery, VSS diff; a deletion storm is itself an alert |
| Full-disk / volume wipe, MBR/GBR overwrite (wiper malware class) | T1561 / T1485 | Make host unrecoverable | Off-host backups, forwarded logs, SIEM, memory (pre-reboot), network evidence; peer-host telemetry | **Describe the risk — do not run.** Detect via EDR behavioral (raw-disk write, `\\.\PhysicalDrive` handle), backup integrity monitoring |
| Anti-recovery: disable restore, empty backups, delete cloud snapshots | T1490 | Block IR rollback | API audit of snapshot deletes, backup-server logs, immutable/air-gapped backups | Alert on snapshot/`vssadmin` deletes; immutable backup policy (WORM/Object Lock); backup-system alerting |

## 5. Memory, execution-trace & triage anti-forensics

| Technique class | ATT&CK | What it reduces | What survives | How DFIR catches it |
|---|---|---|---|---|
| Fileless / in-memory-only execution | T1620 / T1055 | On-disk file artifacts | Memory image (if captured live), ETW/EDR telemetry, `Amcache`/`ShimCache` for any loader, network logs, prefetch for host process | Live memory acquisition (WinPmem/AVML/LiME), EDR in-memory scanning, unbacked-RX enumeration, ETW |
| Prefetch / Amcache / ShimCache / SRUM tampering or deletion (Win) | T1070.004 / T1564 | Execution-evidence stores | Multiple overlapping stores (Prefetch + Amcache + ShimCache + SRUM + `UserAssist` + `BAM/DAM` + `RecentFileCache`); VSS; registry transaction logs | Cross-corroborate execution across all evidence-of-execution artifacts; a gap in one but presence in another flags tampering |
| `$UsnJrnl`/`$LogFile` deletion or `fsutil usn deletejournal` | T1070 | NTFS change journal | **The delete command is telemetry**; journal often recreated (new entries); carved prior journal pages in unallocated; `$LogFile` | Alert on `fsutil usn deletejournal`; carve old journal pages; journal recreation is itself suspicious |
| Pagefile / hiberfil / crashdump scrubbing | T1070.004 | Memory-derived disk artifacts | Config to clear pagefile-at-shutdown is a reg setting (itself an IOC); hiberfil may still hold slack; live memory | Registry `ClearPageFileAtShutdown` monitoring; acquire memory live; carve hiberfil |
| Browser/history/cache clearing, "InPrivate"/incognito | T1070 | Browsing evidence | SQLite WAL/journal, `$MFT`/USN for deleted DB, DNS cache, proxy/SIEM web logs, memory, VSS | Carve browser SQLite + WAL; correlate with network/DNS logs (off-host survives local clear) |

## 6. Linux / macOS specifics

| Technique class | ATT&CK | What it destroys | What survives | How DFIR catches it |
|---|---|---|---|---|
| ext4 journal / `tune2fs`, `debugfs` manipulation | T1070 | FS journal evidence | crtime in inode, backups, remote logs, `extundelete` recovery of recently-deleted | `debugfs` inode inspection, journal analysis, off-host logs |
| macOS Unified Logging suppression, FSEvents/`.fseventsd` deletion | T1070 | mac activity logs | `log collect` archive, Time Machine, Spotlight metadata (`mdls`), KnowledgeC/`knowledgeC.db`, backups | Parse KnowledgeC/`powerlog`, FSEvents residue, Time Machine comparison |
| `setfattr`/xattr quarantine-flag removal (`com.apple.quarantine`) | T1070.004 / T1553.001 | Gatekeeper provenance | Unified log records the xattr change; download origin in other stores | Monitor xattr changes; correlate with download telemetry |

## 7. Network / off-host evasion (plan + detect)

| Technique class | ATT&CK | What it reduces | How DFIR catches it |
|---|---|---|---|
| Blocking/sinkholing log-forwarding or EDR telemetry egress | T1685 | Off-host visibility | Agent heartbeat loss at the collector = incident; WFP/host-firewall rule adds naming security vendors; event-volume cliff |
| Clock skew / NTP manipulation to confuse timelines | T1070.006 | Timeline integrity | Multiple independent clocks (DC, firewall, SIEM ingest time); monotonic sequence IDs; NTP-change events |

---

## How to use this catalog in an engagement

1. Pick the **minimum** technique class that meets the detection-test objective; note its row.
2. Before executing in the approved window, state the **expected detection** (the "How DFIR catches it" cell) and the **surviving artifact** you'll point IR to.
3. Execute one technique, one timestamp, on a restorable non-production host.
4. Record: **Detected?** (which rule/ID) · **Latency** · **Recoverable from?** (which surviving artifact).
5. Report each as detected / detected-late / missed, with the remediation that closes it. Positive results (client caught it) are strong findings — state them plainly.

## Key references

- MITRE ATT&CK — Indicator Removal **T1070** (.003/.004/.006), Clear Windows Event Logs **T1685.005**, Clear Linux or Mac System Logs **T1685.006**, Hide Artifacts **T1564** (.001/.004), Obfuscated Files or Information **T1027**/.003, Impair Defenses **T1685** (.001/.002/.006/.008), Inhibit System Recovery **T1490**, Data Destruction **T1485**, Disk Wipe **T1561**, Reflective Loading **T1620**.
- SANS DFIR — Windows forensic artifact posters (SRUM, Amcache/ShimCache, USN/`$LogFile`, `$I30`), `$SI`/`$FN` timestomp detection.
- Eric Zimmerman tools (MFTECmd, `$J`/`$LogFile` parsers, Registry Explorer), plaso/log2timeline, Velociraptor, Autopsy.
- SANS ISC — Alternate Data Streams detection (2025); Splunk Research — ADS process-execution analytic.
- CISA/vendor ransomware advisories on `vssadmin delete shadows` / `bcdedit` recovery-disable as high-fidelity precursors (T1490).
