---
name: godmode-anti-forensics
description: "Detection-validation skill for authorized red teams: exercise a client's logging, EDR, and DFIR capability by safely simulating indicator removal — log tampering/clearing, timestomping, NTFS alternate data streams and EA abuse, artifact cleanup, and anti-forensic staging — and, for every technique, document exactly how DFIR detects it and which artifacts survive. Purpose is measuring detection and recovery coverage, not destruction. Load when a purple-team or red-team objective is to test whether log tampering, timestamp manipulation, or artifact hiding is caught, or when writing the defender-recovery section of a report."
version: "1.2.0"
last_verified: "2026-12-25"
category: forensics
surface: "Host logging, EDR, and DFIR recoverability"
severity: high
difficulty: advanced
triggers:
  - "anti-forensics"
  - "log tampering test"
  - "clear event logs detection"
  - "timestomp"
  - "alternate data streams"
  - "artifact cleanup"
  - "indicator removal"
  - "test detection coverage"
  - "do defenders see log clearing"
tags:
  - anti-forensics
  - detection-validation
  - dfir
  - purple-team
  - defense-evasion
mitre:
  - T1070
  - T1685.005
  - T1685.006
  - T1070.003
  - T1070.004
  - T1070.006
  - T1564.001
  - T1564.004
  - T1685
  - T1685.001
  - T1685.002
  - T1490
  - T1485
  - T1561
  - T1620
  - T1027.003
tools:
  - sysinternals-streams
  - autopsy
  - plaso
  - velociraptor
  - wevtutil
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-c2-frameworks
  - godmode-edr-evasion
  - godmode-engagement-workflow
  - godmode-reporting
authorization: required
sources:
  - title: "MITRE ATT&CK — Indicator Removal (T1070)"
    url: "https://attack.mitre.org/techniques/T1070/"
    kind: standard
  - title: "MITRE ATT&CK — Indicator Removal: Timestomp (T1070.006)"
    url: "https://attack.mitre.org/techniques/T1070/006/"
    kind: standard
  - title: "MITRE ATT&CK — Hide Artifacts: NTFS File Attributes (T1564.004)"
    url: "https://attack.mitre.org/techniques/T1564/004/"
    kind: standard
  - title: "SANS ISC — Alternate Data Streams: Adversary Defense Evasion and Detection"
    url: "https://isc.sans.edu/diary/31990"
    date: "2025-05"
    kind: blog
  - title: "Splunk Research — Windows Alternate DataStream Process Execution"
    url: "https://research.splunk.com/endpoint/30c32c5c-41fe-45db-84fe-275e4320da3f"
    kind: research
  - title: "Velociraptor — Digital forensic and incident response platform"
    url: "https://docs.velociraptor.app/"
    kind: tool
  - title: "MITRE ATT&CK — Inhibit System Recovery (T1490)"
    url: "https://attack.mitre.org/techniques/T1490/"
    kind: standard
  - title: "MITRE ATT&CK — Disable or Modify Cloud Log (T1685.002; replaces revoked T1562.008)"
    url: "https://attack.mitre.org/techniques/T1685/002/"
    kind: standard
  - title: "Eric Zimmerman — DFIR tools (MFTECmd, $J/$LogFile, Registry Explorer)"
    url: "https://ericzimmerman.github.io/"
    kind: tool
---

# Anti-Forensics — Detection-Validation Methodology

Anti-forensic techniques are how an adversary tries to blind the defenders: clear the logs, rewrite timestamps, hide payloads in places IR tools skip, and scrub the breadcrumbs. For an **authorized** red team the goal is inverted — you simulate these moves to answer one question for the client: *"If a real attacker did this, would your logging, EDR, and IR process catch it, and could you still reconstruct what happened?"* This skill is detection-first. Every technique below is paired with how DFIR sees it and which artifacts survive, because that pairing is the deliverable.

> **Authorization:** These techniques tamper with evidence on a host. Run them only inside a written, authorized scope, never on production data you cannot restore, and coordinate destructive-looking actions (log clears especially) with the engagement contact so they are not mistaken for a real incident. There is no turnkey wiper here by design. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Agree the detection objective** with the blue team: which log sources, EDR, and SIEM rules are in scope to test, and on which (non-production / restorable) hosts.
2. **Baseline** the host's telemetry and establish a known-good timeline so you can measure what your actions reveal or hide.
3. **Simulate one indicator-removal technique at a time**, timestamped in your own activity log, so each alert (or silence) maps to one action.
4. **Record the detection outcome**: did the EDR/SIEM alert? What rule fired? What was the latency?
5. **Prove recoverability**: show which surviving artifact (USN journal, $MFT, Security 1102, MFT $FILE_NAME, VSS, forwarded logs) still lets IR reconstruct the action.
6. **Report** each technique as a coverage finding: detected / detected-late / missed, plus the remediation that would close the gap (`godmode-reporting`).

---

## Reconnaissance & Surface Mapping (What telemetry exists)

Before testing evasion, map what the host actually records — the gaps are the finding.

```powershell
# Which event logs exist and their size/retention (small logs roll fast = evasion by overwrite)
wevtutil el                                   # list channels
wevtutil gli Security                         # retention, max size, current count
Get-WinEvent -ListLog * | Where-Object RecordCount -gt 0 | Sort-Object RecordCount

# Is command-line / script-block / module logging on? (missing = blind spots)
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 2>$null
auditpol /get /category:*                     # advanced audit policy coverage
# Sysmon present? which config?
Get-Service sysmon* ; Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv' 2>$null
```

```bash
# Linux equivalent: what is actually logged
auditctl -l                 # audit rules in effect
journalctl --disk-usage ; systemctl status systemd-journald
ls -la /var/log/            # which logs, sizes, rotation
grep -E 'remote|forward' /etc/rsyslog.conf /etc/rsyslog.d/* 2>/dev/null   # off-host forwarding?
```

A host that forwards logs off-box in near-real-time is largely immune to local tampering — that is a *good* finding. A host with 20 MB Security logs and no forwarding is the opposite. Report both.

---

## Detection & Triage (Simulation techniques, each paired with detection)

Work one technique at a time. The structure throughout is: **what you do → what survives → how DFIR catches it.**

### 1. Event-log clearing (T1685.005)

```powershell
# Simulation (authorized, restorable host only): clear a channel
wevtutil cl Security          # or Clear-EventLog, or the WMI/API path
```

- **What survives:** The act of clearing is itself logged — Windows writes **Security Event ID 1102** ("audit log was cleared") and **System Event ID 104** (log file cleared). These fire *after* the clear, so the evidence of tampering persists even though the prior entries are gone.
- **How DFIR catches it:** SIEM alert on 1102/104 is a near-universal high-fidelity rule. Forwarded logs (WEF/WEC, Splunk UF, Sysmon→SIEM) already shipped the pre-clear events off-host. EDR records the `wevtutil.exe`/API process lineage.
- **Report as:** detected if 1102 alerts; a gap if nobody is watching 1102 or logs are not forwarded.

### 2. Selective record removal vs. clearing

Removing individual records (rather than clearing a whole channel) is far harder and leaves structural damage in the `.evtx` file (chunk checksums, record-ID gaps). Point this out: real selective tampering is detectable by **record-ID discontinuity** and **EVTX carving**; most commodity tooling just clears, which trips 1102. Do not implement record surgery — note the detection and move on.

### 3. Timestomping (T1070.006)

```powershell
# Simulation: change the visible timestamp of a benign test file
$f = 'C:\windows\temp\redteam-canary.txt'
(Get-Item $f).LastWriteTime  = '2019-01-01 00:00:00'
(Get-Item $f).CreationTime   = '2019-01-01 00:00:00'
```

- **What survives:** Setting timestamps via the API usually updates **$STANDARD_INFORMATION** but not **$FILE_NAME** in the `$MFT`. The classic DFIR check compares the two; a mismatch, or sub-second precision wiped to `.0000000`, flags timestomping. The **USN Journal** records a `BASIC_INFO_CHANGE` reason code (note: a USN basic-info record alone does not *prove* a `SetFileTime` call — correlate with $FILE_NAME).
- **How DFIR catches it:** `$SI` vs `$FN` comparison (MFTECmd/Autopsy/plaso), USN journal review, and VSS snapshots that retain the original times.
- **Report as:** whether the client's forensic tooling/IR runbook performs the $SI/$FN comparison at all.

### 4. NTFS Alternate Data Streams & Extended Attributes (T1564.004)

```powershell
# Simulation: stash a benign marker in an ADS, then list it
Set-Content -Path 'C:\windows\temp\host.txt:rt_marker' -Value 'redteam-detection-test'
Get-Item 'C:\windows\temp\host.txt' -Stream *          # reveals the hidden stream
Get-Content 'C:\windows\temp\host.txt:rt_marker'
```

- **What survives:** The stream is fully visible to `dir /r`, PowerShell `-Stream *`, and Sysinternals **Streams**. MITRE notes ADS is detectable via those; EA abuse is rarer but carvable from the $MFT.
- **How DFIR catches it:** Sysmon/EDR flags **execution from an ADS** (Splunk analytic: process executing a file from within an NTFS ADS); Event ID 15 (Sysmon FileCreateStreamHash) records stream creation; `$MFT` parsing enumerates all `$DATA` attributes.
- **Report as:** whether EDR alerts on ADS *execution* (the high-signal event), not just creation.

### 5. Clearing Linux logs & history (T1685.006 / T1070.003)

```bash
# Simulation on an authorized test host
: > /var/log/auth.log          # truncate (not shred)
unset HISTFILE; export HISTSIZE=0   # disable shell history for the session
```

- **What survives:** `journald` binary logs, `auditd` records (if forwarded or still on disk), `utmp/wtmp/btmp` login records, process accounting (`acct`), and off-host syslog. Truncation leaves an inode mtime jump; `last`/`lastb` still read wtmp/btmp.
- **How DFIR catches it:** Remote syslog comparison (local vs forwarded divergence is the tell), auditd on the host, and file-integrity monitoring (AIDE/auditd watches on `/var/log`).

### 6. EDR/telemetry interference (T1685) — detect-only

Do **not** kill or blind EDR as a drop-in action. Instead, test whether tamper-protection and the SOC notice a *simulated* attempt (e.g., stopping a non-production test sensor with approval). The detection story is: EDR tamper-protection alerts, sensor-health/heartbeat gaps in the console, and "sensor went silent" SOC playbooks. Report whether a silent sensor raises an alert within SLA.

---

## Technique Catalog & Detection (consolidated)

The matrix below is the fast index: each indicator-removal class, its ATT&CK ID, what survives, and the detection to measure. This is deliberately **detection-mapped, not a wiping toolkit** — the deliverable is a coverage result. The **exhaustive catalog** — log/timestamp/artifact-hiding/destruction/memory/Linux-mac/cloud/network classes, each with what-survives and how-DFIR-catches-it — is in [`arsenal.md`](arsenal.md). Load it for the full matrix on a specific artifact.

| Class | ATT&CK | What survives (point IR here) | Primary detection |
|---|---|---|---|
| Event-log clear | T1685.005 | Security 1102 / System 104; forwarded copies; carved `.evtx` | SIEM 1102/104 rule; forwarded-vs-local diff |
| Disable logging first | T1685.001 | Config-change event; audit-coverage baseline drop | `auditpol`/EventLog-stop/Sysmon-churn alert |
| Timestomp ($SI only) | T1070.006 | `$FILE_NAME` in `$MFT`; USN; `$LogFile`; VSS | $SI/$FN compare (MFTECmd/plaso); USN review |
| ADS / EA hiding | T1564.004 | `dir /r`, `-Stream *`, Streams.exe, `$MFT` `$DATA` | Sysmon 15; EDR **exec-from-stream** (high-signal) |
| VSS / recovery deletion | T1490 | The `vssadmin delete`/`bcdedit` command itself; backups | Alert on shadow/`bcdedit`/snapshot deletes (ransomware precursor) |
| Secure-delete / bulk delete | T1070.004 | `$MFT` residual, USN burst, `$I30` slack, VSS | USN/`$I30` carving; EDR tool lineage |
| Fileless / in-memory | T1620 | Live memory, ETW/EDR, Amcache/ShimCache, network | Live memory acquisition; in-memory scan; cross-artifact execution corroboration |
| Cloud audit-trail disable | T1685.002 | CloudTrail `StopLogging` record; org trail; Config | Alert on `StopLogging`/`DeleteTrail`; immutable org trail in separate account |

Decision aid — *what did the attacker likely scrub, and where do I still look?*

```text
Logs gone locally?        -> check forwarded/WEC/SIEM copy + 1102/104 (clear is logged)
Timestamps suspicious?    -> $SI vs $FN; USN BASIC_INFO_CHANGE; ctime>mtime on Linux
File "deleted"?           -> $MFT residual + USN + $I30 + VSS + carving
Nothing on disk at all?   -> acquire MEMORY live; Amcache/ShimCache/Prefetch; network logs
Shadow copies gone?       -> the delete command is the IOC; treat as ransomware precursor
Host went silent?         -> agent-heartbeat loss = incident; check WFP/firewall + egress block
```

---

## Current Techniques & Recent CVEs

Anti-forensics evolves with telemetry; track what still evades modern EDR and what is now reliably caught.

| Date | Technique / trend | Applies to | Detection notes / Source |
|---|---|---|---|
| ongoing | **Log clearing trips 1102/104** regardless of method | Windows | High-fidelity SIEM rule; forwarding defeats local clears — MITRE T1685.005 |
| ongoing | **$SI/$FN timestamp divergence** reveals timestomp; `ctime>mtime` reveals `touch` on Linux | NTFS / ext4 | USN `BASIC_INFO_CHANGE` + VSS corroborate; `debugfs` crtime — MITRE T1070.006 |
| 2025-05 | **ADS execution** is the detectable moment, not creation | Windows | Sysmon EID 15 + EDR exec-from-stream analytics — SANS ISC / Splunk |
| ongoing | **`vssadmin delete shadows` / `bcdedit` recovery-disable** as a ransomware anti-recovery precursor | Windows | High-fidelity EDR/SIEM alert; immutable backups defeat it — MITRE T1490 / CISA advisories |
| ongoing | **Cloud log-tampering** (`StopLogging`, `DeleteTrail`, log-bucket delete) | AWS/Azure/GCP | CloudTrail records its own disable; org-level immutable trail + GuardDuty `CloudTrailLoggingDisabled` — MITRE T1685.002 |
| ongoing | **EDR-killer / telemetry-blinding ecosystem** (BYOVD + WFP egress block) blinds host-side anti-forensics detection | Windows estates | ESET (2026): ~90 EDR killers in active use, 54 BYOVD abusing ~35 drivers — treat sensor-silence/heartbeat-loss as the incident; see `godmode-edr-evasion` |
| ongoing | **Scanner-shallow carving gaps** — IR that checks only one evidence-of-execution store misses cross-corroboration | Windows | Corroborate Prefetch + Amcache + ShimCache + SRUM + BAM/DAM; a gap in one store is itself a tamper signal |
| ongoing | **Off-host log forwarding** largely defeats local tampering | All | The single highest-value remediation to recommend |

Verify any CVE-specific evasion against the vendor advisory before citing it; do not invent CVE numbers.

---

## Proving Impact (Safe PoC)

- Use **benign canary files** (`redteam-canary-*`) you created, never real evidence or production data.
- Prove the *detection gap*, not destruction: e.g., "cleared Security log on TEST-WS01 at 14:03; no SIEM alert fired within 30 min; logs were not forwarded" — that single sentence is the finding.
- Where a technique *was* caught, capture the alert (rule name, ID, latency) as evidence that control works — positive findings matter in a purple-team report.
- Never run mass deletion or disk wiping (T1485/T1561) to "demonstrate" impact. Describe the risk; do not execute it.

---

## Detection / Defender View

This is the core deliverable. For each simulated technique, the defender capabilities to measure:

- **Log clearing:** SIEM alert on **Security 1102** and **System 104**; Windows Event Forwarding (WEF/WEC) so pre-clear events are already off-host; immutable/append-only log stores.
- **Timestomp:** forensic tooling that compares **$STANDARD_INFORMATION vs $FILE_NAME** (MFTECmd, plaso, Autopsy); USN Journal review; Volume Shadow Copy retention.
- **ADS/EA abuse:** Sysmon **Event ID 15** (stream hash), EDR analytics for **execution from an ADS**, periodic `Get-Item -Stream *` / Sysinternals **Streams** sweeps, `$MFT` `$DATA`-attribute enumeration.
- **Linux log tampering:** remote syslog with **local-vs-forwarded divergence** detection, `auditd` with `/var/log` watches, file-integrity monitoring (AIDE), `wtmp/btmp` review.
- **EDR interference:** tamper-protection alerts and **sensor-heartbeat/health monitoring** with a "silent sensor" SOC playbook.
- **Cross-cutting hunt:** correlate EDR process lineage (who launched `wevtutil`, `fsutil`, `sdelete`, `timestomp`-like API calls) with the log-side evidence; a gap between "process ran" and "log shows nothing" is itself a detection.

### Surviving-artifact cheat sheet (what IR can still recover)

| Attacker action | Still recoverable from |
|---|---|
| Cleared Security log | 1102 event, forwarded copies (WEC/SIEM), memory, VSS |
| Deleted file | `$MFT` residual, USN Journal, VSS, carving, `$LogFile` |
| Timestomped file | `$FILE_NAME` timestamps, USN, VSS, `$LogFile` |
| Hidden in ADS | `dir /r`, `-Stream *`, Streams.exe, `$MFT` `$DATA` attrs |
| Cleared bash history | `journald`, `auditd`, `.bash_history` on other sessions, pacct |

## Remediation

- **Forward logs off-host in near-real-time** (WEF/WEC, syslog/SIEM, agent) — the single most effective control; local tampering cannot reach already-shipped data.
- **Enable and size audit logging properly:** advanced audit policy / Sysmon with a vetted config (e.g., community baseline), PowerShell **script-block & module logging**, command-line process auditing; set Security log size large enough to resist overwrite.
- **Alert on tamper indicators:** Security **1102**, System **104**, Sysmon **EID 15**, sensor-health gaps, auditd config changes.
- **Protect integrity:** tamper-protection on EDR, immutable/WORM log storage, restricted rights to clear logs (`SeSecurityPrivilege`), and file-integrity monitoring on `/var/log` and critical paths.
- **Preserve recovery sources:** keep **USN Journal** sized, enable **VSS** snapshots, and retain forwarded logs beyond the dwell time you care about.
- **Exercise the runbook:** ensure IR procedures actually perform $SI/$FN comparison, USN review, and forwarded-vs-local diffing — this skill exists to test exactly that.

## Engagement Cheatsheet

```text
# Per technique, one line in the activity log, then measure detection:
[time] TEST-WS01  wevtutil cl Security      -> expect Security 1102 alert
[time] TEST-WS01  timestomp canary.txt      -> expect $SI/$FN mismatch on review
[time] TEST-WS01  ADS write + exec          -> expect Sysmon 15 / EDR exec-from-stream
[time] TEST-LX01  : > /var/log/auth.log     -> expect local/forwarded syslog divergence
# Result columns for the report: Detected? | Rule/ID | Latency | Recoverable from
```

## Pitfalls & OPSEC

- **Coordinate first.** A log clear or sensor-stop can trigger a *real* IR callout — pre-notify the contact so your test isn't escalated as an incident (or, in a blind test, is deconflicted afterward).
- **Non-production, restorable hosts only.** Never tamper with evidence on systems that hold real logs you cannot restore.
- **One action per timestamp.** Batching techniques makes it impossible to attribute an alert (or silence) to a specific action.
- **Measure latency, not just presence.** "Detected after 6 hours" is a different finding from "detected in 2 minutes."
- **Positive results count.** If the client catches everything, say so clearly — that is a strong report, not a boring one.

## Key References

- MITRE ATT&CK — Indicator Removal **T1070** (.004/.006), Clear Windows Event Logs **T1685.005** and Clear Linux or Mac System Logs **T1685.006** (replace revoked T1070.001/.002), NTFS File Attributes **T1564.004**, Disable or Modify Tools **T1685** — https://attack.mitre.org/techniques/T1070/
- SANS ISC — Alternate Data Streams: Adversary Defense Evasion and Detection (2025) — https://isc.sans.edu/diary/31990
- Splunk Research — Windows Alternate DataStream Process Execution — https://research.splunk.com/endpoint/30c32c5c-41fe-45db-84fe-275e4320da3f
- Velociraptor DFIR platform docs — https://docs.velociraptor.app/
- Sysinternals Streams (ADS discovery) — https://learn.microsoft.com/sysinternals/downloads/streams
