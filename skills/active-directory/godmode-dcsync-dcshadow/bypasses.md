# DCSync / DCShadow OPSEC & Detection-Evasion Playbook — `godmode-dcsync-dcshadow`

No WAF — DCSync from a non-DC is one of the highest-fidelity alerts in AD (Event 4662 with replication GUIDs). The game is pulling the minimum, choosing the channel the client monitors least, keeping golden-ticket hygiene, avoiding canary accounts, and reverting DCShadow exactly. Each item ties to its observable. Authorized engagements only; krbtgt/DCShadow are domain-persistence territory — coordinate with the client.

---

## 1. Targeted vs full — pull the minimum

- **`-just-dc-user krbtgt`** (or one DA account) proves the capability with a fraction of the noise of `-just-dc`.
- A full domain dump is a data-handling concern and far louder — only in explicit scope.
- If the finding is **ACL-granted DCSync** (a non-admin with `DS-Replication-Get-Changes-All`), one targeted sync *is* the proof; the misconfiguration is the finding.

---

## 2. DRSUAPI vs NTDS.dit copy — choose by what's monitored

| Method | Signal | When |
|---|---|---|
| **DRSUAPI** (`secretsdump -just-dc`, `nxc --ntds`) | **4662** replication from a non-DC; DRSGetNCChanges RPC from a non-DC IP | default; no DC code-exec, no disk artifact |
| **VSS / NTDS.dit copy** (`nxc --ntds vss`, ntdsutil) | On-disk: volume snapshot, file access to NTDS.dit/SYSTEM, process creation on the DC | when DRSUAPI/4662 is heavily monitored but disk/EDR on the DC is not |

Mature SOCs alert hard on 4662-from-non-DC; some don't watch VSS/file access on the DC. Pick the quieter channel for the specific client, and expect either to be caught by Defender for Identity.

---

## 3. Replication-source realism

- Replication should only flow **between DCs**. A workstation or user account doing DRSGetNCChanges is almost never legitimate — there is no way to make the *act* look normal; minimize it instead.
- Where possible, run from a **DA/DC-like context** rather than a random foothold, and accept that a good blue team will see it.

---

## 4. Golden-ticket hygiene (the krbtgt handoff)

- Use the **AES256 key**, never the RC4/NT hash, for any golden ticket — RC4 golden tickets are a known detection signal.
- Keep forged-ticket use inside scope; prefer *noting the capability* over actually forging unless domain-takeover PoC is authorized.
- A single krbtgt reset does **not** invalidate existing golden tickets — recommend a **double reset** with replication convergence between.

---

## 5. Canary / honeytoken-account awareness

- Blue teams plant a **canary account that is only ever read via replication** — any 4662 replication read of it from a non-DC fires instantly.
- When doing a full dump you can't avoid touching it; when targeting, don't single out a too-perfect "never used, high-priv-looking" account that may be bait.

---

## 6. DCShadow stealth and its limits

- DCShadow **bypasses the usual 5136** object-modification audit on the target DC — that's its stealth value.
- But it **creates/removes an `nTDSDSA`/server object and GC SPNs** on a non-DC (Events 4742/5137/5141) and produces replication from an unexpected source — hunt-able via replication-metadata anomalies.
- **Revert precisely**: remove rogue DC objects, undo the injected attribute, verify replication converged. Leaving either is both persistence you introduced and a glaring artifact.

---

## 7. Replication-free alternative (dMSA)

On Windows Server 2025, **BadSuccessor/dMSA (CVE-2025-53779)** residual scenarios can yield a predecessor account's keys **without DRSUAPI** — useful when you want to avoid the 4662 replication signal in a domain you already control. See `godmode-delegation-abuse`; verify patch state.

---

## 8. Detection map (for the report)

- **4662** on the domain object with replication property-set GUIDs (`1131f6aa-...` / `1131f6ad-...`) from a **non-DC** — the canonical DCSync alert.
- **DRSUAPI DRSGetNCChanges** RPC to a DC from a non-DC source IP.
- **VSS/file** access to NTDS.dit + SYSTEM, snapshot creation, process creation on the DC (copy fallback).
- **DCShadow:** transient `nTDSDSA`/server/SPN create+remove on a non-DC; **4742/5137/5141**; replication from an unexpected source; changes that bypass 5136 yet appear in the directory.
- **Golden-ticket usage:** anomalous TGT lifetimes, **4769** for accounts with no preceding **4768** (post-krbtgt-exposure).
- The sync succeeding — minimal, from the quieter channel, without a canary hit — *is* the finding; map it to the replication-rights exposure and the detection the client should have.
