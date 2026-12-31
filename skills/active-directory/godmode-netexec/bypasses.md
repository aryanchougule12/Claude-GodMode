# NetExec OPSEC & Footprint Playbook — `godmode-netexec`

NetExec is loud by default — the game is **choosing the quietest protocol/exec method for each action and staying inside the lockout policy**. Each choice is tied to what it generates in the logs. Authorized testing only.

---

## 1. Spray safety (the #1 way to break an engagement)

- **Read `--pass-pol` first**, always. Spray **one** password per observation window across the user list; never many passwords per user (that triggers lockout).
- Watch for `STATUS_ACCOUNT_LOCKED_OUT` — if you see it, **stop**: you are locking real accounts and breaching the ROE.
- Account for a **bad-password-count that resets on the observation window**, and for accounts already near the threshold (someone else's failed logons count too). Leave a safety margin (e.g. threshold − 2).
- Highest-yield guesses: `Season+Year+!`, `CompanyName1!`, and `username` itself (pass the same file to `-u` and `-p` with `--no-bruteforce`; NetExec has no `-u-as-p` flag).

---

## 2. Exec-method footprint (loud → quiet-ish)

| `--exec-method` | Mechanism | Artifacts |
|---|---|---|
| `smbexec` | service creates a cmd pipe | Service install **7045**, `ADMIN$` writes |
| `wmiexec` | WMI process-create | WMI activity, Sysmon **1** for the child |
| `atexec` | scheduled task | Task create **4698**, runs then deletes |
| `mmcexec` | DCOM/MMC | DCOM activity, less common signature |

If one fails (host config varies), try another — each leaves a different footprint. On a hot EDR, prefer `atexec`/`mmcexec` over `smbexec`. All remote exec is high-signal; gate `-x`/`-X` until a path needs it.

---

## 3. Secret-dump signatures

- **`--ntds` (DRSUAPI):** DC replication — **4662** with DS-Replication-Get-Changes GUIDs from a **non-DC** principal. Stealthier than VSS but still the crown-jewel alert.
- **`--ntds vss`:** volume shadow copy creation on the DC — noisier (VSS events).
- **`--sam`/`--lsa`:** remote registry / `ADMIN$` access + service behavior; LSASS-dump modules (`lsassy`/`nanodump`) trip EDR memory-access detections.
- **`--dpapi`:** masterkey access, registry reads.

Prefer quiet enumeration until you genuinely need secrets; dump **one** representative host to prove impact rather than the whole estate.

---

## 4. Protocol & auth hygiene

- `--local-auth` for local accounts, otherwise nxc treats the user as **domain** (and may lock the domain account).
- **Kerberos** (`-k`) can be quieter than NTLM on some monitored estates and is required where NTLM is disabled — mind **clock skew >5 min**.
- **Pass-the-hash** across hosts (`-H ... --local-auth`) reveals shared local-admin passwords — the finding is the reuse; LAPS kills it.
- `signing:False` hosts from `--gen-relay-list` are relay targets — hand them to `godmode-relay-poisoning`, don't just note them.

---

## 5. Detection you will trip (for the report)

- **Sweeps/spray:** bursts of **4625** (failed logon) across many accounts from one source; **4624** type 3 successes; **4648** explicit-cred logons. Spraying = one attempt per account in a tight window.
- **Lateral exec:** **7045** service installs, **4698** scheduled tasks, named-pipe/`ADMIN$` writes, Sysmon process-create for `wmiexec`/`atexec`/`smbexec` patterns.
- **NTDS/replication:** **4662** DRSUAPI from a non-DC.
- **Honeytokens:** decoy accounts tripped by `--rid-brute` or spray — instant high-fidelity alert; triage before mass-spraying.
- **Coercion modules** (`coerce_plus`): inbound MS-EFSR/MS-RPRN/MS-DFSNM/MS-FSRVP RPC to a DC and a DC authenticating outbound.

---

## 6. Quiet-first ordering

1. `nxc smb <cidr>` (map + signing) and one cred check — low noise.
2. `--pass-pol`, `--shares`, `--users`, LDAP enum — reads, no writes.
3. Careful single-password spray inside policy.
4. Only where a path needs it: `--sam`/`--lsa` on an owned host, exec, then `--ntds` on a DC (gated, encrypted output).
