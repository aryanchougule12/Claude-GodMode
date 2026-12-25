# AD Recon Collection-Stealth & Detection-Gating — `godmode-ad-recon`

Recon has no "WAF" — the game is **collecting the whole graph while generating the least directory and host telemetry**, and not tripping honeytokens. Each choice below is tied to what it costs you in detection. Authorized testing only.

---

## 1. Collection-method noise ladder (SharpHound/bloodhound-python)

| Method | Touches | Noise | Use |
|---|---|---|---|
| **ADExplorer snapshot** | one LDAP connection, then offline | lowest | best OPSEC; analyze locally, zero repeat chatter |
| **`-c DCOnly`** | DC LDAP only (objects, groups, ACLs, trusts, GPOs, ADCS) | low | default first pull |
| **`-c Group,Trusts,ACL,Container,CertServices`** | DC LDAP | low | targeted, no host contact |
| **`WebClientService`** | queries each host's WebClient state | medium | only when hunting relay/coercion targets |
| **`-c Session` / `LocalGroup`** | **every member host** (NetSessionEnum/SAMR) | high | only where a path needs session/local-admin data |
| **`-c All` + `--Loop`** | every host, repeatedly | highest | last resort; throttle + jitter |

Rule: one quiet `DCOnly` (or ADExplorer) pull answers most pathing. Add host-touching methods **surgically**, only for the hosts on the path you are trying to prove.

---

## 2. What each step trips (DC side)

- **Bulk LDAP** (`(objectClass=*)` subtree pulls, ACL reads): Event **4662** (Directory Service Access, property GUIDs) — a single principal reading ACLs across thousands of objects is the SharpHound signature. **Event 1644** (expensive/inefficient LDAP searches) and ETW `Microsoft-Windows-LDAP-Client` also catch it.
- **Session hunting:** `NetSessionEnum`/`NetWkstaUserEnum` and SAMR against many hosts → **4624** type 3 bursts and **4661/4799** on each target. Far louder than `DCOnly`.
- **Null/guest + RID cycling:** anonymous binds and SAMR RID enumeration from a guest session → **4798/4799** (user/group membership enumeration).

Mitigations that gate you: **LDAP channel binding + signing** reject unsigned/clear binds (use `--use-ldaps`/`-k`); Protected Users + tiered admin shrink what any single credential can read.

---

## 3. Honeytokens — the instant burn

Blue teams plant decoy objects whose only purpose is to alert when a collector/roaster touches them:
- A decoy **user with a fake SPN** or `DONT_REQ_PREAUTH` — lights up on roast/enumeration.
- A **honeypot computer** or over-described "svc_admin" bait account.
- An object with `adminCount=1` but no real membership.

Before acting on a juicy-looking target, sanity-check it: never-logs-on but privileged, too-perfect name/description, recently created with no real service, disabled-but-SPN. Triage in BloodHound rather than blindly roasting/spraying the first "admin" you see.

---

## 4. Kerberos & transport hygiene

- **Clock skew >5 min** breaks `-k`/ticket collection — `ntpdate`/`rdate` to the DC first.
- **LDAPS vs LDAP:** if signing/channel binding is enforced, plain 389 binds fail — switch to `--use-ldaps`/`-k`.
- **Match collector to ingest version:** a legacy SharpHound ZIP will not ingest into BloodHound CE — wasting a loud run. Confirm CE-schema collectors.

---

## 5. Credential-less recon that still works

- **RID cycling** via guest/null when LDAP is locked (`--rid-brute`) → user list for spray/AS-REP.
- **Timeroasting** (MS-SNTP): unauthenticated NTP request with a computer-account RID returns a password-hash-derived MAC (hashcat **31300**) — enumerates computer accounts and occasionally cracks legacy/pre-created ones **without any credential**. Low network footprint but recorded in NTP logs. (SecuraBV / Tom Tervoort)
- **SYSVOL GPP cpassword**: readable by any domain user; AES key is public → instant plaintext.

---

## 6. Don't over-collect

Dumping the entire directory to disk is both loud and a scope/data-handling risk. Collect what proves the in-scope paths, record the collection timestamp and the identity used, and store raw output as evidence — not as an exfil of the client's directory.
