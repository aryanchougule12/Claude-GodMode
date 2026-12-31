# Container-Escape Bypass Playbook — `godmode-container-escape`

Hardening-layer evasion for authorized container breakout. Each entry ties a defense to how an escape defeats (or is defeated by) it, and the observable it leaves. Concept-level for admission/policy controls — the point is choosing the right primitive for the posture you enumerated, not evading detection for its own sake.

---

## 1. seccomp

- **Default Docker/containerd profile** (`Seccomp: 2`) blocks ~44 syscalls including `mount`, `umount2`, `ptrace`, `unshare`, `open_by_handle_at`, `keyctl`, `init_module`, `bpf`. This kills: `release_agent` (needs `mount`), Shocker (`open_by_handle_at`), ptrace injection, `CAP_SYS_MODULE` module load.
- **Bypass:** choose a primitive that uses *no* blocked syscall — **socket abuse** (pure network I/O), **hostPath writes** (ordinary `open`/`write`), the **Leaky Vessels leaked fd** (plain file ops), and the **runc Nov-2025 trio** (the write happens in runc's own context, not yours) all survive the default profile. Or find a container launched with `--security-opt seccomp=unconfined` / a custom profile (common for GPU, eBPF, and DinD workloads).
- **Observable:** a blocked syscall returns `EPERM`; auditd `SECCOMP` records name the syscall and PID. A container suddenly calling `mount`/`ptrace` after the default profile is in force is a strong alert.

## 2. AppArmor / SELinux (LSM)

- **AppArmor `docker-default`** confines file paths, mount, and ptrace; **SELinux** (`container_t`) labels confine access to host files.
- **Bypass:** **CVE-2025-52881 is the documented exception** — it redirects runc's own procfs writes, including the writes that apply the container's LSM label; the earlier CVE-2019-19921 mitigation only checked that those writes target procfs files (CVE record), so AppArmor/SELinux cannot be relied on to stop it. For everything else, LSM holds unless the pod is `unconfined`/`privileged`; privileged containers typically run `unconfined`, which is why privilege is the dominant escape class.
- **Observable:** `dmesg`/`/var/log/audit/audit.log` AppArmor `DENIED` or SELinux `avc: denied` lines. Absence of denials during a 52881 chain is expected — do not treat quiet LSM as "no escape."

## 3. User namespaces (rootless / userns-remap)

- **userns** maps container root to an unprivileged host UID, so container `CAP_SYS_ADMIN` is scoped to the namespace, not the host.
- **Bypass:** CVE-2022-0492 specifically abused a *missing* userns check on `release_agent` — patched kernels close it. With userns active, prefer bugs that cross the boundary regardless (runtime CVEs operating in the host-side runtime, socket abuse). Check `/proc/self/uid_map`: `0 0 4294967295` means **no** userns (container root == host root — easiest case).
- **Observable:** host-side processes spawned by a container show the remapped high UID; an escape that yields a true host UID 0 from a userns container is anomalous.

## 4. cgroup v2

- **cgroup v2** removed `release_agent` entirely, defeating the canonical `CAP_SYS_ADMIN` escape.
- **Bypass:** use device access on privileged pods (mount `/dev/sdX`), `nsenter` into shared namespaces, or a runtime CVE. Detect version with `stat -fc %T /sys/fs/cgroup` (`cgroup2fs`) before wasting time on release_agent.
- **Observable:** cgroup mount attempts and writes to cgroup control files from inside a container (Falco `Mount Launched in Privileged Container` / custom rules).

## 5. Runtime behaviour monitoring (Falco / Tetragon / eBPF EDR)

- These watch *behaviour*, not config: a shell spawning in a container, writes to `release_agent`/`notify_on_release`/`core_pattern`, `setns`/`nsenter`, outbound to unexpected hosts, reads of `/proc/self/exe` from a container binary.
- **Bypass (honest framing):** on an authorized test you are not trying to evade the blue team — you are *generating* these signals so they can be validated. Where stealth is explicitly in scope, prefer the lowest-syscall primitive (socket/hostPath), avoid staging loud tools (`amicontained`/`deepce` touch many files), and operate in short bursts. Note any detection gap in the report rather than relying on it.
- **Observable:** the above rules fire; Datadog/Falco ship rules for the Leaky-Vessels leaked-fd pattern and privileged-container mounts.

## 6. Pod Security Admission / OPA Gatekeeper / Kyverno (Kubernetes)

- **PSA `restricted`** and policy engines block at admission: `privileged`, `hostPath`, `hostPID/hostIPC/hostNetwork`, added capabilities, `allowPrivilegeEscalation`, non-root enforcement.
- **Bypass (concept):** do not try to create a privileged pod into a `restricted` namespace — it is denied and logged. Instead: (a) exploit a workload *already* granted an exception (monitoring/CNI/CSI pods frequently run privileged or with hostPath); (b) find a namespace with a weaker PSA level (`baseline`/`privileged`, or label-exempt); (c) look for a mutating webhook or defaulting that re-adds privilege after admission; (d) use a non-pod-creation escape (socket, capability you already hold). Pair with `godmode-kubernetes` for the RBAC side.
- **Observable:** API-server audit log `admission webhook denied the request`; creation of privileged/hostPath pods; exec into a privileged system pod from an unusual identity.

---

## Selection matrix (posture → best primitive)

| Posture enumerated | First try | Avoid |
|---|---|---|
| docker.sock / containerd.sock mounted | socket → host container (no syscall issues) | kernel LPE |
| `--privileged` / full CapEff, cgroup v1 | release_agent | — |
| `--privileged`, cgroup v2 | device mount `/dev/sdX`, nsenter | release_agent |
| CAP_SYS_ADMIN only, default seccomp | mount cgroup → release_agent (seccomp must allow `mount`) | Shocker (open_by_handle_at blocked) |
| hostPath `/` or `/etc` mounted | direct file read/write | any exploit |
| hostPID + CAP_SYS_PTRACE | ptrace inject host process | — |
| default seccomp, no caps, no mounts | runtime CVE (runc/NCT version) → else kernel LPE | mount/ptrace primitives |
| GPU/AI node, NCT ≤1.17.7 | NVIDIAScape LD_PRELOAD image | — |

Always confirm the running runc/NCT/kernel version against the vendor advisory before claiming a CVE applies.
