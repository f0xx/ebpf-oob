# SPEC-018 — Namespaces, cgroups, IPsec, and security models

| | |
| --- | --- |
| Status | accepted-with-assumptions |
| Traces | DR-001, DR-007, DR-009 |

The agent shares the machine with the security models the administrator already turned on. It records them, matches policy inside them, and leaves their switches where it found them.

## Coexistence

These hold in every phase that has a probe or an executor:

- The agent MUST NOT write an LSM switch. That includes SELinux enforcing state, an AppArmor profile load or removal, SMACK, TOMOYO, Yama `ptrace_scope`, kernel lockdown, and the `lsm=` boot list.
- The agent MUST NOT flush or replace XFRM or IPsec state. It does not install a host VPN.
- The agent MUST NOT move a task into a cgroup it does not own. The only cgroup it may create is the sandbox leaf in DR-001, and only in the phase that implements confinement.
- If SELinux, AppArmor, lockdown, or Yama returns `EACCES` or `EPERM` on `bpf` or `kill`, the daemon logs that and stops the attempt. It does not raise its own privileges to get past the denial.
- BPF LSM, when phase 3 or SPEC-017 uses it, is stacked beside the major LSM. It is not a replacement for SELinux or AppArmor.

## What an event carries

Phase 1b stamps every syscall event with:

- `cgroup_id` (already on the event; zero if unread)
- `Namespaces`: inode numbers for pid, net, mnt, user, cgroup, ipc, uts, and time. Zero means unread. A read failure leaves the field zero and continues.
- `security`: zero to four `SecurityContext` values. The string is the task's SELinux context, AppArmor profile, SMACK label, or TOMOYO profile, read from the proc attribute the kernel already exposes. Empty means unread, not "unconfined".

Pattern correlation `pid` means the pair (pid namespace inode, pid). Two tasks with the same pid in different pid namespaces are different sequences. Inode zero compares as pid only, which is how phase 1a fixtures behave.

Exe paths used for whitelist, blacklist, and protection are read in the target's mount namespace. A path that cannot be resolved there is absent, not replaced with a host path of the same string.

ABI v1 of `oob_event_view` stays the small struct. Namespace inodes and labels are annotations (`ns.pid`, `ns.net`, `lsm.selinux`, `lsm.apparmor`, and the same pattern for the other models) before a filter `on_event`. A later ABI bump may copy them into the struct. Phase 0 does not bump the ABI.

## Cgroups

cgroup v2 is the hierarchy confinement uses. cgroup v1 is recognized so a path can still classify a container. The agent does not create v1 groups and does not enable controllers.

Phase 1b MAY set `runtime: container` when the cgroup path shows docker, containerd, podman, libpod, lxc, or a Kubernetes pod. Failure to classify leaves the existing runtime value.

Phase 3 confinement, for a target whose profile says `confine`:

- Create a leaf under a delegated parent the operator named in config. No parent configured means do not create a cgroup and do not confine.
- `suspend` of a target that is that leaf uses `cgroup.freeze`. `suspend` of a bare process stays `SIGSTOP`.
- `memory.high`, `cpu.max`, and `pids.max` exist in the profile and default to unset.
- cgroup cpu, memory, and pid counters are metrics. Crossing a threshold publishes a suspicious record for class `resource_abuse`. It does not freeze the cgroup by itself.

## IPsec and XFRM

Kind `xfrm` is a state or policy change observed from the kernel's XFRM interface: add, update, delete, expire. The event carries the acting pid, its namespaces, and its security labels. It does not carry key material.

A configured SA or policy prefix is a safe pattern, id `xfrm_established`, on the same terms as public-key SSH. Traffic and updates that match it are observed and are not findings merely for being IPsec. An update from a uid that is not root and not on the whitelist is a suspicious record. The assessment path may classify it. The gate still decides any control action.

Phase 3 is when `xfrm` events are produced. Phase 1b does not subscribe to XFRM.

## LSM denials and the models

Kind `lsm_denial` is one denial from a model that already decided. SELinux AVC and AppArmor denial are the first two sources. SMACK and TOMOYO denials use the same kind, with `security[0].model` set. The denial is evidence for the assessment API. The agent does not grant the permission that was denied, and it does not turn the profile to complain or permissive.

Models the host-fact list can name, from `/sys/kernel/security/lsm` and related interfaces:

| Model | What phase 1b records | What a later phase may do |
| --- | --- | --- |
| SELinux | Task context, current and enforcing mode as a host fact | Match a whitelist on the context. Ship a daemon policy only when the operator installs a package. |
| AppArmor | Task profile, enforce or complain as a host fact | Same as SELinux. |
| SMACK | Task label | Same observation rule. |
| TOMOYO | Task profile | Same observation rule. |
| Yama | `ptrace_scope` as a host fact | Leave the scope as set. A high scope that hides `ptrace` is a gap in the event stream, logged once, not a reason to lower it. |
| Landlock | Availability | Phase 3 `confine` applies a Landlock ruleset to an opted-in target at exec, beside seccomp. It stacks with SELinux and AppArmor. |
| Lockdown | none, integrity, or confidentiality | Integrity or confidentiality that blocks BPF fails an armed probe with exit 4. |
| IMA/EVM | Whether appraisal is enabled, as a host fact | A failed appraisal is an `lsm_denial` when the kernel reports one. The agent does not sign or re-measure files. |
| BPF LSM | Present or absent | Our fast path, SPEC-010 and SPEC-017. Stacked, not exclusive. |

`SecurityModel::Other` stores the kernel's name in the context value when the list contains a model this table does not name.

Host facts are part of `Status` text and the startup log in phase 1b: the LSM list, lockdown mode, cgroup v2 mounted or not, and Yama scope. They are not a license to change those values.

## Daemon domain

The daemon's own SELinux domain or AppArmor profile, when one is written, allows reading proc attributes, loading the observe program, binding the local socket and the loopback metrics port, and writing the state directory. A profile that allows `kill` is installed only with the phase 2 package, and only for the pids the gate already allows. Phase 1 does not install that policy and does not write under `/etc/selinux` or `/etc/apparmor.d`.
