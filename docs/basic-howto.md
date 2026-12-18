# How to build, update, and use ebpf-oob

This is the operator guide. The contract is still [README.md](README.md): a behavior change starts in a design record, then a specification, then code and the tests named in [SPEC-014](SPEC/SPEC-014-verification.md). The license is MIT.

The daemon replays a fixture, matches patterns, and can notify. It does not load eBPF and it does not signal processes. The example config stays `mode: audit`, with the probe disabled and the analyst disabled.

## Build on this machine

Requirements already expected on a developer machine: Rust 1.85 or newer (`rustc`, `cargo`), CMake, Ninja, Python 3, and `protoc`. Do not install distro packages as part of a build. If a crate needs a toolchain that is not present, stop and ask.

```sh
cd "/home/foxx/repos/My Projects/ebpf-oob"
make test
```

`make test` configures CMake, builds the workspace, runs `cargo test`, runs `tests/`, and runs `testing/scripts/run.sh local`. Generated OpenRC and systemd units land in `build/init/`. They are not copied to `/etc`.

Useful invocations:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
./build/ebpf-oobd --version
./build/ebpf-oobd --config configs/ebpf-oob.example.json --oneshot
testing/scripts/run.sh local
```

A bare `ebpf-oobd` exits 2. `--arm-probe` is accepted and does not load a BPF program. `--arm-control` is rejected. `testing/scripts/run.sh` with any argument other than `local` exits 2.

## Sanitizers

Sanitizers are optional and are not part of `make test`. They need a nightly toolchain that is already installed, including the standard-library source that `-Zbuild-std` uses. The script puts that nightly `rustc` and `cargo` first on `PATH`, because the host compiler is stable and rejects `-Zsanitizer`.

```sh
make test-asan
make test-tsan
testing/scripts/sanitizers.sh leak
```

Address and thread sanitizers cannot run in one process, and each mode writes to `target/sanitizer-<mode>` so the two builds are not linked together. rustc does not have a separate undefined-behavior sanitizer flag. The address sanitizer covers part of that class. Each script runs `cargo test -p ebpf-oob-core --lib --tests` with one test thread. Doctests are omitted because rustdoc does not receive the sanitizer flag. The core crate has no doctests that assert behavior.

## Continuous integration

`.circleci/config.yml` and `.buildkite/pipeline.yml` run `cargo test --workspace` in `rust:1.85-bookworm`. The same command is the body of `testing/docker/Dockerfile`. Those jobs do not attach eBPF, do not open SSH, and do not run the Python tray tests. The tray tests need a desktop session and stay on a workstation.

A local image build, when Docker is already available and you choose to run it:

```sh
docker build -f testing/docker/Dockerfile .
```

`make test` does not start a container.

## Kernel options

A kprobe attach needs the options in [SPEC-010](SPEC/SPEC-010-linux-probes.md). The ones that change the running probe are `CONFIG_KPROBES`, `CONFIG_KPROBE_EVENTS`, `CONFIG_KPROBES_ON_FTRACE`, `CONFIG_FTRACE`, `CONFIG_BPF`, `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`, `CONFIG_BPF_JIT_ALWAYS_ON`, and `CONFIG_BPF_EVENTS`. Without kprobes the daemon stays up and reads the same three syscalls from audit, which is the slow path. Installing `libbpf` does not add kprobes. Build that library for the oldest CPU in the fleet, not `-march=native`.

`CONFIG_BPF_LSM` and `CONFIG_SECCOMP_FILTER` are listed in the same SPEC for a later fast path. This daemon does not attach them.

## Use on a machine that cannot load eBPF

Userspace mode is the supported way to run the binaries when the kernel is too old for this project's probes, or when you are checking ABI on another architecture. Do not pass `--arm-probe`.

1. Set `mode` to `audit` or `notify`.
2. Set `probe.enabled` to false. `probe.backend` stays `replay`.
3. Point the daemon at a config and, for a one-shot check, a replay fixture.

The daemon logs `arch` and `os` from the binary that is running. That is the runtime check. It does not decide to attach based on a kernel version.

Cross triples:

| Triple | Userspace |
| --- | --- |
| `x86_64-unknown-linux-gnu` | glibc, 64-bit |
| `x86_64-unknown-linux-musl` | musl, including Alpine-class |
| `armv7-unknown-linux-gnueabihf` | glibc hard-float, 32-bit ARM, including Buildroot-class glibc |

`cargo test` does not install those targets. Adding one is an operator step, for example `rustup target add armv7-unknown-linux-gnueabihf`, and only when that target's linker is already on the machine. A foreign binary is then:

```sh
cargo build -p ebpf-oobd --release --target armv7-unknown-linux-gnueabihf
```

Copy it with the sync script below and run it in userspace mode. Do not load BPF on that machine from this project.

## Update the tree on another machine

Primary source, when the other machine has git and the build tools: the remote already configured for this repository, `git://f0xx.org/ebpf-oob`. Check the project out at the same absolute path used on the development machine:

```sh
git clone git://f0xx.org/ebpf-oob "/home/foxx/repos/My Projects/ebpf-oob"
```

Secondary copy, when git is not the path you want, or when you are moving one cross-compiled binary: `testing/scripts/sync.sh`. It does not use `sudo`, does not install packages, and does not pass `--delete`.

```sh
testing/scripts/sync.sh push  user@host
testing/scripts/sync.sh pull  user@host
testing/scripts/sync.sh binary user@host target/release/ebpf-oobd
```

The remote root defaults to this checkout's absolute path. Pass a fourth argument to `binary`, or a third to `push` and `pull`, to override it. The script keeps your SSH host-key checks. It does not disable them.

Do not point the script at a machine you are not willing to write that directory on. It will not wipe the remote tree, and it will not rewrite `/etc`.

## Configure the analyst

The pattern matcher is the deterministic detector. The HTTP analyst is optional. The example config leaves it off, so `make test` does not dial a model server.

Create a local model from the Modelfile. This downloads weights onto the machine where you run `ollama`, not into this repository:

```sh
ollama create ebpf-oob-classifier -f models/ollama/classifier.Modelfile
ollama create ebpf-oob-reviewer -f models/ollama/reviewer.Modelfile
```

The classifier base is `qwen2.5:14b-instruct-q4_K_M`. It is the one to use for the daemon: it is an instruct model and it is asked for one JSON object. `deepseek-r1:7b` is the optional reviewer. It may spend tokens on reasoning; the Modelfile still requires the last thing in the reply to be one JSON object. Do not use an uncensored or abliterated model as the classifier. A security classifier should follow the schema, not ignore it.

A private config (do not commit a live endpoint) looks like:

```json
"assessment": {
  "enabled": true,
  "adapter": "ollama",
  "endpoint": "http://127.0.0.1:11434",
  "model": "ebpf-oob-classifier",
  "timeout_ms": 5000
}
```

`adapter` `openai` or `https` posts to `{endpoint}/v1/chat/completions`. Put a bearer token in a file and set `api_key_path` to that file. The token is not a config value. `enabled: true` without `endpoint` is a config error. `adapter` `process` with `enabled: true` is a config error. A timeout or a body that is not the assessment JSON leaves the rule decision as it was. A parsed reply becomes a model finding and still goes through the policy gate. Model confidence cannot reach the default kill floor.

## Configure the logger

```json
"log": {
  "sink": "stderr",
  "syslog": true,
  "color": "auto",
  "timestamps": true,
  "show_ids": true,
  "min_severity": "medium"
}
```

`sink` is `stderr`, `stdout`, or `syslog`. `color` is `auto`, `always`, or `never`. `auto` colors a terminal and leaves syslog plain. A line carries `HH:MM:SS.mmmZ`, the severity, `pid`, `tid`, and the message when timestamps and ids are on. `syslog: true` also copies the plain line to the local syslog socket. If that socket is missing, the sink is still used.

## Signed pattern updates

```json
"updates": {
  "enabled": true,
  "url": "https://updates.example/oob/corpus",
  "pubkey_hex": "<64 lowercase hex chars of the ed25519 public key>"
}
```

The blob is the ASCII magic `OOBUPD01`, a 64-byte signature, then the payload. The payload replaces the in-memory corpus only after the signature verifies. A bad signature keeps the corpus already loaded. The publisher's secret key does not belong in this tree. Leave `updates.enabled` false unless you operate the URL.

## CVE reports and patterns

An advisory's `evidence` array becomes a detector only when the kind sequence is already registered:

| Sequence | Pattern | Reason | Severity | Recommendation |
| --- | --- | --- | --- | --- |
| `ptrace`, `memfd_create`, `execve` | `anon_exec_after_ptrace` | 1001 | high | suspend |
| `ptrace`, `memfd_create` | `trace_then_memfd` | 1002 | medium | none |

Any other sequence, including a CVE id on its own, does not create a detector. The report must not grow exploit steps.

## Contribute

1. Read [DR-009](DR/DR-009-phases-and-questions.md) and the SPEC you are changing.
2. Edit the design record if the requirement changed.
3. Edit the specification that traces to it. New reason codes and event kinds update [SPEC-003](SPEC/SPEC-003-vocabulary.md) in the same change.
4. Implement that specification. `unsafe` stays forbidden until a SPEC names the module.
5. Add or update the tests named in [SPEC-014](SPEC/SPEC-014-verification.md).
6. Run `make test`. Run `make test-asan` or `make test-tsan` when a nightly toolchain is available and the change touches memory or shared state.
7. Keep the example config in audit, with the probe off and the analyst off.
8. Do not commit secrets, live endpoints, host inventories, or SSH material. `testing/nodes/example.yaml` stays an empty shape.

Copyright is Anton Afanasyeu. Co-author is Grok 4.7. See [AUTHORS](../AUTHORS).
