# Daemon

`ebpf-oobd` loads a config, replays a fixture, writes the corpus, the encrypted lookup, advisories, and notice JSON. `--serve-once` also binds the local seqpacket socket and answers one client. It does not load BPF and it does not signal. See SPEC-007.
