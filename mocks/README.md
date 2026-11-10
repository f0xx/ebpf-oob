# Mocks

Synthetic inputs for tests. Do not drop host captures here unless a SPEC defines a corpus.

`sequences/ptrace_memfd_exec.json` is the fixture for pattern `anon_exec_after_ptrace`. Omitted timestamps are assigned 1 ms apart by the replay probe (SPEC-009), which is inside the pattern's 2000 ms window.
