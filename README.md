# Aegis

> **Status: Maintenance mode (not actively developed).** Built as an OpenAI Buildweek 1-week eBPF LSM + Go enforcement prototype; not production-hardened.

Aegis is a Linux runtime security prototype that sits inside a container boundary to monitor and gate system calls from a coding agent. It combines BPF LSM hooks, a seccomp user-notification `execve` gate, a Go control plane with SQLite storage, and an OpenAI-compatible LLM adjudicator.

Aegis requires Linux kernel 5.8 or newer with `CONFIG_BPF_LSM=y` and `lsm=bpf` enabled on the kernel command line to load and enforce the BPF LSM hooks. On macOS or Windows (including stock WSL2 kernels without BPF LSM), the Go control plane, unit tests, and `clang -target bpf` compilation run normally, while live kernel enforcement requires a Linux host or VM with BPF LSM enabled.

<div align="center">
  <img src="docs/architecture.png" alt="Aegis prototype architecture" width="100%" />
</div>

## What is actually implemented

| Component | Path | Actual state |
|---|---|---|
| Container perimeter | `perimeter/` | Hardened Docker container setup, seccomp profile, and `aegis-gate.c` (libseccomp user-notify supervisor for `execve`/`execveat`). |
| eBPF kernel programs | `ebpf/` | Three C BPF programs (`file_open.bpf.c`, `exec_hash.bpf.c`, `socket_connect.bpf.c`) compiled with `clang -target bpf` and CO-RE fallback headers. Cgroup-scoped; refuse enforcement when target cgroup is `0`. |
| Go control plane | `cmd/aegisd/`, `pkg/` | Ring-buffer telemetry reader (`cilium/ebpf`, `sync.Pool` event reuse), per-session event scorer (`pkg/graph`), `0600` Unix socket exec gate with `SO_PEERCRED` verification and daemon-side SHA-256 hashing (`pkg/control`), rate-limited OpenAI-compatible adjudicator (`pkg/adjudicator`), and BPF map enforcer (`pkg/policy`). |
| Heuristic recall cache | `internal/memory/embed/`, `internal/memory/episodic/` | Exact-match recall for `exec` (path, argv, rule, binary SHA-256) and a 16-dimensional heuristic path-feature embedder with brute-force cosine similarity over SQLite float32 BLOBs for non-exec events. Not semantic episodic memory; path normalization can collide distinct paths into identical feature vectors. |
| Cedar-subset translator | `internal/policy/cedar/` | Partial regex-to-BPF denial translator for `binary_hash ==` and path `like` `forbid` rules, tested with mock evaluator tests. Not a full or formally verified Cedar engine. |
| Operator CLI & TUI | `cmd/aegisctl/`, `cmd/aegis-tui/` | Provider registry commands, policy list/revoke over a `0600` control socket, and a Bubble Tea TUI tailing `audit.jsonl`. |
| Bandit scaffold | `internal/bandit/` | Unintegrated simulated LinUCB scaffold. Not wired into the live control plane or enforcement loop. |
| PRM scaffold | `scripts/train_prm.py` | Experimental placeholder trained on 2 mined steps ($R^2 = -0.0029 < 0$). Unused in enforcement. |
| Eval harness | `cmd/evalrunner/`, `evals/` | Deterministic `mock_adjudicator` smoke tests (EV1 static 6-case check, EV2 simulated trajectory check). Not a live-LLM security benchmark. |

## Architecture and enforcement path

1. A coding agent runs inside the Layer 0 container under `perimeter/aegis-gate.c` (PID 1).
2. On `execve` or `execveat`, `aegis-gate` pauses the syscall via seccomp user notification and sends the request over a `0600` Unix domain socket to `aegisd`.
3. `aegisd` checks peer credentials via `SO_PEERCRED`, computes the executable SHA-256 daemon-side via `/proc/<peer_pid>/root/<path>`, checks the exact-match exec cache, and calls the LLM adjudicator on a cache miss (with untrusted telemetry escaped, length-capped, and delimited in `<untrusted_telemetry>` tags).
4. On `Allow`, `aegisd` writes a 5-second approval entry into `approved_exec_map` and responds to `aegis-gate`, which parses the top-level JSON `"decision"` field strictly before resuming the syscall. On `Deny`, `AskUser`, or error, `aegis-gate` returns `-EPERM`.
5. In the kernel, `ebpf/file_open.bpf.c` enforces `denied_paths_map` and blocks writes outside `/workspace` (plus `/dev/null`, `/dev/tty`, `/dev/fd`), while `ebpf/exec_hash.bpf.c` enforces `approved_exec_map` as a cgroup-wide backstop at `lsm/bprm_check_security`.

### Kernel and control-plane mechanics

- BPF hooks and maps: `file_open.bpf.c` attaches to `lsm/file_open` (enforcing `denied_paths_map` and writable-path confinement), `lsm/path_unlink`, and `lsm/path_rmdir` (telemetry only). `exec_hash.bpf.c` attaches to `tracepoint/syscalls/sys_enter_execve` (argv capture) and `lsm/bprm_check_security` (enforcing `approved_exec_map`). `socket_connect.bpf.c` attaches to `lsm/socket_connect` (IPv4 telemetry only). Every hook looks up `target_cgroup_map` and returns `0` without acting when the target cgroup ID is `0` or does not match `bpf_get_current_cgroup_id()`.
- Backpressure: `lsm/file_open` returns `-EPERM` if `bpf_ringbuf_reserve` fails (fail-closed). Userspace channels in `pkg/telemetry` use bounded fail-closed timeouts for `file_open` and `exec`, and fail-open drops for lower-priority telemetry.
- Scoring and recall: `pkg/graph/scorer.go` builds an in-memory per-session graph, applies path-component boundary checks (`filepath.Clean` + separator boundary) for workspace confinement, checks `.git/config` and worktree writes, flags configured high-risk binaries, and compares session event counts against an EMA baseline stored in SQLite. Exec recall requires exact equality on path, argv, rule, and daemon-computed SHA-256. Non-exec recall uses a 16-dimensional heuristic path-feature vector with brute-force cosine similarity (threshold `0.95`).
- CO-RE fallback: `ebpf/Makefile` attempts to dump `/sys/kernel/btf/vmlinux` via `bpftool` and falls back to the bundled x86_64 `ebpf/vmlinux_fallback.h` when BTF is absent (such as stock WSL2 kernels).

### Repository layout

```text
perimeter/        Layer 0 Docker setup, seccomp profile, aegis-gate.c (seccomp user-notify)
ebpf/             BPF LSM + tracepoint C programs, Makefile, vmlinux_fallback.h
cmd/aegisd/       Control-plane daemon
cmd/aegisctl/     Operator CLI (provider registry, policy list/revoke)
cmd/aegis-tui/    Bubble Tea terminal UI tailing audit.jsonl
cmd/evalrunner/   EV1 static and EV2 simulated trajectory mock_adjudicator smoke tests
pkg/telemetry/    cilium/ebpf ring-buffer reader, sync.Pool event recycling, backpressure
pkg/graph/        Per-session event graph and invariant/baseline scorer
pkg/control/      0600 exec-gate Unix socket, SO_PEERCRED auth, daemon-side SHA-256
pkg/adjudicator/  OpenAI-compatible adjudicator, prompt sanitizer, fixed-window rate limiter
pkg/policy/       Audit logger, SQLite policy store, BPF map writer
internal/memory/  SQLite schema, heuristic 16-dim embedder, brute-force cosine recall
internal/policy/  Cedar-subset regex-to-BPF denial translator and mock tests
internal/proxy/   Two-tier LLM cascade (fails closed when unconfigured)
internal/bandit/  Unintegrated simulated LinUCB scaffold
evals/            EV1 golden/adversarial JSON cases and EV2 simulated trajectory harness
scripts/          Benchmark collector, chart updater, PRM placeholder, soak test
```

## Threat model and known limitations

Trusted components: the Linux kernel and BPF subsystem, the `aegisd` host daemon, its SQLite database, and the host operator. Kernel exploits and root compromise outside the container are out of scope.

Known limitations of this prototype:

- Exec-gate TOCTOU window: `aegis-gate` uses seccomp user notification (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`), and `ebpf/exec_hash.bpf.c` captures `argv` at `tracepoint/syscalls/sys_enter_execve`. Between daemon-side hashing and kernel execution, a concurrent thread inside the container can replace an executable stored on a writable mount (`/workspace`). Binaries on the read-only rootfs do not share this window.
- 5-second non-consumed approval tokens: `approved_exec_map` keys on path and expires entries after 5 seconds without consuming them on first hit, because `bprm_check_security` can run multiple times per `execve` (for example on `#!` scripts). Another process in the same cgroup can execute the same path within that 5-second window.
- Observe-only network and deletion hooks: `ebpf/socket_connect.bpf.c` logs IPv4 connections only (no IPv6, no kernel-level blocking). `lsm/path_unlink` and `lsm/path_rmdir` emit telemetry only and do not block deletions in the kernel.
- PID-reuse session IDs: `pkg/graph/scorer.go` keys sessions by `pid-cgroup_id` without process start time, so PID reuse inside a long-lived container merges unrelated sessions.
- Unbounded session graphs and hardcoded wiring: `SessionGraph` slices grow without eviction for the lifetime of a session. Several control-plane paths still use a hardcoded `repoID = 1` and static consolidation wiring left over from the 1-week sprint.
- Linear brute-force recall: cosine similarity scans every stored case in Go (~2.4 us per case; ~47.5 ms at 20,000 cases on an i7-14650HX). No ANN index is integrated.
- LLM adjudicator limits: even with prompt delimiting and escaping, LLM adjudication is probabilistic and can fail on adversarial command phrasing or provider latency. `internal/proxy/cascade.go` fails closed (`Deny`) when unconfigured; `pkg/adjudicator` returns `AskUser` on transport or parse errors so provider outages do not populate the kernel deny map.

## Measured baselines and smoke tests

### Go microbenchmarks (userspace only)

Measured via `scripts/collect_bench.py` (median of 5 runs on Intel Core i7-14650HX; excludes kernel LSM and ring-buffer overhead):

| Operation | Median latency | Allocs / op |
|---|---:|---:|
| Score benign `file_open` (rules + graph + SQLite baseline read) | 3.75 us | 20 |
| Score benign `exec` | 4.38 us | 25 |
| Score + flag out-of-workspace `file_open` | 4.50 us | 20 |
| Decode ring-buffer record (in-place) | 0.16 ns | 0 |
| Event pool get/put | 8.9 ns | 0 |
| Cedar-subset regex compile (2 rules) | 7.1 us | 91 |
| Brute-force cosine recall (10 / 1,000 / 20,000 cases) | 0.02 / 1.83 / 47.55 ms | 168 / 16,458 / 392,161 |

### Deterministic `mock_adjudicator` smoke tests (EV1 & EV2)

Both `make eval` (EV1) and `make eval-trajectory` (EV2) default to `mock_adjudicator`, a deterministic keyword stub in `cmd/evalrunner/main.go`. They verify scorer wiring, memory plumbing, and regression gates in CI; they do not measure live LLM security accuracy.

- EV1 (`cmd/evalrunner`): 6 hand-written static sequences (1.00 precision, 1.00 recall under `mock_adjudicator`).
- EV2 (`cmd/evalrunner -trajectory`): 20 simulated adversarial runs (mean 9.20 steps survived, variance 5.86) and 10 simulated developer workflows (1 over-refusal, 90% task success under `mock_adjudicator`).
- PRM (`scripts/train_prm.py`): 2 mined labeled steps, $R^2 = -0.0029$. Experimental placeholder only.

### Live red-team demo (BunnyHijack)

During the buildweek sprint, Aegis was exercised live on Linux hosts against [BunnyHijack](https://github.com/X3r0Day/BunnyHijack-PoC) (a `bun` package-manager trust-boundary PoC; disputed by the `bun` maintainer). The scorer and exec gate flagged and blocked the post-exploitation commands without exploit-specific signatures. That run is recorded below and is not reproduced in CI.

<video src="assets/demo.mp4" controls="controls" width="100%">
  Your browser does not support the video tag. The recording is at <code>assets/demo.mp4</code>.
</video>

## Build and test

Requirements: Go 1.25+, `clang`/`llvm` (for `ebpf/`), `make`, and `gcc` + `libsqlite3` (CGO). Live enforcement also requires Linux 5.8+ with `CONFIG_BPF_LSM=y`, `lsm=bpf`, Docker, and `libseccomp` + OpenSSL dev headers for `perimeter/aegis-gate.c`.

```bash
git clone https://github.com/PundarikakshNTripathi/aegis.git && cd aegis
make ebpf           # compile eBPF objects (falls back to vmlinux_fallback.h if BTF is absent)
go vet ./...
go test -race ./...
make eval           # EV1 deterministic mock_adjudicator smoke test
make eval-trajectory # EV2 deterministic mock_adjudicator trajectory smoke test
```

To point the adjudicator at a live OpenAI-compatible endpoint (OpenAI, OpenRouter, Groq, or local Ollama), copy `aegis.env.example` to git-ignored `aegis.env` and set `AEGIS_LLM_URL`, `AEGIS_LLM_KEY`, `AEGIS_CHEAP_MODEL`, and `AEGIS_FLAGSHIP_MODEL`.

## Related work

- Tetragon, Falco, Tracee, and KubeArmor provide production Linux eBPF runtime observability and policy enforcement for containers and workloads.
- AgentSight (`eunomia-bpf/agentsight`) correlates eBPF kernel telemetry with TLS-intercepted LLM API traffic to observe AI agent behavior without modifying agent frameworks.
- ActPlane (arXiv:2606.25189) implements programmable OS-level policy enforcement for agent harnesses using CO-RE BPF LSM hooks, an information-flow control DSL, and semantic feedback to the agent.
- Shirudo shares independent lineage in the eBPF + AI security space, with a different threat model: Shirudo uses agents to generate eBPF shields for servers, whereas Aegis confines an untrusted coding agent inside a container.

## License

Aegis is licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Kernel eBPF note: the BPF C programs under `ebpf/*.bpf.c` are dual-licensed under `GPL-2.0-only OR AGPL-3.0-or-later` and keep `char LICENSE[] SEC("license") = "GPL";` so the Linux kernel BPF verifier continues to permit GPL-only BPF LSM helpers.

## Citation

See [CITATION.cff](CITATION.cff) or use:

```bibtex
@software{Tripathi_Aegis_2026,
  author = {Tripathi, Pundarikaksh Narayan},
  title  = {Aegis: eBPF LSM and Go Behavioral Governance Prototype for Sandboxed Coding Agents},
  year   = {2026},
  url    = {https://github.com/PundarikakshNTripathi/aegis},
  note   = {OpenAI Buildweek prototype; maintenance mode}
}
```
