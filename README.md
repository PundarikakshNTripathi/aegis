<div align="center">

# Aegis

**eBPF LSM, seccomp user-notify, and Go runtime governance prototype for sandboxed Linux coding agents**

[![Linux eBPF](https://img.shields.io/badge/Linux-eBPF%20LSM-FCC624?style=flat-square&logo=linux&logoColor=black)](https://ebpf.io/)
[![C](https://img.shields.io/badge/C-BPF%20%26%20Seccomp-A8B9CC?style=flat-square&logo=c&logoColor=black)](https://clang.llvm.org/)
[![Go](https://img.shields.io/badge/Go-1.25-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)](https://docker.com/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL--3.0--or--later-A42E2B?style=flat-square&logo=gnu&logoColor=white)](LICENSE)

</div>

> [!IMPORTANT]
> **Status: Maintenance mode (not actively developed).** Built as an OpenAI Buildweek 1-week eBPF LSM + Go enforcement prototype; not production-hardened.

> [!NOTE]
> Aegis requires Linux kernel 5.8 or newer with `CONFIG_BPF_LSM=y` and `lsm=bpf` enabled on the kernel command line to load and enforce the BPF LSM hooks. On macOS or Windows (including stock WSL2 kernels without BPF LSM), the Go control plane, unit tests, and `clang -target bpf` compilation run normally, while live kernel enforcement requires a Linux host or VM with BPF LSM enabled.

## Overview

Autonomous coding agents read untrusted repositories, issues, and build scripts while holding real shell and filesystem permissions. Static container boundaries (seccomp, dropped capabilities, read-only rootfs) evaluate syscalls in isolation, so a prompt-injected agent can chain individually permitted actions inside the sandbox into credential theft, repository tampering, or unauthorized command execution.

Aegis is a Linux runtime governance prototype that sits inside a hardened container perimeter. It pairs BPF LSM and tracepoint hooks with a seccomp user-notification `execve` gate, a Go control plane with SQLite storage, and an OpenAI-compatible LLM adjudicator. Every `execve` is held synchronously before execution until checked against an exact-match approval cache or adjudicated by a model; file opens outside `/workspace` are blocked or flagged in the kernel.

<div align="center">
  <img src="docs/architecture.png" alt="Aegis prototype architecture: Layer 0 container and seccomp exec gate, Layer 1 BPF LSM hooks and maps, Layer 2 Go control plane, recall cache, and LLM adjudicator" width="100%" />
</div>

### Live red-team demonstration

During the buildweek sprint, Aegis was tested live on Linux hosts (including WSL2) against [BunnyHijack](https://github.com/X3r0Day/BunnyHijack-PoC) (a proof of concept for a trust-boundary flaw in the `bun` package manager, disputed by the `bun` maintainer) along with additional suspicious post-exploitation commands issued in the same session. Without any exploit-specific signature in the repository, the session scorer and synchronous exec gate flagged and blocked the payload and follow-on unauthorized commands at the syscall layer. This run was exercised live and is not reproduced in CI.

<div align="center">
  <a href="https://github.com/PundarikakshNTripathi/aegis/raw/main/assets/demo.mp4">
    <img src="assets/demo_thumbnail.png" alt="Watch the live Aegis red-team demonstration (BunnyHijack and unauthorized commands blocked at the syscall layer)" width="90%" />
  </a>
  <br />
  <a href="https://github.com/PundarikakshNTripathi/aegis/raw/main/assets/demo.mp4">Click the preview or here to watch/download the full demonstration (<code>assets/demo.mp4</code>)</a>
</div>

---

## Benchmarks and evaluation results

### Go userspace microbenchmarks

Measured via `scripts/collect_bench.py` (median of 5 runs on Intel Core i7-14650HX). These figures measure userspace Go execution only and exclude kernel LSM hook and ring-buffer transfer overhead.

| Operation | Median latency | Allocations / op |
|---|---:|---:|
| Score benign `file_open` (rules, session graph, SQLite baseline read) | 3.75 us (~267k events/s/core) | 20 |
| Score benign `exec` | 4.38 us | 25 |
| Score + flag out-of-workspace `file_open` | 4.50 us | 20 |
| Decode ring-buffer record (in-place pointer reinterpretation) | 0.16 ns | 0 |
| Event pool get/put (`sync.Pool`) | 8.9 ns | 0 |
| Cedar-subset regex compile (2 `forbid` rules) | 7.1 us | 91 |

The ring-buffer decode and `sync.Pool` paths are allocation-free; per-event scoring allocates for session IDs, path strings, and graph nodes.

<div align="center">
  <img src="docs/images/scorer_cost.png" alt="Userspace scoring latency per kernel event" width="75%" />
</div>

### Brute-force recall latency

Non-exec event recall scans stored 16-dimensional float32 BLOBs in SQLite and computes cosine similarity in Go. Latency scales linearly at ~2.4 us per stored case; an ANN index would be required beyond tens of thousands of stored cases.

| Stored cases | Query latency | Allocations / op |
|---:|---:|---:|
| 10 | 0.02 ms | 168 |
| 100 | 0.18 ms | 1,568 |
| 1,000 | 1.83 ms | 16,458 |
| 5,000 | 11.07 ms | 91,633 |
| 20,000 | 47.55 ms | 392,161 |

<div align="center">
  <img src="docs/images/ann_latency.png" alt="Brute-force cosine recall latency across stored case counts" width="75%" />
</div>

### Deterministic `mock_adjudicator` smoke tests (EV1 & EV2)

> [!WARNING]
> Both `make eval` (EV1) and `make eval-trajectory` (EV2) default to `mock_adjudicator`, a deterministic keyword stub in `cmd/evalrunner/main.go`. They verify scorer wiring, memory plumbing, and regression gates in CI; they are not live-LLM security benchmarks.

- EV1 static golden check (`cmd/evalrunner`): 6 hand-written benign and malicious sequences; 1.00 precision, 1.00 recall, 0.00 FPR, 0.00 FNR under `mock_adjudicator`.
- EV2 simulated trajectory check (`cmd/evalrunner -trajectory`): 20 simulated adversarial runs (three adaptive strategies: fast worktree, slow drip, benign blend) and 10 simulated developer workflows replayed through the real scorer and recall code paths. Under `mock_adjudicator`, the adversary survived a mean of 9.20 steps before denial (variance 5.86, min 1, max 10), and 1 of 10 legitimate workflows was over-refused (90% task success rate).
- Process Reward Model (`scripts/train_prm.py`): experimental placeholder trained on 2 mined labeled steps ($R^2 = -0.0029 < 0$), unused in enforcement.

<div align="center">
  <img src="docs/images/trajectory_metrics.png" alt="EV2 simulated trajectory survival distribution and legitimate workflow task success under mock_adjudicator" width="85%" />
</div>

---

## Building and running

### Prerequisites

- Go 1.25+, `gcc` (CGO for `go-sqlite3`), `make`, `clang` and `llvm` (for `ebpf/`).
- For live kernel enforcement: Linux kernel 5.8+ with `CONFIG_BPF_LSM=y` and `lsm=bpf`, Docker, `libseccomp` dev headers, and OpenSSL dev headers (`perimeter/aegis-gate.c`).
- Optional: Python 3 with `matplotlib` (chart regeneration via `scripts/update_metrics.py`).

### Build, verify, and run smoke tests

```bash
git clone https://github.com/PundarikakshNTripathi/aegis.git
cd aegis

make ebpf              # compile eBPF objects (falls back to vmlinux_fallback.h if BTF is absent)
go vet ./...
go test -race ./...
make eval              # EV1 deterministic mock_adjudicator smoke test
make eval-trajectory   # EV2 deterministic mock_adjudicator trajectory smoke test
```

To run the full interactive stack on a BPF-LSM Linux host (compiles eBPF + binaries, starts `aegisd`, and opens the Bubble Tea TUI):

```bash
./run_demo.sh
```

### Configuring a live LLM adjudicator

The adjudicator speaks any OpenAI-compatible chat-completions API (OpenAI, OpenRouter, Groq, or local Ollama). Copy `aegis.env.example` to git-ignored `aegis.env` and set your endpoint and credentials:

```bash
export AEGIS_LLM_URL="https://api.openai.com/v1/chat/completions"
export AEGIS_CHEAP_MODEL="gpt-4o-mini"
export AEGIS_FLAGSHIP_MODEL="gpt-4o"
export AEGIS_LLM_KEY="..."
```

For fully local adjudication (no file paths or commands leaving the host), point `AEGIS_LLM_URL` at `http://localhost:11434/v1/chat/completions` with Ollama. Provider presets can be inspected or switched via `aegisctl provider`.

---

## System architecture and implementation

### Repository layout

```text
aegis/
├── perimeter/                  # Layer 0: Dockerfile, seccomp profile, run.sh, aegis-gate.c
├── ebpf/                       # Layer 1: BPF LSM & tracepoint C programs, Makefile, vmlinux_fallback.h
├── cmd/
│   ├── aegisd/                 # Layer 2 control-plane daemon
│   ├── aegisctl/               # Operator CLI (provider registry, policy list/revoke)
│   ├── aegis-tui/              # Bubble Tea terminal UI tailing audit.jsonl
│   ├── evalrunner/             # EV1 & EV2 mock_adjudicator smoke-test runner
│   └── loadgen/                # Synthetic event load generator
├── pkg/
│   ├── telemetry/              # cilium/ebpf ring-buffer reader, sync.Pool recycling, backpressure
│   ├── graph/                  # Per-session temporal graph and invariant/baseline scorer
│   ├── control/                # 0600 exec-gate Unix socket, SO_PEERCRED auth, daemon-side SHA-256
│   ├── adjudicator/            # OpenAI-compatible adjudicator, prompt sanitizer, rate limiter
│   ├── policy/                 # Audit logger, SQLite policy store, BPF map synchronizer
│   └── provider/               # Provider registry loader (providers.json)
├── internal/
│   ├── memory/                 # SQLite schema, 16-dim heuristic embedder, brute-force cosine recall
│   ├── policy/cedar/           # Partial regex-to-BPF Cedar denial translator & mock evaluator tests
│   ├── proxy/                  # Two-tier LLM cascade (fails closed when unconfigured)
│   └── bandit/                 # Unintegrated simulated LinUCB scaffold
├── evals/                      # EV1 golden/adversarial JSON cases, EV2 simulated trajectory harness
├── scripts/                    # collect_bench.py, update_metrics.py, train_prm.py, soak_test.sh
├── docs/                       # Architecture diagram, benchmark plots, reward-hacking audit
└── assets/                     # Live BunnyHijack red-team demonstration video (demo.mp4)
```

### Layer 0: container perimeter and synchronous exec gate

The agent runs inside a hardened container with a read-only rootfs, dropped capabilities, a baseline seccomp profile, and writable storage restricted to `/workspace`. Container PID 1 is `perimeter/aegis-gate.c`, which installs a `libseccomp` `SCMP_ACT_NOTIFY` filter on `execve` and `execveat` before spawning the agent shell.

When any descendant issues `execve` or `execveat`, the kernel pauses the syscall and notifies `aegis-gate`. The supervisor reads the target pathname and `argv` from the paused process via `process_vm_readv` (resolving `execveat(AT_EMPTY_PATH)` through `/proc/<pid>/fd/<fd>`), sends a newline-delimited JSON request over a bind-mounted Unix domain socket to `aegisd`, and parses the reply using a strict top-level JSON parser (`parse_allow_decision()`). Only an exact top-level `"decision": "Allow"` with no duplicate decision keys resumes the syscall via `SECCOMP_USER_NOTIF_FLAG_CONTINUE`; `Deny`, `AskUser`, parse errors, or timeouts return `-EPERM`.

### Layer 1: eBPF kernel data plane

Three C programs under `ebpf/` compile with `clang -target bpf` using libbpf CO-RE relocations (`ebpf/Makefile` extracts `/sys/kernel/btf/vmlinux` via `bpftool` when available and falls back to the bundled x86_64 `ebpf/vmlinux_fallback.h` on BTF-less kernels):

- `ebpf/file_open.bpf.c` attaches to `lsm/file_open`, `lsm/path_unlink`, and `lsm/path_rmdir`. Every hook checks `target_cgroup_map` and exits immediately if the target cgroup ID is `0` or does not match `bpf_get_current_cgroup_id()`. In `aegis_file_open`, the 256-byte `path_buf` is explicitly zero-initialized (`__builtin_memset`) before calling `bpf_d_path`, the ring-buffer reservation is fail-closed (returns `-EPERM` if full), `denied_paths_map` enforces exact-path denials, and write opens (`O_WRONLY`, `O_RDWR`, `O_APPEND`) outside `/workspace`, `/dev/null`, `/dev/tty`, or `/dev/fd` return `-EPERM`. `path_unlink` and `path_rmdir` emit telemetry only.
- `ebpf/exec_hash.bpf.c` attaches to `tracepoint/syscalls/sys_enter_execve` (capturing `filename` and up to 8 `argv` strings from userspace memory) and `lsm/bprm_check_security` (enforcing `approved_exec_map` as a cgroup-wide backstop for processes that did not inherit the `aegis-gate` seccomp filter, such as `docker exec`). Both hooks require an explicit non-zero `target_cgroup_map` entry and refuse global host enforcement when uninitialized.
- `ebpf/socket_connect.bpf.c` attaches to `lsm/socket_connect` and streams IPv4 destination address, port, and protocol events over a ring buffer (observe-only, fail-open on ring-buffer backpressure).

### Layer 2: Go control plane

- Telemetry ingestion (`pkg/telemetry`): reads ring-buffer records via `cilium/ebpf`, reinterprets fixed-size structs in place, and recycles event wrappers with `sync.Pool`. Channel backpressure is fail-closed with bounded timeouts for `file_open` and `exec`, and fail-open with drop logging for lower-priority telemetry.
- Exec-gate server (`pkg/control`): listens on a `0600` Unix domain socket in a `0700` directory. On each connection, `getPeerCred()` verifies the connecting process via Linux `SO_PEERCRED` (`cred.UID == os.Geteuid()`). The daemon ignores any client-supplied `SHA256` field, computes the executable hash daemon-side via `/proc/<peer_pid>/root/<clean_path>` (falling back to `<clean_path>` in the same mount namespace), and fails closed with `Deny` if the file cannot be opened and hashed.
- Temporal session scorer (`pkg/graph`): appends events to per-session graphs keyed by `pid-cgroup_id` and evaluates hard invariants plus a SQLite EMA baseline. Workspace confinement uses `pathWithinPrefix()` (`filepath.Clean` + path separator boundary), so `/home/u/project` never matches `/home/u/project-secrets` or `..` traversals. Additional rules flag `.git/config` and `.git/worktrees/` writes, configured high-risk binaries (`rm`, `wget`, `curl`, `nc`), and opt-in network egress (`AEGIS_FLAG_NET=1`), gated by a per-session+rule cooldown.
- Adjudication and cascade (`pkg/adjudicator`, `internal/proxy`): before sending telemetry to an LLM, `BuildPrompt()` caps field lengths, escapes control characters and quotes via `strconv.Quote`, neutralizes closing tags, and wraps untrusted process data in `<untrusted_telemetry>` delimiters. `pkg/adjudicator/ratelimit.go` enforces a fixed-window budget. `OpenAIAdjudicator` returns `AskUser` on network, HTTP, or JSON parse failures so provider outages cannot poison the kernel deny map. `RLMCascade` (`internal/proxy/cascade.go`) routes high-risk events to the flagship tier and fails closed (`Deny`) when no adjudicator tier is configured.
- Enforcement (`pkg/policy`): logs every verdict to `audit.jsonl`, persists denials to SQLite, writes 5-second approval tokens to `approved_exec_map`, and syncs path denials to `denied_paths_map`.

### Recall cache, policy translator, and experimental scaffolds

- Heuristic recall cache (`internal/memory/embed`, `internal/memory/episodic`): `exec` recall requires an exact match on path, argv, matched rule, and daemon-computed binary SHA-256 so a similar command or modified binary cannot inherit a prior `Allow`. Non-exec recall uses a 16-dimensional heuristic path-feature embedder (`HeuristicEmbedder`) with brute-force cosine similarity (threshold `0.95`) over float32 BLOBs in SQLite. This is a lightweight path-feature prototype, not semantic episodic memory; path normalization can map distinct paths to identical vectors.
- Cedar-subset translator (`internal/policy/cedar`): a partial regex-to-BPF denial translator supporting `binary_hash ==` and path `like` `forbid` rules, verified by mock evaluator unit tests and Cedar CLI schema checks. It is not a full or formally verified Cedar engine.
- Bandit scaffold (`internal/bandit`): an unintegrated simulated LinUCB scaffold with a documented reward-hacking audit (`internal/bandit/audit_report.md`). It is not wired into the live control plane or enforcement loop.
- PRM scaffold (`scripts/train_prm.py`): an experimental scikit-learn placeholder trained on 2 mined steps ($R^2 = -0.0029 < 0$). It is not used for any runtime decision.

---

## Threat model and security boundaries

Trusted computing base: the Linux kernel and BPF subsystem, the `aegisd` host daemon, its SQLite database, and the host operator.

Protected boundary: process trees running inside the Layer 0 container cgroup, mediated at `execve`/`execveat` (seccomp user-notify + `bprm_check_security`) and `file_open` (BPF LSM). The daemon verifies local Unix socket peers via `SO_PEERCRED` (`0600` socket), hashes executables daemon-side, enforces strict C JSON parsing of decisions, refuses global enforcement when `target_cgroup_map` is `0`, and delimits/escapes untrusted strings in LLM prompts.

Out of scope: Linux kernel exploits, container escapes that compromise host root, and syscalls not covered by the three attached BPF programs.

---

## Related work

- Tetragon, Falco, Tracee, and KubeArmor provide production Linux eBPF runtime observability and policy enforcement for containers and host workloads.
- AgentSight (`eunomia-bpf/agentsight`) correlates eBPF kernel telemetry with TLS-intercepted LLM API traffic to monitor AI agents without modifying agent frameworks.
- ActPlane (`arXiv:2606.25189`) implements programmable OS-level policy enforcement for agent harnesses using CO-RE BPF LSM hooks, an information-flow control DSL, and semantic feedback to the agent.
- Shirudo shares independent lineage in the eBPF and AI security space under a different threat model: Shirudo uses agents to generate eBPF shields for servers, whereas Aegis confines an untrusted coding agent inside a container.

---

## Limitations and future direction

> [!CAUTION]
> Aegis is a 1-week buildweek research prototype in maintenance mode. Do not deploy it as a standalone production security boundary.

Current technical limitations:

- Exec-gate TOCTOU window: `aegis-gate` pauses `execve` via `SECCOMP_USER_NOTIF_FLAG_CONTINUE`, and `exec_hash.bpf.c` captures `argv` at `tracepoint/syscalls/sys_enter_execve`. Between daemon-side hashing and kernel execution, a concurrent thread inside the container can swap an executable stored on writable `/workspace`. Binaries on the read-only rootfs do not share this window.
- 5-second non-consumed approval tokens: `approved_exec_map` keys on path and expires entries after 5 seconds without consuming them on first hit, because `bprm_check_security` can fire multiple times per `execve` (such as `#!` scripts). Another process in the same cgroup can execute the same path within that 5-second window.
- Observe-only network and deletion hooks: `socket_connect.bpf.c` logs IPv4 connections only (no IPv6, no kernel blocking). `lsm/path_unlink` and `lsm/path_rmdir` emit telemetry only and do not block deletions in the kernel.
- PID-reuse session IDs: `pkg/graph/scorer.go` keys sessions by `pid-cgroup_id` without process start time, so PID reuse in a long-lived container merges unrelated sessions.
- Unbounded session graphs and hardcoded wiring: `SessionGraph` slices grow without eviction for the lifetime of a session. Several daemon paths still carry hardcoded `repoID = 1` and static consolidation wiring from the 1-week sprint.
- Linear recall and mock-only CI evals: brute-force cosine search degrades linearly with case count, CI runners lack BPF-LSM kernels to test live enforcement, and EV1/EV2 default to `mock_adjudicator` rather than live frontier models.
- Unfinished learning components: `internal/bandit` is unintegrated and `scripts/train_prm.py` has only 2 mined training steps ($R^2 < 0$).

Why development stopped here: Aegis was built in a single 1-week OpenAI Buildweek sprint to test whether BPF LSM hooks, seccomp user-notify, and LLM adjudication could work together end to end. Closing the remaining gaps—eliminating the execve TOCTOU window via fd-pinned execution, enforcing single-use PID/inode-bound tokens, adding IPv6 and blocking network/unlink hooks, maintaining kernel compatibility across distributions, and running large-scale live-LLM red-team benchmarks—requires sustained kernel engineering and substantial API/compute budgets.

If dedicated engineering time and compute become available in the future, continuation work would focus on: (1) replacing path-based `SECCOMP_USER_NOTIF_FLAG_CONTINUE` with file-descriptor-pinned verification in `bprm_check_security`, (2) scoping approval tokens by `(tgid, inode, mtime)` with single-exec consumption, (3) enforcing IPv4/IPv6 egress and `path_unlink` rules in BPF maps, (4) keying sessions by `(pid, start_time_ns, cgroup_id)` with bounded ring windows, and (5) evaluating live local and frontier adjudicators against an independent multi-step exploit corpus.

---

## License, contributors, and citation

Aegis is licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Kernel eBPF note: the BPF C programs under `ebpf/*.bpf.c` are dual-licensed under `GPL-2.0-only OR AGPL-3.0-or-later` and keep `char LICENSE[] SEC("license") = "GPL";` so the Linux kernel BPF verifier continues to permit GPL-only BPF LSM helpers.

Contributors: Pundarikaksh Narayan Tripathi (`PundarikakshNTripathi`), Arnav Singh (`X3r0Day`), and Sameer Sharma (`sameersharmadev`).

See [CITATION.cff](CITATION.cff) or cite:

```bibtex
@software{Tripathi_Aegis_2026,
  author = {Tripathi, Pundarikaksh Narayan and Singh, Arnav and Sharma, Sameer},
  title  = {Aegis: eBPF LSM and Go Behavioral Governance Prototype for Sandboxed Coding Agents},
  year   = {2026},
  url    = {https://github.com/PundarikakshNTripathi/aegis},
  note   = {OpenAI Buildweek prototype; maintenance mode}
}
```
