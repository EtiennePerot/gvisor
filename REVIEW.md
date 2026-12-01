# gVisor Code Review Guide

This document defines the review principles, adaptive review protocol, verification gates, risk tiers, and security standards for pull requests in [`gvisor/gvisor`](https://github.com/gvisor/gvisor).

gVisor is an application kernel in Go implementing a substantial portion of the Linux system call surface in user space. Because it forms a security boundary between untrusted sandboxed workloads and the host kernel, reviews prioritize **security, correctness, concurrency safety, and Linux compatibility**.

---

## 1. Core Principles

1. **Go deep first:** Read surrounding subsystem context, trace lock lifecycles and error paths end-to-end, verify Linux and RFC behavior, and report only findings backed by concrete code, trace, or test evidence.
2. **Calibrated skepticism:** If a change is small, coherent, and correct, approve plainly—never invent hypothetical issues. Block whenever there is a real correctness bug, Linux/RFC incompatibility, security regression, concurrency hazard, missing required test, or build breakage.
3. **Prefer structural enforcement over prose:** Require the type system, static analyzers (`+checklocks`, `+checkescape`, `nogo`), or tests over prose comments whenever possible.
4. **Zero noise on settled or unchanged changes:** Check current PR state and review threads first; never duplicate resolved feedback or re-review unchanged commits.

### Scope, Priority & Tone Guardrails

- **Direct technical phrasing:** State what the code does, the 1-sentence consequence when non-obvious, and the exact deletion, split, or replacement.
- **1–3 sentence inline budget:** Anchor inline comments to exact `+` `file:line` ranges (or PR-level for whole-change scope/description issues) with the concrete fix inline. No filler praise, moralizing, or meta-commentary.
- **Strict diff confinement & linter boundary:** Audit only `+` lines and their direct behavioral impact. Defer formatting, imports, and mechanical lint to `gofmt`, `goimports`, `clang-format`, `clang-tidy`, `buildifier`, `gazelle`, and `nogo`.
- **Structural defects before nits & zero-noise floor:** Prioritize architecture, control flow, boundary bugs, swallowed errors, concurrency, and vacuous tests over nits. Nested fallthrough error paths are `Minor`, not nits. Never polish code another finding deletes. If zero substantive findings remain (or only a single trivial stylistic nit), approve cleanly with zero nit comments.

---

## 2. Adaptive Code Review Protocol

Reviews scale sub-agent fan-out and context to the PR's risk tier and non-test diff size so review depth concentrates where defects and security hazards live without multiplying token usage on small or follow-up changes.

### Step 0: Pre-Flight Short-Circuit & Triage

Before spawning specialist reviewers:
1. **Check PR state:** Skip if closed, draft, already approved at current head, or unchanged (same head commit and no new comments/reviews since the prior review).
2. **Check merge & build readiness:** Verify merge cleanliness against `master` (`git merge-tree`) and check CI/DCO/lint status. If the branch has hard merge conflicts or fails a fast build/`nogo` check, report the blocker immediately rather than running a full fan-out.
3. **Classify risk tier & size (see [§3 Risk Tiers](#3-risk-tiers)):** Count non-test functional lines (`+`/`-`) and classify `Low`, `Medium`, or `High`.

### Adaptive Sub-Agent Fan-Out

| Profile | Review Passes (Parallel) | Security Context |
| --- | --- | --- |
| **Low-risk** (`Low` tier — docs, tests, benchmarks, `BUILD`, `+checklocks`, or small internal-only fixes) | **2 parallel reviewers** + **Gate 4**:<br>• **Combined checklist pass** (Reviews 1–3 + quick boundary check)<br>• **Unanchored catch-all pass** for cross-subsystem or unlisted issues | Confirm no isolation boundary is touched (do not load full `SECURITY.md`). |
| **Medium-risk** (`Medium`, ≤200 non-test lines) | **3 parallel reviewers** + **Gate 4**:<br>• **Pass A:** Correctness, Linux/RFC Parity, Tests & Architecture (Reviews 1 + 2)<br>• **Pass B:** Concurrency, Performance & Security (Reviews 3 + 4)<br>• **Unanchored catch-all pass** for cross-subsystem or unlisted issues | Load [`SECURITY.md`](SECURITY.md) for Pass B. |
| **High-risk or large** (`High`, or >200 non-test lines) | **5 parallel reviewers** + **Gate 4**: Reviews 1, 2, 3, 4 (dedicated Security), and an **unanchored catch-all pass** for cross-subsystem or unlisted issues. | Load [`SECURITY.md`](SECURITY.md) for Review 4. |

- **Coordinator synthesis (on-demand context):** The coordinator receives file stats, sub-agent findings, and Gate 4 results—not the full diff by default. When all passes report zero findings, synthesize directly. When findings exist, inspect only the cited `file:line` hunks to push back on ambiguous/conflicting findings and enforce Gates 1–3.
- **Model tiering (orchestration note):** Mechanical passes (Low-risk hygiene/description checks, diff/target discovery, and Gate 4 test execution) can run on faster, lighter models; reserve higher-reasoning models for Linux parity, concurrency/security, High-risk passes, and Coordinator synthesis.

---

### Review 1: Architecture, YAGNI, Naming, Comments & Description

- **Description & commit grounding:** PR description and commit message must match the diff, call out secondary behavior changes or bundled fixes, and carry a compatibility classification/rationale where applicable (`AGENTS.md`). If essential context is only in the PR body, ask to include it in the commit message (`CONTRIBUTING.md`).
  - Flag ungrounded safety/scale claims (`"thread-safe"`, `"guaranteed non-nil"`, `"bounded upstream"` when unenforced) (`Minor`), mechanical file-by-file diff recitations without root-cause motivation (`Minor`), and filler/hype openers (`"In this PR, we..."`, `"seamlessly"`) (`Nit`).
- **Size & sequencing:** Above **200 non-test lines**, check for natural seams to split into independently verifiable PRs (e.g., mechanical refactor first, behavior change + tests second); keep a focused bug fix together with its regression test.
- **Architecture & control flow:**
  - Flag split ownership, duplicate mechanisms, hand-synced lists, and dead fields/parameters/exports.
  - Flag single-implementation abstractions with no cross-package or external-I/O test seam (`Minor`), speculative flags/fallbacks (`Minor`), default-option parameters added solely to avoid updating in-repo callers (`Minor`), wheel reinvention over Go stdlib or `pkg/{sync,cleanup,usermem,safemem,buffer}` (`Minor`, respecting `CONTRIBUTING.md` `core`/`runsc` dependency rules), nested positive checks falling through to a distant error return instead of flat early guards (`Minor`), and dense side-effecting compound conditionals (`Minor`).
- **Naming & comments:**
  - Flag delta/iteration-coupled names (`NewParser`, `validateFixed`, `TestEdgeCase2`) (`Minor`), contextless comments referencing prior review rounds or callers (`Minor`), step banners / syntax narration (`Nit`), signature-repeating docstrings (`Nit`), unowned `TODO`s without `TODO(gvisor.dev/issue/...)` (`Nit`), and transient migration phrasing (`"Previously..."`) in steady-state docs (`Nit`).
  - **Comment keep-list:** Keep only (1) license/build/analyzer directives (`// +checklocks:...`, `// +checkescape`, `// +stateify savable`, `//go:nosplit`), (2) exported API contracts and non-checkable invariants, (3) Linux UAPI/public doc/RFC citations, and (4) non-obvious hardware/host-kernel/seccomp/tooling constraints. Replace lock-precondition prose with `+checklocks`.

### Review 2: Correctness, Error Integrity, Linux Parity & Tests

- **Linux ABI & RFC parity:** Application-visible behavior (syscalls, `errno` values/precedence, ABI structs, signals, wire behavior, `/proc`, `/sys`) must match Linux. Verify against public Linux documentation and RFCs, checking representation mismatches (e.g., flag `true` with value `0`, check ordering relative to permissions or sequence numbers). Encourage brief doc/RFC citations on subtle compatibility behavior.
- **Root-cause & error paths:** Confirm the root cause is fixed (not masked). Trace every early return, failure branch, and retry path to ensure refs (`IncRef`/`DecRef`), registrations, reservations, and mutations roll back cleanly (`pkg/cleanup`).
  - Flag silent error swallowing (`_ = err`), fabricated fallback values, and reachable `panic()` from untrusted/recoverable paths (`Blocking`).
  - Flag regex/substring parsing of structured data (JSON, YAML, Protobuf, ELF, `/proc` tables) in production (`Blocking`).
  - Flag unjustified `//nolint`, `+checklocksforce`, `+checklocksignore`, or `unsafe` casts missing narrowed scope, `_unsafe.go` naming (`CONTRIBUTING.md`), and safety rationale (`Minor`); redundant internal nil/empty checks on trusted contracts while **keeping all untrusted/external boundary checks** (`Minor`); and `error` returns used for routine optional lookup branching instead of `(val, ok)` (`Minor`).
- **Blast radius:** Verify the key safety invariant from code/callers/tests rather than prose. Check checkpoint/restore (`+stateify savable`, wire compat, `state:"nosave"`, `afterLoad`), `BUILD`/`//tools:defs.bzl`/`gazelle`/`amd64`+`arm64`/`pagesize_64k`/`core`+`runsc` dep rules, and semantic conflicts with recent `master`.
- **Test proportionality:**
  - **Linux-observable behavior:** Require C++ syscall tests in `test/syscalls/linux` running identically on `native` and `runsc_*` (with `SyscallSucceeds*`/`SyscallFailsWithErrno`), or `test/packetimpact` / `test/packetdrill` for wire-level network edge cases. Go unit tests do not substitute for application-observable syscall/VFS/ioctl/socket/`/proc`/`/sys` behavior. Gate undefined native-Linux behavior with `IsRunningOnGvisor()` when necessary.
  - **gVisor-internal features:** Use Go unit tests for internal data structures (`pgalloc`, `segment`, `buffer`) and real container integration tests (`runsc/container`) over mock-heavy unit tests for `runsc` CLI, lifecycle, C/R, and gofer integration.
  - Flag tautological/vacuous tests (stubbed return assertions, uncovered condition conjuncts, tests passing when the fix is reverted) (`Blocking`), mock soup (`>=10:1` setup to assertions) (`Minor`), hardcoded `time.Sleep`/`sleep()` synchronization (`Minor`), and 30+ line fixtures for trivial 1–2 line guards (`Minor`; never ask for dedicated tests on trivial guards).

### Review 3: Performance, Benchmarking & Concurrency

- **Hot paths & benchmarks:** Scrutinize syscall entry (`pkg/sentry/{kernel,syscalls/linux}`, `pkg/{usermem,safemem,safecopy,marshal}`), `platform`/`ring0`, `runsc/{boot,container,sandbox}` startup & Go `init()` (avoid startup syscalls/allocs), `pkg/state`, `pkg/tcpip`, `pkg/sentry/{vfs,fsimpl,mm,pgalloc}`, and `lisafs`/`gofer`.
  - Performance-motivated changes or non-obvious hot-path tradeoffs require interleaved `benchstat` before/after evidence (`n >= 16` or `p < 0.01`, matched flags/configs, Amdahl-plausible, no silent error short-circuits, accurate `b.StopTimer`/`b.StartTimer`, end-to-end relevance) without regressing unrelated workloads.
  - Audit for extra host syscalls, gofer RPCs, per-op heap allocs (`// +checkescape`), un-presized slices/maps, unnecessary checkpointed state (`state:"nosave"`), lock contention, sidecar size growth, and slow `ptrace`/`systrap` test iteration counts.
- **Concurrency & `checklocks`:** Require `+checklocks*` annotations on mutex-protected fields and lock-assuming functions; place unexported `mu`/`xxxMu` immediately above protected fields; prefer small refactors over `+checklocksforce`/`+checklocksignore`.
  - Trace full lock hierarchies across callers, callbacks, and `defer` LIFO stacks: confirm locks drop before callbacks/notifiers/blocking host I/O, wait-queue registration cannot lose wakeups or send on closed channels, and unlocked host I/O both pins the underlying FD/mapping against close/unmap and transitions in-memory state *before* unlocking.

### Review 4: Security & Isolation Boundaries (`SECURITY.md`)

Audit against [`SECURITY.md`](SECURITY.md) (attacker prerequisites: `Remote`, `SandboxUser`, `SandboxRoot`, `SandboxImage`, `SandboxSpec`, `RuntimeFlags`, `HostRoot`; impact taxonomy: beyond-sandbox `Escape`/`HostLeak`/`Exfil`/`Lateral`/`HostDoS`/`PeerDoS` and in-sandbox `InternalEsc`/`InternalRead`/`SelfDoS`/`Integrity`):

1. **Untrusted inputs:** Trace syscall args, user memory (`CopyIn`), user-mounted FS (`AllowUserMount`), untrusted images, remote packets/headers, checkpoint streams, OCI specs/annotations/env, and host/gofer responses.
2. **Hardening checklist:**
   - *Host syscalls & seccomp:* Flag new host syscalls, widened seccomp filters, added capabilities, or missing `O_NOFOLLOW`/`O_PATH`/`O_CLOEXEC`/`O_NOCTTY`/`RESOLVE_*`.
   - *Host FD & mapping lifecycle:* Verify validation, error-path `unix.Close`, and pinning across unlocked I/O.
   - *Path traversal & symlinks:* Require FD-anchored (`openat` + `O_NOFOLLOW`) traversal without following untrusted symlinks or `..`.
   - *Integer overflow & allocation bounds:* Check untrusted lengths, offsets, and `PageRoundUp` before arithmetic or allocation.
   - *Sentry `panic()` audit:* No new `panic(...)` reachable by untrusted syscalls, packets, or in-sandbox races.

---

### Four-Gate Verification Filter (Mandatory Before Finalizing)

Drop any candidate finding failing Gates 1–3 and verify Gate 4 before choosing a verdict:

1. **Gate 1 — Diff & Boundary Evidence:** Finding cites exact `+` `file:line` (or is PR-wide). Drop "redundant check" findings on untrusted/external boundaries (syscalls, `CopyIn`, network, checkpoint streams, OCI/CLI/config, gofer RPC, host I/O) or required cleanup.
2. **Gate 2 — Test Isolation Check:** Flagged mocks are genuinely vacuous/over-mocked, not necessary seams isolating external networks, host root/devices, or non-deterministic host kernel behavior.
3. **Gate 3 — Codebase Precedent & Split Independence:** Verify via sibling files/callers (`git grep`) that flagged abstractions, names, or options violate local conventions rather than matching gVisor idioms. Any proposed PR split must leave each slice buildable, testable, and invariant-preserving.
4. **Gate 4 — Real Test Execution (Batched & Scoped):** Run real `bazel test` / `make` targets covering affected `nogo`, unit, syscall (`--test_filter`), packetimpact/packetdrill, or container tests (or build/lint for doc-only PRs):
   - **Batch in one invocation:** Discover affected targets once (`BUILD` / `bazel query`) and run `nogo` + unit + filtered syscall targets together.
   - **Fail fast:** Stop immediately if `git merge-tree`, `bazel build`, or `nogo` fails and report the blocker.
   - **Scoped without-change revert check:** For bug fixes and behavior changes with new or modified regression tests, revert production hunks in an isolated git worktree and re-run **only the targeted new/modified test cases** (`--test_filter=<NewTest>`) to confirm they fail for the expected root-cause reason (skip the revert pass for refactors, docs, build/lint rules, preventive test-only PRs, or new-API tests that fail to compile without the new symbols). Flag as `Blocking` any test failing with the change or any new regression test passing without the production fix.

---

## 3. Risk Tiers

| Tier | Scope | Examples | Fan-Out & Depth |
| --- | --- | --- | --- |
| **Low** | Static-analysis annotations, docs, comments, tests, benchmarks, `BUILD` rules, or small internal-only fixes not altering security boundaries or Linux semantics. | `+checklocks`, test/benchmark fixes, docs, `BUILD` cleanups. | 2 parallel passes (combined Reviews 1–3 + unanchored catch-all) + Gate 4; confirm no isolation boundary affected. |
| **Medium** | Standard Sentry, VFS, filesystem, memory, netstack, C/R, or `runsc` lifecycle changes affecting observable behavior or resource management. | Overlay whiteouts, `tmpfs`/`pgalloc`, TCP recovery, `epoll`/`signalfd`, `procfs`/`sysfs`. | 3 parallel passes (A: Reviews 1+2, B: Reviews 3+4 + `SECURITY.md`, + unanchored catch-all) + Gate 4 *(escalate to 5-pass if >200 non-test lines)*. |
| **High** | Sandbox isolation boundaries, seccomp filters, `platform`/`ring0`, host device or FS passthrough, `unsafe` memory/serialization, or major hot-path architectures. | Seccomp rules, `directfs`/`gofer` host paths, `nvproxy` ioctls, `pkg/state` wire/graph, `systrap`/`kvm`. | 5 parallel passes (Reviews 1–4 + unanchored catch-all + full `SECURITY.md`) + Gate 4. |

---

## 4. Follow-Up Reviews & Summary Formatting

### Delta-Only Re-Review & Follow-Up Verification

Default to **1 Verification Agent (+ Gate 4)** fed only the delta (`git range-diff` for rebased/amended branches, `git diff` for incremental commits), open review threads, and prior findings—do not re-feed the full PR diff unless the delta touches new security-sensitive files or alters architecture (in which case escalate only the relevant specialist pass):

1. **Verify every prior finding:** Confirm each earlier item is fixed in code, declined with sound technical reasoning, or still outstanding—never silently drop unresolved items.
2. **Thread resolution honesty:** Flag as `Blocking` any thread marked resolved or `"Done"` with no functional fix at the cited lines; expect direct technical explanations for design/invariant questions.
3. **Audit new/changed lines:** Apply the protocol and Four-Gate Filter only to newly added or modified lines.

### Review Output Structure

- **Top-level summary:** Concise approval note when clean, or at most ~5 numbered high-level points without duplicating PR-description feedback. Include a 1–4 sentence `**Security:**` summary for Medium/High PRs.
- **Inline comments:** Anchor to `+` diff lines, ordered `Blocking` → `Minor` → `Nit`, obeying the 1–3 sentence budget and concrete fix rule in §1.
