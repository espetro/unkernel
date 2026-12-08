# unkernel upstreaming inventory and draft issues

Date: 2026-12-08
Purpose: fork-only review surface for deciding what to publish upstream. Nothing in this file has been opened upstream.

## 1. Scope answer

The deep-research report was explored broadly, but **not all recommendations were implemented**. Implementation so far covers only the section-13 declarative network-policy/audit sequence, packaged for fork review in [PR #1](https://github.com/espetro/unkernel/pull/1).

That partial implementation is consistent with the report's recommendation to ship narrow, measurable issue/PR pairs. The report intentionally marks several ideas as deferred, XXL, not worth doing, or ecosystem work rather than upstream-core work.

Fork limitation: GitHub Issues are disabled on `espetro/unkernel`, so these are copy-ready issue drafts in this review PR rather than open fork issues.

## 2. Implementation-ready upstream PR candidates

### 2.1 Declarative network policy/audit

Fork evidence: [PR #1](https://github.com/espetro/unkernel/pull/1), 11 commits, `pnpm typecheck` green and `pnpm test:net` 104/104 green in the authoring VM.

Recommended upstream split before opening upstream PRs:

| Upstream PR | Commits / content | Why split |
|---|---|---|
| `net: add declarative L4/DNS policies` | schema/evaluator, DNS/direct-IP enforcement, audit events, live replacement, worker plumbing | This is the v0 enterprise blocker and can be reviewed as the core contract |
| `net: add policy operations tooling` | OCSF L4/DNS export, diff/risk/export, proposals, tamper-evident audit | Useful but separable operations/SIEM layer |
| `net: add credential and TLS HTTP adapters` | plaintext credential injection, Node-only selective TLS termination, HTTP/1 policy, OCSF HTTP export | Higher-risk security surface; needs careful maintainer review |
| `net: harden HTTP path and loopback edge cases` | `0.0.0.0/8` guard and canonical-path fail-closed rules | Can ride with the relevant adapter PR, but call out explicitly |

Blockers before upstream publication:

1. Run real kernel boot/API tests on a machine with `vendor/build/bundle/unkernel.wasm`.
2. Run browser tests if maintainers expect them for worker-protocol changes.
3. Maintainer decision on strict canonical-path HTTP v1 semantics.
4. Maintainer decision on hostname-only TLS termination endpoint caveats.
5. Decide whether the large fork PR remains one proposal or is split as above.

### 2.2 Small correctness PRs against existing upstream issues

These do not need new upstream issues. They need implementation first, then PRs linked to the existing issues:

| Upstream issue | PR readiness | First PR scope |
|---|---|---|
| [#124](https://github.com/pithings/unkernel/issues/124) snapshot boot never settles | Not implemented | Make restore settle or reject deterministically; bounded-time repro and CLI exit test |
| [#177](https://github.com/pithings/unkernel/issues/177) snapshot memory retention | Not implemented | Release/copy retained references after commit/hold; RSS plateau test |
| [#197](https://github.com/pithings/unkernel/issues/197) fsync stalls every vCPU | Not implemented | Make disk flush completion asynchronous where semantics allow; max-stall benchmark |
| [#126](https://github.com/pithings/unkernel/issues/126) offline networking | Not implemented | Serializable offline/noop network mode with deterministic refusal in inline and worker modes |
| [#15](https://github.com/pithings/unkernel/issues/15) custom `NetBackend` in worker mode | Not implemented | Serializable backend spec plus explicit host callback/proxy capability id |
| [#44](https://github.com/pithings/unkernel/issues/44) Wisp half-close/DNS semantics | Not implemented | Narrow stream/parser fix with transcript fixtures |
| [#115](https://github.com/pithings/unkernel/issues/115) Landlock config | Not implemented | Enable `CONFIG_SECURITY`/`CONFIG_SECURITY_LANDLOCK`, measure overhead, document host/guest distinction |
| [#132](https://github.com/pithings/unkernel/issues/132) MCP server / Codex integration | Not implemented; likely ecosystem repo | Small MCP adapter over stable facade with policy/audit, outside kernel runtime |
| [#233](https://github.com/pithings/unkernel/issues/233) host-accelerated JS runtime | Not implemented; epic | First PR only measurement harness/adapter interface, no transparent routing |

## 3. Copy-ready new upstream issue drafts

The following are new issues worth opening upstream, ordered by priority. Each draft includes the first PR scope so it does not become an unbounded epic.

### 3.1 workerd-style asynchronous wakeup wedge

Title: `workerd-style Atomics.waitAsync wedge reproduction and fallback`

```markdown
## Summary

unkernel's worker/event-drive model can wedge in workerd-like serverless environments when asynchronous wakeup depends on `Atomics.waitAsync` behavior that is unsupported, incomplete, or observably different outside browsers/Node. This blocks credible serverless/edge deployment before networking or storage policy questions.

## First PR scope

Add a narrow reproduction harness and a guarded fallback or maintainer-approved cleaner fix, informed by the MIT-licensed computerplease/computer-made-of-pages wait/job-pump pattern. No control-plane rewrite and no Cloudflare product integration.

## Acceptance metrics

- workerd-style harness completes thousands of short sleeps/host-command wakes without frozen stats or missed wakeups;
- browser and Node regression tests remain unchanged or explicitly improved;
- added wakeup latency is measured and reported;
- failure modes surface deterministic errors rather than silent wedges.

## Observability

Counters/logs for fallback activation, wake latency distribution, missed/timeout wakeups, and completed host jobs.
```

### 3.2 Optional swap-enabled kernel variant

Title: `optional swap-enabled kernel build profile`

```markdown
## Summary

Long-running or memory-pressured guest workloads fail hard when the guest memory allocation is small. An optional kernel build profile with swap/zswap/zram support would make pause/resume and mostly-idle durable workloads more practical without changing the default kernel footprint.

## First PR scope

Add an optional config fragment/build profile analogous to computerplease: `CONFIG_SWAP`, `ZSWAP`, `ZRAM`, and suitable compression. Keep it out of the default build.

## Acceptance metrics

- a 64 MiB guest OOM reproduction completes or fails later with the profile enabled;
- kernel compressed/uncompressed size and boot memory overhead are reported;
- default build size/config is unchanged;
- documentation states the performance and security tradeoff.
```

### 3.3 Rewind/fork disk generations

Title: `immutable disk generations for rewind and workspace fork`

```markdown
## Summary

unkernel snapshots preserve memory/state, but durable agent workspaces also need cheap disk rewind and fork semantics. Immutable copy-on-write generations would enable templates, checkpoint/rewind, reproducible agent branches, and Bertie-like workspace products.

## First PR scope

Add immutable overlay generation semantics to the `CowDisk`/store abstraction. Keep the first implementation in-memory/file-backed only; no cloud object storage and no control plane.

## Acceptance metrics

- fork time and bytes copied/shared are reported;
- restore correctness after journal replay is covered;
- generation mismatch is refused deterministically;
- random-I/O reference tests pass;
- storage bytes by generation are observable.
```

### 3.4 Streaming snapshot encode/decode

Title: `streaming chunked snapshot encode/decode`

```markdown
## Summary

Current snapshot export/import requires large contiguous host-side allocations, making large-memory snapshots expensive and fragile. Chunked streaming encode/decode with a versioned manifest is required before snapshots become a durable-execution primitive.

## First PR scope

Replace one contiguous `encodeSnapshot` output allocation with a chunked/streaming writer and reader, plus a versioned manifest and strict format rejection.

## Acceptance metrics

- peak host memory for 512 MiB and 2 GiB snapshots;
- encode/decode wall time and restore time;
- chunk count/size distribution;
- corrupt/truncated/chunk-order rejection tests.
```

### 3.5 Content-addressed chunk-store port

Title: `content-addressed chunk-store port for disks and snapshots`

```markdown
## Summary

Disk generations, snapshot chunks, distro images, templates, and compiler artifacts all need the same storage properties: deduplication, cacheability, resumability, and backend portability. A small content-addressed chunk-store port would avoid baking one storage backend into the runtime.

## First PR scope

Define a minimal chunk-store interface plus conformance tests. Implement file/OPFS adapters first; leave R2/S3 examples outside core or behind examples.

## Acceptance metrics

- random-I/O conformance suite passes on all included adapters;
- dedup ratio and cache hit rate are measurable;
- cold/warm read MB/s are reported;
- storage bytes by generation/snapshot are observable.
```

### 3.6 Snapshot integrity and provenance

Title: `snapshot integrity, provenance, and trusted-input manifest`

```markdown
## Summary

Snapshots are trusted input: restoring one can control guest memory, kernel state, and subsequent host-mediated behavior. Before snapshots/templates are shared across users or control planes, unkernel needs integrity and provenance metadata while keeping network policy external to snapshot state.

## First PR scope

Add an optional signed/hash-protected provenance manifest and explicit trusted-input warnings. Keep unsigned local snapshots available only behind an explicit trust/compatibility path.

## Acceptance metrics

- restore rejects tampered or mismatched manifests;
- unsigned local snapshots behave according to an explicit documented trust mode;
- policy is not serialized into snapshot state;
- verification time and bytes/snapshot overhead are measured.
```

### 3.7 Productize WASI execution, phase 1

Title: `productize host-WASI execution phase 1`

```markdown
## Summary

`kwwasi` is already a major acceleration seam, but it is not yet a productized, measurable execution path. Phase 1 should make it explicit, diagnosable, cacheable, and testable without transparent workload routing.

## First PR scope

Add explicit opt-in CLI/API surface, browser/Node smoke matrix, module-cache metrics, structured failure codes, and snapshot-behavior documentation/tests.

## Acceptance metrics

- first and warm execution time;
- module-cache hit rate;
- memory use;
- failure-code coverage;
- snapshot behavior;
- browser support matrix.
```

### 3.8 Host-job pump/driver abstraction

Title: `host-job pump/driver abstraction for async host commands`

```markdown
## Summary

Serverless and client-side hosts need a disciplined way to run host commands as separately driven asynchronous jobs rather than wedging the kernel/event loop. The computerplease integration demonstrates a useful pattern that should be extracted or documented as a stable host-job pump/driver abstraction.

## First PR scope

Extract or specify the minimal host-job request/completion pattern, with a delayed-async-I/O fixture and no application-specific control plane.

## Acceptance metrics

- serverless-style host command completion without wedge;
- no regression in browser/Node harnesses;
- lines of duplicated integration code reduced or avoided;
- delayed completion, error, cancellation, and close fixtures pass.
```

### 3.9 Slim distribution profiles

Title: `slim distribution profiles and first-activation manifests`

```markdown
## Summary

The current package/download shape mixes core runtime, distro/media/demo assets, SMP, compiler payloads, and optional accelerators. Integrators need small profiled distributions and explicit first-activation byte budgets.

## First PR scope

Split optional SMP/media/dev/demo/compiler assets behind profile manifests and publish compressed/uncompressed first-activation measurements. Do not redesign the runtime architecture in the same PR.

## Acceptance metrics

- compressed/uncompressed bytes by profile;
- first-activation bytes;
- boot memory by profile;
- cache hit behavior;
- browser matrix for core/profile loading.
```

### 3.10 PR smoke CI and agent check router

Title: `PR smoke CI and agent check router`

```markdown
## Summary

unkernel's validation matrix is deep but expensive and partly manual. Agent-driven development needs a fast PR smoke lane plus a machine-readable router from changed files to the smallest useful checks.

## First PR scope

Add a fast static/unit/adapter smoke workflow and an `agent:check` command that emits exact check selections and machine-readable results. Do not replace the full release matrix.

## Acceptance metrics

- CI wall time;
- failure signal precision;
- cost per PR;
- agent time/tokens to first useful failure;
- coverage of changed-area routing fixtures.
```

### 3.11 Workload migration scanner alpha

Title: `workload migration scanner alpha`

```markdown
## Summary

Businesses evaluating unkernel need to know whether a package, binary, or container workload fits Linux/aarch64 emulation, host-WASI acceleration, Bolo, scriptc/pyscriptc compilation, or remote-native fallback. A scanner with coded diagnostics is the migration wedge.

## First PR scope

Static scan of package/binary/container inputs producing architecture/syscall/network/filesystem/compiler-fit diagnostics. Use stable coded output inspired by scriptc/pyscriptc diagnostics. No automatic rewriting.

## Acceptance metrics

- detection precision/recall on a fixture corpus;
- report generation time;
- actionable rewrite/routing hints;
- machine-readable schema version.
```

### 3.12 Remote-execution fallback SPI

Title: `remote-execution fallback service provider interface`

```markdown
## Summary

unkernel should be the main workspace surface where local execution fits, while unsupported browsers, x86-only binaries, sustained CPU, raw networking, stronger isolation, and GPU/heavy compute can route to remote native sandboxes. A stable fallback SPI avoids every integrator inventing a different split-brain API.

## First PR scope

Define the adapter interface for remote native sandboxes/microVMs. First implementation may be mock/manual; the important part is contract testing and explicit placement/audit events.

## Acceptance metrics

- same facade operations pass contract tests locally and remotely;
- placement decisions are logged;
- unsupported capabilities fail deterministically;
- no hidden fallback or silent workload movement.
```

## 4. Issues/PRs not worth opening upstream now

| Candidate | Recommendation |
|---|---|
| Guest process/binary network attribution | Do not open as implemented work. Open only as a design/research issue if maintainers want kernel/netstack attribution semantics; otherwise it invites false security claims |
| GraphQL/MCP/JSON-RPC/WebSocket protocol-aware L7 | Do not open yet beyond documenting demand. Needs body buffering/reassembly, conformance corpora, upgrade semantics, and redaction design |
| Native x86-64 frontend | Do not prioritize; XXL multi-year ISA maintenance commitment. Revisit only with measured demand |
| Generic GPU/vector offload | Not worth upstreaming as a general promise; only explicit accelerator APIs/libraries make sense |
| Per-process CRIU-like checkpointing | Defer. Whole-machine snapshots plus explicit continuation boundaries are the feasible near-term model |
| Browser-inside-browser / desktop showcase breadth | Demo/niche, not core upstream ROI |
| Broad distro-museum support | Prefer OCI/templates and curated aarch64 images |
| Full SaaS control plane | Not upstream core. Build ecosystem/control-plane adapters after stable ports exist |

## 5. Recommended publication order

1. Correctness blockers: #124, #177, #197, then offline/custom networking #126/#15.
2. New workerd wedge issue/PR.
3. Network policy v0 core, split from fork PR #1.
4. Optional swap profile and Landlock #115 if maintainers accept the security-model documentation.
5. Disk generations + streaming snapshots + chunk-store port, because they compose into durable execution.
6. WASI phase 1.
7. Agent smoke CI/check router.
8. Scanner/MCP/remote fallback as ecosystem-facing proposals.

## 6. Bottom line

The report is a research and sequencing artifact, not a commitment that every idea should become upstream code. The only implementation currently ready for fork review is the network-policy/audit branch in [PR #1](https://github.com/espetro/unkernel/pull/1). Everything else above is either a copy-ready upstream issue draft or an existing-upstream-issue implementation candidate.
