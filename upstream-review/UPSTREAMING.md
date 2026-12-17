# unkernel upstreaming inventory and draft issues

Date: 2026-12-09; refreshed 2026-12-16 after upstream `d972500` merged the snapshot/terminal/sync/disk/JIT batch and the fork snapshot stack was rebased.
Purpose: fork-only review surface for deciding what to publish upstream. Nothing here has been opened upstream.

## 1. Scope answer

The deep-research report was explored broadly, but **not all recommendations should become upstream code**. Implementation is proceeding as narrow, measurable fork PRs. Several report items remain intentionally deferred, XXL, ecosystem work, or not worth doing.

Fork limitation: GitHub Issues are disabled on `espetro/unkernel`, so the issue text below is copy-ready rather than filed as fork issues.

## 2. Fork PRs ready for owner review

Recommended first upstream submission order, balancing exact upstream-issue fit, review size, business/ecosystem ROI, and regression risk:

1. [PR #14 — streaming snapshot encode/decode](https://github.com/espetro/unkernel/pull/14): exact match for open upstream issue #284, narrow memory/interface win, strong streaming evidence.
2. [PR #16 — workload migration scanner](https://github.com/espetro/unkernel/pull/16): exact match for open upstream issue #292, ecosystem/integration value, no runtime hot-path risk.
3. [PR #12 — asynchronous file-image flush with waiter ordering](https://github.com/espetro/unkernel/pull/12): still a high-value event-loop/performance candidate with a legacy-kernel ordering guard, but no longer the primary current-kernel correctness fix because upstream #340 now reports and waits for guest sync end. Frame it as asynchronous flush behavior plus backward-compatible fallback hardening, not as a competing correctness rewrite.
4. [PR #15 — dual-era MCP server](https://github.com/espetro/unkernel/pull/15): exact match for open upstream issue #132 and high agent-adoption ROI; now narrowed to the core server/read-only mounts/agent guide, with checkpoint/restore split into stacked [PR #86](https://github.com/espetro/unkernel/pull/86) so the core is easier to review.
5. [PR #81 — reproducible Alpine image](https://github.com/espetro/unkernel/pull/81): tiny supply-chain/reproducibility fix with byte-identical controlled rebuild evidence.

[PR #80 — browser timezone boot parameter](https://github.com/espetro/unkernel/pull/80) is no longer a first-wave candidate because upstream [pithings#330](https://github.com/pithings/unkernel/pull/330) now covers the same issue; hold it as a possible Alpine-zoneinfo follow-up only.

Do not lead with the broad network-policy, storage-generation, or sandbox-placement chains. They are strategically important but large enough that upstream review should start only after the small exact-issue PRs establish trust. Keep exact duplicates/backup branches out of upstream: PR #13 duplicates upstream #289; PR #10 is closed as a backup behind the broader upstream #155; PR #49 is behind upstream #288; PR #30 is behind the stronger approved upstream #52 and should not be submitted; PR #37 is closed as a backup because upstream #52 is clean/approved and the fork branch still depends on closed #30; it may become a complementary streaming-transfer follow-up after upstream #52 lands; PR #25 depends on the upstream #172 export decision; PR #3 overlaps upstream #331; PR #23 overlaps upstream #329; PR #80 overlaps upstream #330. Because upstream previously closed an apparently unattended automated submission, each publication needs explicit human ownership, context, and follow-through rather than batch-opening PRs. A reasonable second wave is the connectivity pair [PR #60](https://github.com/espetro/unkernel/pull/60) (local Wisp server, upstream #24) then [PR #78](https://github.com/espetro/unkernel/pull/78) (Wisp v2 password authentication, upstream #317). Multipart HTTP images should wait for upstream #329 rather than racing it.

| Fork PR | Upstream topic | Status and evidence |
|---|---|---|
| [PR #3 — net: add serializable offline backend](https://github.com/espetro/unkernel/pull/3) | [#126](https://github.com/pithings/unkernel/issues/126), safe offline restore | Closed as a duplicate/backup because upstream [pithings#331](https://github.com/pithings/unkernel/pull/331) directly implements the same offline backend/spec with strong validation. Our branch remains available as independent implementation/real-kernel evidence: 44/44 net tests; deterministic refusal measurement plus real-kernel network-snapshot restore validation in PR (offline restore boots, guest state survives, DNS SERVFAIL/direct TCP fails). Reopen only if #331 stalls or leaves a concrete gap |
| [PR #4 — test: route focused agent and PR checks](https://github.com/espetro/unkernel/pull/4) | New agent-smoke issue (draft 4.10) | First implementation slice. Post-rebase validation on upstream `d972500`: typecheck plus router tests 9/9; routed self-check selected only focused groups and passed in 1.825 s while keeping kernel/API integration an explicit manual gap |
| [PR #5 — net: add declarative L4/DNS egress policies](https://github.com/espetro/unkernel/pull/5) | New network-policy issue | Base of the split network-policy chain |
| [PR #6 — net: export policy audit events as OCSF](https://github.com/espetro/unkernel/pull/6) | New network-policy issue | Stacked on PR #5 |
| [PR #7 — net: add endpoint-scoped credential injection](https://github.com/espetro/unkernel/pull/7) | New network-policy issue | Stacked on PR #6 |
| [PR #8 — net: add policy diff and proposal tooling](https://github.com/espetro/unkernel/pull/8) | New network-policy issue | Stacked on PR #7 |
| [PR #9 — net: add tamper-evident policy audit exports](https://github.com/espetro/unkernel/pull/9) | New network-policy issue | Stacked on PR #8 |
| [PR #10 — net: add selective TLS HTTP policy termination](https://github.com/espetro/unkernel/pull/10) | New network-policy issue | Closed as a backup; do not publish in current form: upstream [PR #155](https://github.com/pithings/unkernel/pull/155) is a much more complete TLS-intercept implementation (CA install, TLS 1.3, handler, measurements). Reuse/review that first; retain only clearly distinct policy-integration deltas if it stalls |
| [PR #11 — net: proxy custom backends in worker mode](https://github.com/espetro/unkernel/pull/11) | [#15](https://github.com/pithings/unkernel/issues/15), worker custom `NetBackend` | Implementation-ready. Post-rebase validation on upstream `d972500`: typecheck/packaging-validated build, focused proxy/policy tests 22/22 and net tests 67/67 pass; round-trip measurements plus a rerun real-kernel worker-mode DNS/TCP/source/half-close validation in PR |
| [PR #12 — disk: flush file images off the vCPU thread](https://github.com/espetro/unkernel/pull/12) | [#197](https://github.com/pithings/unkernel/issues/197), fsync stalls | High-priority async-flush candidate with legacy-ordering hardening. Upstream [pithings#236](https://github.com/pithings/unkernel/pull/236) landed and was reverted because its flush waiter could resolve before the kernel consumed completion and finished journal writeback. Since then upstream [pithings#340](https://github.com/pithings/unkernel/pull/340) merged exact `wasm_sync_begin`/`wasm_sync_end` reporting, so the primary current-kernel correctness race is addressed upstream. PR #12 remains valuable for moving `fdatasync` off the vCPU/event-loop thread and for hardening the documented legacy-kernel fallback ordering. Refreshed on `97a7c02`: three-round 128 MiB benchmark event-loop lag improved from 53.7 ms synchronous to 0.4 ms asynchronous (wall 53.6 ms to 62.1 ms); focused FileDisk/requestSync tests 12/12 including failed-flush cleanup, and the branch no longer exports kwblk wire constants just for tests. Full block suite 63/64 with only the pre-existing `HttpBase` read-ahead race |
| [PR #13 — test: wait for the read-ahead request](https://github.com/espetro/unkernel/pull/13) | Test correctness prerequisite | Exact duplicate of upstream [pithings#289](https://github.com/pithings/unkernel/pull/289) (same `until` helper and read-ahead wait). Closed as a duplicate/backup; do not publish a competing upstream PR |
| [PR #46 — test: make vsock refusal injection deterministic](https://github.com/espetro/unkernel/pull/46) | Test reliability prerequisite | Removes a probabilistic vsock assertion observed failing once during validation; deterministic first/seventh-packet refusal preserves retry coverage. Post-rebase validation on upstream `d972500`: focused inline+worker test repeated 5/5 runs (10/10 instances), typecheck pass |
| [PR #14 — snapshot: stream encode and decode parts](https://github.com/espetro/unkernel/pull/14) | [#284](https://github.com/pithings/unkernel/issues/284), stream snapshot encode/decode | Exact match for the upstream issue and still a high-priority candidate. It has been semantically rebased across merged upstream #128 and strengthened on `dd98769`: version-2 fork-disk overlays now stream as record/zero-copy 4 KiB block views rather than being materialized as whole encoded overlays, streaming decode parses overlays incrementally within their declared lengths, browser session restore passes `Blob.stream()` directly, and malformed overlay lengths are rejected on bounded input. Validation: typecheck/web typecheck pass, stream tests 11/11 including zero-copy memory/overlay part checks and irregular overlay boundaries, focused overlay snapshot tests 12/12, full block suite 85/86 with only the pre-existing `HttpBase` race. Benchmarks on 2026-12-17: 64 MiB memory-only contiguous encode 54.5 ms retaining 64.0 MiB versus streaming/null-sink 0.9 ms with 0.1 MiB maximum part; 64 MiB memory plus 16 MiB overlay contiguous encode 76.2 ms retaining 80.1 MiB versus streaming/null-sink 8.4 ms with 0.1 MiB maximum part |
| [PR #15 — node: add a dual-era MCP server](https://github.com/espetro/unkernel/pull/15) | [#132](https://github.com/pithings/unkernel/issues/132), official MCP server | High-priority agent-integration candidate, now deliberately narrowed to the exact core request: dual-era protocol server, agent guide, secure owner-fixed defaults, and read-only host mounts. Checkpoint/restore is split into stacked PR #86. Post-split validation on upstream `d972500`: typecheck, 11/11 MCP lifecycle/security tests, packaging-validated build, CLI help, and benchmark medians 0.005 ms direct dispatch / 0.009 ms stdio round trip over 1000 zero-cost calls |
| [PR #86 — mcp: checkpoint and restore VMs](https://github.com/espetro/unkernel/pull/86) | Checkpoint/restore follow-up to PR #15 | Stacked on PR #15 in stack #87; keeps durable-execution scope out of the core #132 review. Owner-opt-in `--checkpoint-dir`, `snapshot({ commit })` durability semantics, active-command refusal, atomic owner-only checkpoint file replacement, and post-rename abort cleanup. Validation: typecheck, 18/18 MCP tests including file-store round trips, packaging-validated build, and real-kernel smoke restoring exactly `split-state\n` with a 15,336,912-byte checkpoint |
| [PR #16 — cli: add a workload migration scanner](https://github.com/espetro/unkernel/pull/16) | [#292](https://github.com/pithings/unkernel/issues/292), scan workloads for migration evidence | Exact upstream-issue match and one of the clearest candidates after PR #14. Post-rebase validation on upstream `d972500`: typecheck, 24/24 fixture tests and packaging-validated build pass, covering ELF/WASI/Node/TypeScript, lockfile transitive native evidence, FastAPI/Pydantic migration evidence, direct Dockerfile byte accounting, and Docker/OCI archive metadata; benchmark medians 52.97 ms for a 503-file TypeScript package and 24.13 ms for a streamed 64 MiB Docker archive |
| [PR #17 — sandbox: add explicit local and remote placement SPI](https://github.com/espetro/unkernel/pull/17) | New remote-fallback issue (draft 4.12) | Alpha implementation. Post-rebase validation on upstream `d972500`: typecheck/web typecheck/packaging-validated build, 13/13 contract tests, and a real bundled-kernel router/provider exec smoke with exact output; zero-cost router/audit overhead measurements in PR|
| [PR #48 — sandbox: derive placement from scan evidence](https://github.com/espetro/unkernel/pull/48) | New remote-fallback issue (draft 4.12) | Scanner/SPI bridge stacked on refreshed PR #17. Post-rebase validation: typecheck/web typecheck/packaging-validated build, 21/21 sandbox tests, deterministic route/fit mapping and audit-safe evidence; fresh scan-placement benchmark 0.71 µs/decision|
| [PR #18 — storage: add a content-addressed chunk-store port](https://github.com/espetro/unkernel/pull/18) | New chunk-store issue (draft 4.5) | Foundation implementation. 13/13 memory/file conformance tests; write/read/dedup and fsync-mode measurements in PR |
| [PR #62 — snapshot: store memory chunks content-addressed](https://github.com/espetro/unkernel/pull/62) | New streaming/chunked snapshot issue (draft 4.6) | Semantic checkpoint-storage slice stacked on PR #18. 18/18 chunk-store tests, typecheck and packaging-validated build pass; strict digest-verified manifests and memory/input/metadata round trips, including SharedArrayBuffer-backed real snapshot memory (copied only for WebCrypto hashing). Real 128 MiB base-shell snapshot stored 231 nonzero chunks/15.1 MiB in 125.0 ms and restored a guest marker byte-for-byte. Synthetic repeated-checkpoint benchmark: identical 16 MiB payload writes 0 new memory bytes; one-byte generation writes 64 KiB versus about 16 MiB whole-snapshot payload, while honestly disclosing continued hashing cost |
| [PR #64 — snapshot: parallelize chunk io](https://github.com/espetro/unkernel/pull/64) | New streaming/chunked snapshot issue (draft 4.6) | Performance slice stacked on PR #62. Bounded `{ concurrency }` (1-32, default 8) overlaps hashing/backend IO without changing manifest ordering, validation or dedupe semantics. 19/19 chunk-store tests, root/web typechecks and packaging-validated build pass. Three-run file-backend medians for 128 MiB memory/16 MiB nonzero payload: first save 135.1 ms sequential to 42.6 ms default (3.2x), identical save 50.6 ms to 10.3 ms (4.9x), one-byte checkpoint 53.1 ms to 12.8 ms (4.1x), digest-verified load 150.2 ms to 46.9 ms (3.2x) |
| [PR #69 — snapshot: compress chunk payloads](https://github.com/espetro/unkernel/pull/69) | New streaming/chunked snapshot issue (draft 4.6) | Optional compression slice stacked on PR #64. Schema 2 marks only payloads whose deflate form is smaller; raw schema-1 output remains default and readers enforce exact bounded decompression. 22/22 chunk-store tests, typecheck and packaging-validated build pass. Real 2 GiB base-shell snapshot benchmark: 43.94 MiB logical memory payload compressed to 4.60 MiB (89.5% reduction) with write/read throughput about 263/249 MiB/s versus 1026/733 MiB/s raw; benchmark verified restored memory byte-for-byte |
| [PR #63 — cli: checkpoint snapshots into chunk stores](https://github.com/espetro/unkernel/pull/63) | New streaming/chunked snapshot issue (draft 4.6) | CLI usability slice now stacked on PR #69. `{save-chunks=DIR}`/`{suspend-chunks=DIR}` write digest-verified chunks before atomically updating `DIR/latest`; `--restore-chunks` reads latest and `--restore-chunk-key` selects an older manifest. `--snapshot-compression deflate` is opt-in and auto-detected on restore. 23/23 chunk-store tests, typecheck and packaging-validated build pass; compressed real-kernel marker restore passed. Paired fresh 128 MiB Alpine checkpoints: raw 18.3 MiB/19,164,788 B usage in 127 ms versus deflate 3.6 MiB/3,856,305 B usage in 272 ms (about 80% fewer bytes for +145 ms). |
| [PR #47 — storage: add an OPFS chunk backend](https://github.com/espetro/unkernel/pull/47) | New chunk-store issue (draft 4.5) | Browser/OPFS adapter slice stacked on PR #18. 19/19 chunk-store tests including 6 File System API model tests; torn chunks fail safe and are repairable; 5/5 rewrite chunks reused with 0 bytes written; framing exactly 16 bytes/chunk (0.0015% at 1 MiB); browser validation intentionally not run |
| [PR #40 — storage: add an HTTP object chunk backend](https://github.com/espetro/unkernel/pull/40) | New chunk-store issue (draft 4.5) | Object-storage portability slice stacked on PR #18. 20/20 conformance tests against a real local HTTP object endpoint; redacted errors, object-key layout, missing-write refusal, custom headers/fetch coverage; loopback adapter measurements in PR (not cloud throughput) |
| [PR #19 — disk: add copy-on-write overlay generation chains](https://github.com/espetro/unkernel/pull/19) | New disk-generations issue (draft 4.3) | Universal immutable-chain semantics. 11/11 focused tests; root/web typechecks and packaging-validated build pass |
| [PR #20 — disk: add file-backed overlay generation catalogs](https://github.com/espetro/unkernel/pull/20) | New disk-generations issue (draft 4.3) | File-backed persistence/catalog implementation stacked on PR #19. 21/21 focused tests; synced/unsynced write, durable fork, read and dedup measurements in PR |
| [PR #21 — snapshot: add verified restore provenance digests](https://github.com/espetro/unkernel/pull/21) | New snapshot-provenance issue (draft 4.6) | Foundation implementation stacked on PR #14. Rebased across upstream version-2 fork-disk snapshots: the structural digest now binds ordered disk-overlay bytes as well as header/input/chunk content. Post-rebase validation on `f949768`: typecheck pass, provenance tests 7/7 including overlay tamper rejection, stream tests 11/11, and 64 MiB digest generation 37.0 ms with verified streaming restore overhead +13.5 ms |
| [PR #22 — kernel: make bundled kernel fetch caching configurable](https://github.com/espetro/unkernel/pull/22) | [#272](https://github.com/pithings/unkernel/issues/272), bundled-kernel cache revalidation | Closed superseded: upstream implemented `kernelFetch` cache control and closed #272 |
| [PR #23 — disk: serve multipart HTTP images](https://github.com/espetro/unkernel/pull/23) | [#228](https://github.com/pithings/unkernel/issues/228), one HTTP disk as several files | Closed as a duplicate/backup because upstream [pithings#329](https://github.com/pithings/unkernel/pull/329) directly implements the same feature with fresh API/integration validation. Our branch remains available as independent evidence after rebasing across upstream #271: typecheck pass, 56/56 block tests, multipart benchmark green; distro-spec, prefetch/background and boundary-read coverage plus real Alpine multipart distro boots inline+worker in PR. Reopen only if #329 stalls or if cache-turn/prefetch integration remains a concrete upstream gap |
| [PR #24 — cli: size newly created data disks](https://github.com/espetro/unkernel/pull/24) | [#119](https://github.com/pithings/unkernel/issues/119), `--disk-size` for new data images | Overlaps upstream [PR #174](https://github.com/pithings/unkernel/pull/174), an exact `--data-size` implementation with maintainer-facing validation. Do not publish ours unless that PR stalls/rejects the approach; ours can then serve as an alternative with real-kernel growfs evidence |
| [PR #25 — ws: add a browser-shaped guest client facade](https://github.com/espetro/unkernel/pull/25) | [#169](https://github.com/pithings/unkernel/issues/169), browser-compatible guest WebSocket client | Partly overlaps upstream [PR #172](https://github.com/pithings/unkernel/pull/172), which exports the existing `websocketOver` client. Our browser-shaped facade remains a distinct follow-up if maintainers want constructor/events/readyState compatibility, but publication should wait for or explicitly build on the export decision |
| [PR #26 — snapshot: add CLI provenance trust policy](https://github.com/espetro/unkernel/pull/26) | New snapshot-provenance issue (draft 4.6) | CLI trust-policy slice stacked on PR #21. Post-rebase validation on `015fbea`: typecheck pass and provenance/file tests 10/10, including a tampered streamed snapshot rejected through the manifest digest. Real-kernel verified suspend/restore and wrong-digest refusal evidence remains recorded in the PR |
| [PR #27 — wasi: measure module cache reuse](https://github.com/espetro/unkernel/pull/27) | New WASI-productization issue (draft 4.7) | Observability slice. 3/3 focused cache tests; direct-compile versus cache-hit measurements in PR; no behavior/cache-policy change |
| [PR #33 — wasi: structure program failure taxonomy](https://github.com/espetro/unkernel/pull/33) | New WASI-productization issue (draft 4.7) | Failure-taxonomy slice stacked on PR #27. 10/10 focused WASI tests; stable `KWASI_*` stderr codes plus structured rejection/failure counters; packaging-validated build evidence in PR |
| [PR #28 — disk: collect garbage from file overlay generations](https://github.com/espetro/unkernel/pull/28) | New disk-generations issue (draft 4.3) | Lifecycle/reclaim slice stacked on PR #20. 38/38 focused storage tests; strict corrupt-catalog refusal; scan/reclaim/delete measurements in PR |
| [PR #29 — disk: compact file overlay batch checkpoints](https://github.com/espetro/unkernel/pull/29) | New disk-generations issue (draft 4.3) | Batch-checkpoint compaction slice stacked on PR #28. 41/41 focused storage tests; open median improved 3.66 ms to 0.12 ms in the PR benchmark; GC composition measured |
| [PR #30 — sdk: add guest file transfer helpers](https://github.com/espetro/unkernel/pull/30) | [#41](https://github.com/pithings/unkernel/issues/41), upload/download files in the guest | Closed as a duplicate/backup; do not publish: upstream [PR #52](https://github.com/pithings/unkernel/pull/52) is a much more complete buffered transfer implementation (atomic modes, cancellation, permissions, large test matrix). Reposition only the streaming memory-boundary delta after that PR's disposition |
| [PR #31 — test: cover overlay generations with random differential IO](https://github.com/espetro/unkernel/pull/31) | New disk-generations issue (draft 4.3) | Validation hardening stacked on PR #29. 44/44 focused storage tests; 360 deterministic random saves, 27 forks, compaction/GC/reopen composition and validation-cost measurements in PR |
| [PR #32 — disk: flatten file overlay generation chains](https://github.com/espetro/unkernel/pull/32) | New disk-generations issue (draft 4.3) | Chain-depth flattening slice stacked on PR #31. 46/46 focused storage tests; 32-generation reopen median improved 5.10 ms to 0.14 ms with zero copied chunk objects in the PR benchmark |
| [PR #34 — disk: open data disks from file generation catalogs](https://github.com/espetro/unkernel/pull/34) | New disk-generations issue (draft 4.3) | Node data-disk/CLI integration slice stacked on PR #32. 37/37 focused storage tests; self-contained template seeding, worker-crossing spec, seed/reopen/write-flush measurements, and real base-shell boot/write/reboot/read and snapshot ephemeral-write validation in PR |
| [PR #36 — kernel: cache verified SMP kernel derivations](https://github.com/espetro/unkernel/pull/36) | [#43](https://github.com/pithings/unkernel/issues/43), host-side SMP derivation | Host-side repeated-SMP derivation cache. Post-rebase validation on upstream `d972500`: typecheck/web typecheck/packaging-validated build, kpatch tests 6 pass/3 artifact-skipped, fresh verified-hit median 30.0 ms versus miss 147.1 ms, and two real 2-CPU boots exact-output pass with one cache hit|
| [PR #49 — kernel: expose SMP bring-up timing](https://github.com/espetro/unkernel/pull/49) | [#283](https://github.com/pithings/unkernel/issues/283), first spawn waits for deferred CPU bring-up | Host-side evidence/configuration only, not a competing #283/#288 root fix. Post-rebase validation on upstream `d972500`: typecheck/web typecheck/packaging-validated build and propagation tests 3/3. Fresh post-#323 four-CPU five-round medians on the local full SMP-capable kernel with data-disk template: 500 ms deferred, 458 ms boot, 418 ms first-idle versus 714/557/461 pre-#323, so upstream improved the baseline but mode choice still matters in this controlled reproduction. Open upstream #359/#363 can change the scheduler baseline|
| [PR #50 — test: measure stock guest Node.js runtime cost](https://github.com/espetro/unkernel/pull/50) | [#233](https://github.com/pithings/unkernel/issues/233), host-accelerated JavaScript runtime | Measurement-harness slice. Fresh post-#323 evidence on a locally built upstream `d972500` UP-only kernel: first-use install+version 9.0 s; warm Node startup median 1318 ms vs 25.4 ms host (52.0x); integer workload wall 40.0x and in-process 12.0x; `--jitless` made the hot integer loop 6.3x slower in-process. `/bin/true` baseline isolates process/vsock overhead. `UNKERNEL_TEST_KERNEL`/`UNKERNEL_TEST_DISTRO` make the comparison reproducible. No runtime behavior change |
| [PR #52 — jit: detect blocked synchronous wasm compilation](https://github.com/espetro/unkernel/pull/52) | New workerd/serverless issue (draft 4.1) | Narrow correctness/performance slice after real workerd reproduction. Post-rebase validation on upstream `d972500`: typecheck/packaging-validated build and JIT tests 3/3; blocked synchronous codegen is detected once instead of failing every hot block. Real workerd boot evidence remains in PR; cross-invocation persistence remains explicitly unsolved|
| [PR #71 — cli: checkpoint chunk snapshots periodically](https://github.com/espetro/unkernel/pull/71) | New streaming/chunked snapshot issue (draft 4.4/4.5) | Operational checkpointing slice stacked on PR #63/#69. Opt-in `--checkpoint-chunks DIR --checkpoint-interval SECONDS` writes digest-verified content-addressed checkpoints and atomically updates `DIR/latest`; overlapping ticks are skipped rather than queued. Real 2 GiB base-shell validation completed three one-second checkpoints: first 43.4 MiB/694 nonzero chunks in 272 ms after a 28 ms park/copy, then only 2.4 MiB/39 chunks and 2.2 MiB/35 chunks, demonstrating incremental dedupe. 23/23 chunk-store tests, typecheck and packaging-validated build pass |
| [PR #72 — cli: collect snapshot chunk garbage](https://github.com/espetro/unkernel/pull/72) | New streaming/chunked snapshot issue (draft 4.4/4.5) | Operational GC slice stacked on PR #71. `unkernel snapshot-gc` roots traversal at `latest` plus explicit keep manifests, removes only unreachable recognized chunk objects, preserves unknown files, refuses rootless deletion, and serializes writers/collection through an atomic fail-closed host lock with narrow stale-pid recovery. 18/18 focused tests, typecheck pass; compressed schema-2 reachability, lock contention, dry-run/delete, keep roots and unknown-file preservation covered. Ordinary reads intentionally remain lock-free; callers retaining non-latest keys use `--keep` |
| [PR #66 — core: add a host-job pump for host commands](https://github.com/espetro/unkernel/pull/66) | New host-job pump issue (draft 4.8) | Portable serverless/client-side host-command driver. Post-rebase validation on upstream `d972500`: typecheck/web typecheck/packaging-validated build, unit tests 11/11, and real kwcmd test pass with launch/run separation; real workerd smoke evidence remains in PR. Explicit isolate-local boundary retained|
| [PR #53 — docs: distinguish unkernel from library unikernels](https://github.com/espetro/unkernel/pull/53) | [#25](https://github.com/pithings/unkernel/issues/25) | Documentation-only terminology clarification, rebased onto `d972500`; diff-check clean |
| [PR #54 — test: measure stock guest curl latency](https://github.com/espetro/unkernel/pull/54) | [#194](https://github.com/pithings/unkernel/issues/194) | Measurement-harness slice. Fresh post-#323 evidence on a locally built upstream `d972500` UP-only kernel: warm curl startup 3.9x host, loopback HTTP curl-internal TTFB 3.5x but only 2.1 ms median, public HTTPS TTFB 287.3 ms guest vs 85.2 ms host. The TLS/userland-CPU interpretation is unchanged after the JIT series. `UNKERNEL_TEST_KERNEL`/`UNKERNEL_TEST_DISTRO` make the harness reproducible; no runtime behavior change |
| [PR #55 — test: benchmark S3 object chunk stores](https://github.com/espetro/unkernel/pull/55) | external generation storage object-backend validation | Measurement-harness slice stacked on [PR #51](https://github.com/espetro/unkernel/pull/51). LocalStack S3 SigV4/ListObjectsV2 validation: 16 MiB writes 72.4 MiB/s, verified reads 117.8 MiB/s, dedup rewrite 78.8 ms, cleanup verified independent of the implementation |
| [PR #56 — test: cover console command history keys](https://github.com/espetro/unkernel/pull/56) | [#104](https://github.com/pithings/unkernel/issues/104) | Regression-evidence slice. Current base shell already supports Up/Down history when standard ANSI bytes reach it; real-kernel test passes inline, shared-worker and message-worker. Browser wterm mapping remains unverified because browser tests are not run unless asked |
| [PR #57 — cli: add a cached npm update check](https://github.com/espetro/unkernel/pull/57) | [#55](https://github.com/pithings/unkernel/issues/55) | Conservative implementation: explicit `--update-check`, packaged interactive background check at most daily, source/noninteractive auto-check disabled, opt-outs, fail-closed cache/network behavior. Fresh-cache cost 0.0097 ms median; real packed-package npm registry validation passed. Rebased onto `d972500`; typecheck, packaging-validated build, and update-check tests 6/6 pass |
| [PR #58 — docs: add a built with unkernel section](https://github.com/espetro/unkernel/pull/58) | [#63](https://github.com/pithings/unkernel/issues/63) | Business/ecosystem documentation. Eleven verified projects across Nix playgrounds, browser VMs, networking labs, OCI containers, coding-agent sandboxes, browser-hosted versioned filesystem Workspaces, Yocto images and agent tool backends; derived-but-no-longer-embedding go-unkernel/roomette deliberately omitted. Rebased onto `d972500` and squashed to one reviewable commit |
| [PR #59 — web: add confirmed external try links](https://github.com/espetro/unkernel/pull/59) | [#1](https://github.com/pithings/unkernel/issues/1) | High business/adoption ROI. Confirmed `unkernel.json` execution with strict schema validation, pinned downloads, launcher reuse, aarch64-first plus qemu-user fallback, real jq measurements and README schema documentation. Rebased onto `d972500`; root/web typecheck, try-spec tests 7/7, and packaging-validated build pass. Browser click-through explicitly unvalidated because browser tests are not run unless asked |
| [PR #60 — net: add a local Wisp server](https://github.com/espetro/unkernel/pull/60) | [#24](https://github.com/pithings/unkernel/issues/24), local-network-access server | High connectivity/business ROI. Dependency-free local Wisp v1 server plus `unkernel wisp-server`, tokenized loopback endpoint, TCP credit flow control, UDP datagram preservation and close-reason mapping. Post-rebase validation on upstream `d972500`: 64/64 net tests including 5/5 local-server tests, typecheck and packaging-validated build pass; loopback medians 0.067 ms versus 0.021 ms direct for 1 KiB echo and 40.1 ms versus 4.7 ms direct for 8 MiB echo; real base-shell kernel fetched `lna-ok` through the guest network, and a worker-mode real-kernel regression now downloads a deterministic 4 MiB payload through the local server with matching in-guest sha256 in about 3.4 s. Browser tests not run; README now documents the local-server flow and the unavailable-server diagnostic now tells users to check connectivity or configure another Wisp server |
| [PR #73 — net: make Wisp offline diagnostics actionable](https://github.com/espetro/unkernel/pull/73) | [#299](https://github.com/pithings/unkernel/issues/299), first-use network failure diagnostics | Tiny high-ROI diagnostic split-out: an unavailable Wisp server now tells users to check connectivity or configure another server instead of leaving a bare failure. Rebased onto `d972500`; typecheck and `pnpm test:net` 59/59 pass. Intended as the smallest upstream piece of the #299 reliability cluster |
| [PR #74 — guest: retry first-use shim downloads](https://github.com/espetro/unkernel/pull/74) | [#299](https://github.com/pithings/unkernel/issues/299), opencode first-use download failure | Small resilience implementation. One truncated first-use shim download is retried by default while preserving checksum verification. Rebased onto `d972500`; typecheck, packaging-validated build, focused shim tests 2/2, and distro-fetch tests 6/6 pass. Does not claim the reporter's network root cause |
| [PR #75 — cli: race comma-separated Wisp servers](https://github.com/espetro/unkernel/pull/75) | [#299](https://github.com/pithings/unkernel/issues/299), Wisp failover | Small CLI exposure of existing browser behavior: `--net-wisp URL[,URL...]` races multiple endpoints and fails closed on an empty list. Rebased onto `d972500`; focused net tests 2/2, `pnpm test:net` 60/60, root/web typechecks, packaging-validated build, and invalid-input CLI smoke pass |
| [PR #76 — disk: expose HTTP image fetch controls](https://github.com/espetro/unkernel/pull/76) | HTTP image performance/control topic | Small SDK/spec surface for the already implemented `HttpBase` prefetch/background/read-ahead controls through HTTP disk specs and `openDistroDisk`. Rebased onto `d972500`; typecheck, web typecheck, packaging-validated build, and block tests 87/87 pass. Useful for large-image and static-host tuning without changing defaults |
| [PR #78 — net: negotiate Wisp v2 password authentication](https://github.com/espetro/unkernel/pull/78) | [#317](https://github.com/pithings/unkernel/issues/317), authenticated self-hosted Wisp | High connectivity/security ROI stacked on PR #60. Client/server v2 password negotiation, explicit unsupported key-auth refusal, v1 compatibility, and CLI `--auth`. Post-rebase validation on `d972500`/refreshed PR #60: typecheck and Wisp auth/negotiation tests 10/10; real released-kernel smoke booted through an authenticated local v2 tunnel, fetched exact `WISP_AUTH_OK` content from inside the guest with `WISP_RC:0`, and logged a v2 handshake |
| [PR #79 — cli: overlap worker startup with kernel compile](https://github.com/espetro/unkernel/pull/79) | cold-start performance | Host-startup overlap implementation. Post-rebase validation on upstream `d972500`: typecheck/packaging-validated build, wasm-section/kpatch tests 8 pass plus 3 environment-dependent skips, and real-kernel inline/worker/2-CPU CLI smokes pass; startup-phase overlap measurement remains in PR|
| [PR #80 — guest: boot the page's machines in the browser's time zone](https://github.com/espetro/unkernel/pull/80) | [#320](https://github.com/pithings/unkernel/issues/320), guest timezone | Closed as a duplicate/backup because upstream [pithings#330](https://github.com/pithings/unkernel/pull/330) includes the same page-to-guest `kw.tz` flow and guest-preservation rule. Our remaining differentiated candidate is Alpine libc timezone support through packaged zoneinfo; upstream intentionally leaves Alpine libc on UTC while relying on ICU/readlink behavior. Reopen only if reviewers explicitly want that Alpine delta despite its image-size cost |
| [PR #81 — guest: make the Alpine image reproducible](https://github.com/espetro/unkernel/pull/81) | [#370](https://github.com/pithings/unkernel/issues/370), Alpine image reproducibility | Tiny supply-chain/reproducibility fix: remove apk's wall-clock/host-dependent install log from the staged image. Post-rebase validation on upstream `d972500`: two consecutive erofs-only Alpine builds were byte-identical in both tar stream (`7b70297f...`) and erofs (`a6e9732c...`), with no `var/log/apk.log`; typecheck and distro tests 35 passed/1 skipped |
| [PR #84 — net: filter relay UDP in worker specs](https://github.com/espetro/unkernel/pull/84) | [#341](https://github.com/pithings/unkernel/issues/341), worker-side UDP port refusal | New narrow exact-issue candidate, deliberately independent of the broad network-policy chain. Serializable `direct`/`wisp` backend specs support `udp: false`, `denyPorts` and exhaustive `allowPorts`; denial happens in `NetStack.udpInput()` before a backend/Wisp stream opens. Validation: typecheck pass, net tests 49/49, packaging-validated build pass, and a real-kernel worker-mode Wisp regression passed (`udp:1.1.1.1:123` opened, `udp:1.1.1.1:53` never did) |
| [PR #85 — web: harden preview shim and profile rendering](https://github.com/espetro/unkernel/pull/85) | [#353](https://github.com/pithings/unkernel/issues/353), preview-shim ReDoS and profile-page HTML injection | New narrow exact-issue security hardening candidate. Replaces nested-comment regex sniffing with a linear scanner and escapes profile benchmark strings before `innerHTML`. Validation: web typecheck pass, Node web tests 8/8, web build pass, controlled 22-repetition adversarial scan median improved 33.903ms to 0.056ms |
| [PR #88 — kernel: support k3s network policy configuration](https://github.com/espetro/unkernel/pull/88) | [#347](https://github.com/pithings/unkernel/issues/347), k3s NetworkPolicy and legacy iptables | New config-only exact-issue candidate in `kw_smp.config`: ipset hash:ip/hash:net, set/physdev/multiport matches, NFLOG, and legacy filter/nat/mangle tables with xt limit. Controlled before/after cost: SMP `vmlinux32.wasm` +122,914 bytes raw/+35,961 gzip, no new imports, 8 KiB less memory available after a 2 GiB boot, +3.971 ms median guest time to `/init` across three 2-CPU boots with wall time unchanged around 3.4 s. Real Alpine 3.24 probes: all target ipset/iptables-nft/iptables-legacy operations return 0 after the change and fail with the expected missing ipset/xt_set/legacy-table errors before it. Its legacy `IP_NF_FILTER` and xt `limit` overlap also completes the remaining current-main #130 ufw gap because upstream already has `NFT_LIMIT`/`XT_TARGET_LOG`. Explicitly not a full k3s cluster conformance claim |
| [PR #89 — net: let hosts set kwnet MTU and offloads](https://github.com/espetro/unkernel/pull/89) | [#234](https://github.com/pithings/unkernel/issues/234), host-controlled kwnet MTU and netif capabilities | New exact-issue candidate with an explicit backward/forward-compatible init word. Raw frame transports and serializable NetStack specs can set MTU plus SG/TX-checksum/TSO/RX-checksum capabilities. Validation: typecheck, net tests 46/46, packaging-validated build, UP and SMP kernel builds, deterministic patch export, real Alpine before/default/all-off ethtool evidence (including apk success with all offloads disabled), and SMP boot. Cost: UP `vmlinux32.wasm` +135 bytes raw/+101 gzip, imports unchanged at 86 |
| [PR #61 — sdk: add a host-accelerated Node.js command](https://github.com/espetro/unkernel/pull/61) | [#233](https://github.com/pithings/unkernel/issues/233), host-accelerated JavaScript runtime | Trusted-workspace escape hatch only, not a claimed #233 solution. Refreshed post-#323 measurement on upstream `d972500`: hostNodeCommand startup 40.1x and integer wall 30.6x faster than stock guest Node, with only 6-13 ms transport/adapter overhead and 12.0x in-process cost removal; `UNKERNEL_TEST_KERNEL`/`UNKERNEL_TEST_DISTRO` now pin benchmark artifacts. Validation: typecheck, host-node tests 5/5 including POSIX process-tree cleanup, packaging-validated build, and real base-shell 9p/kwcmd smoke exact-output pass; architectural caution and kwnode comparison stay in the PR body|
| [PR #67 — test: measure package activation byte profiles](https://github.com/espetro/unkernel/pull/67) | Slim distribution/modularity topic | Measurement-harness disposition evidence refreshed against a locally built post-#323 `d972500` kernel with the SMP patch and data-disk template (`12a3b31c`). Dist payload 17.800 MiB raw/6.447 MiB gzip; browser first boot 14.643 MiB raw/5.435 MiB gzip versus 14.428/5.300 before, so payload did not shrink after the JIT series. Kernel remains dominant at 89.3% raw and 91.6% gzip of browser first boot, while already-lazy GL+Vulkan assets are 10.1% of package gzip bytes. Indicates optional-asset splitting has limited first-activation ROI; meaningful slimming must start with kernel payload slicing, not JS/media rearrangement |
| [PR #68 — test: measure kernel payload composition](https://github.com/espetro/unkernel/pull/68) | Slim distribution/modularity topic | Kernel-side measurement-harness slice refreshed against a locally built post-#323 `d972500` kernel with the SMP patch and data-disk template (`12a3b31c`). Executable code 7.169 MiB raw/2.617 MiB gzip (52.6% of per-section gzip), SMP patch 2.164/0.942 MiB (18.9%), base initramfs 1.829/1.024 MiB (20.6%), linear-memory data 1.531/0.232 MiB (4.7%), bundled data disk 0.017/0.013 MiB (0.3%). Identifies lazy/external SMP delivery and kernel code/config reduction as the meaningful first slimming candidates; initramfs uncompressed storage is a deliberate boot-latency tradeoff documented by kernel/build.sh |
| [PR #70 — test: measure sched_yield host wall cost](https://github.com/espetro/unkernel/pull/70) | [#291](https://github.com/pithings/unkernel/issues/291), `sched_yield()` cost | Measurement-only harness; no runtime fix. Fresh post-#323 SMP-capable local-kernel medians: forced two-thread CPU0 contention is 1.16–1.25x native, not the reported 25–85x; `clock_gettime` is 7.18–7.85x native; the independent umkaos-shaped full-output loop is 2.89–3.34x native to stdout and 4.79–5.68x to `/dev/null`; integer user code is 2.44–2.46x native. An external pre-#323 `umkaos` cross-check matches the direction but still does not reproduce the reporter's 1.5 MiB/s. Rebased onto `d972500`; typecheck/build, zig compile smoke and 5-round real-kernel benchmark pass. Next step is a precise browser/page/terminal reproduction, not a blind scheduler patch |
| [PR #37 — sdk: stream large guest file transfers](https://github.com/espetro/unkernel/pull/37) | [#41](https://github.com/pithings/unkernel/issues/41), large-file/atomic guest transfer | Closed as a backup rather than a review candidate. Upstream [PR #52](https://github.com/pithings/unkernel/pull/52) is clean/approved and owns the buffered-transfer surface; the fork branch also depended on closed PR #30. Reopen only after #52 lands, rebased onto the accepted helper surface and narrowed to the differentiated end-to-end streaming memory boundary (controlled 64 MiB bench: about 64 MiB buffered peak overhead versus about 0.1 MiB streaming upload and 0.0 MiB download) |
| [PR #38 — tty: make pipe sessions detachable](https://github.com/espetro/unkernel/pull/38) | [#102](https://github.com/pithings/unkernel/issues/102), detachable PIPES sessions | Implementation-ready userspace/SDK slice, rebased across merged upstream terminal replay/history work. Post-rebase validation on `d1eae5a`: typecheck pass, tty tests 28/28, kwtty C syntax pass, and real modified-base integration passes 2/2 inline+worker with detach/restore/attach, detached stdout/stderr preservation, stdin/EOF propagation and exit status. Residual kernel/vsock in-flight transport ambiguity is disclosed in the PR |
| [PR #39 — disk: serialize file generation catalog writers](https://github.com/espetro/unkernel/pull/39) | New disk-generations issue (draft 4.3) | Concurrency/lifecycle slice stacked on PR #34. 45/45 focused storage tests, random differential IO 3/3, `pnpm test:api` 177/0, typecheck/web typecheck/build pass. Real-kernel inline and `--worker` concurrent CLI validation: second boot exits 1 with a concise lock error; first exits 0 and removes `.lock`. Parent/branch medians in PR: open 0.951 ms to 1.384 ms, flush 3.275 ms to 3.040 ms, lifetime lock acquire+release 0.785 ms; low-level operation-locked save 3.402 ms to 3.806 ms |
| [PR #41 — disk: bind external generation chunk stores](https://github.com/espetro/unkernel/pull/41) | New disk-generations issue (draft 4.3) | External-backend binding slice stacked on PR #39. 41/41 focused storage tests; strict split-brain/malformed-binding refusal; temporary composition with PR #40 wrote 8 MiB through a real loopback HTTP object endpoint, reopened byte-exact, used 9 object chunks and 0 local `.chunks` objects (write+flush median 97.74 ms, post-reopen single-block read 6.546 ms); legacy-open binding-probe overhead measured +0.022–0.026 ms |
| [PR #42 — disk: add serializable external chunk-store specs](https://github.com/espetro/unkernel/pull/42) | New chunk-store/disk-generations issues (drafts 4.3 and 4.5) | Worker/CLI serialization slice on the pushed PR #40+#41 integration base. 62/62 focused storage tests, `test:api` 177/0, typecheck/web typecheck/packaging-validated build pass; real loopback object endpoint validation in inline and `--worker` modes wrote, power-cycled and reread markers with zero local `.chunks` objects (27 endpoint objects across the two-catalog run); spec-resolution median 2.278 µs, p95 4.732 µs |
| [PR #43 — storage: rotate HTTP chunk credentials](https://github.com/espetro/unkernel/pull/43) | New chunk-store issue (draft 4.5) | Credential-rotation slice stacked on PR #42. 66/66 focused storage tests; strict rotating `headersFile`, one refreshed retry after HTTP 401/403, CLI validation before boot, real `--worker` object-backed reboot persistence validation; loopback HEAD medians 297.1 µs static versus 298.2 µs headers-file (no measurable normal-request overhead), initial validation median 10.7 µs/open |
| [PR #44 — storage: sign HTTP chunk objects with SigV4](https://github.com/espetro/unkernel/pull/44) | New chunk-store issue (draft 4.5) | Direct S3/R2-style signing slice stacked on PR #43. AWS IAM, S3 ranged-GET and six query canonicalization vectors match byte-for-byte; 28/28 chunk-store tests, 58/58 overlay-generation tests, `test:api` 177/0, typecheck/web typecheck/packaging-validated build pass. Real `--worker` CLI loopback validation persisted 17 object chunks across reboot with 61 signed requests and 17/17 endpoint-verified PUT payload hashes. Signing medians: 0.081 ms empty body, 2.889 ms signed 1 MiB payload, 0.061 ms opt-in `UNSIGNED-PAYLOAD` |
| [PR #45 — storage: rotate SigV4 object signing credentials](https://github.com/espetro/unkernel/pull/45) | New chunk-store issue (draft 4.5) | Rotating SigV4 credential-file slice stacked on PR #44. Strict file schema, compile-time env-or-file union, reactive fail-closed refresh after 401/403, CLI support; 28/28 chunk-store tests, 61/61 overlay-generation tests, typecheck/web typecheck/packaging-validated build pass. Real `--worker` validation persisted 17 object chunks with 66 signed requests and 17/17 endpoint-verified PUT payload hashes. Isolated overhead: 103.5 µs/request median rotating versus 102.9 µs static over 20,000 rounds; open cost 8.1 µs versus 3.4 µs median |
| [PR #51 — storage: collect external object generation garbage](https://github.com/espetro/unkernel/pull/51) | New chunk-store/disk-generations issues (drafts 4.5/4.3) | Ownership-checked external GC stacked on PR #45. Optional validated backend listing, opt-in strict S3 ListObjectsV2 pagination, spec/CLI propagation, dedicated-namespace invariant; loopback 12 MiB benchmark reclaimed 6 MiB/24 chunks in 14.4 ms; no cloud-account validation |
| [PR #35 — snapshot: do not retain completed hold snapshots](https://github.com/espetro/unkernel/pull/35) | [#177](https://github.com/pithings/unkernel/issues/177) | Closed superseded: upstream already landed a more precise per-hold signal design; kept only as fork-local validation evidence |

Superseded: [PR #1](https://github.com/espetro/unkernel/pull/1) was closed unmerged and replaced by the focused chain PR #5 through PR #10.

Validation note: the exact npm release artifacts for upstream `e33fa0c` (`unkernel@0.3.0-261208-e33fa0c`) were copied into the gitignored `vendor/build/` locations on this VM. A real base-shell kernel boot succeeds against that release, so rows based on it remain useful release-artifact evidence but do not measure current upstream `d972500`. A local upstream `d972500` kernel has now been built and boot-proven on this VM. The initial UP-only bundle was `sha256:777ecac464d0eb69504337951f91049da5d64e0fad4129aafe23ec1e8672f1a4`; the first SMP-capable bundle was `sha256:2f259338db1463a1c33c452f18a81c622dd1f7bdb229c49f26659da37266382e` without the small data-disk template; the current SMP-capable bundle is `sha256:12a3b31c1d893e36e38cbb7ef66271267b72361cbed667a89c9c1984431456e5` with the reproducible data-disk template built through a local Debian e2fsprogs 1.47.2 container. Refreshed rows name the kernel they used explicitly. These are not official release artifacts, and rows that do not name them should still be treated as pre-#323 evidence. Browser tests were not run because repository instructions say not to run them unless asked.

Fork synchronization note: fork `main` was fast-forwarded to upstream `d972500` on 2026-12-16. The earlier `60e46a0` cascade remains relevant history: all 76 open fork PRs were then audited as mergeable, with zero GitHub-visible conflicts and zero mismatches between GitHub commit/file counts and the actual git diff against each PR base. The dependent network-policy, overlay-generation, snapshot-chunk, Wisp-auth, snapshot-provenance and independent branches were rebased serially; each cascade branch passed typecheck plus its focused tests where present. Stale/polluted compare shapes were corrected: PR #2 was squashed to one inventory commit before later review updates were appended, PR #12/#15/#16/#81 were rebased into narrow diffs, and PR #79 had its accidental upstream merge commit removed. PR #13 was also rebased and validated as the test-only fix for the pre-existing upstream `HttpBase` read-ahead race (block tests 51/51 versus 50/51 on unmodified upstream `main` in this VM).

## 2a. Upstream PR overlap audit (refreshed 2026-12-17)

Upstream has several open community/maintainer PRs that overlap fork drafts. These are not merged, so the fork branches are retained as evidence/alternatives, but they should not be pushed as competing upstream PRs unless the corresponding upstream PR stalls or maintainers reject its design.

Status probe on 2026-12-17: [pithings#52](https://github.com/pithings/unkernel/pull/52) is still open, approved and mergeable at `ff9af03`; [pithings#95](https://github.com/pithings/unkernel/pull/95) is open and approved but conflicting; [pithings#348](https://github.com/pithings/unkernel/pull/348), [pithings#331](https://github.com/pithings/unkernel/pull/331) and [pithings#329](https://github.com/pithings/unkernel/pull/329) are open and conflicting; [pithings#330](https://github.com/pithings/unkernel/pull/330) remains open and mergeable. None has merged, so the fork dispositions below still stand.

| Upstream PR | Overlap | Fork disposition |
|---|---|---|
| [pithings#174](https://github.com/pithings/unkernel/pull/174) `--data-size` | exact overlap with fork [PR #24](https://github.com/espetro/unkernel/pull/24) | hold/backup only |
| [pithings#172](https://github.com/pithings/unkernel/pull/172) export `websocketOver` | partial overlap with fork [PR #25](https://github.com/espetro/unkernel/pull/25) | browser-shaped facade can be a follow-up after the export decision |
| [pithings#52](https://github.com/pithings/unkernel/pull/52) guest file transfer helpers | strong overlap with fork [PR #30](https://github.com/espetro/unkernel/pull/30), partial overlap with [PR #37](https://github.com/espetro/unkernel/pull/37) | fork #30 and #37 are closed as duplicate/backup branches; reopen #37 only as a narrowed streaming-memory follow-up after the upstream transfer surface lands |
| [pithings#155](https://github.com/pithings/unkernel/pull/155) TLS intercept | strong overlap with fork [PR #10](https://github.com/espetro/unkernel/pull/10) and part of the network-policy chain | fork #10 closed as backup; prefer upstream design and extract only policy composition gaps later |
| [pithings#163](https://github.com/pithings/unkernel/pull/163) `isPublicAddress()` | overlaps the SSRF-guard portion of fork [PR #5](https://github.com/espetro/unkernel/pull/5) | complementary small helper; not a blocker |
| [pithings#128](https://github.com/pithings/unkernel/pull/128) in-memory snapshot disk forks | merged upstream; directly changed the snapshot byte format to version 2 with fork-disk overlays | fork streaming/provenance PRs #14/#21/#26 were semantically rebased across it; position persistent disk generations as the follow-up, not a replacement |
| [pithings#83](https://github.com/pithings/unkernel/pull/83) Wisp WebSocket subprotocols | adjacent overlap with fork [PR #60](https://github.com/espetro/unkernel/pull/60) and the network-policy chain | not the same feature as PR #78's standardized v2 password authentication, but it solves adjacent browser token-transport privacy and conflicts textually with PR #60/#78 in `net-wisp.ts`; sequence connectivity follow-ups after maintainer disposition rather than publishing competing handshake changes |
| [pithings#95](https://github.com/pithings/unkernel/pull/95) CLI `--run`/`--cwd` | no direct fork feature overlap; textual conflicts with fork [PR #15](https://github.com/espetro/unkernel/pull/15) in CLI/package wiring | high agent-first ROI already exists upstream; do not duplicate it. Rebase MCP/agent integrations onto it if accepted, because it removes fragile timed-console automation for scripted command execution |
| [pithings#149](https://github.com/pithings/unkernel/pull/149) boot linux/arm64 Docker images | no fork overlap | strategically important upstream ecosystem work; do not duplicate. If accepted it materially improves migration/scanning evidence for OCI-shaped workloads, while aarch64/user-space-emulation limits remain |
| [pithings#204](https://github.com/pithings/unkernel/pull/204) snapshot network names/data-disk import | complementary to fork [PR #14](https://github.com/espetro/unkernel/pull/14), [PR #21](https://github.com/espetro/unkernel/pull/21), [PR #26](https://github.com/espetro/unkernel/pull/26), and [PR #3](https://github.com/espetro/unkernel/pull/3) | do not duplicate. Its distro-sha256 portion is already upstream through #253; remaining open work restores backend DNS-name state and imports data disks by snapshot uid/gen. Rebase provenance/offline-restore work onto its final snapshot device schema if accepted |
| [pithings#224](https://github.com/pithings/unkernel/pull/224) standalone Tailscale SDK extraction | no direct fork overlap; adjacent to networking/control-plane ambitions | large standalone-package surface, not a validation prerequisite; avoid duplicating network-stack extraction work in the fork |
| [pithings#348](https://github.com/pithings/unkernel/pull/348) retry busy snapshot points | no direct fork feature overlap; adjacent to fork snapshot PRs #14/#21/#26 and periodic/checkpointing ideas | strong upstream candidate with real refusal measurements (39/100 inline and 35/100 worker snapshots refused on main under vsock traffic versus 100/100 with retry). Do not duplicate; if it lands first, rebase the snapshot streaming/provenance stack across its `snapshot.ts` retry state and remove any redundant caller-side retry design |
| [pithings#327](https://github.com/pithings/unkernel/pull/327) zero-copy CowDisk base reads/segment coalescing/readvSync | no direct fork feature overlap; adjacent to disk-performance measurement and fork HTTP/storage PRs | upstream performance implementation exists with a reported -13% claude-help cold-start improvement in its PR body. Do not duplicate; rerun disk/startup measurements after maintainer sequencing because it currently conflicts and intersects the merged fragmented-I/O work |
| [pithings#328](https://github.com/pithings/unkernel/pull/328) release-time pinned-download resolution checks | complementary to fork [PR #81](https://github.com/espetro/unkernel/pull/81) reproducibility, not a duplicate | strong supply-chain hygiene candidate. PR #81 proves byte-identical Alpine output; #328 would catch stale upstream pins before cached release builds hide them. Do not duplicate |
| [pithings#334](https://github.com/pithings/unkernel/pull/334) FEAT_LRCPC2 LDAPUR/STLUR | no fork overlap | ISA-compatibility implementation already exists upstream, including hwcap/ISAR exposure. Do not duplicate; it expands the unmodified-guest envelope rather than changing lane economics |
| [pithings#335](https://github.com/pithings/unkernel/pull/335) FEAT_FP16 scalar/vector half precision | no fork overlap | large ISA-compatibility implementation already exists upstream. Do not duplicate; it is relevant to media/ML-shaped guest compatibility but does not remove CPU-emulation cost |
| [pithings#336](https://github.com/pithings/unkernel/pull/336) host-prepared WASI modules and guest references | overlaps the product motivation behind fork WASI/host-acceleration work, especially PR #27/#33/#66, but no exact API duplicate | important upstream design direction: compile/share large WASI modules once and let guests reference small stubs. Do not duplicate; if accepted, reframe fork WASI productization around the accepted host-prepared module surface |
| [pithings#338](https://github.com/pithings/unkernel/pull/338) direct WebGL terminal frames | no direct fork overlap; adjacent to merged terminal rendering/replay changes | upstream browser-performance implementation exists with Firefox-specific evidence. Do not duplicate; it affects browser UX/latency, not runtime routing economics |
| [pithings#342](https://github.com/pithings/unkernel/pull/342) iPadOS tail-call crash workaround | no fork overlap | upstream compatibility workaround with real-device evidence and a stated desktop-WebKit tradeoff. Do not duplicate; browser/device matrix validation remains outside this fork |
| [pithings#344](https://github.com/pithings/unkernel/pull/344) kernel simd128/tail-call/extended-const | no fork overlap; touches kernel lowering and kpatch decoding | potentially broad kernel-performance/enabling change already upstream. Do not duplicate; any local JIT/performance evidence must be remeasured after disposition because it changes kernel codegen |
| [pithings#349](https://github.com/pithings/unkernel/pull/349) share compiled WASI modules between machines on one thread | overlaps the motivation of fork WASI/serverless lifecycle work and is narrower/alternative to #336 | strong upstream candidate because it requires no new API and shares compiles across concurrent/restored machines. Do not duplicate; if it lands, fork periodic-checkpoint/serverless evidence should build on it rather than host-side compile caching |
| [pithings#352](https://github.com/pithings/unkernel/pull/352) JIT FMULX/FRECPS/FRSQRTS | no fork overlap | upstream JIT implementation exists. Do not duplicate; another reason fork JIT experimentation remains low ROI |
| [pithings#354](https://github.com/pithings/unkernel/pull/354) scalar FP arithmetic in vector registers | no fork overlap | upstream JIT implementation exists. Do not duplicate; performance target is moving |
| [pithings#355](https://github.com/pithings/unkernel/pull/355) vector-load TLB fill-through | no fork overlap | upstream JIT implementation exists. Do not duplicate; can materially affect memory/vector workloads |
| [pithings#358](https://github.com/pithings/unkernel/pull/358) once-per-member FPCR/FPSR checks | no fork overlap | upstream JIT implementation exists with per-commit measurements. Do not duplicate; can affect FP-heavy guest workloads |
| [pithings#359](https://github.com/pithings/unkernel/pull/359) fair server for post-boot CPUs | adjacent to fork [PR #49](https://github.com/espetro/unkernel/pull/49) SMP bring-up evidence and [PR #70](https://github.com/espetro/unkernel/pull/70) scheduling-cost measurement | important upstream scheduler fix for realtime tasks on post-boot CPUs. Do not duplicate; if accepted, rerun SMP/interleaving probes because it changes the fairness baseline behind upstream #283/#288 |
| [pithings#360](https://github.com/pithings/unkernel/pull/360) strided-access page windows in JIT self-loops | no fork overlap | upstream JIT implementation exists. Do not duplicate; can materially affect array/stream workloads |
| [pithings#361](https://github.com/pithings/unkernel/pull/361) kwvsock send/receive on SCHED_FIFO threads | adjacent to fork MCP/vsock, snapshot, mount and host-job work | important upstream latency/scheduler implementation: host/vsock work currently waits behind busy user slices. Do not duplicate; if accepted it may materially change MCP command latency, snapshot busy-point behavior and host-mount measurements |
| [pithings#362](https://github.com/pithings/unkernel/pull/362) worker-mode owner user-slice termination | adjacent to fork worker/MCP/vsock latency measurements | important upstream shared-transport latency implementation. Do not duplicate; if accepted, rerun worker-mode MCP/snapshot/vsock measurements because owner-to-guest wakeup latency changes |
| [pithings#363](https://github.com/pithings/unkernel/pull/363) end user slice when CPU timer expires | adjacent to fork scheduler measurements [PR #70](https://github.com/espetro/unkernel/pull/70) | important upstream timing/scheduler implementation. Do not duplicate; if accepted, rerun `sched_yield`/timer/startup measurements because busy-slice latency changes |
| [pithings#364](https://github.com/pithings/unkernel/pull/364) x86 JIT loop carry/precision elision | no fork overlap; x86 frontend rather than core aarch64 lane | upstream x86 performance implementation exists. Do not duplicate; it is strategically relevant only if x86 guest compatibility becomes a business requirement |
| [pithings#166](https://github.com/pithings/unkernel/pull/166) terminal history/replay | merged upstream; overlaps the product area of fork [PR #56](https://github.com/espetro/unkernel/pull/56), though ours is only regression evidence | low priority; do not publish separately unless upstream leaves the base-shell regression uncovered. PR #38 was rebased across the new replay-byte-count/session-shape context |
| [pithings#236](https://github.com/pithings/unkernel/pull/236) FileDisk flush off the kernel thread | exact overlap with fork [PR #12](https://github.com/espetro/unkernel/pull/12) | merged and then reverted upstream because the waiter could resolve before the kernel consumed completion and finished journal writeback; upstream #340 has since fixed the current-kernel sync-reporting race, so PR #12 should be framed as async-flush performance plus legacy-fallback ordering hardening rather than a replacement correctness fix |
| [pithings#289](https://github.com/pithings/unkernel/pull/289) wait for the read-ahead request | exact duplicate of fork [PR #13](https://github.com/espetro/unkernel/pull/13) | identical patch shape; ours is closed as a duplicate/backup rather than publishing a duplicate |
| [pithings#271](https://github.com/pithings/unkernel/pull/271) browser HttpBase cache turns/block URLs | adjacent overlap with fork [PR #23](https://github.com/espetro/unkernel/pull/23) | merged upstream; PR #23 was rebased across it and now splits composite multipart warming at cache-turn block boundaries rather than bypassing those semantics |
| [pithings#282](https://github.com/pithings/unkernel/pull/282) deferred exec CPU placement | closed unmerged; no direct fork overlap; relevant to SMP/process-placement measurements behind fork [PR #49](https://github.com/espetro/unkernel/pull/49) and [PR #70](https://github.com/espetro/unkernel/pull/70) | do not duplicate kernel scheduling work in the fork. If it is reopened, rerun SMP/process benchmarks after it lands |
| [pithings#288](https://github.com/pithings/unkernel/pull/288) synchronous SMP CPU bring-up after boot | closed unmerged; direct overlap with the problem addressed by fork [PR #49](https://github.com/espetro/unkernel/pull/49) | upstream maintainer feedback says the larger khvcd polling cause was removed by #311 and any revival should be rebased/re-exported and A/B tested on current main. Hold PR #49 as host-side evidence/configuration only, and do not publish it as a competing fix |
| [pithings#290](https://github.com/pithings/unkernel/pull/290) larger kwemu decoded-block cache/JIT threshold | open; no fork overlap | upstream implementation already exists; rerun local CPU benchmarks after it lands rather than duplicating it |
| [pithings#293](https://github.com/pithings/unkernel/pull/293) scalar FP zero-extending loads/FMA operand shuffles | open after #323; no fork overlap | upstream implementation already exists; reported fp-guest cycles -12.70% and throughput +14.8%, but workload-specific; rerun local CPU benchmarks after it lands rather than duplicating it |
| [pithings#294](https://github.com/pithings/unkernel/pull/294) direct forward JIT region hops | open after #323; no fork overlap | upstream implementation exists; reported geomean only -0.89% cycles and it conflicts textually with pithings#297 in `src/emu/jitcore.zig`; do not duplicate or publish a competing JIT patch |
| [pithings#295](https://github.com/pithings/unkernel/pull/295) intra-block SoftTLB coalescing | closed unmerged because its design was carried into merged #323; no fork overlap | upstream implementation exists and is the largest current JIT-performance candidate: reported -4.01% later-run geomean, up to -13.4% on perl rows, -7.0% generated wasm bytes, and precise-fault/SMC fallback design; it conflicts textually with the memory-path parts of pithings#293/#296, so maintainer sequencing is required |
| [pithings#296](https://github.com/pithings/unkernel/pull/296) scalar FP lane stores/FMA writeback | open after #323; no fork overlap | upstream implementation exists; reported fp cycles -6.38% and throughput 253→274 MIPS, but workload-specific; conflicts textually with pithings#293 in JIT tests and pithings#295 in `mem.zig` |
| [pithings#297](https://github.com/pithings/unkernel/pull/297) slimmer JIT chained exits | closed unmerged because its design was carried into merged #323; no fork overlap | upstream implementation exists; reported -0.85% geomean and about -1% module bytes with much tighter run variance; conflicts textually with pithings#294 in `jitcore.zig`, so maintainer sequencing is required |
| [pithings#298](https://github.com/pithings/unkernel/pull/298) NZCV liveness/CMP-zero folding | closed unmerged because its design was carried into merged #323; no fork overlap | upstream implementation exists; reported -1.43% module bytes, -0.87% combined geomean, and up to -5.3% on selected rows; does not conflict in the sampled pairwise merges with pithings#295/#297, but still should be upstream-led |

2026-12-16 upstream batch: upstream `main` advanced from `60e46a0` to `d972500`. Merged upstream work now includes #128 version-2 snapshot fork-disk overlays, #166 terminal history/replay, #339 batched fragmented disk I/O, #340 sync-end reporting, #345 snapshot test hardening, #346 vfork-park semantics, and #323's combined JIT/block-cache series (SoftTLB coalescing, structured regions, a 4-way block table and a transfer cache). Consequences: fork JIT experimentation remains closed/low-ROI; all CPU, curl, Node, TLS, disk-write and snapshot performance evidence collected against older upstream artifacts is stale for publication; and the fork `develop` integration branch should not pay a large conflict merge until a first upstream PR batch lands. The live `develop` branch remains at known-good `1adf8c8` rather than carrying a risky half-merge.

2026-12-16 performance synthesis: current upstream `main` includes both the earlier ASLR-off default and merged #323's combined JIT/block-cache series. The merged #323 description claims a 17.8% geomean main-thread-cycle reduction across 20 Debian rows (wall time 18.2% lower), with workload-specific variation and some small regressions. Treat that as an upstream-reported measurement claim, not locally verified evidence. Even if it transferred exactly to prior TypeScript/Prettier fixtures it would narrow rather than eliminate a double-digit browser-native/compatibility-lane gap, but workload and host differences make that projection unsafe. That is a material baseline change, so every earlier CPU, curl, Node, TLS, disk-write and snapshot performance number in this inventory is release-artifact evidence rather than current-main evidence.

The target is still moving: open upstream JIT/performance PRs now include #354 scalar FP values in vector registers, #355 vector-load TLB fill-through, #358 once-per-member FPCR/FPSR checks, #360 strided-access page windows, #363 timer-expiry user-slice termination, and #364 x86 loop carry/precision elision. Do not duplicate any of that work in the fork. The routing thesis still needs re-measurement rather than either celebration or dismissal: browser-native/direct-wasm lanes may retain a large advantage for JavaScript/TypeScript work, but the exact gap on `d972500` or later is currently unmeasured here because there is no npm artifact or kernel rebuild toolchain on this VM.

## 3. Existing upstream issue disposition

| Upstream issue | Current upstream state | Fork disposition |
|---|---|---|
| [#1](https://github.com/pithings/unkernel/issues/1) “try it” links configured by `unkernel.json` | Open | Addressed by PR #59, pending owner review; high adoption ROI with strict confirmation/schema validation and real jq evidence |
| [#2](https://github.com/pithings/unkernel/issues/2) Chrome extension for internet/network access | Open | Potentially high network-distribution ROI, but a security/architecture design issue first; not a quick implementation PR |
| [#15](https://github.com/pithings/unkernel/issues/15) custom `NetBackend` in worker mode | Open | Addressed by PR #11, pending owner review |
| [#24](https://github.com/pithings/unkernel/issues/24) local-network-access server | Open | Addressed by PR #60, pending owner review; tokenized loopback trust boundary, no runtime dependencies, protocol tests, measurements, small-fetch real-kernel validation and a 4 MiB checksum-verified guest download regression included |
| [#25](https://github.com/pithings/unkernel/issues/25) avoid confusion with Anil's Unikernel | Open | Addressed by PR #53, pending owner review; low-risk terminology clarification |
| [#30](https://github.com/pithings/unkernel/issues/30) virtio-gpu HOST3D mappable blob shm | Open | GPU/kernel architecture work; XXL and browser/GPU-validation blocked here |
| [#34](https://github.com/pithings/unkernel/issues/34) sound underruns while main thread is busy with GL | Open | Real browser-performance issue; needs browser profiling and scheduling design, not a blind host patch |
| [#41](https://github.com/pithings/unkernel/issues/41) upload/download files in the guest | Open | Upstream [PR #52](https://github.com/pithings/unkernel/pull/52) is the leading implementation and is stronger than fork PR #30. Fork PR #30 is closed as a duplicate/backup. Fork PR #37 is closed as a backup because upstream PR #52 is clean/approved and the branch depended on closed PR #30; reopen only as a narrowed streaming-memory follow-up after upstream PR #52 disposition |
| [#43](https://github.com/pithings/unkernel/issues/43) SMP first program starts about 350 ms later | Open | Host-side repeated-derivation slice addressed by PR #36; guest RCU/`udhcpc` cost, secondary CPU bring-up and first-boot derivation remain open |
| [#48](https://github.com/pithings/unkernel/issues/48) more distros | Open | Ecosystem/templates topic; broad distro support is explicitly not a high-ROI core implementation item |
| [#55](https://github.com/pithings/unkernel/issues/55) CLI automatic update check | Open | Addressed conservatively by PR #57, pending owner review; upstream may still reject any automatic network check despite source/noninteractive disablement and opt-outs |
| [#56](https://github.com/pithings/unkernel/issues/56) Kwtty-like host file sharing alternative | Open | Overlaps PR #30 and host filesystem mounts; collect use cases before another transport |
| [#63](https://github.com/pithings/unkernel/issues/63) projects using unkernel | Open | Addressed by PR #58, pending owner review; eleven verified examples plus link to the upstream running list |
| [#79](https://github.com/pithings/unkernel/issues/79) host filesystem invalidation/inotify | Open | Correctness-important but cross-layer kernel/9p/host protocol work; not a quick isolated PR |
| [#92](https://github.com/pithings/unkernel/issues/92) native x86-64/i386 kwemu frontend | Open | XXL multi-year ISA maintenance commitment; not recommended as a near-term ROI item |
| [#101](https://github.com/pithings/unkernel/issues/101) native sshd integration | Open | Needs security/deployment design rather than a Settings toggle: the browser page cannot accept arbitrary inbound TCP, so real external SSH depends on forwarding/Tailscale/proxy topology plus credential and exposure policy. Not an implementation-first fork PR |
| [#102](https://github.com/pithings/unkernel/issues/102) detachable PIPES sessions through snapshot restore | Open | Addressed by PR #38, pending owner review; real modified-base inline+worker validation passes and the residual kernel/vsock in-flight transport question is explicitly disclosed rather than hidden |
| [#104](https://github.com/pithings/unkernel/issues/104) terminal up/down command support | Open | Regression coverage addressed by PR #56; current base/Alpine shell history already works when ANSI Up/Down reaches it. Browser wterm key mapping remains unvalidated |
| [#105](https://github.com/pithings/unkernel/issues/105) UI language switch | Open | Product localization effort; outside core ROI priorities |
| [#115](https://github.com/pithings/unkernel/issues/115) Landlock config | Closed upstream | OpenShell composition remains an integration validation topic, not a config implementation issue |
| [#119](https://github.com/pithings/unkernel/issues/119) `--disk-size` for new data images | Open | Upstream [PR #174](https://github.com/pithings/unkernel/pull/174) is the leading exact implementation. Fork PR #24 is a backup alternative only; do not publish it while upstream review is active |
| [#124](https://github.com/pithings/unkernel/issues/124) snapshot boot never settles | Closed upstream | No fork action needed unless regression evidence appears |
| [#125](https://github.com/pithings/unkernel/issues/125) distro snapshot restore from another source of the same image | Closed upstream | The distro content-sha256 portion is already in upstream `main` through #253. Open upstream [PR #204](https://github.com/pithings/unkernel/pull/204) now carries adjacent snapshot-mobility work (network backend names and data-disk import); no fork implementation is needed |
| [#126](https://github.com/pithings/unkernel/issues/126) offline network restore | Open; upstream [PR #331](https://github.com/pithings/unkernel/pull/331) is a direct proposed implementation | Fork PR #3 is closed as a duplicate/backup behind upstream PR #331 rather than publishing a competing backend. Keep aware of upstream [PR #204](https://github.com/pithings/unkernel/pull/204): its remaining snapshot network-backend state changes are complementary but may alter the snapshot device schema either implementation restores against |
| [#130](https://github.com/pithings/unkernel/issues/130) kernel config for Debian ufw netfilter pieces | Open | Partially fixed in upstream main already (`NFT_LIMIT` and `XT_TARGET_LOG` are present). The remaining exact gap is `XT_MATCH_LIMIT` plus legacy `IP_NF_FILTER`, both already required and implemented by fork PR #88 for #347; document #88 as covering this overlap rather than opening a duplicate ufw-only PR |
| [#131](https://github.com/pithings/unkernel/issues/131) enable `CONFIG_KALLSYMS` | Open | Small kernel-config change but modified-kernel build/validation is toolchain-blocked here |
| [#132](https://github.com/pithings/unkernel/issues/132) official MCP server | Open | Core alpha addressed by PR #15, pending owner review; checkpoint/restore is deliberately separated into stacked PR #86. Sequencing caveat: upstream [PR #95](https://github.com/pithings/unkernel/pull/95) conflicts textually in CLI/package wiring and would materially improve scripted agent execution (`--run`/`--cwd`), so rebase the MCP server onto it if accepted rather than duplicating that CLI feature |
| [#136](https://github.com/pithings/unkernel/issues/136) upstream Android work | Open | Platform ecosystem epic; not a near-term fork implementation |
| [#144](https://github.com/pithings/unkernel/issues/144) Android Adreno WebGPU matvec failure | Open | Device/GPU reproduction blocked in this VM |
| [#169](https://github.com/pithings/unkernel/issues/169) browser-compatible WebSocket client | Open | Upstream [PR #172](https://github.com/pithings/unkernel/pull/172) covers the low-level export. Fork PR #25 may remain useful only as a browser-shaped facade follow-up after the export API decision |
| [#177](https://github.com/pithings/unkernel/issues/177) snapshot memory retention | Closed upstream | Upstream fixed with a per-hold signal; fork PR #35 was validation only and is closed superseded |
| [#191](https://github.com/pithings/unkernel/issues/191) requests being filtered | Open | Needs reproduction/details; too vague for an implementation PR. Existing policy/audit work can become evidence once a concrete filtered-request case is supplied |
| [#192](https://github.com/pithings/unkernel/issues/192) patch automation at `/init` time | Open | Not recommended as core automation: remote shell provisioning at init is a supply-chain and trust-boundary escalation. Prefer signed/versioned image artifacts, external chunk/object distribution and explicit migration tooling |
| [#194](https://github.com/pithings/unkernel/issues/194) curl TTFB about 0.55 s versus 0.09 s host | Open | Investigated on the exact release bundle (2026-12-08) and refreshed against a locally built post-#323 `d972500` UP-only kernel (2026-12-16): guest HTTP loopback TTFB remains only milliseconds, while public HTTPS TTFB is 287.3 ms guest versus 85.2 ms host. The overhead is TLS/userland CPU emulation, not kwnet; no host-network patch is justified. Likely mitigation is CPU/JIT reuse or an explicit crypto/TLS accelerator, not transparent routing |
| [#196](https://github.com/pithings/unkernel/issues/196) compiled code not reused across PIE processes with ASLR | Open, but materially narrowed upstream | Upstream commit `7fc2d4e` already boots the bundled initramfs with ASLR off by default and documents `aslr: true`/`--aslr` for Linux-default randomization. Independent verification on the e33fa0c Debian artifact here (2026-12-09, one vCPU, host-wall medians of three fresh boots, best of two in-boot loops): 20x `perl -e 0` 93.2 ms ASLR off versus 156.9 ms on; 20x `curl --version` 719.4 ms versus 1228.0 ms; 50x `/bin/true` 32.5 ms versus 58.0 ms. So the documented/default mitigation is real, no fork implementation is needed, and the remaining upstream question is only the harder ASLR-on/persistent/page-keyed reuse design |
| [#197](https://github.com/pithings/unkernel/issues/197) fsync stalls every vCPU | Open; upstream [PR #236](https://github.com/pithings/unkernel/pull/236) landed and was reverted because its flush waiter could resolve before the kernel consumed completion and finished journal writeback; upstream [PR #340](https://github.com/pithings/unkernel/pull/340) has since merged exact sync-end reporting for current kernels | Fork PR #12 remains a strong async-flush performance candidate carrying legacy-fallback ordering hardening and regression proof. Isolated 64 MiB flush event-loop lag improved from 33.5 ms synchronous to 1.6 ms asynchronous after the rebase; focused FileDisk/requestSync tests pass. Frame carefully: upstream #340 now owns the primary current-kernel correctness fix, so PR #12 must not be presented as competing with it |
| [#201](https://github.com/pithings/unkernel/issues/201) unkernel-in-unkernel Easter egg | Open | Not worth core effort: novelty/demo value only, with nested CPU-emulation cost and maintenance surface; a community demo would be preferable |
| [#211](https://github.com/pithings/unkernel/issues/211) iPadOS Safari crash | Open | Device/browser reproduction blocked in this VM |
| [#214](https://github.com/pithings/unkernel/issues/214) Podman success story | Open | Ecosystem documentation/evidence, not runtime code; suitable for the upstream running list after independent verification rather than a fork code PR |
| [#228](https://github.com/pithings/unkernel/issues/228) one HTTP disk as several files | Open; upstream [PR #329](https://github.com/pithings/unkernel/pull/329) is a direct proposed implementation | Fork PR #23 is closed as a duplicate/backup behind upstream PR #329 rather than publishing a competing implementation. PR #23's possible remaining value is cache-turn-aware composite multipart prefetch/background integration, but only after comparing the final upstream shape |
| [#229](https://github.com/pithings/unkernel/issues/229) OpenClaw launcher entry | Open | Not recommended now: npm metadata shows the package alone unpacks to about 309 MB with 20,968 files, before dependencies, requires Node >=24.16 or >=26.1, and ships native/heavy dependency surface (`node-pty`, resvg, photon, Playwright). Under the emulated Node baseline this is poor launcher ROI versus existing fx/opencode/Claude entries; revisit after host-accelerated JS and a maintainer-supported install path |
| [#230](https://github.com/pithings/unkernel/issues/230) wasm-ld patch stamping | Merged upstream | No fork action needed |
| [#231](https://github.com/pithings/unkernel/issues/231) whether current 3D frame rate is a ceiling | Open | Measurement/documentation question; needs browser/GPU profiling rather than speculative code. No defensible fork action in this VM |
| [#232](https://github.com/pithings/unkernel/issues/232) control available storage per distro | Open | Potentially useful but data-migration-sensitive: current persistence is one `/data` disk with distro-specific overlay paths. Per-distro quotas/disks need OPFS/IndexedDB keying, migration and reset semantics plus browser validation; not worth risking in an unreviewed fork implementation |
| [#233](https://github.com/pithings/unkernel/issues/233) host-accelerated JavaScript runtime | Open | PR #50 supplies the stock-emulated baseline, now refreshed against post-#323 upstream (`52.0x` warm Node startup and `40.0x` integer wall cost in the controlled harness); PR #61 supplies a measured explicit trusted-workspace escape hatch. Transparent browser/guest-semantics acceleration remains a large architecture/product decision and is not claimed |
| [#283](https://github.com/pithings/unkernel/issues/283) first spawn waits for deferred SMP CPU bring-up | Open; upstream [PR #288](https://github.com/pithings/unkernel/pull/288) is closed unmerged, with maintainer feedback to rebase/re-export and A/B test any revival on current main | Hold fork PR #49: upstream's kernel/kwtty implementation is the correct layer. Fresh post-#323 local evidence shows the deferred baseline improved (500 ms versus 714 ms pre-#323 in one controlled harness) but boot/first-idle still measured faster at 458/418 ms. PR #49 remains only host-side timing/configuration evidence if the upstream PR stalls |
| [#284](https://github.com/pithings/unkernel/issues/284) stream snapshot encode/decode | Open | Addressed exactly by PR #14, pending owner review; this is currently the clearest first upstream implementation PR because the upstream issue text and patch acceptance criteria align |
| [#291](https://github.com/pithings/unkernel/issues/291) `sched_yield()` two orders slower in umkaos | Open | Measurement harness addressed by PR #70, pending owner review. The post-#323 host-wall synthetic benchmark still does not reproduce a general 25–85x `sched_yield` cost, and the independent umkaos-shaped workload shows a smaller application-level gap (`2.89–5.68x` depending on CPU/stdout placement). External static `umkaos` evidence matches the direction but not the reporter's 1.5 MiB/s. Next step is a precise browser/page/terminal reproduction; do not ship a blind scheduler patch |
| [#292](https://github.com/pithings/unkernel/issues/292) scan workloads for migration evidence | Open | Exact match for PR #16, now one of the clearest upstream candidates after PR #14. The upstream issue already frames the remaining questions as placement and taxonomy stabilization rather than missing implementation evidence |
| [#299](https://github.com/pithings/unkernel/issues/299) opencode first-use download failed | Open | Do not treat as an established opencode or guest-network bug yet. The reporter's own log ends with `wisp server wss://wisp.unkernel.dev:6680/ unavailable; guest network offline` before the truncated download, so the evidenced failure is loss of the hosted Wisp path or client connectivity to it, with root cause still unknown. This strengthens the ROI case for PR #60's local Wisp server (whose updated real-kernel regression now covers the multi-MiB checksum-verified download shape locally) and for first-use network diagnostics/retry guidance; PR #60 now also makes the unavailable-server diagnostic actionable and documents the local-server flow. Do not implement a competing network fix without a reproducer |
| [#317](https://github.com/pithings/unkernel/issues/317) Wisp v2 | Open | Addressed by PR #78 stacked on PR #60, pending owner review; authenticated v2 real-kernel smoke passes. Key authentication remains explicitly descoped/refused rather than silently weak |
| [#320](https://github.com/pithings/unkernel/issues/320) browser timezone inside the guest | Open; upstream [PR #330](https://github.com/pithings/unkernel/pull/330) is a direct proposed implementation | Fork PR #80 is closed as a duplicate/backup behind upstream PR #330 rather than publishing a competing implementation. Reuse only the Alpine-zoneinfo delta if reviewers explicitly want libc timezone behavior there despite the image-size cost |
| [#341](https://github.com/pithings/unkernel/issues/341) worker-side UDP port refusal | Open | Exact match for new fork PR #84. This is a stronger upstream candidate than leading with the broad network-policy chain because it is small, serializable, worker-local, and validated by a real-kernel Wisp regression; keep the full policy/audit/credential chain behind it |
| [#347](https://github.com/pithings/unkernel/issues/347) k3s NetworkPolicy and legacy iptables kernel config | Open | Exact match for new fork PR #88. This is a good small upstream candidate because it is config-only, limited to `kw_smp.config`, backed by controlled size/memory/boot measurements, and has before/after Alpine probes for the exact ipset/iptables interfaces. It must not be oversold as full k3s conformance |
| [#353](https://github.com/pithings/unkernel/issues/353) preview-shim ReDoS and profile-page HTML injection | Open | Exact match for new fork PR #85. Small, directly validated security hardening; a good early upstream candidate after the runtime first wave because it does not depend on browser-test infrastructure or the broad UI roadmap |
| [#234](https://github.com/pithings/unkernel/issues/234) let JavaScript set kwnet MTU/netif capabilities | Open | Exact match for new fork PR #89. Small host/kernel-interface candidate with real-kernel MTU/offload validation, backward/forward-compatible init-word semantics, and only +135 bytes of UP kernel payload; strong integration ROI for QUIC/WebTransport-style frame transports |
| [#245](https://github.com/pithings/unkernel/issues/245) upstream KBuild changes | Open | Kernel-build upstreaming/maintenance topic, not near-term runtime ROI |
| [#250](https://github.com/pithings/unkernel/issues/250) LayerFS integration | Open | Ecosystem/integration validation, not an immediate core implementation PR. Public `layerfs-unkernel` reports a real guest FUSE client served by browser-wasm LayerFS with OPFS state at a self-reported 1.89x Docker ARM64 median after moving the daemon out of ARM64 emulation. This validates external adoption and the explicit accelerator-seam thesis, but also exposes a durability boundary: their qualification says live FUSE/vsock service restoration across tabs is blocked because ordinary guest vsock connections reset on restore. Fork PR #58 now lists the project; deeper filesystem/checkpoint integration needs a dedicated design rather than blind chunk-store work |
| [#272](https://github.com/pithings/unkernel/issues/272) bundled kernel `no-cache` revalidation | Closed upstream | Upstream implemented `kernelFetch`; fork PR #22 is closed superseded |
| [#365](https://github.com/pithings/unkernel/issues/365) inline static TLSDESC calls | Open; reporter says they have a tested patch | Do not duplicate. This is exactly the kind of focused CPU/JIT improvement upstream should lead; it further narrows single-workload emulation cost without removing the structural lane-routing gap |
| [#366](https://github.com/pithings/unkernel/issues/366) reuse redirected HTTP image targets | Open; reporter says they have a small tested patch | Do not duplicate. It overlaps the HTTP-image performance surface adjacent to fork PR #76; re-measure redirect/cache controls if an upstream implementation lands |
| [#367](https://github.com/pithings/unkernel/issues/367) zero-sized ELF symbol markers | Open; reporter says they have a tiny tested patch | Do not duplicate. Profiling accuracy work improves upstream observability and helps future evidence quality |
| [#368](https://github.com/pithings/unkernel/issues/368) lower kwsnd latency | Open; detailed implementation proposal | No fork action. Browser audio validation is outside this VM's evidence envelope and it is not part of the sandbox/serverless validation wedge |
| [#369](https://github.com/pithings/unkernel/issues/369) browser data-disk export can exhaust memory | Open; fresh user reproduction on Android | High-value browser-storage correctness issue. Do not confuse it with PR #14: snapshot streaming does not by itself prove data-disk export memory behavior. A fork implementation needs browser-specific streaming/export validation, so keep it out of the first wave until a real reproduction harness exists |
| [#370](https://github.com/pithings/unkernel/issues/370) reproducible Alpine image | Open | Exact match for fork PR #81, created after confirming no existing upstream issue covered `apk.log`/byte-identical Alpine rebuilds |

## 4. Copy-ready new upstream issue drafts

### 4.1 serverless invocation lifetime and wasm-codegen constraints

Title: `document and design serverless-invocation kernel lifetime`

```markdown
## Summary

A local workerd reproduction shows that unkernel can boot in a serverless isolate when the kernel is deployed as a statically imported `WebAssembly.Module`, but two constraints define the product boundary:

1. runtime wasm code generation is disallowed, so kwemu's dynamic JIT cannot compile hot blocks (PR #52 now detects this cleanly and falls back rather than spamming per-block failures);
2. a VM created in one invocation does not advance after that invocation ends. Even after a successful in-invocation boot, a second request cannot progress the guest unless the original invocation context is still alive.

In local workerd 1.20261207.1, a base-shell boot plus echo completed in 117-159 ms within one invocation. Keeping the first invocation alive with `ctx.waitUntil()` allowed a later command to complete in 43 ms locally, but Cloudflare documents a 30-second post-response `waitUntil` limit for HTTP-triggered Workers. Therefore indefinite keep-alive is not a production persistence design.

## Design question

Should serverless support be shaped as single-invocation execution plus snapshot restore, a request-held streaming session, a Durable Object/queue lifecycle with explicit host-job pumping, or some combination? The answer should avoid pretending that warm kernel continuations can migrate arbitrarily between isolate invocations.

## Acceptance metrics

- a reproducible workerd harness is upstreamed or documented with exact versions and byte-size/memory measurements;
- single-invocation boot/exec/exit and snapshot/restore semantics are deterministic;
- JIT-disabled interpreter/decoded-tier performance is measured rather than hidden;
- any multi-invocation warm mode has explicit lifetime limits and failure behavior;
- no API claims durable warm execution across invocations unless the runtime contract actually provides it.
```

Status: evidence gathered and PR #52 implements only the narrow blocked-codegen detection slice. Runtime harness/lifecycle design intentionally not upstreamed yet because indefinite `ctx.waitUntil()` is production-limited and the correct serverless shape is a maintainer/product decision.

### 4.2 Optional swap-enabled kernel variant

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

Status: superseded before publication. Upstream closed [#120](https://github.com/pithings/unkernel/issues/120) by adding zram/zswap swap as SDK, CLI and page options (visible in current upstream `main`), so this draft should not be opened.

### 4.3 Rewind/fork disk generations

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

Status: alpha implemented in fork PRs #19 and #20. PR #19 covers universal immutable chain semantics; PR #20 adds file-backed atomic batch persistence, catalogs, rewind-by-branch, chain-wide chunk deduplication and measurements. Generation deletion/GC is implemented in PR #28, per-generation batch compaction in PR #29, random-I/O reference coverage in PR #31, chain-depth flattening in PR #32, the opt-in Node data-disk/CLI path in PR #34, advisory host-local writer locking/concurrency lifecycle in PR #39, fail-closed external chunk-backend binding in PR #41, and worker/CLI-serializable HTTP object-backend configuration in PR #42, and rotating credential-file/unauthorized-refresh support in PR #43. Direct S3/R2-style SigV4 signing is implemented in PR #44, with rotating SigV4 credential files in PR #45. Remaining work: broader platform/filesystem power-loss validation, OPFS adapters, authenticating proxies or a fuller AWS credential-provider chain for object stores, list-capable external GC or catalog-owned reference indexing, snapshot-path composition, and disk growth/custom sizing.

### 4.4 Streaming snapshot encode/decode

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

Status: first slice implemented in fork PR #14. Real base-shell suspend/restore validation is now recorded in PR #14 (128 MiB memory, 14.2 MiB snapshot, shell state preserved). PR #71 adds periodic incremental checkpoints and PR #72 adds fail-closed chunk-store GC, making the CLI file-store path operational for durable execution. Remaining work: object-store integration beyond the CLI file-store path added in PR #63, browser integration, read/write lease semantics beyond explicit `--keep`, and larger memory measurements.

### 4.5 Content-addressed chunk-store port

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

Status: foundation implemented in fork PR #18, OPFS portability in fork PR #47, HTTP object portability in fork PR #40, generation-catalog external-backend binding in fork PR #41, and worker/CLI-serializable backend descriptors in fork PR #42, and rotating credential-file/unauthorized-refresh support in fork PR #43. Direct S3/R2-style SigV4 signing is implemented in fork PR #44, with rotating SigV4 credential files in fork PR #45. Real loopback HTTP-object/data-disk composition validation is recorded in PRs #41, #42, #43, #44 and #45; external ownership-checked GC is PR #51, and bounded parallel overlay chunk IO is PR #65. Remaining work: browser OPFS validation and generation-catalog/worker wiring, authenticating proxies or a fuller AWS credential-provider chain, garbage collection/reference ownership for non-file stores, and OPFS/object integration of the semantic snapshot-chunk format now implemented for backends in PR #62; bounded parallel IO is PR #64, optional deflate payload compression is PR #69, the Node CLI file-store checkpoint path with opt-in compression is PR #63, periodic incremental checkpoints are PR #71, and fail-closed snapshot chunk GC is PR #72.

### 4.6 Snapshot integrity and provenance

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

Status: foundation implemented in fork PR #21 and CLI trust policy in fork PR #26. They add versioned structural digests, strict provenance manifests, opt-in verified restore, `--save-provenance`, `--restore-digest` and `--restore-provenance` with tamper measurements. Real base-shell verified suspend/restore and wrong-digest refusal validation is now recorded in PRs #21/#26. Remaining work: signing/key management and optional default-restore policy wiring after maintainer review.

### 4.7 Productize WASI execution, phase 1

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

Status: observability slice implemented in fork PR #27 and failure taxonomy in fork PR #33: module identity/compile-cache hit rates, stable `KWASI_*` failure codes and structured rejection/failure counters are measured, with focused wire/worker tests. Real Alpine kernel validation is now recorded in PRs #27/#33 (`test/wasi-binfmt.ts` all passed, including module-cache and failure-code counters). Remaining work: browser/Node smoke matrix and snapshot-behavior documentation/tests.

### 4.8 Host-job pump/driver abstraction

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

Status: first portable slice implemented in fork PR #66. It provides tokenized host-job submission, needed()/pump()/run(token) driving, command wrapping, cooperative cancellation, launcher/body failure separation and stats, with unit, real-kernel and workerd smoke validation plus microbenchmarks. PR #52 separately covers blocked synchronous wasm codegen. Remaining work: durable cross-invocation VM lifecycle/product design, isolate-eviction failure or snapshot policy, and real vendor control-plane adapters.

### 4.9 Slim distribution profiles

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

Status: measured in PR #67. The evidence weakens the original assumptions: distro images are already external, GL/Vulkan renderer assets are already outside the browser first-boot import closure, and those optional assets are about 10.2% of per-file gzip package bytes in the refreshed post-#323 measurement. `unkernel.wasm` remains about 92% of compressed browser first-boot bytes. Therefore a media/JS asset split is low first-activation ROI. PR #68 now supplies the refreshed kernel payload breakdown: executable code is still the largest compressed component, the SMP patch remains about one fifth of compressed section bytes, and the intentionally uncompressed initramfs is close behind. Any serious slimming work should begin with kernel code/config/dead-code reduction or lazy/external SMP-patch delivery, while treating initramfs compression as an explicit boot-latency/size tradeoff rather than an automatic win. Profile manifests may still be useful for integrators, but should be justified by install-disk or compliance needs rather than browser cold-start savings.

### 4.10 PR smoke CI and agent check router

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

Status: first slice implemented in fork PR #4.

### 4.11 Workload migration scanner alpha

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

Status: alpha implemented in fork PR #16, including conservative exact-token lockfile evidence for transitive native Node/Python dependencies. Remaining work: full package-manager reachability semantics, workload corpora precision measurements, and optional import into the remote-fallback SPI.

### 4.12 Remote-execution fallback SPI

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

Status: alpha implemented in fork PR #17. It covers the SPI, explicit placement, deterministic capability failures and audit events with a local/manual/memory implementation. Scanner-to-placement evidence bridging is implemented in fork PR #48. Remaining work: real remote vendor adapters, durable execution/session lifecycle integration and conformance corpora.

## 5. Not worth opening upstream now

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

## 6. Recommended review/publication order

1. First upstream submissions, in order: PR #14 streaming snapshots (#284), PR #16 migration scanner (#292), PR #12 asynchronous file flush (event-loop performance plus legacy-kernel ordering after upstream #340), PR #15 core MCP server (#132), then PR #81 reproducible Alpine image (#370); PR #84 worker-side relay-UDP filtering (#341) is the strongest newly prepared narrow networking follow-up; PR #85 web preview/profile hardening (#353) is the matching small security follow-up; PR #88 k3s NetworkPolicy configuration (#347) is the matching small kernel-config follow-up; PR #89 host-controlled kwnet MTU/offloads (#234) is the matching small network-interface follow-up. PR #15 should still be framed as an alpha placement question if maintainers prefer an ecosystem package.
2. Small follow-on exact-issue or host-side evidence candidates if the first wave is well received: PR #46 deterministic vsock refusal injection, PR #11 worker proxy custom net backends (#15), PR #36 SMP derivation cache (#43 host-side evidence), and PR #49 SMP bring-up timing (#283 evidence/configuration rather than a competing kernel fix).
3. Agent validation infrastructure: PR #4.
4. Durable-execution storage after PR #14 orientation: provenance PRs #21/#26, chunk-store PR #18, semantic snapshot chunks PR #62, parallel chunk IO PR #64, compression PR #69, CLI checkpoints PR #63, periodic checkpoints PR #71, fail-closed GC PR #72 and backend adapters PR #47/#40, then disk-generation PRs #19, #20, #28, #29, #31, #32, #34, #39, #41, #42, #43, #44 and #45; external ownership-checked GC is PR #51. Track upstream #348 before publishing caller-side snapshot retry or periodic-checkpoint semantics.
5. Connectivity second wave: PR #60 local Wisp server (#24), then PR #78 Wisp v2 password authentication (#317). Rebase rather than duplicate if upstream networking PRs land first.
6. Network-policy chain PR #5 through PR #9 only after maintainer orientation on the security boundary. PR #10 is closed as a backup behind upstream #155 rather than a competing TLS intercept.
7. Scanner-dependent placement: after PR #16, remote-fallback SPI PRs #17/#48 can be reviewed as the migration-story continuation.
8. WASI productization slices PR #27 and PR #33, then host-job pump PR #66 with the serverless lifecycle issue rather than as a standalone claim of workerd support.
9. Investigation-before-code performance items: #194 is now measured (TLS/userland CPU cost, not kwnet); #102 is implemented in PR #38 with real modified-base validation and a disclosed residual transport-window boundary; #233 baseline measurement is PR #50.
10. Kernel/toolchain/environment items only after their blockers are removed: optional swap, WASI matrix, workerd wedge, iPadOS reproduction, #130/#131 kernel config, #196 ASLR/JIT reuse, #234 kwnet capabilities.

Hold/backup rather than publish: PR #3 behind upstream #331, PR #13 behind exact duplicate upstream #289, PR #23 behind upstream #329, PR #80 behind upstream #330, PR #24/#30/#37 behind upstream PRs #174/#52, and PR #25 behind the export decision in upstream PR #172.

## 7. Explicitly blocked or pending rather than silently done

- PR-specific real kernel boot/API validation: now possible for base-shell paths with the exact npm release bundle, but still has to be run and interpreted per PR; the Alpine distro image is available here for distro-specific validation.
- Modified-kernel validation: still blocked because this VM has the release binary but not the kernel/toolchain source build needed for changed kernels.
- Browser validation: intentionally not run without being asked.
- Kernel config/toolchain work (swap profile, kernel-level fsync semantics, #130/#131, #196, #234): missing modified-kernel toolchain/validation.
- workerd wakeup reproduction: PR #52 supplies the opt-in guard, but still needs a credible workerd harness/environment.
- iPadOS and Android/GPU reproductions: need the affected browsers/devices.
- x86-64 frontend: open upstream epic, but XXL and not an ROI-oriented near-term fork implementation.
