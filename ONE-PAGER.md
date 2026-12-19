<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel-fabric contributors -->
# unkernel-fabric: the execution optimizer for agent workloads

**Thesis.** Agent work is a continuous backlog of untrusted, stateful computation. It runs today in whatever sandbox the vendor shipped, costs per sandbox-hour whether the job needed one or not, and cannot move to a cheaper lane without being rewritten. unkernel-fabric decides where each job runs and lets you change your mind later: a registry and routing plane for sandboxes, plus a proprietary 0 to 100 migration-cost estimator that says how far a workload is from running on a unikernel sandbox, and what to fix to get there.

## Why now

Docker, Rivet, Modal and E2B validated the demand for running untrusted code in a sandbox, on a schedule, at scale. What is not settled is what happens when the backlog is continuous and the sandboxes are plural.

Docker is cheap and local but has no cheap snapshot story. A hosted microVM is isolated and elastic but is priced per sandbox-hour and carries no portable state. A Wasm runtime starts fastest but only runs programs written for it. The interesting agent workloads, the ones that clone a repo, run a test suite and drive a browser, fit none of the three cleanly. Teams end up with three stacks, a cost dashboard nobody trusts, and a job that cannot move without being rewritten.

The cost is no longer dominated by the sandbox but by the work the sandbox failed to complete: the retry after an unsupported syscall, the flaky test that reruns cold with no cache, the audit reconstructed because the state was thrown away at step nine. The lever is the right execution substrate per job, and being able to change your mind about it.

## The product loop

**Scan, route, migrate, fork, audit**, across every lane we can route to: unkernel (a real Linux kernel compiled to WebAssembly, running unmodified aarch64 user space), Docker on your own hardware, your customer's infrastructure, and external sandboxes such as E2B, Modal and Fly.

- **Scan** the workload: language, the syscalls it actually issues, filesystem and network patterns, statefulness, concurrency, latency budget, data volume.
- **Route** each job to a lane by explicit policy: latency, cost, isolation tier, data gravity, capability tags.
- **Migrate** a running job when its economics change, without restarting it from zero.
- **Fork** a live job at a point in time: a snapshot plus a restore, not a rebuild.
- **Audit** what ran, where, what it cost, what it touched, and what would have happened elsewhere.

The centre of the loop is the estimator. "Can this run on a unikernel sandbox?" is answered with a number from 0 to 100 and an ordered checklist: implement this, configure that, validate the other thing.

## Technical proof

Measured technical proof, not commercial traction. No customers, no revenue, no letters of intent.

- **Portability.** A real Linux 7.3 kernel with a real MMU, compiled to one WebAssembly module, running unmodified aarch64 Linux ELF, so Alpine and Debian run their own packages. The same bundle boots in Node 24 and in a browser with JSPI. Measured: `/init` at about 70 ms, Alpine prompt 0.3 s after `node` launches, about 10 MB page download, 48 MiB guest memory.
- **Syscalls and fork.** `getppid` about 170 ns against 110 ns native and 1.7 µs under qemu-system; a 64-byte read about 170 ns against 160 ns native; `fork` + exit + wait about 60 µs against about 70 µs native and 1.2 ms under qemu-system. Agent workloads shell out constantly, so process cost is the number that matters.
- **Checkpoint and fork.** The kernel parks every task to take a snapshot, so a snapshot is the guest's memory plus a few host values, and the disks are reattached, not copied. Measured: the idle base shell in a 2 GiB guest saves to 46 MiB. This is the primitive behind fork, replay and migration.
- **Queue footprint.** The durable agent queue behind the router is released (coordinate v0.7.4). Measured on a 6-core Linux VPS: median enqueue 4.9 ms, 69 jobs per second at cap 6, 5.9 MB idle memory, 10,000 parked jobs in about 3 MB of disk. Rivet idles at 128 MB and Restate at 532 MB on the same host.
- **The merged stack.** `bolojs/bolo#410` and `#411` are merged upstream, and `espetro/ptylib#1` is merged with a soft PTY backend, so a real Node REPL inside a sandbox is no longer the blocker in the demo. The unkernel fork carries 76 open PRs authored by the team (42 to `main`, 34 stacked) covering snapshot chunking and compression, chunk-store GC, overlay generations and compaction, and the MCP and checkpoint primitives.

## Business model

- **Unlimited backlog, free.** The router, the queue and the estimator are self-hosted and unlimited. We do not sell sandbox hours.
- **Paid concurrency and runners.** Per concurrent runner or reserved execution lane, on your hardware or ours, with an enterprise tier adding the control plane, SSO and audit export.
- **Migration pilots.** A paid, time-boxed engagement: point the router at an existing workload, get a measured score, a routed backlog and a cost-per-correct-outcome comparison.
- **Enterprise evidence and control.** Audit export, policy enforcement, isolation-tier guarantees, data-gravity pinning.

## The ask

**Two to three design partners** for a four to six week pilot: point the router at one real agent workload that already runs in a sandbox, and measure the cost per correct outcome against today's sandbox. We bring the router, the estimator and the unkernel lane; you bring the workload, the sandbox bill and a sharp eye on whether the numbers move.

One partner with a stateful, expensive workload, one with an embarrassingly parallel, cheap one, and one who will tell us the truth if the estimator says "do not migrate". We are asking for a measurement, not a purchase, and we offer the evidence that makes the category legible: a number per workload, a checklist per gap, a lane per job.

*Contact: Joaquin Terrasa (`espetro`), GitHub `espetro`. Repository `espetro/unkernel-fabric`; these documents live on the `pitch-pack` branch of `espetro/unkernel` for now, TODO create the repository and migrate them. Appendix [APPENDIX.md](APPENDIX.md), product spec [SANDBOX-ROUTER-SPEC.md](SANDBOX-ROUTER-SPEC.md), deck [PITCH-DECK.md](PITCH-DECK.md).*
