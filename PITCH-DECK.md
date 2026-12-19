<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel-fabric contributors -->
# unkernel-fabric, pitch deck

Five slides. The appendix frames exist but are not part of the core narrative; they are answers to questions the room will ask.

Frame map against the Doop reference canvas (`pyscriptc`, typed Python to native binary, 32 frames). Each core slide below expands into 5 to 7 frames of the 32-frame build. The last frame of the build is the close, and the close is the ask, not a logo.

| Doop frame range | Slide | Beat |
| --- | --- | --- |
| 1 to 6 | 1 | Thesis, stated plainly, then shown |
| 7 to 13 | 2 | Why now, the category, the fragmentation |
| 14 to 21 | 3 | The product loop and the lanes |
| 22 to 27 | 4 | Technical proof, measured |
| 28 to 32 | 5 | Business, the ask, the close |

Visual system carried from the reference: quiet editorial layout, one claim per frame, mono type for every number and every identifier, no decorative gradients, no stock imagery, a measured number in the lower third of every evidence frame, and a close that is a single line.

---

## Slide 1. Thesis

**unkernel-fabric is the execution optimizer for agent workloads.**

Agent work is a continuous backlog of untrusted, stateful computation. Today it runs in whatever sandbox the vendor shipped. You pay per sandbox-hour whether the job needed one or not, and you cannot move the job to a cheaper lane without rewriting it.

We are the layer that decides where each job runs, and that lets you change your mind later. An OpenRouter-style registry and routing plane for sandboxes, plus a proprietary 0 to 100 migration-cost estimator that says exactly how far a workload is from running on a unikernel sandbox, and what to fix to get there.

```
the backlog        ->  scan  ->  route  ->  migrate  ->  fork  ->  audit
lanes              ->  unkernel | docker | your infra | e2b | modal | fly | custom
one protocol       ->  ACP + MCP, transparent to the agent
one number         ->  migration cost, 0 to 100, with the checklist
```

> Evidence frame: one unkernel sandbox, one Docker sandbox, one cloud sandbox, one job. The router picks. No voiceover about the router, only the router.

---

## Slide 2. Why now

**The category is validated. The fragmentation is not resolved.**

Docker, Rivet, Modal, E2B and the rest proved that people will run untrusted code in a sandbox, on a schedule, at scale. That part is settled.

What is not settled is what happens when the backlog is continuous and the sandboxes are plural.

```
docker            cheap, local, no cheap snapshot story
microVM sandbox   isolated, elastic, priced per sandbox-hour, no portable state
wasm runtime      cheapest, fastest to start, only runs programs written for it
```

The interesting agent workloads, the ones that clone a repo, run a test suite and drive a browser, fit none of the three cleanly. So teams run three stacks, trust none of the cost dashboards, and cannot move a job to a cheaper lane without rewriting the workload.

And the cost is no longer dominated by the sandbox. It is dominated by the work the sandbox failed to complete: the retry after an unsupported syscall, the flaky test that reruns in a cold container with no cache, the audit that has to be reconstructed because the state was thrown away at step nine.

> The lever is not a cheaper VM. The lever is the right execution substrate per job, and being able to change your mind about it.

---

## Slide 3. Product

**Scan. Route. Migrate. Fork. Audit.**

```
scan     workload profile: language, syscalls, fs/net patterns,
         statefulness, concurrency, latency budget, data volume

route    lane per job, against explicit policy:
         latency | cost | isolation tier | data gravity | capability tags

migrate  move a running job when its economics change,
         without restarting it from zero

fork     duplicate a live job at a point in time:
         snapshot plus restore, not a rebuild

audit    what ran, where, what it cost, what it touched,
         what would have happened elsewhere
```

One registry, one protocol, every lane. The router is not opinionated about unkernel. It is opinionated about the policy, and it is the same router for a laptop and a data centre.

The centre of the loop is the estimator. "Can we run this on a unikernel sandbox?" is answered with a number from 0 to 100 and an ordered checklist: implement this, configure that, validate the other thing.

> Evidence frame: the same job, four lanes, four numbers. Cost per correct outcome, not cost per sandbox-hour.

---

## Slide 4. Technical proof

**Measured, not sold.** There are no customers, no revenue and no letters of intent. There is engineering that exists, runs and is measured.

```
unkernel            real Linux 7.3 kernel, real MMU, one wasm module.
                    unmodified aarch64 user space. Alpine, Debian, OpenSSL.

boot                /init at ~70 ms, prompt 0.3 s after node launches,
                    page download ~10 MB, Alpine boots in 48 MiB guest memory

syscall             getppid ~170 ns   (native 110,  qemu-system 1.7 us)
                    64 B read ~170 ns (native 160)

fork                fork+exit+wait ~60 us  (native ~70, qemu-system 1.2 ms)

checkpoint           idle 2 GiB guest saves to 46 MiB
                     22 MiB encoded at 512 MiB, 76 MiB at 4 GiB

coordinate          enqueue 4.9 ms, 69 jobs/s at cap 6, 5.9 MB idle,
                    3.9 MB binary, 10k parked jobs in ~3 MB disk
                    (Rivet 128 MB idle, Restate 532 MB idle, same host)

merged              bolojs/bolo#410 and #411 merged upstream
                    espetro/ptylib#1 merged, soft PTY, 32 cases, CI green
```

76 open PRs on the unkernel fork as of 2026-12-19: 42 to `main`, 34 stacked on 30 branches. Snapshot chunking and compression, chunk-store GC, overlay generations and compaction, Wisp networking and network policy, the MCP and checkpoint primitives.

> Evidence frame: fork is at native cost. That is the frame. Everything else is context.

---

## Slide 5. Business and validation plan

**The router is free. The runners are not.**

```
free                unlimited backlog, self-hosted router, the estimator
paid                per concurrent runner or reserved execution lane,
                    plus the enterprise tier: control plane, SSO, audit export
pilots              paid, time-boxed: measure cost per correct outcome
                    against the current sandbox
```

**The ask: 2 to 3 design partners.** One workload that is already stateful and already expensive. One that is embarrassingly parallel and embarrassingly cheap. One who will tell us the truth if the estimator says "do not migrate".

We run the router, the estimator and the unkernel lane against your workload and your sandbox bill for four to six weeks, and report the cost per correct outcome, not the cost per sandbox-hour.

```
what we bring      router, estimator, unkernel lane, the measurement harness
what you bring     the workload, the sandbox bill, a sharp eye
what we ask        a measured comparison, and an honest verdict
```

> Close, one line: the backlog is continuous. The execution substrate should be a decision, not a commitment.

---

## Appendix frames (not in the core narrative)

Answers to the questions the room will ask, held for the Q and A and for the data room.

| Frame | Content |
| --- | --- |
| A1 | Benchmarks: syscall, fork, JIT, snapshot size, restore latency, cold start |
| A2 | Competitive matrix: Docker, E2B, Modal, Fly, Firecracker, Wasmer WASIX, WebContainers, Rivet |
| A3 | Security and isolation: tiers, model, what unkernel does and does not isolate |
| A4 | Pricing: units, what is metered, what is not |
| A5 | Edge and Kubernetes deployment: control plane shape, runner placement, network policy |
| A6 | Migration architecture: how a job moves, what state moves, what it costs |
| A7 | Direct-WASM trade-offs: when to compile to wasm, when to run the Linux binary, when to stay on Docker |
| A8 | TAM arithmetic: the numbers behind the market, with their sources and their caveats |
| A9 | Risk register: the 76-PR consolidation risk, the single-maintainer risk, the vendor-dependency risk |

Full text of every appendix frame: [APPENDIX.md](APPENDIX.md). Product detail: [SANDBOX-ROUTER-SPEC.md](SANDBOX-ROUTER-SPEC.md).
