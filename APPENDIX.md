<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel-fabric contributors -->
# unkernel-fabric, appendix

Frames A1 to A9 from [PITCH-DECK.md](PITCH-DECK.md). Every number here is either measured by us (with the date and the machine) or stated as a model with its assumptions written down. Nothing here is market research, and no competitor number is quoted from a vendor's own marketing without being marked as such.

## A1. Benchmarks

Measured by the unkernel project. The syscall and fork numbers were measured on 2026-11-14 (with the riscv64 user space the project started with; the path through the kernel is the same), the JIT numbers on 2026-11-18, the snapshot sizes on 2026-11-30 and 2026-12-01. Environment for the syscall and fork table: Node under the unkernel SDK, aarch64 guest.

| Operation | native | qemu-user | qemu-system | unkernel |
| --- | --- | --- | --- | --- |
| `getppid` | 110 ns | 320 ns | 1662 ns | 172 ns |
| `read` 64 B from `/dev/zero` | 161 ns | 481 ns | 2247 ns | 172 ns |
| pipe write + read | 417 ns | 1032 ns | 7256 ns | 482 ns |
| `fork` + exit + wait | 73 µs | 537 µs | 1178 µs | 57 µs |

Other measured figures:

| Measure | Value | Date |
| --- | --- | --- |
| Kernel to `/init` | about 70 ms | 2026-11 |
| Alpine prompt after `node` launches | 0.3 s | 2026-11 |
| Browser page kernel download | about 10 MB | 2026-11 |
| Alpine guest memory at boot | 48 MiB | 2026-11 |
| Decoded-op interpreter throughput | 250 to 300 million guest instructions per second | 2026-11-17 |
| JIT speedup, shell loop / `sort` | 1.6x / 2.3x over the interpreter | 2026-11-18 |
| OpenSSL in the guest | AES-128-GCM about 100 MB/s, SHA-256 about 160 MB/s | 2026-11-18 |
| Snapshot, idle 2 GiB guest | 46 MiB | 2026-11-30 |
| Snapshot encoded size | 22 MiB at 512 MiB, 76 MiB at 4 GiB | 2026-12-01 |
| `apk search` over the main index | about 0.8 s | 2026-11 |
| `apk add python3` | about 3.4 s | 2026-11 |

The shape of this table is the argument. System-call and process work is at close to native cost. Pure computation is behind native, and CPU-heavy tools are behind by a lot. Agent workloads are dominated by the first kind of work (shelling out, reading files, forking helpers, waiting on IO) rather than the second, which is why a unikernel lane is plausible for them.

coordinate figures, measured on a 6-core, 11 GB Linux VPS, from the coordinate benchmarks document:

| Measure | coordinate | Rivet | Restate |
| --- | --- | --- | --- |
| Enqueue from the command line, median | 4.9 ms | not measured | not measured |
| Throughput, 60 trivial jobs at cap 6 | 69 jobs per second | not measured | not measured |
| Daemon memory at idle | 5.9 MB | 128 MB | 532 MB |
| Command start-up | 7 ms | not measured | not measured |
| Binary size | 3.9 MB (gnu), 4.9 MB (musl) | not measured | not measured |
| 10,000 parked jobs | about 3 MB of disk, no process | 1,489 MB of memory | not run (851 MB at 1,000) |

The parked-job row compares disk with memory. It is the number that matters for an unbounded backlog: a queue of 10,000 waiting jobs costs 3 MB of disk and zero processes.

Upstream status of the fork's work: `pithings/unkernel#289` (a read-ahead test fix that waits for the expected range before asserting) is open upstream and was authored by the team. Everything else in the stack is on the fork, `espetro/unkernel`.

## A2. Competitive matrix

Rows are lanes, not products. Where a vendor's behaviour is not verifiable from public material, the cell says so instead of guessing.

| Lane | Isolation | Snapshot and restore | Portable job state | Agent protocol surface | Where it wins |
| --- | --- | --- | --- | --- | --- |
| unkernel (ours) | real Linux namespaces, cgroups, seccomp-class policy | yes, in-kernel, memory plus parked tasks, disks reattached | yes, snapshot is the unit | ACP and MCP through the router | cheap local and edge runs of unmodified aarch64 Linux user space, fork at native cost |
| Docker on your hardware | container boundary | container snapshots, with caveats on overlay state | image plus volumes | via the router | the incumbent, unbeatable on packaging |
| E2B | microVM | provider-managed snapshot and restore | provider format | via the router | fast hosted sandbox APIs, strong developer adoption |
| Modal | container or microVM | provider-managed | provider format | via the router | serverless GPU and batch |
| Fly | Firecracker microVM | provider-managed volumes and snapshots | provider format | via the router | edge placement and multi-region |
| Firecracker (raw) | microVM | snapshot at the VMM level | block device plus memory image | none, you build it | maximum control, maximum work |
| Wasmer WASIX | wasm sandbox | compile-time, not runtime | wasm module plus volumes | via the router | portable programs that are already wasm |
| WebContainers | wasm sandbox | in-memory, per tab | browser storage | via the router | in-browser execution of node-shaped workloads |
| Rivet | process-level isolation | stateful service runtime | its own durable state model | via the router | long-lived stateful agent services |

The honest reading: no lane wins everywhere, and that is the product. The router exists because the choice is per job, not per company. Where we are behind is everything that requires a mature ecosystem on a hosted platform (GPU kernels, package availability, regional breadth) and everything that needs a large operating team.

## A3. Security and isolation

The router does not invent isolation; it routes between isolation mechanisms and records which one a job ran under. Three tiers, in ascending order of cost and isolation:

| Tier | Mechanism | Use |
| --- | --- | --- |
| T0, in-process | the guest inside the router process, no boundary | trusted internal jobs, tests, throwaway work |
| T1, container | Docker with the customer's own daemon, read-only root, dropped capabilities, seccomp, no host mounts except explicit ones | the default for untrusted code |
| T2, microVM | Firecracker-class isolation, or the unkernel guest in its own memory space with a Wisp proxy as the only network path | multi-tenant and customer-facing workloads |

unkernel's own isolation properties, as they exist today: the guest runs unmodified aarch64 user space inside a real Linux kernel with namespaces, cgroups and a real MMU; the guest sees a private filesystem (overlay root over a read-only distro image), and its network is off unless a backend is passed, in which case `policyBackend` can refuse, redirect or allow each connection, with the destination name read from the TLS SNI or the HTTP `Host` header on ports 80 and 443. Host mounts are explicit and are visible to the guest. Secrets are not injected by default.

Limits we state plainly, because they will be asked: no hardware watchpoints, no IPv6, no inbound connections on the page beyond DHCP and DNS, Wisp carries no DNS and no half-close, and a Wasm trap in the kernel ends the session. These are engineering gaps, not policy choices, and each one is tracked in the project's status notes.

Audit record per job: lane and tier, image and digest, policy applied, network policy decisions, spawn tree, exit status, tokens used, compute seconds, and the estimated cost. The record is append-only and exportable.

## A4. Pricing

Units, and what each one meters.

| Plan | Price | Metered |
| --- | --- | --- |
| Community | 0 | nothing. Self-hosted router, the estimator, the queue, one local unkernel lane |
| Team | per concurrent runner per month | reserved runner concurrency, warm snapshot storage, registry and policy as a service |
| Enterprise | annual contract | the above, plus control plane, SSO, audit export, data-gravity pinning, isolation-tier guarantees, support and an escalation path |

What is never metered: queued jobs, parked jobs, estimator runs, scans, and the cost of a job the router decides not to run. That last one is deliberate: a router that bills per attempt punishes routing, which is the opposite of what it is for.

The pilot is priced separately and separately from the subscription, because a pilot is a measurement: fixed fee, four to six weeks, one workload, a written report on cost per correct outcome with the raw numbers attached.

## A5. Edge and Kubernetes deployment

Two shapes, one router binary.

**Edge shape.** The router runs where the work is: a node, a laptop, a small VM. The registry and the estimator are local; the control plane is optional. A job is placed by the local policy against locally reachable lanes. This is the shape that makes the unkernel lane worth having: a browser or a single small node can run real Linux user space, so the edge is not limited by what a cloud provider offers.

**Kubernetes shape.** The control plane runs in the cluster. Each node is a runner. Placement is by policy: isolation tier, data gravity (a job whose data must stay in a region is pinned to a runner in that region), capability tags (a job that needs a GPU or a device goes to a runner that has one), and cost. The router is then a scheduler with a cost model and an audit trail, sitting where a scheduler already lives, with the addition that the same job may be routed to an external lane when no local runner fits the policy.

In both shapes, the router is a control-plane client and never a mandatory data path: a runner can execute a job with the router down, and it reconciles on reconnection.

## A6. Migration architecture

What "migrate" means, precisely, for each pair of lanes.

| From | To | Mechanism | What moves | Cost | Fidelity |
| --- | --- | --- | --- | --- | --- |
| unkernel | unkernel | snapshot, restore into a new guest with reattached disks | memory, tasks, disks | snapshot encode plus restore | exact, if the same disks are unwritten since |
| unkernel | Docker | export the writable overlay as an image layer, replay the process tree | filesystem, not process state | image push plus process restart | filesystem exact, process state lost |
| Docker | unkernel | import the image as a read-only lower layer under the overlay root, start the workload | filesystem | image pull plus guest boot | filesystem exact, process state lost |
| Docker | Docker | nothing, this is a reroute | none | queue delay | new container |
| any | external (E2B, Modal, Fly) | provider API, snapshot or image upload | filesystem plus provider-specific metadata | provider transfer | best effort |
| any | customer infra | same as external, with the customer's API | filesystem | customer-dependent | best effort |

Two invariants hold across every migration: the job's *contract* (its inputs, its outputs, its success criteria) never changes, only its execution substrate; and the migration is recorded with the before and after cost, so the router can learn which migrations paid.

Stateful jobs can only migrate losslessly inside the unkernel lane, because that is where a snapshot of a live process tree exists. That is stated in the estimator: a workload that must preserve process state across a lane change cannot score above a ceiling, and the ceiling is a named reason in the checklist.

## A7. Direct-WASM trade-offs

The three ways to run untrusted code, honestly compared.

| | Native binary in a unikernel sandbox | Direct wasm | Container |
| --- | --- | --- | --- |
| Portability of the workload | any unmodified aarch64 Linux ELF, plus x86-64 and i386 through box64 or qemu-user | only code already compiled to wasm | any image you can build |
| Package ecosystem | Alpine and Debian archives, unchanged | none | anything |
| Cold start | about 0.3 s to a prompt, in-kernel | milliseconds | hundreds of milliseconds to seconds |
| Isolation | real Linux namespaces, cgroups, MMU | language-level, per runtime | container boundary |
| Syscall cost | about 170 ns per syscall | not applicable | about the same as native, plus boundary crossings |
| Fork | about 60 µs, native speed | not applicable, no address space to fork | about 70 µs |
| Snapshot and fork | in-kernel, memory plus parked tasks | whatever the runtime offers | provider-specific |
| CPU-bound work | behind native, JIT mitigates | close to native | close to native |
| Where it loses | CPU-bound work, package-heavy images, x86-only binaries | anything that is not already wasm | cost per sandbox-hour, no cheap snapshot story |

The decision rule we will encode in the router's default policy: direct wasm wins when the workload is already wasm and the job is short and stateless. A unikernel lane wins when the workload needs the Linux ecosystem, when the job is stateful, or when the job forks. A container wins when the workload is x86-only and CPU-bound, or when the team's existing image pipeline already produces the right artifact. The estimator does not pick for you; it scores the unkernel lane and tells you what to fix, and the router applies the policy you wrote.

## A8. TAM arithmetic

This is a model with the assumptions written down, not market research. It is here so it can be argued with, and so that the assumptions can be replaced with the reader's own.

Bottom-up, per team:

```
A  teams running a continuous agent backlog        20,000   (assumption)
B  concurrent runners per such team                     25   (assumption)
C  price per concurrent runner per month            $150   (assumption, Team plan)

teams      A * B                = 500,000 runners
monthly    A * B * C            = $75,000,000
annual     A * B * C * 12       = $900,000,000
```

Top-down, as a sanity check:

```
D  agent-software spend captured by sandboxed execution, 2026   $3B   (assumption)
E  share of it that is routing, migration and evidence rather
   than raw compute                                    15%     (assumption)
F  share of that we can win                                 20%     (assumption)

annual     D * E * F          = $90,000,000
```

The two methods do not agree, and the gap is the point of showing both. The bottom-up model assumes a price point we have not sold at, and the top-down model assumes a budget category that does not exist as a separate line item today. We believe the truth is closer to the bottom-up number if the Team plan sells at $150 per runner per month, and closer to the top-down number if routing and evidence stay unbudgeted and get paid out of the compute line.

How to falsify this: sell five Team plans and look at the realized price per runner per month. If it lands materially below $150, the bottom-up model is optimistic and the annual figure falls proportionally.

## A9. Risk register

| Risk | Impact | Mitigation, concretely |
| --- | --- | --- |
| The 76-PR stack on the unkernel fork is a consolidation risk | high | 42 PRs target `main` and 34 are stacked on 30 feature branches, so reviewability, not writing, is the bottleneck. Consolidation is planned work: land the `main` set first, then rebase the stack base by base, closing superseded branches as they land. Until that is done the fork carries integration risk that a pilot customer would have to absorb. This is a disclosed, dated, in-progress item, not a surprise. |
| Single-maintainer concentration | high | The founder writes most of the kernel work. The router and the estimator are being built to be owned by others: the spec is written to be implementable without the author, the estimation inputs are a published schema, and the calibration corpus is three independent codebases rather than one. |
| Vendor dependency on cloud lanes | medium | The router is a router. Losing E2B or Modal costs a lane, not the product. The unkernel lane is the one we control, and the estimate is what makes it usable without the others. |
| The estimator is wrong, or worse, confidently wrong | high | The output is a score *plus* a checklist, and the checklist is where the value is, because it is falsifiable step by step. Every pilot produces ground truth that recalibrates the weights. Scores below 70 are published as "do not migrate" cases on purpose. |
| No commercial validation yet | high, and stated plainly | The ask is a measurement, not a purchase. The first two pilots produce the cost-per-correct-outcome evidence the whole thesis rests on. Until they exist, every number in this deck is engineering evidence, and the deck says so. |
| Category timing | medium | If the agent platforms keep building their own sandboxes and never let a router in, the router becomes a tool for the long tail of teams who cannot afford to build their own. That is a smaller, real business, not zero. |
