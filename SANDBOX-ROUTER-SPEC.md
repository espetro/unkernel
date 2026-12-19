<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel-fabric contributors -->
# Sandbox Router specification

Status: draft for implementation. Version 0.1, 2026-12-19. Owner: the fabric team. Every requirement in this document is testable as written; where a number is a default it can be overridden, and the default is stated.

This document specifies the product described in [ONE-PAGER.md](ONE-PAGER.md) and [PITCH-DECK.md](PITCH-DECK.md): a registry and routing plane for sandboxes ("the OpenRouter for sandboxes"), with a proprietary migration-cost estimator that scores a workload from 0 to 100 against the unkernel lane and produces an ordered checklist for closing the gap.

**Scope in.** A local-first router: a multi-tenant sandbox registry, a unified ACP and MCP endpoint, a policy-driven routing decision per request, per-request observability, and the migration estimator with its calibration corpus.

**Scope out.** Building sandboxes. The router never implements isolation; it routes between isolation mechanisms others provide and records which one was used. Also out: a general CI system (the router can host one lane, it is not one), a model gateway (the ACP and MCP surfaces carry agent traffic, not LLM tokens), and multi-region control-plane operations in the first release (see A5 in the appendix for the intended shape).

---

## 1. Terminology

| Term | Meaning |
| --- | --- |
| Job | one unit of agent work: an input, a contract, a success criterion |
| Lane | one execution substrate the router can place jobs on (unkernel, Docker, customer infra, E2B, Modal, Fly, custom) |
| Registry | the set of lanes, their capabilities, their images and their pricing, as configured |
| Policy | the rules that decide which lane a job gets |
| Profile | the measured description of a workload (the estimator's input) |
| Score | the estimator's 0 to 100 answer for one workload against one lane |
| Tier | the isolation tier of a lane (T0 in-process, T1 container, T2 microVM or unikernel guest) |
| ACP | Agent Client Protocol, the agent-to-runtime protocol Zed and others speak |
| MCP | Model Context Protocol, the tool-and-context protocol Claude Code and others speak |

## 2. Architecture

```
                    +---------------------------+
   agent clients    |        router serve       |
   (Claude Code,    |  ------------------------  |
    Devin,          |  |  ACP endpoint  (JSON-RPC)|
    opencode2)      |  |  MCP endpoint  (JSON-RPC)|
                    |  |  policy engine          |
                    |  |  estimator (pure fn)    |
                    |  |  registry + adapters    |
                    |  |  event log + metrics    |
                    +------------+--------------+
                                 |
      +--------------+-----------+-----------+---------------+
      |              |                       |               |
  unkernel lane   Docker lane        customer infra      external lanes
  (local/edge)    (local daemon)     (custom adapter)     (E2B, Modal, Fly)
```

Five components, each independently testable:

1. **Registry.** Configuration plus per-lane adapters. Knows capabilities, images, cost and health for each lane.
2. **Policy engine.** A pure function from (job, registry, policy) to a ranked list of eligible lanes.
3. **Estimator.** A pure function from (workload profile, lane capabilities) to (score, gaps). No IO, no clock, no network. Fully unit-testable, which is what makes calibration possible.
4. **Adapters.** One per lane, behind one interface. Each adapter knows how to create, exec, snapshot, restore and destroy in its substrate.
5. **Event log and metrics.** Every decision and every request, append-only, with cost.

The router never blocks on the estimator. Estimation is a separate command (`router estimate`), and the router may call it out of band to enrich a decision, but the hot path does not depend on it.

---

## 3. Router core

### 3.1 Sandbox registry

The registry is configuration plus a runtime health view. Configuration lives in the config file (section 6.2); health is observed.

```ts
type IsolationTier = "T0" | "T1" | "T2";

interface LaneCapabilities {
  /** isolation level this lane provides */
  tier: IsolationTier;
  /** guest architectures this lane can execute */
  architectures: ("aarch64" | "x86_64" | "i386" | "wasm")[];
  /** the workload can be snapshotted and restored, live process tree included */
  snapshotRestore: boolean;
  /** the lane can restore a snapshot taken by another lane */
  portableState: boolean;
  /** the lane enforces an egress policy per connection */
  egressPolicy: boolean;
  /** the lane can reach the network at all */
  network: boolean;
  /** UDP support */
  udp: boolean;
  /** inbound connections from outside */
  inbound: boolean;
  /** DNS resolution inside the lane */
  dns: boolean;
  /** durable disk for the lane */
  durableDisk: boolean;
  /** random IO against files above 1 MiB */
  randomIo: boolean;
  /** the writable layer can be compacted */
  overlayCompaction: boolean;
  /** objects above a size threshold can be stored outside the writable layer */
  externalChunkStore: boolean;
  /** the writable layer supports more than one writer */
  multiWriter: boolean;
  /** a monotonic clock the workload can pin */
  controllableClock: boolean;
  /** the random source can be seeded and reset */
  seedableRandom: boolean;
  /** secrets can be injected without baking them into the image */
  secretInjection: boolean;
  /** identity, OIDC, workload identity federation */
  identity: boolean;
  /** the lane emits structured audit events */
  audit: boolean;
  /** the lane exposes health and saturation metrics */
  monitoring: boolean;
  /** the lane can be attested to a compliance regime */
  complianceEvidence: boolean;
}

interface Lane {
  id: string;
  kind: "unkernel" | "docker" | "e2b" | "modal" | "fly" | "custom";
  capabilities: LaneCapabilities;
  /** cost model inputs, per the estimator's cost formula (section 4.6) */
  pricing: LanePricing;
  /** regions this lane can serve, for data gravity */
  regions: string[];
  /** true when the lane answered its last health check */
  healthy: boolean;
  /** free-form adapter configuration, interpreted by the adapter */
  config: Record<string, unknown>;
}

interface LanePricing {
  /** USD per CPU-hour */
  cpuHour: number;
  /** USD per GiB-hour of memory */
  memoryGiBHour: number;
  /** USD per GiB-month of disk */
  diskGiBMonth: number;
  /** USD per GiB of egress */
  egressGiB: number;
  /** USD per cold start, if the lane charges one */
  coldStart: number;
  /** true when the lane runs on the customer's own hardware, where the
      marginal cost is the runner's opportunity cost rather than a vendor bill */
  onPremise: boolean;
}
```

**The unkernel lane's capabilities, as they exist on 2026-12-19.** `tier: T2` (a real Linux kernel with namespaces, cgroups and an MMU), `architectures: ["aarch64"]` plus `["x86_64", "i386"]` through box64 or qemu-user behind binfmt_misc, `snapshotRestore: true`, `portableState: false` (snapshots are not portable across lanes), `egressPolicy: true` (`policyBackend`), `network: true`, `udp: true` behind a direct backend and partially behind Wisp, `inbound: false` on the browser page and true on the Node host through vsock and `--forward`, `dns: true` behind a direct backend and false behind Wisp unless a resolver is supplied, `durableDisk: true` (ext4 data disk on OPFS or IndexedDB), `randomIo: true` in the open PR stack, `overlayCompaction: true` in the open PR stack, `externalChunkStore: true` in the open PR stack, `multiWriter: true`, `controllableClock: false`, `seedableRandom: true` (the snapshot random reseed change is in the open stack), `secretInjection: false`, `identity: false`, `audit: true` through the kernel's own logging and the router's event log, `monitoring: true` through the SDK's stats, `complianceEvidence: false`.

**Capabilities marked "in the open PR stack" are not merged.** The registry must not report a capability that is not in the running kernel build, so the unkernel adapter derives its capability set from a version handshake with the kernel bundle it loaded, not from a constant. The capability table above is the roadmap position, and the adapter's handshake is the truth.

**Multi-tenancy.** The registry is multi-tenant in the sense that one router process serves several tenants, each with its own lanes, policies and audit trail. Tenant identity comes from the credential presented on the ACP and MCP endpoints. Tenants never see each other's registry entries, events or metrics. A tenant may be given a restricted view of a shared lane (for example, the Docker lane is shared, the E2B lane is not).

### 3.2 The unified agent endpoint

One gateway, two protocol surfaces, one job model. An agent client speaks whichever protocol it speaks; the router translates to its internal job representation and routes it.

```ts
interface JobRequest {
  /** tenant that owns the job */
  tenant: string;
  /** stable id, used for idempotency and for the audit record */
  jobId: string;
  /** what the job must produce; opaque to the router except for tags */
  prompt: string;
  /** the image or image selector the job needs */
  image: string;
  /** capability tags the job requires, all of which must be satisfied */
  requiredTags: string[];
  /** minimum isolation tier the job accepts */
  minTier: IsolationTier;
  /** data gravity: the job's data must stay in this region */
  dataRegion?: string;
  /** how long the job may take end to end */
  timeoutMs: number;
  /** per-job overrides of the policy weights */
  weightOverrides?: Partial<RoutingWeights>;
  /** per-job override of the cost ceiling, USD */
  maxCostUsd?: number;
  /** the workload profile id, when the caller knows the workload */
  profileId?: string;
}

interface RoutingWeights {
  cost: number;      // default 0.35
  latency: number;   // default 0.30
  isolation: number; // default 0.15
  gravity: number;   // default 0.10
  locality: number;  // default 0.10
}
```

**ACP surface.** `POST /v1/acp`, JSON-RPC 2.0. The router implements the subset a router can honour: `initialize`, `session/new`, `session/prompt`, `session/cancel`, `session/set_mode`, and the `session/update` notifications the agent expects (`agent_message_chunk`, `tool_call`, `tool_call_update`, `current_mode_update`). A `session/new` carries the job description and opens a session bound to one lane, chosen by the policy engine at that moment. `session/prompt` sends the turn to the lane and streams updates back. If the lane fails mid-session, the router may retry on another lane only if the lane supports the job's state (see the migration table in the appendix); otherwise it returns a structured error and records the failure.

**MCP surface.** `POST /v1/mcp`, JSON-RPC 2.0 over Streamable HTTP, exposing the standard MCP server methods plus the router's own: `tools/list` advertises `run_job`, `estimate_migration` and `job_status`; `tools/call` executes them. `run_job` takes the same `JobRequest` shape. `estimate_migration` takes a workload profile and returns the score and checklist of section 4.7.

**One job model behind both.** Both surfaces construct a `JobRequest`. The ACP path additionally holds a live session; the MCP path is request and response. A job started through ACP is observable through MCP and vice versa: `job_status` works for both.

**Transparency to the agent.** The agent must not need to know which lane ran its job. Lane selection happens server-side. The agent sees the session, the tool calls and the results. The lane id appears in the audit record and in the `job_status` tool output, and it may be surfaced to the agent in a session metadata field when the policy allows, but it is never required for the agent to proceed.

**Local dogfood wiring.**

- Claude Code, over MCP: `claude mcp add --transport http fabric http://127.0.0.1:8787/v1/mcp`, then the router's `run_job` and `estimate_migration` tools are available in the session.
- Devin and other ACP clients: point the client's ACP base URL at `http://127.0.0.1:8787/v1/acp`.
- opencode2: the same MCP endpoint over Streamable HTTP; no client-specific code, because the router exposes standard MCP.

### 3.3 Routing policy

Two steps: filter, then rank. Filtering is a hard predicate; ranking is a weighted score.

**Filter.** A lane is eligible for a job when all of the following hold:

1. The lane is healthy.
2. `lane.capabilities.tier` is at least the job's `minTier`, ordered `T0 < T1 < T2`.
3. Every tag in `job.requiredTags` is in the lane's tag set.
4. If `job.dataRegion` is set, the lane serves that region.
5. The estimated cost of the job on the lane is at or under `job.maxCostUsd` when that is set.
6. The lane can execute the image's architecture.

If no lane is eligible, the router returns a structured error naming each failed predicate per lane, so the caller learns what to relax.

**Rank.** For the eligible set, compute a score in 0 to 1 per lane and take the highest. Ties break toward the lane with the lower `coldStart`, then toward the lane with the better 7-day success rate, then by lane id, so the outcome is deterministic.

```
rank = w.cost * costScore
     + w.latency * latencyScore
     + w.isolation * isolationScore
     + w.gravity * gravityScore
     + w.locality * localityScore
```

| Term | Definition |
| --- | --- |
| `costScore` | 1 when the estimated job cost is at or below the cheapest eligible lane's estimate, decaying linearly to 0 at 3x that estimate |
| `latencyScore` | 1 when the lane's p50 cold-start-plus-first-output latency is at or below the fastest eligible lane's, decaying linearly to 0 at 4x |
| `isolationScore` | 1.0 for T2, 0.6 for T1, 0.2 for T0, unless the policy pins a tier, in which case a pinned tier scores 1.0 and any other is ineligible |
| `gravityScore` | 1 when the lane is in the job's data region, 0 otherwise; a job with no `dataRegion` scores 1 for every lane |
| `localityScore` | 1 when the lane runs on the same host as the caller, 0.5 on the same region, 0 otherwise |

The weights are normalised to sum to 1 before use, so a policy that sets only `cost: 1` is a pure cost policy.

**Policy examples.**

```yaml
# cheapest lane wins, except for customer-facing work, which is pinned to T2
policies:
  default:
    weights: { cost: 0.35, latency: 0.30, isolation: 0.15, gravity: 0.10, locality: 0.10 }
  customer-facing:
    minTier: T2
    weights: { cost: 0.10, latency: 0.20, isolation: 0.50, gravity: 0.15, locality: 0.05 }
  bulk:
    weights: { cost: 0.70, latency: 0.10, isolation: 0.05, gravity: 0.05, locality: 0.10 }
```

Policy selection: the job names a policy; otherwise the tenant's default policy applies. A job may not widen its policy beyond the tenant's, only narrow it.

**Feedback.** Every routing decision is recorded with the score of every eligible lane, not only the winner, so that a later policy change can be evaluated offline against recorded decisions. This is the routing analogue of the estimator's calibration corpus.

### 3.4 Observability

Every request produces one `RequestRecord` and a stream of `LifecycleEvent`s.

```ts
interface RequestRecord {
  jobId: string;
  tenant: string;
  lane: string;
  policy: string;
  startedAt: number;      // epoch ms
  finishedAt?: number;
  latency: {
    queueMs: number;
    coldStartMs: number;
    firstOutputMs: number;
    totalMs: number;
  };
  usage: {
    cpuSeconds: number;
    memoryGiBSeconds: number;
    diskGiB: number;
    egressGiB: number;
    /** tokens the agent consumed, when the client reports them */
    inputTokens?: number;
    outputTokens?: number;
  };
  cost: {
    laneCostUsd: number;
    currency: "USD";
  };
  outcome: "success" | "failure" | "cancelled" | "timeout";
  error?: { code: string; message: string };
  /** the estimator's score for this job's profile, when a profile was known */
  migrationScore?: number;
  /** the ranked scores of all eligible lanes, for later analysis */
  candidates: { lane: string; score: number; costUsd: number; p50LatencyMs: number }[];
}

interface LifecycleEvent {
  at: number;
  tenant: string;
  jobId: string;
  lane: string;
  kind:
    | "lane.selected" | "lane.rejected" | "sandbox.created" | "sandbox.started"
    | "sandbox.snapshot" | "sandbox.restored" | "sandbox.destroyed"
    | "exec.started" | "exec.exited" | "policy.decision" | "error";
  fields: Record<string, unknown>;
}
```

**Cost model.** `laneCostUsd = cpuSeconds/3600 * cpuHour + memoryGiBSeconds/3600 * memoryGiBHour + diskGiB * diskGiBMonth / 730 + egressGiB * egressGiB + coldStarts * coldStart`. For an on-premise lane the rates come from the operator's own numbers in the config; a lane with `onPremise: true` and zeroed rates reports its cost as zero, which is correct for the vendor but not for the operator, so the router also reports the wall-clock occupancy so the operator can do their own costing.

**Policy decisions are logged**, one event per connection attempt, with the allow or refuse result and the reason.

**Audit export.** The event log is append-only and locally stored. Enterprise mode adds export to a customer endpoint (see section 6.5).

**Metrics.** The router exposes `GET /v1/metrics` in Prometheus text format: `router_requests_total{tenant,policy,lane,outcome}`, `router_request_duration_seconds{tenant,lane}`, `router_job_cost_usd_total{tenant,lane}`, `router_lane_healthy{lane}`, `router_estimation_score{profile}`, `router_queue_depth`.

---

## 4. The migration estimator

The estimator answers one question: **how ready is this workload to run on the unkernel lane instead of what it runs on today?** It answers with a score from 0 to 100 and an ordered checklist of what to do next.

It is a pure function. Same profile and same lane capabilities give the same answer, every time, on every machine. It has no IO, no clock and no randomness. That is what makes it calibratable and what makes it testable.

```ts
interface EstimatorInput {
  profile: WorkloadProfile;
  lane: LaneCapabilities;
  /** optional: the lane the workload runs on today, for the cost delta */
  currentLane?: LaneCapabilities & { pricing: LanePricing };
  /** optional: override the weights */
  weights?: Partial<EstimatorWeights>;
}

interface EstimatorOutput {
  score: number;              // 0 to 100, integer
  band: "not-viable" | "costly" | "viable-with-work" | "ready" | "parity";
  dimensions: {
    key: DimensionKey;
    weight: number;
    score: number;            // 0 to 1
    weighted: number;
    summary: string;           // one line, human readable
    gaps: Gap[];
  }[];
  checklist: ChecklistItem[]; // ordered, the "how to 100"
  /** the score this profile would get if the listed gaps were closed */
  projectedScore: number;
}

interface Gap {
  /** stable identifier, so a checklist can be tracked over time */
  id: string;
  dimension: DimensionKey;
  severity: "blocker" | "high" | "medium" | "low";
  summary: string;            // what is wrong
  action: string;             // the concrete thing to do
  verify: string;             // the command or observation that proves it is done
  /** rough effort, 0 to 1, for ordering only */
  effort: number;
}
```

### 4.1 Workload profile schema

The estimator's input. `router scan` produces one; a human may edit it.

```json
{
  "id": "ci-suite-runner",
  "name": "Python test suite runner",
  "description": "Runs the pyscriptc CI suite: 214 tests, pytest, subprocess-heavy",
  "observedAt": "2026-12-18T10:00:00Z",
  "source": "scan",
  "language": "python",
  "entrypoint": "python -m pytest -q",
  "architecture": "aarch64",
  "image": "python:3.12-slim",
  "syscalls": {
    "total": 482113,
    "distinct": 96,
    "entries": [
      { "nr": 63, "name": "read", "count": 190244, "category": "file" },
      { "nr": 220, "name": "clone", "count": 4210, "category": "process" }
    ]
  },
  "statefulness": "warm",
  "forkUsage": { "clonesPerRun": 4210, "measuredForkCostUs": 61 },
  "memory": { "peakGiB": 1.4, "configuredGiB": 2 },
  "storage": {
    "writesGiBPerRun": 3.2,
    "workingSetMiB": 380,
    "fileCount": 24000,
    "needsRandomIo": true,
    "needsAppendOnlyLog": true,
    "needsMultiWriter": false,
    "largeObjectMiB": 0,
    "persistence": "disk"
  },
  "network": {
    "egress": [
      { "host": "pypi.org", "bytesPerRun": 41000000, "tls": true },
      { "host": "files.pythonhosted.org", "bytesPerRun": 26000000, "tls": true }
    ],
    "needsUdp": false,
    "needsInbound": false,
    "needsDns": true,
    "halfCloseSensitive": false,
    "dataRegion": "eu-west"
  },
  "concurrency": { "peakJobs": 12, "maxPerHost": 12 },
  "latencyBudgetMs": 30000,
  "dataVolumeGiB": 12,
  "determinism": {
    "needsReplay": true,
    "nondeterminism": ["clock", "random", "fs-order", "network"],
    "pinnedDependencies": true
  },
  "ops": {
    "needsSecrets": true,
    "needsAuth": false,
    "needsAudit": true,
    "needsMonitoring": true,
    "compliance": ["SOC2"],
    "needsMultiTenant": false,
    "needsSla": false
  },
  "cost": {
    "cpuSecondsPerRun": 940,
    "memoryGiBHoursPerRun": 1.3,
    "diskGiB": 4,
    "egressGiBPerRun": 0.067,
    "runsPerDay": 40,
    "currentHourlyUsd": 0.09
  }
}
```

Every field is required except the ones marked optional below; a profile missing a required field is rejected with a field-level error (section 5.2). Optional fields have documented defaults, listed with each dimension that uses them.

### 4.2 Dimension weights

| Key | Weight | Question it answers |
| --- | --- | --- |
| `syscallCoverage` | 20 | does the kernel implement what the workload actually calls? |
| `forkCheckpointReadiness` | 18 | can the workload be forked, snapshotted and restored? |
| `networkPolicyFit` | 12 | does the lane's network match the workload's needs and the policy? |
| `storageModelFit` | 12 | does the lane's storage match the workload's write pattern? |
| `determinismReplay` | 10 | can the workload be replayed and audited deterministically? |
| `costDelta` | 12 | what does the lane change the bill by? |
| `operationalMaturity` | 16 | can the lane be operated and evidenced for enterprise use? |
| **total** | **100** | |

### 4.3 The seven dimensions

Each dimension returns a score in 0 to 1 and a list of gaps. Gaps are derived from the same inputs as the score, so a dimension can carry gaps even at a high score.

**`syscallCoverage` (20).** For each distinct syscall in the profile, look up support in the lane's syscall table: `1.0` implemented with the same semantics, `0.6` implemented with a documented caveat, `0.0` not implemented.

```
f_i     = count_i / totalCount
w_i     = 0.7 * f_i + 0.3 * (1 / N)          // N = distinct syscalls
coverage = sum_i( w_i * support_i ) / sum_i(w_i)
```

The `0.3 * (1/N)` term stops a single missing syscall from being invisible when it is rare but fatal.

Two caps, applied after the weighted sum:

- If any syscall with `count_i / totalCount >= 0.01` is unsupported, `coverage = min(coverage, 0.5)`.
- If the profile's syscalls include `io_uring_enter`, `io_uring_setup`, `pidfd_open`, `clone3`, `bpf`, `perf_event_open`, `process_vm_readv`, `userfaultfd` or `mount`, and any of them is unsupported, `coverage = min(coverage, 0.35)` and a blocker gap is emitted. These are the calls that change the program's architecture, not its behaviour.

Gaps: one per unsupported syscall with `w_i >= 0.005`, severity `high` if `w_i >= 0.05` or the syscall is in the cap list, else `medium`. Action: "implement `<name>` in the kernel syscall table, or run this workload behind the compatibility path that covers it". Verify: "`router scan --check-syscalls <profile>` reports `<name>` as supported".

**`forkCheckpointReadiness` (18).** Three additive components, each of which maps to a gap, so that every shortfall in this dimension is closable.

```
stateFactor   0.45
    stateless    1.00   nothing to preserve, nothing to lose
    warm         0.90   a warm cache exists but a fork does not carry it
    stateful     1.00   the state is on disk and the snapshot reattaches the disk
    process-state 1.00  the live process tree is preserved by the snapshot
    if statefulness is "process-state" and the lane cannot snapshot: stateFactor = 0.20

latencyFactor 0.35   (r = measured restore latency ms, b = the job's latency budget ms)
    1                       if r <= b/4
    1 - (r - b/4) / (3b/4)  if b/4 < r < b
    0                       if r >= b

chunkFactor   0.20
    1.00  if the snapshot is chunked and the chunk size is at most 32 MiB
    0.90  otherwise (a single large blob)

readiness = 0.45 * stateFactor + 0.35 * latencyFactor + 0.20 * chunkFactor
if the measured fork cost is known and the native fork cost is known
   and the measured cost is more than 5x native:
    readiness = 0.90 * readiness
```

Gaps: `the warm cache is not preserved by a fork` (severity `medium`, closes the state factor), `restore latency r exceeds the budget b` (severity `high` when `r > b`), `the snapshot is not chunked` (severity `medium`), `process state cannot be preserved on this lane` (severity `blocker`), `fork costs more than 5x native` (severity `medium`).

**`networkPolicyFit` (12).** Destination coverage is the base, and each unmet need multiplies.

```
byBytes  = sum over egress destinations of (bytes * allowed(1|0)) / sum(bytes)
byCount  = destinations allowed / destinations total
base = 0.7 * byBytes + 0.3 * byCount
```

Where `allowed(host)` is true when the lane's egress policy permits the host. A lane with no egress policy scores `base = 0.5 * base` and emits a `high` gap: "this lane cannot enforce an egress policy, so the workload's destination list cannot be honoured".

Then, in order:

| Condition | Effect | Gap severity |
| --- | --- | --- |
| `needsUdp` and not `lane.udp` | `x 0.5` | high |
| `needsDns` and not `lane.dns` | `x 0.8` | medium |
| `needsInbound` and not `lane.inbound` | `x 0.6` | high |
| `halfCloseSensitive` and the lane's network path drops half-close | `x 0.9` | medium |
| `dataRegion` set and the lane does not serve it | `x 0.4` | blocker |

**`storageModelFit` (12).** Start at 1.0 and apply the first matching rule from each row.

| Condition | Effect | Gap |
| --- | --- | --- |
| `writesGiBPerRun > 5` and not `lane.overlayCompaction` | `x 0.6` | high: "the writable layer is never compacted, so a write-heavy run grows the disk without bound" |
| `needsRandomIo` and not `lane.randomIo` | `x 0.8` | medium |
| `needsMultiWriter` and not `lane.multiWriter` | `x 0.7` | high |
| `largeObjectMiB > 1024` and not `lane.externalChunkStore` | `x 0.5` | high |
| `persistence != "ephemeral"` and not `lane.durableDisk` | `x 0.6` | blocker: "the job's writes would be lost when the lane exits" |
| `dataVolumeGiB > 50` and not `lane.externalChunkStore` | `x 0.7` | medium |

**`determinismReplay` (10).** If `needsReplay` is false, the dimension scores 1.0 (the workload does not need it). Otherwise:

```
controllableClock  0.25
seedableRandom    0.25
networkDeterminism 0.20
fsOrdering        0.15
pinnedDependencies 0.15

score = sum of the weights of the sources the lane controls
```

A source counts as controlled when: the clock can be pinned (lane.controllableClock), the random source can be seeded and reset across a restore (lane.seedableRandom), the network's destination and response order are policy-bound (lane.egressPolicy), filesystem ordering is deterministic for a given write sequence (true for the overlay root), and dependencies are pinned (the profile's own field, not a lane capability).

**`costDelta` (12).** Compare the estimated cost of the workload on the lane with the cost of running it where it runs today. When `currentLane` is absent, the dimension is excluded and its 12 points are redistributed across the other six dimensions proportionally to their weights (so the total stays 100 and a score stays comparable). The output records `costDeltaExcluded: true`.

```
laneCost = cpuSeconds/3600 * cpuHour
         + memoryGiBHours * memoryGiBHour
         + diskGiB * diskGiBMonth / 730
         + egressGiBPerRun * egressGiB
         + coldStart
currentCost = currentHourlyUsd * (cpuSeconds/3600 + memoryGiBHours * 0.25)

ratio = laneCost / currentCost
score = 1              if ratio <= 0.5
       = 1 - (ratio - 0.5) / 1.5   if 0.5 < ratio < 2.0
       = 0              if ratio >= 2.0
```

For an on-premise lane with the customer's own rates, `laneCost` uses those rates; with zeroed rates the ratio is undefined and the dimension scores 1.0 with a `low` gap noting that the customer supplied no rates, so the comparison was made against the operator's own hardware at no charge.

**`operationalMaturity` (16).** A weighted checklist over the profile's `ops` block, where a requirement that the lane does not satisfy contributes zero.

| Capability | Weight |
| --- | --- |
| secret injection | 0.20 |
| identity and auth | 0.15 |
| audit events | 0.20 |
| monitoring | 0.15 |
| multi-tenant isolation with policy | 0.15 |
| compliance evidence export | 0.15 |

A requirement the profile does not need is dropped and its weight is redistributed across the remaining requirements. The lane's own `tier` contributes a floor: a `T0` lane cannot exceed 0.4 on this dimension, because in-process execution cannot produce isolation evidence.

### 4.4 Aggregation and bands

```
score = round( sum over dimensions of (weight * dimensionScore) )
```

| Band | Range | Meaning |
| --- | --- | --- |
| `not-viable` | 0 to 39 | do not migrate; the lane cannot run this workload |
| `costly` | 40 to 59 | it can run it, but the migration will not pay for itself |
| `viable-with-work` | 60 to 79 | migrate after the top checklist items are closed |
| `ready` | 80 to 94 | migrate now, in a pilot |
| `parity` | 95 to 100 | the lane is at least as good as what runs it today |

### 4.5 The checklist

The checklist is the product. Each gap becomes one checklist item:

```ts
interface ChecklistItem {
  rank: number;             // 1-based, in the order to do them
  gapId: string;
  severity: "blocker" | "high" | "medium" | "low";
  dimension: DimensionKey;
  summary: string;
  action: string;
  verify: string;
  effort: number;           // 0 to 1
  /** points the item is worth if closed, recomputed by re-running the estimator */
  points: number;
}
```

**Ordering rule.** Blockers first, then by severity (`high`, `medium`, `low`), then by dimension weight descending (the biggest lever first), then by effort ascending, then by gap id, so the order is total and deterministic. Within a dimension, the gaps come out in the order the dimension emits them.

**Points.** After the checklist is built, the estimator re-runs itself with the closed gaps applied to a copy of the profile and the lane capabilities (for example, `lane.udp = true` closes the UDP gap) and reports the difference as the item's `points`. This is why gap ids are stable: the same gap id always closes the same underlying condition.

**"How to 100".** The last checklist item is always a summary line: `to reach 100: close the N blockers, then the M high gaps, then re-run "router estimate <profile>"`. The projected score with every gap closed is `projectedScore` in the output.

### 4.6 Worked example

Input: the profile in section 4.1, against the unkernel lane's capabilities as of 2026-12-19.

| Dimension | Weight | Score | Points | Note |
| --- | --- | --- | --- | --- |
| `syscallCoverage` | 20 | 0.95 | 19.00 | 96 distinct syscalls, three unsupported (`copy_file_range`, `splice`, `mq_notify`), none above the 1% cap |
| `forkCheckpointReadiness` | 18 | 0.96 | 17.28 | warm state, restore in 1.9 s against a 30 s budget, chunked snapshots at 4 MiB |
| `networkPolicyFit` | 12 | 1.00 | 12.00 | both destinations allowed by the egress policy, DNS available |
| `storageModelFit` | 12 | 0.90 | 10.80 | 3.2 GiB written per run, compaction is scheduled rather than incremental, random IO available |
| `determinismReplay` | 10 | 0.85 | 8.50 | replay needed; the clock is not controllable, so 0.25 is lost |
| `costDelta` | 12 | 1.00 | 12.00 | the on-premise lane is cheaper than the 0.09 USD per hour of the current stack |
| `operationalMaturity` | 16 | 0.50 | 8.00 | audit and monitoring are available; secrets and compliance evidence are not, and neither is identity (the workload does not need it, so its weight is redistributed) |
| **total** | **100** | | **87.58** | **88**, band `ready` |

Resulting checklist, in the order the ordering rule produces (severity, then dimension weight descending, then effort):

```
1  [medium]  syscall coverage: copy_file_range, splice and mq_notify are not
             implemented
             action   implement the three calls in the kernel syscall table, or
                      route them through the compatibility path that covers them
             verify   router scan --check-syscalls reports the three as supported
             points   1.0

2  [medium]  fork and checkpoint: the workload's warm cache is not carried by a fork
             action   make the warm cache explicit and snapshotable (a cache
                      directory the overlay keeps), so a fork inherits it
             verify   a fork of a warm run starts with the cache already populated
             points   0.8

3  [medium]  operational maturity: secrets cannot be injected into the lane
             action   implement secret injection in the unkernel adapter: the
                      router hands the adapter a short-lived reference, never the value
             verify   router doctor reports "secretInjection: ok"
             points   4.6

4  [medium]  storage: the workload writes 3.2 GiB per run and the writable layer
             is compacted on a schedule rather than incrementally
             action   enable incremental overlay compaction for this lane
             verify   a run writes 3.2 GiB and the layer stays under 4 GiB
             points   1.2

5  [medium]  determinism: the guest clock cannot be pinned
             action   add a pinnable clock source to the guest, exposed as a
                      tunnelled ioctl the harness can set
             verify   router scan --check-clock shows "controllable" for the lane
             points   1.5

6  [low]     operational maturity: compliance evidence cannot be exported
             action   emit the per-job audit record in a documented, exportable schema
             verify   router audit --export produces one JSON record per job
             points   3.4
```

Projected score with all six closed: 100. Every dimension reaches 1.0, because every shortfall in the table above is a closable gap and each gap's `points` value is the difference it makes.

### 4.7 Calibration

The estimator is only worth what its calibration is worth. The procedure is fixed and the corpus is public.

**Seed corpus.** Three real workloads, chosen because they are different from each other and because their traces already exist:

| Corpus entry | Source | Why it is in the corpus |
| --- | --- | --- |
| `bolo` | the bolojs/bolo runtime CI | a Node runtime with a heavy PTY and stream surface, mostly process and IO syscalls, high fork density |
| `coordinate` | the coordinate queue's own CI | a long-lived TypeScript service with a durable SQLite database, a disk-heavy profile, low fork density |
| `pyscriptc-ci` | the pyscriptc CI suite | a Python test suite with subprocess-heavy tests, moderate writes, an egress-heavy profile |

**How each entry is produced.** Run the workload under the unkernel lane with syscall tracing on, capture the trace, and fill the profile from the trace and the workload's own configuration. The scan tool writes the profile; a human reviews it. Each profile is stored with the date and the lane build it was observed on.

**Ground truth.** For each corpus entry, a human records what actually happened when the workload was moved to the unkernel lane: which syscalls broke and how they were worked around, how long the restore took, how many runs had to be discarded, how long the whole exercise took in engineer-days. The ground truth is stored next to the profile as `outcome`.

**The calibration rule.** The estimator's score must be monotone with the ground-truth effort: a workload with a lower score must not have taken more engineer-days than one with a higher score. When the corpus violates monotonicity, the dimension responsible is reweighted, and the change is recorded in the corpus's changelog. The rule is checked by a test that runs over the corpus (`router calibrate --check`).

**Cadence.** The corpus is re-measured quarterly, and after any change to the kernel's syscall table or the lane's capabilities. Weights are only changed by a pull request that includes the corpus diff.

**What calibration does not do.** The estimator does not learn from customer data in the first release. It does not phone home, and the router works fully offline. A hosted calibration service is a later option and would be opt-in.

---

## 5. Interfaces, errors and failure modes

### 5.1 The adapter interface

Every lane is one implementation of this interface. The router's only dependency on a lane is this.

```ts
interface SandboxLaneAdapter {
  readonly id: string;
  readonly kind: Lane["kind"];
  /** capability probe, run at startup and on a health interval */
  probe(): Promise<LaneCapabilities>;
  listImages(): Promise<{ id: string; tags: string[]; architecture: string }[]>;
  create(req: {
    image: string;
    tenant: string;
    tags: string[];
    memoryMiB: number;
    region?: string;
    env?: Record<string, string>;
    /** opaque adapter-specific settings */
    options?: Record<string, unknown>;
  }): Promise<{ sandboxId: string }>;
  exec(req: {
    sandboxId: string;
    command: string[];
    args: string[];
    stdin?: "none" | "pipe";
    env?: Record<string, string>;
    timeoutMs: number;
  }): Promise<{
    exitCode: number;
    stdout: string;
    stderr: string;
    usage: { cpuSeconds: number; memoryGiBSeconds: number; egressGiB: number };
  }>;
  snapshot(sandboxId: string): Promise<{ snapshotId: string; sizeBytes: number } | null>;
  restore(snapshotId: string, opts: { intoSandboxId?: string }): Promise<{ sandboxId: string }>;
  destroy(sandboxId: string): Promise<void>;
  estimateCost(req: { cpuSeconds: number; memoryGiBSeconds: number; diskGiB: number; egressGiB: number }): Promise<number>;
}
```

### 5.2 Error model

Every error the router returns is JSON, with a stable `code`, a human-readable `message`, and where relevant the field or predicate that caused it.

| Code | HTTP | Meaning |
| --- | --- | --- |
| `usage` | 400 | the command line or the request was malformed |
| `config_invalid` | 500 | the config file could not be parsed or is internally inconsistent |
| `profile_invalid` | 400 | a workload profile is missing a field or has an invalid value; the message names each field |
| `no_eligible_lane` | 503 | no lane passed the filter; the message lists, per lane, which predicate failed |
| `lane_unhealthy` | 503 | the selected lane failed its health probe and no alternative was eligible |
| `lane_failed` | 502 | the lane failed while running the job; the job's partial output and the lane's error are both returned |
| `job_timeout` | 504 | the job exceeded `timeoutMs` |
| `client_cancelled` | 499 | the client cancelled the session |
| `estimator_failed` | 500 | the estimator threw; this is a bug, and the input profile is echoed back in the error |

The `profile_invalid` message format is fixed: `profile_invalid: <field path>: <reason>` per problem, one per line, so a client can parse it.

### 5.3 Failure modes the design accepts

- **The estimator is wrong.** Mitigated by the checklist: each item is independently verifiable, and a wrong score is caught by the first item that does not match reality.
- **A lane lies about its capabilities.** The adapter's `probe()` runs at startup and on a health interval, and the probe, not the configuration, is the truth.
- **A job is not restartable.** The router does not retry a failed job on another lane unless the lane supports the job's state model. The rule is explicit: retry on another lane only when the failure happened before any state was produced, or when the lane supports portable state.
- **The router is down while a job runs.** The runner executes the job; the router's absence costs observability, not the job. The runner reconciles on reconnection.

---

## 6. Dogfood requirements

### 6.1 The CLI

```
router serve [--config PATH] [--port N] [--host ADDR] [--log-level LEVEL]
router estimate <workload.json> [--json] [--config PATH] [--min-score N] [--lane LANE_ID]
router scan <PATH> [--out FILE] [--check-syscalls] [--check-clock]
router registry list [--json]
router registry add <lane.yaml> [--json]
router doctor [--json]
router calibrate --check
router audit --export [--since DATE] [--format jsonl]
```

| Command | Behaviour |
| --- | --- |
| `serve` | starts the local gateway: the ACP endpoint, the MCP endpoint, the metrics endpoint, the policy engine and the lane adapters. It watches the config file and reloads it on change, without dropping live sessions. |
| `estimate` | reads a workload profile, runs the estimator against a lane (the unkernel lane by default), prints the score, the band, the dimension table and the ordered checklist. With `--json` it prints the full `EstimatorOutput` and nothing else, so it can be piped. |
| `scan` | runs the workload under a lane with tracing on, writes a workload profile. It is a development tool and is not part of the local dogfood path. |
| `registry list` | prints the configured lanes with their capabilities and health. |
| `registry add` | validates a lane configuration file and adds it to the registry, then writes the config file back. |
| `doctor` | checks the environment: config parses, each lane answers its probe, the endpoints bind, the estimator runs on a built-in sample profile. |
| `calibrate --check` | runs the monotonicity rule over the calibration corpus and exits non-zero when it fails. |
| `audit --export` | writes the audit log in the requested format. |

**Output of `router estimate` (human form).** Fixed layout, so it reads the same in a terminal and in a screenshot:

```
migration cost: 88 / 100   (ready)

  syscall coverage           20   0.95   3 of 96 distinct syscalls unsupported
  fork / checkpoint          18   0.96   restore 1.9 s of a 30 s budget
  network policy fit         12   1.00   2 of 2 destinations allowed
  storage model fit          12   0.90   3.2 GiB written per run, scheduled compaction
  determinism / replay       10   0.85   clock is not controllable
  cost delta                 12   1.00   cheaper than the current stack
  operational maturity       16   0.50   no secrets, no compliance evidence

to reach 100:
  1  [medium] implement copy_file_range, splice, mq_notify  (+1.0)
  2  [medium] make the warm cache snapshotable                (+0.8)
  3  [medium] implement secret injection                      (+4.6)
  4  [medium] enable incremental overlay compaction            (+1.2)
  5  [medium] add a pinnable guest clock                       (+1.5)
  6  [low]    export the audit record                          (+3.4)
```

**Exit codes.**

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | usage error (unknown command, missing argument) |
| 2 | config error (unreadable or invalid config) |
| 3 | invalid input (an unreadable or invalid workload profile) |
| 4 | the score is below `--min-score`, when that flag is given |
| 5 | a lane failed its probe or is unreachable |

**Local mode has no external dependencies.** The router is written in TypeScript for Node 24 and uses only Node's standard library: `node:http`, `node:fs`, `node:path`, `node:crypto`, `node:test`. The YAML config is parsed by an in-repo parser for a documented YAML subset (block maps, block sequences, scalars, quoted strings, comments, and no anchors, aliases, tags or multi-document files), and `config.json` is accepted as an alternative when a JSON config is preferred. `node:sqlite` is used for the local event log when the Node build has it, with an append-only JSONL file as the fallback. There is no npm dependency in the local path; the enterprise path may add dependencies, and those live in a separate workspace package that the local build does not load.

### 6.2 The config file

`~/.config/unkernel-router/config.yaml`. Every field has a default, so an empty file is valid and the router starts with one lane.

```yaml
version: 1

server:
  host: "127.0.0.1"
  port: 8787
  logLevel: "info"

defaults:
  policy: "default"
  lane: "unkernel"

registry:
  - id: "unkernel"
    kind: "unkernel"
    # the SDK module to load, resolved from the local unkernel checkout or npm
    module: "unkernel"
    # the guest image, a distro name or a URL
    image: "alpine"
    capabilities:
      # leave empty to let the adapter's probe() decide
      tier: ""
    pricing:
      cpuHour: 0
      memoryGiBHour: 0
      diskGiBMonth: 0
      egressGiB: 0
      coldStart: 0
      onPremise: true
    regions: ["local"]

  - id: "docker"
    kind: "docker"
    socket: "unix:///var/run/docker.sock"
    tags: ["container", "linux", "x86_64", "aarch64"]
    pricing:
      cpuHour: 0.04
      memoryGiBHour: 0.005
      diskGiBMonth: 0.10
      egressGiB: 0.09
      coldStart: 0
      onPremise: true
    regions: ["local"]

policies:
  default:
    weights: { cost: 0.35, latency: 0.30, isolation: 0.15, gravity: 0.10, locality: 0.10 }
  customer-facing:
    minTier: "T2"
    weights: { cost: 0.10, latency: 0.20, isolation: 0.50, gravity: 0.15, locality: 0.05 }
  bulk:
    weights: { cost: 0.70, latency: 0.10, isolation: 0.05, gravity: 0.05, locality: 0.10 }

estimator:
  weights:
    syscallCoverage: 20
    forkCheckpointReadiness: 18
    networkPolicyFit: 12
    storageModelFit: 12
    determinismReplay: 10
    costDelta: 12
    operationalMaturity: 16
  # where the calibration corpus lives
  corpus: "~/.config/unkernel-router/corpus"

tenants:
  - id: "acme"
    credential: "env:ACME_ROUTER_TOKEN"
    policies: ["default", "customer-facing"]
    lanes: ["unkernel", "docker"]

enterprise:
  enabled: false
  controlPlane: "https://control.example.com"
  sso:
    issuer: "https://sso.example.com"
    audience: "router"
  auditExport:
    endpoint: ""
    format: "jsonl"
```

### 6.3 What "dogfooding locally" means here

1. `router serve` starts with the config above, on 127.0.0.1:8787.
2. Claude Code is pointed at the MCP endpoint with `claude mcp add --transport http fabric http://127.0.0.1:8787/v1/mcp`.
3. Devin and other ACP clients are pointed at `http://127.0.0.1:8787/v1/acp`.
4. `router estimate workload.json` prints the score and the checklist in the terminal.
5. A job runs on the unkernel lane with no Docker, no cloud and no network.

That is the whole dogfood story, and it must work on a laptop with nothing installed but Node and the router's own checkout.

### 6.4 Enterprise mode differences

| Concern | Local mode | Enterprise mode |
| --- | --- | --- |
| Registry and policy | one config file | a control plane, with the router as a client that caches and reconciles |
| Identity | a bearer token per tenant | SSO (OIDC), workload identity federation, per-job service accounts |
| Audit | a local JSONL file | append-only export to the customer's endpoint, signed, with retention |
| Secrets | environment variables | a secrets manager, with the router holding references only |
| Multi-tenancy | tenants in one config file | tenants in the control plane, with per-tenant lane grants |
| Estimator | the same pure function, with local weights | the same function, with per-tenant weights, and the scores published to the customer's dashboard |
| Connectivity | none | the control plane is reachable; the router still runs the job when it is not |

The estimator itself is identical in both modes. There is no "enterprise score". That is a promise worth keeping.

---

## 7. Milestones and acceptance criteria

Each milestone ends with a test that runs in CI and that a reviewer can read.

**M0, the estimator (two weeks).** The pure function, the profile schema, the checklist, the CLI's `estimate`, and the calibration corpus with three entries.

Acceptance: `router estimate` on each corpus entry produces the documented output; the monotonicity check passes; a unit test asserts that closing every gap raises the score to 100; a test asserts that the score is unchanged across runs and machines.

**M1, the registry and the policy engine (two weeks).** The config file, the lane adapters for unkernel and Docker, the filter and the rank, the decision record.

Acceptance: a test runs a job against a fake registry with three lanes and asserts the chosen lane and the recorded candidate scores; a test asserts that a job with `minTier: T2` never lands on a T0 lane; a test asserts that `no_eligible_lane` names the failed predicate for every lane.

**M2, the gateway (two weeks).** The ACP endpoint, the MCP endpoint, the session lifecycle, the metrics endpoint.

Acceptance: an ACP client completes a session against the local gateway end to end; an MCP client lists the tools and calls `run_job`; the job's cost and latency appear in `GET /v1/metrics`; a test asserts that an agent needs no lane-specific configuration to complete a job.

**M3, the unkernel lane (two weeks, running in parallel with M1).** The adapter, the profile probe, the snapshot and restore path, the policy bridge.

Acceptance: a job runs on the unkernel lane from the gateway; a snapshot and restore round trip preserves the working tree; an egress policy refuses a connection that is not on the allow list and the refusal is in the audit log.

**M4, the pilot (four to six weeks).** With the design partner: the workload profile, the measured cost per correct outcome against the current stack, the written report.

Acceptance: the report contains the raw numbers, the estimator's score for the workload before and after the work, and a verdict.

## 8. Deliberate non-goals and open questions

Non-goals for the first release: multi-region control-plane operations, a public registry of third-party lanes, a general workflow engine, and any form of learning from customer data.

Open questions, with the default this document assumes so that implementation is not blocked:

1. **Does the ACP surface need to be bidirectional streaming in the first release?** Default: yes, `session/prompt` streams `session/update` notifications over the same HTTP response as a chunked JSON-RPC stream.
2. **Should `run_job` block or return a handle?** Default: both, controlled by a `wait` argument that defaults to false, so an MCP client can poll `job_status`.
3. **Does the estimator need a profile for a workload the router has never seen?** Default: no. The router estimates only known profiles, and an unknown profile yields no score and no migration advice, rather than a guess.
4. **Should the cost model use the customer's real vendor bills?** Default: yes, via the `pricing` block in the lane config, which the pilot fills in from the customer's invoice, not from the vendor's list price.
