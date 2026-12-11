// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Router/facade overhead benchmark with a zero-cost in-memory provider. This
// does not measure a sandbox runtime; it isolates placement and audit-wrapper
// cost so regressions are visible before review.
//
//   node test/sandbox-bench.ts

import { performance } from "node:perf_hooks";
import { ManualSandboxProvider, MemorySandboxInstance, SANDBOX_CAPABILITY, SandboxRouter } from "../js/core/sandbox.ts";
import { sandboxPlacementFromScan, type SandboxScanEvidenceReport } from "../js/core/sandbox-scan.ts";

const capabilities = [SANDBOX_CAPABILITY.Exec, SANDBOX_CAPABILITY.LinuxAarch64];
const instance = new MemorySandboxInstance("memory", capabilities, { stdout: "ok\n" });
const provider = new ManualSandboxProvider({ name: "local", capabilities, start: () => instance });
const router = new SandboxRouter({ providers: [provider], onEvent: () => {} });
const sandbox = await router.start();
const rounds = 10000;
const directStart = performance.now();
for (let i = 0; i < rounds; i++) await instance.exec({ file: "/bin/true" });
const directMs = performance.now() - directStart;
const routedStart = performance.now();
for (let i = 0; i < rounds; i++) await sandbox.exec({ file: "/bin/true" });
const routedMs = performance.now() - routedStart;
console.log(`${rounds} zero-cost exec calls, 2026-12-08`);
console.log(`direct memory instance: ${(directMs * 1000 / rounds).toFixed(2)} us/call`);
console.log(`routed facade + audit: ${(routedMs * 1000 / rounds).toFixed(2)} us/call (added ${((routedMs - directMs) * 1000 / rounds).toFixed(2)} us/call)`);

const evidenceReport: SandboxScanEvidenceReport = {
	schemaVersion: 1,
	target: { os: "linux", architecture: "aarch64" },
	diagnostics: [{ code: "UKSCAN002" }],
	routes: [
		{ route: "unkernel", fit: "recommended", reasons: ["native aarch64 Linux user-space compatibility"] },
		{ route: "host-wasi", fit: "blocked", reasons: ["no WASI module evidence"] },
		{ route: "bolo", fit: "blocked", reasons: ["not a Node package"] },
		{ route: "scriptc", fit: "blocked", reasons: ["no source evidence"] },
		{ route: "pyscriptc", fit: "blocked", reasons: ["not a Python project"] },
		{ route: "remote-native", fit: "fallback", reasons: ["heavy fallback"] },
	],
};
const scanRounds = 100000;
let observed = 0;
const scanStart = performance.now();
for (let i = 0; i < scanRounds; i++) observed += sandboxPlacementFromScan(evidenceReport).kind.length;
const scanMs = performance.now() - scanStart;
console.log(`${scanRounds} scan-evidence placement decisions: ${(scanMs * 1000 / scanRounds).toFixed(2)} us/decision (observed ${observed})`);
