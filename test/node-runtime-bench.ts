// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Reproducible baseline for upstream #233: what the stock emulated Node.js
// user experience costs before any host-accelerated runtime exists. This is a
// manual benchmark, not a CI test: the first guest run intentionally uses the
// Alpine kw shim and therefore needs network access for its one-time Node.js
// download. Set UNKERNEL_TEST_KERNEL to compare a locally built kernel.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { cpus as hostCpus, totalmem } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distro = path.resolve(process.env.UNKERNEL_TEST_DISTRO ?? path.join(root, "vendor/build/distro/alpine.erofs"));
const runs = Number(process.env.BENCH_RUNS ?? 5);
if (!Number.isInteger(runs) || runs < 1) throw new Error("BENCH_RUNS must be a positive integer");
if (!existsSync(distro)) throw new Error(`missing Alpine distro image ${distro}; set UNKERNEL_TEST_DISTRO`);

const STARTUP_SCRIPT = "console.log('ok')";
// A small deterministic integer workload. Its in-process milliseconds are
// printed separately so process startup/vsock time is not confused with CPU time.
const CPU_SCRIPT = "const t=Date.now();let x=0;for(let i=0;i<2000000;i++)x=(x+i*3)%1000000007;console.log(JSON.stringify({x,ms:Date.now()-t}))";
const CPU_EXPECTED = { x: 996958007 };

interface Run {
	wallMs: number;
	internalMs?: number;
}

interface TrueRun {
	wallMs: number;
}

function median(values: number[]): number {
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

function hostRun(script: string): Run {
	const started = performance.now();
	const stdout = execFileSync(process.execPath, ["-e", script], { encoding: "utf8" });
	const wallMs = performance.now() - started;
	if (script === STARTUP_SCRIPT) {
		assert.equal(stdout.trim(), "ok");
		return { wallMs };
	}
	const parsed = JSON.parse(stdout) as { x: number; ms: number };
	assert.equal(parsed.x, CPU_EXPECTED.x);
	return { wallMs, internalMs: parsed.ms };
}

async function guestRun(vm: Awaited<ReturnType<typeof createKernel>>, script: string, nodeOptions?: string): Promise<Run> {
	const started = performance.now();
	// After the one-time shim installation, the user-visible node command
	// resolves to ~/.local/bin/node before the kw shim fallback.
	const result = await vm.exec("node", ["-e", script], nodeOptions === undefined ? {} : { env: { NODE_OPTIONS: nodeOptions } });
	const wallMs = performance.now() - started;
	assert.equal(result.exitCode, 0, result.stderr);
	if (script === STARTUP_SCRIPT) {
		assert.equal(result.stdout.trim(), "ok");
		return { wallMs };
	}
	const parsed = JSON.parse(result.stdout) as { x: number; ms: number };
	assert.equal(parsed.x, CPU_EXPECTED.x);
	return { wallMs, internalMs: parsed.ms };
}

function hostTrue(): TrueRun {
	const started = performance.now();
	execFileSync("/bin/true");
	return { wallMs: performance.now() - started };
}

async function guestTrue(vm: Awaited<ReturnType<typeof createKernel>>): Promise<TrueRun> {
	const started = performance.now();
	const result = await vm.exec("/bin/true");
	assert.equal(result.exitCode, 0, result.stderr);
	return { wallMs: performance.now() - started };
}

function report(name: string, host: Run[], guest: Run[]): void {
	const hostWall = median(host.map((run) => run.wallMs));
	const guestWall = median(guest.map((run) => run.wallMs));
	console.log(`${name}: host median ${hostWall.toFixed(1)} ms, guest median ${guestWall.toFixed(1)} ms, guest/host ${(guestWall / hostWall).toFixed(1)}x`);
	console.log(`  wall trials host=[${host.map((run) => run.wallMs.toFixed(1)).join(", ")}] guest=[${guest.map((run) => run.wallMs.toFixed(1)).join(", ")}]`);
	const hostInternal = host.map((run) => run.internalMs).filter((value) => value !== undefined);
	const guestInternal = guest.map((run) => run.internalMs).filter((value) => value !== undefined);
	if (hostInternal.length && guestInternal.length) {
		console.log(`  in-process medians host=${median(hostInternal).toFixed(1)} ms guest=${median(guestInternal).toFixed(1)} ms (${(median(guestInternal) / median(hostInternal)).toFixed(1)}x)`);
	}
}

function reportGuestJitless(name: string, baseline: Run[], jitless: Run[]): void {
	const baselineWall = median(baseline.map((run) => run.wallMs));
	const jitlessWall = median(jitless.map((run) => run.wallMs));
	console.log(`${name} jitless comparison: default guest median ${baselineWall.toFixed(1)} ms, --jitless guest median ${jitlessWall.toFixed(1)} ms, jitless/default ${(jitlessWall / baselineWall).toFixed(1)}x`);
	console.log(`  wall trials default=[${baseline.map((run) => run.wallMs.toFixed(1)).join(", ")}] jitless=[${jitless.map((run) => run.wallMs.toFixed(1)).join(", ")}]`);
	const baselineInternal = baseline.map((run) => run.internalMs).filter((value) => value !== undefined);
	const jitlessInternal = jitless.map((run) => run.internalMs).filter((value) => value !== undefined);
	if (baselineInternal.length && jitlessInternal.length) {
		console.log(`  in-process medians default=${median(baselineInternal).toFixed(1)} ms jitless=${median(jitlessInternal).toFixed(1)} ms (${(median(jitlessInternal) / median(baselineInternal)).toFixed(1)}x)`);
	}
}

function reportTrue(host: TrueRun[], guest: TrueRun[]): void {
	const hostWall = median(host.map((run) => run.wallMs));
	const guestWall = median(guest.map((run) => run.wallMs));
	console.log(`process baseline (/bin/true): host median ${hostWall.toFixed(1)} ms, guest median ${guestWall.toFixed(1)} ms, guest/host ${(guestWall / hostWall).toFixed(1)}x`);
	console.log(`  wall trials host=[${host.map((run) => run.wallMs.toFixed(1)).join(", ")}] guest=[${guest.map((run) => run.wallMs.toFixed(1)).join(", ")}]`);
}

console.log("node-runtime baseline (stock emulated guest Node.js)");
console.log(`date: ${new Date().toISOString().slice(0, 10)}; host node ${process.version}; host cpus ${hostCpus().length}; memory ${(totalmem() / 1024 ** 3).toFixed(1)} GiB; runs ${runs}`);

const vm = await createKernel({
	kernel: process.env.UNKERNEL_TEST_KERNEL,
	distro,
	net: { kind: "net", backend: { kind: "direct" }, hostLoopback: true },
	log: () => {},
	onOutput: () => {},
});
try {
	const installStarted = performance.now();
	const install = await vm.exec("/usr/lib/kw/bin/node", ["--version"]);
	const installMs = performance.now() - installStarted;
	assert.equal(install.exitCode, 0, install.stderr);
	assert.match(install.stdout, /^v\d+\./);
	console.log(`first-use install+version: ${installMs.toFixed(1)} ms; guest node ${install.stdout.trim()}`);
	console.log("  includes apk libgcc/pigz installation, the musl Node.js download and archive extraction when this guest root is fresh");

	const hostTrueRuns: TrueRun[] = [];
	const hostStartup: Run[] = [];
	const hostCpu: Run[] = [];
	for (let i = 0; i < runs; i++) {
		hostTrueRuns.push(hostTrue());
		hostStartup.push(hostRun(STARTUP_SCRIPT));
		hostCpu.push(hostRun(CPU_SCRIPT));
	}
	const guestTrueRuns: TrueRun[] = [];
	const guestStartup: Run[] = [];
	const guestStartupJitless: Run[] = [];
	const guestCpu: Run[] = [];
	const guestCpuJitless: Run[] = [];
	for (let i = 0; i < runs; i++) {
		guestTrueRuns.push(await guestTrue(vm));
		guestStartup.push(await guestRun(vm, STARTUP_SCRIPT));
		guestStartupJitless.push(await guestRun(vm, STARTUP_SCRIPT, "--jitless"));
		guestCpu.push(await guestRun(vm, CPU_SCRIPT));
		guestCpuJitless.push(await guestRun(vm, CPU_SCRIPT, "--jitless"));
	}
	reportTrue(hostTrueRuns, guestTrueRuns);
	report("startup", hostStartup, guestStartup);
	report("integer cpu", hostCpu, guestCpu);
	reportGuestJitless("startup", guestStartup, guestStartupJitless);
	reportGuestJitless("integer cpu", guestCpu, guestCpuJitless);
} finally {
	await vm.stop({ reason: "node-runtime benchmark" });
}
