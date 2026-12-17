// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Manual comparison for upstream #233: the stock emulated guest Node.js,
// the hostNodeCommand escape hatch, direct host Node.js and the guest
// process baseline. Not a CI test: the first stock guest run needs network
// access for the kw shim's one-time Node.js download. UNKERNEL_TEST_KERNEL
// and UNKERNEL_TEST_DISTRO select the exact artifacts under test.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { cpus as hostCpus, tmpdir, totalmem } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel, hostNodeCommand, nodeFs } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const kernel = process.env.UNKERNEL_TEST_KERNEL ? path.resolve(process.env.UNKERNEL_TEST_KERNEL) : undefined;
const distro = path.resolve(process.env.UNKERNEL_TEST_DISTRO ?? path.join(root, "vendor/build/distro/alpine.erofs"));
const runs = Number(process.env.BENCH_RUNS ?? 5);
if (!Number.isInteger(runs) || runs < 1) throw new Error("BENCH_RUNS must be a positive integer");
if (!existsSync(distro)) throw new Error(`missing Alpine distro image ${distro}; set UNKERNEL_TEST_DISTRO`);

const STARTUP_SCRIPT = "console.log('ok')";
const CPU_SCRIPT = "const t=Date.now();let x=0;for(let i=0;i<2000000;i++)x=(x+i*3)%1000000007;console.log(JSON.stringify({x,ms:Date.now()-t}))";
const CPU_EXPECTED = 996958007;

interface Run {
	wallMs: number;
	internalMs?: number;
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
	assert.equal(parsed.x, CPU_EXPECTED);
	return { wallMs, internalMs: parsed.ms };
}

async function guestRun(vm: Awaited<ReturnType<typeof createKernel>>, file: "node" | "hnode", script: string): Promise<Run> {
	const started = performance.now();
	const result = await vm.exec(file, ["-e", script], { cwd: "/workspace" });
	const wallMs = performance.now() - started;
	assert.equal(result.exitCode, 0, result.stderr);
	if (script === STARTUP_SCRIPT) {
		assert.equal(result.stdout.trim(), "ok");
		return { wallMs };
	}
	const parsed = JSON.parse(result.stdout) as { x: number; ms: number };
	assert.equal(parsed.x, CPU_EXPECTED);
	return { wallMs, internalMs: parsed.ms };
}

function report(name: string, host: Run[], accelerated: Run[], stock: Run[]): void {
	const hostWall = median(host.map((run) => run.wallMs));
	const acceleratedWall = median(accelerated.map((run) => run.wallMs));
	const stockWall = median(stock.map((run) => run.wallMs));
	console.log(`${name}: direct host ${hostWall.toFixed(1)} ms; hostNodeCommand ${acceleratedWall.toFixed(1)} ms (+${(acceleratedWall - hostWall).toFixed(1)} ms transport/adapter); stock guest ${stockWall.toFixed(1)} ms (${(stockWall / acceleratedWall).toFixed(1)}x accelerated wall)`);
	console.log(`  wall trials host=[${host.map((run) => run.wallMs.toFixed(1)).join(", ")}] accelerated=[${accelerated.map((run) => run.wallMs.toFixed(1)).join(", ")}] stock=[${stock.map((run) => run.wallMs.toFixed(1)).join(", ")}]`);
	const hostInternal = host.map((run) => run.internalMs).filter((value) => value !== undefined);
	const acceleratedInternal = accelerated.map((run) => run.internalMs).filter((value) => value !== undefined);
	const stockInternal = stock.map((run) => run.internalMs).filter((value) => value !== undefined);
	if (hostInternal.length && acceleratedInternal.length && stockInternal.length)
		console.log(`  in-process medians host=${median(hostInternal).toFixed(1)} ms accelerated=${median(acceleratedInternal).toFixed(1)} ms stock=${median(stockInternal).toFixed(1)} ms (${(median(stockInternal) / median(acceleratedInternal)).toFixed(1)}x accelerated in-process)`);
}

const workspace = await mkdtemp(path.join(tmpdir(), "unkernel-host-node-bench-"));
console.log("host-node comparison (stock emulated guest Node.js versus explicit host acceleration)");
console.log(`date: ${new Date().toISOString().slice(0, 10)}; host node ${process.version}; host cpus ${hostCpus().length}; memory ${(totalmem() / 1024 ** 3).toFixed(1)} GiB; runs ${runs}`);
console.log(`kernel: ${kernel ?? "bundled"}; distro: ${distro}`);
try {
	const vm = await createKernel({
		kernel,
		distro,
		net: { kind: "net", backend: { kind: "direct" }, hostLoopback: true },
		mounts: { "/workspace": nodeFs(workspace) },
		commands: { hnode: hostNodeCommand({ guestRoot: "/workspace", hostRoot: workspace }) },
		log: () => {},
		onOutput: () => {},
	});
	try {
		const installStarted = performance.now();
		const install = await vm.exec("/usr/lib/kw/bin/node", ["--version"]);
		const installMs = performance.now() - installStarted;
		assert.equal(install.exitCode, 0, install.stderr);
		assert.match(install.stdout, /^v\d+\./);
		console.log(`first-use stock install+version: ${installMs.toFixed(1)} ms; guest node ${install.stdout.trim()}`);

		const hostStartup: Run[] = [];
		const hostCpu: Run[] = [];
		for (let i = 0; i < runs; i++) {
			hostStartup.push(hostRun(STARTUP_SCRIPT));
			hostCpu.push(hostRun(CPU_SCRIPT));
		}
		const acceleratedStartup: Run[] = [];
		const acceleratedCpu: Run[] = [];
		const stockStartup: Run[] = [];
		const stockCpu: Run[] = [];
		for (let i = 0; i < runs; i++) {
			acceleratedStartup.push(await guestRun(vm, "hnode", STARTUP_SCRIPT));
			stockStartup.push(await guestRun(vm, "node", STARTUP_SCRIPT));
			acceleratedCpu.push(await guestRun(vm, "hnode", CPU_SCRIPT));
			stockCpu.push(await guestRun(vm, "node", CPU_SCRIPT));
		}
		report("startup", hostStartup, acceleratedStartup, stockStartup);
		report("integer cpu", hostCpu, acceleratedCpu, stockCpu);
	} finally {
		await vm.stop({ reason: "host-node benchmark" });
	}
} finally {
	await rm(workspace, { recursive: true, force: true });
}
