// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Real-kernel benchmark for the JIT/block-cache warmup cost reintroduced by a
// snapshot restore. kw_host_reset() deliberately drops decoded and compiled
// code in the new instance; this measures what that costs for one controlled
// static aarch64 binary instead of guessing whether persistence is worth its
// complexity.
//
//   node test/jit-restore-bench.ts [--quick] [--json]
//   zig is required once, to build test/guest/kbench.c for aarch64-linux-musl.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os, { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel, bundledKernelUrl, type InstanceStats } from "../js/node.ts";
import { nodeFs } from "../js/node/nodefs.ts";

interface Args {
	quick: boolean;
	json: boolean;
	rounds: number;
	warmups: number;
	bench: string;
	iterations: number;
	memoryMiB: number;
}

const argv = process.argv.slice(2);
const num = (name: string, fallback: number): number => {
	const at = argv.indexOf(name);
	if (at < 0) return fallback;
	const value = Number(argv[at + 1]);
	if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} needs a positive integer`);
	return value;
};
const str = (name: string, fallback: string): string => {
	const at = argv.indexOf(name);
	if (at < 0) return fallback;
	const value = argv[at + 1];
	if (!value || value.startsWith("--")) throw new Error(`${name} needs a value`);
	return value;
};
const quick = argv.includes("--quick");
const args: Args = {
	quick,
	json: argv.includes("--json"),
	rounds: num("--rounds", quick ? 1 : 3),
	warmups: num("--warmups", quick ? 2 : 4),
	bench: str("--bench", "fib"),
	iterations: num("--iterations", 28),
	memoryMiB: num("--memory-mib", 128),
};
if (!["mem", "fib", "fp", "sha", "interp"].includes(args.bench)) throw new Error("--bench must be one of mem, fib, fp, sha, interp");

interface JitDelta {
	compiled: number;
	freed: number;
	failed: number;
	compileMs: number;
	bytes: number;
	maxCompileMs: number;
}

interface PhaseResult {
	wallMs: number;
	output: string;
	jit: JitDelta;
}

interface RoundResult {
	round: number;
	warmup: PhaseResult[];
	preRestoreWarm: PhaseResult;
	postRestoreCold: PhaseResult;
	postRestoreWarm: PhaseResult;
}

function jitDelta(before: InstanceStats["jit"], after: InstanceStats["jit"]): JitDelta {
	return {
		compiled: after.compiled - before.compiled,
		freed: after.freed - before.freed,
		failed: after.failed - before.failed,
		compileMs: after.compileMs - before.compileMs,
		bytes: after.bytes - before.bytes,
		maxCompileMs: Math.max(before.maxCompileMs, after.maxCompileMs),
	};
}

function median(values: number[]): number | undefined {
	if (!values.length) return undefined;
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

function round1(value: number | undefined): number | undefined {
	return value === undefined ? undefined : Math.round(value * 10) / 10;
}

const root = fileURLToPath(new URL("..", import.meta.url));
const tmp = mkdtempSync(path.join(tmpdir(), "unkernel-jit-restore-"));
try {
	const guestBin = path.join(tmp, "kbench");
	const cc = spawnSync(process.env.ZIG ?? "zig", ["cc", "-target", "aarch64-linux-musl", "-mcpu=generic", "-static", "-O2", "-s", "-o", guestBin, path.join(root, "test/guest/kbench.c")], { encoding: "utf8" });
	if (cc.status !== 0) throw new Error(`zig cc failed: ${cc.stderr || cc.stdout}`);

	const kernel = process.env.UNKERNEL_TEST_KERNEL ? path.resolve(process.env.UNKERNEL_TEST_KERNEL) : fileURLToPath(bundledKernelUrl);
	let expectedOutput = "";
	const execBench = async (vm: Awaited<ReturnType<typeof createKernel>>): Promise<PhaseResult> => {
		const before = vm.stats().jit;
		const started = performance.now();
		const run = await vm.exec("/mnt/bench/kbench", [args.bench, String(args.iterations)], { timeout: 30000 });
		const wallMs = performance.now() - started;
		assert.equal(run.exitCode, 0, `guest benchmark failed: ${run.stderr}`);
		const output = run.stdout.trim();
		assert.match(output, new RegExp(`^${args.bench}: [0-9a-f]+$`), `unexpected benchmark output ${output}`);
		if (!expectedOutput) expectedOutput = output;
		assert.equal(output, expectedOutput, "benchmark checksum changed between exact repeated executions");
		return { wallMs, output, jit: jitDelta(before, vm.stats().jit) };
	};

	const rounds: RoundResult[] = [];
	for (let round = 1; round <= args.rounds; round++) {
		const vm = await createKernel({
			kernel,
			memoryMiB: args.memoryMiB,
			log: () => {},
			mounts: { "/mnt/bench": { fs: nodeFs(tmp), readOnly: true } },
		});
		try {
			const warmup: PhaseResult[] = [];
			for (let i = 0; i < args.warmups; i++) warmup.push(await execBench(vm));
			if (!vm.stats().jit.enabled || !vm.stats().jit.requested) throw new Error("the kernel/host under test does not offer kwemu JIT");
			const preRestoreWarm = await execBench(vm);
			const packed = await vm.snapshot({ stop: true });

			const restored = await createKernel({
				kernel,
				memoryMiB: args.memoryMiB,
				restore: packed,
				log: () => {},
				mounts: { "/mnt/bench": { fs: nodeFs(tmp), readOnly: true } },
			});
			try {
				const postRestoreCold = await execBench(restored);
				const postRestoreWarm = await execBench(restored);
				rounds.push({ round, warmup, preRestoreWarm, postRestoreCold, postRestoreWarm });
			} finally {
				await restored.stop({ code: 0, reason: "benchmark done" }).catch(() => {});
			}
		} finally {
			await vm.stop({ code: 0, reason: "benchmark done" }).catch(() => {});
		}
	}

	const summarize = (select: (round: RoundResult) => PhaseResult) => ({
		wallMs: rounds.map((round) => select(round).wallMs),
		medianWallMs: median(rounds.map((round) => select(round).wallMs)),
		compiled: rounds.map((round) => select(round).jit.compiled),
		compileMs: rounds.map((round) => select(round).jit.compileMs),
		medianCompileMs: median(rounds.map((round) => select(round).jit.compileMs)),
		bytes: rounds.map((round) => select(round).jit.bytes),
	});
	const result = {
		date: new Date().toISOString().slice(0, 10),
		workload: `static aarch64 kbench ${args.bench} ${args.iterations}`,
		memoryMiB: args.memoryMiB,
		node: process.version,
		hostCpu: os.cpus()[0]?.model ?? "unknown",
		kernel: { path: kernel, sha256: createHash("sha256").update(readFileSync(kernel)).digest("hex") },
		exactOutput: expectedOutput,
		rounds,
		summary: {
			preRestoreWarm: summarize((round) => round.preRestoreWarm),
			postRestoreCold: summarize((round) => round.postRestoreCold),
			postRestoreWarm: summarize((round) => round.postRestoreWarm),
		},
		boundary: "one controlled static aarch64 benchmark through vm.exec in Node with JIT enabled; wallMs includes process creation and host-mount behavior, while compileMs is only host wasm compile/instantiation time and excludes decoded-block cache cost",
	};

	if (args.json) {
		console.log(JSON.stringify(result, null, 2));
	} else {
		const pre = result.summary.preRestoreWarm;
		const cold = result.summary.postRestoreCold;
		const warm = result.summary.postRestoreWarm;
		console.log(`${args.rounds} round(s), ${result.workload}, ${args.memoryMiB} MiB guest`);
		console.log(`warm before restore: median ${round1(pre.medianWallMs)} ms; restored first run: median ${round1(cold.medianWallMs)} ms; restored second run: median ${round1(warm.medianWallMs)} ms`);
		console.log(`restored first-run JIT: median ${cold.compiled.sort((a, b) => a - b)[Math.floor(cold.compiled.length / 2)]} compiles, ${round1(cold.medianCompileMs)} ms compile, ${cold.bytes.sort((a, b) => a - b)[Math.floor(cold.bytes.length / 2)]} bytes; exact output ${expectedOutput}`);
		console.log(`boundary: ${result.boundary}`);
	}
} finally {
	rmSync(tmp, { recursive: true, force: true });
}
