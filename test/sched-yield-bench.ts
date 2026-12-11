// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Host-wall sched_yield micro-benchmark for upstream issue #291. The guest's
// own clock is not a valid measurement here because a continuously running
// vCPU may not advance it; this harness times vm.exec() from the host and
// subtracts a paired noop fork/exec baseline in every round.
//
//   node test/sched-yield-bench.ts [--rounds 3] [--cpus 1,2] [--json FILE]
//   UNKERNEL_TEST_KERNEL=path ...      another bundle
//
// zig is required once, to build the static aarch64 guest binary and the
// host control binary from test/guest/sched-yield.c.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { bundledKernelUrl, createKernel } from "../js/node.ts";
import { nodeFs } from "../js/node/nodefs.ts";

const argv = process.argv.slice(2);
function opt(flag: string, fallback: string): string {
	const index = argv.indexOf(flag);
	if (index < 0) return fallback;
	const value = argv[index + 1];
	if (value === undefined || value.startsWith("--")) throw new Error(`${flag} requires a value`);
	return value;
}
const rounds = Number(opt("--rounds", "3"));
if (!Number.isSafeInteger(rounds) || rounds < 1) throw new Error("--rounds requires a positive integer");
const cpuList = opt("--cpus", "1,2").split(",").map(Number);
if (cpuList.some((n) => !Number.isInteger(n) || n < 1 || n > 16)) throw new Error("--cpus requires CPU counts from 1 to 16");
const jsonPath = opt("--json", "");
const root = fileURLToPath(new URL("..", import.meta.url));
const kernel = process.env.UNKERNEL_TEST_KERNEL ? path.resolve(process.env.UNKERNEL_TEST_KERNEL) : fileURLToPath(bundledKernelUrl);
if (!existsSync(kernel)) throw new Error(`kernel bundle ${kernel} is missing`);

const modes = [
	{ id: "yield", iterations: 200_000, what: "one runnable thread calling sched_yield" },
	{ id: "yield2", iterations: 200_000, what: "two runnable threads, unpinned, total sched_yield calls" },
	{ id: "yield2pin", iterations: 200_000, what: "two runnable threads pinned to guest/host CPU 0, total sched_yield calls" },
	{ id: "yield2cpu2", iterations: 200_000, what: "two runnable threads confined to guest/host CPUs 0-1, total sched_yield calls" },
	{ id: "clock", iterations: 500_000, what: "clock_gettime monotonic control" },
	{ id: "umshape", iterations: 2_097_152, what: "independent umkaos-shaped loop: one clock_gettime per 32-bit word, 512-byte stdout writes, sched_yield per block" },
	{ id: "umshapenull", iterations: 2_097_152, what: "the same umkaos-shaped loop writing to /dev/null" },
	{ id: "getpid", iterations: 500_000, what: "trivial syscall control" },
	{ id: "spin", iterations: 5_000_000, what: "integer user-code control" },
] as const;
type ModeId = (typeof modes)[number]["id"];
type Row = { nsOp: number; wallMs: number; noopMs: number; rawMs: number; wallMsRuns: number[] };
type Sample = { rawMs: number; noopMs: number; wallMs: number };
type ConfigResult = { name: string; cpus?: number; modes: Partial<Record<ModeId, Row>> };

function compile(out: string, target: string[]): void {
	const cc = spawnSync(process.env.ZIG ?? "zig", ["cc", ...target, "-static", "-O2", "-s", "-o", out, path.join(root, "test/guest/sched-yield.c")], { encoding: "utf8" });
	if (cc.status !== 0) throw new Error(`zig cc failed for ${out}: ${cc.stderr || cc.stdout}`);
}

function median(values: number[]): number {
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

function finishRows(samples: Partial<Record<ModeId, Sample[]>>): Partial<Record<ModeId, Row>> {
	const out: Partial<Record<ModeId, Row>> = {};
	for (const mode of modes) {
		const pairs = samples[mode.id] ?? [];
		if (pairs.length !== rounds) throw new Error(`${mode.id}: ${pairs.length}/${rounds} rounds completed`);
		const wallMs = median(pairs.map((pair) => pair.wallMs));
		out[mode.id] = {
			wallMs,
			rawMs: median(pairs.map((pair) => pair.rawMs)),
			noopMs: median(pairs.map((pair) => pair.noopMs)),
			nsOp: wallMs * 1e6 / mode.iterations,
			wallMsRuns: pairs.map((pair) => Number(pair.wallMs.toFixed(3))),
		};
	}
	return out;
}

async function measureHost(dir: string): Promise<ConfigResult> {
	const bin = path.join(dir, "sched-yield-host");
	const raw: Partial<Record<ModeId, Sample[]>> = {};
	for (const mode of modes) raw[mode.id] = [];
	for (let round = 0; round < rounds; round++) {
		const measure = (mode: ModeId | "noop", iterations: number): number => {
			const started = performance.now();
			const run = spawnSync(bin, [mode, String(iterations)], { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
			const ms = performance.now() - started;
			if (run.status !== 0) throw new Error(`host ${mode} exited ${run.status}: ${run.stderr || run.stdout}`);
			if (mode === "umshape" || mode === "umshapenull") assert.match(run.stdout, new RegExp(`${mode} ${iterations} [0-9]+\\n$`), `host ${mode} did not complete its iteration count`);
			else assert.match(run.stdout, new RegExp(`^${mode} ${iterations} `), `host ${mode} did not complete its iteration count`);
			return ms;
		};
		for (const mode of modes) {
			const noopMs = measure("noop", 1);
			const rawMs = measure(mode.id, mode.iterations);
			raw[mode.id]!.push({ rawMs, noopMs, wallMs: Math.max(0, rawMs - noopMs) });
		}
	}
	return { name: "host-native-control", modes: finishRows(raw) };
}

async function measureGuest(dir: string, cpus: number): Promise<ConfigResult> {
	const raw: Partial<Record<ModeId, Sample[]>> = {};
	for (const mode of modes) raw[mode.id] = [];
	const vm = await createKernel({
		kernel,
		memoryMiB: 128,
		cpus,
		worker: cpus > 1,
		log: () => {},
		mounts: { "/mnt/bench": { fs: nodeFs(dir), readOnly: true } },
	});
	try {
		for (let round = 0; round < rounds; round++) {
			const measure = async (mode: ModeId | "noop", iterations: number): Promise<number> => {
				const started = performance.now();
				const run = await vm.exec("/mnt/bench/sched-yield-a64", [mode, String(iterations)], { timeout: 120000 });
				const ms = performance.now() - started;
				assert.equal(run.exitCode, 0, `guest ${mode} stderr: ${run.stderr}`);
				if (mode === "umshape" || mode === "umshapenull") assert.match(run.stdout, new RegExp(`${mode} ${iterations} [0-9]+\\n$`), `guest ${mode} did not complete its iteration count`);
				else assert.match(run.stdout, new RegExp(`^${mode} ${iterations} `), `guest ${mode} did not complete its iteration count`);
				return ms;
			};
			for (const mode of modes) {
				const noopMs = await measure("noop", 1);
				const rawMs = await measure(mode.id, mode.iterations);
				raw[mode.id]!.push({ rawMs, noopMs, wallMs: Math.max(0, rawMs - noopMs) });
			}
		}
	} finally {
		await vm.stop().catch(() => {});
	}
	return { name: cpus === 1 ? "unkernel-up-1cpu" : `unkernel-smp-${cpus}cpu`, cpus, modes: finishRows(raw) };
}

function hostTarget(): string {
	if (os.arch() === "x64") return "x86_64-linux-musl";
	if (os.arch() === "arm64") return "aarch64-linux-musl";
	return `${os.arch()}-linux-musl`;
}

const tmp = await mkdtemp(path.join(os.tmpdir(), "unkernel-sched-yield-"));
try {
	const guestBin = path.join(tmp, "sched-yield-a64");
	const hostBin = path.join(tmp, "sched-yield-host");
	compile(guestBin, ["-target", "aarch64-linux-musl", "-mcpu=generic"]);
	compile(hostBin, ["-target", hostTarget()]);
	const results: ConfigResult[] = [await measureHost(tmp)];
	for (const cpus of cpuList) results.push(await measureGuest(tmp, cpus));
	const host = results[0];
	if (!host) throw new Error("the host control did not run");
	const rows = modes.map((mode) => {
		const row: Record<string, unknown> = { mode: mode.id, what: mode.what, iterations: mode.iterations };
		for (const result of results) {
			const measured = result.modes[mode.id];
			if (!measured) continue;
			row[result.name] = { nsOp: Number(measured.nsOp.toFixed(3)), rawNsOp: Number((measured.rawMs * 1e6 / mode.iterations).toFixed(3)), wallMs: Number(measured.wallMs.toFixed(3)), rawMs: Number(measured.rawMs.toFixed(3)), noopMs: Number(measured.noopMs.toFixed(3)), wallMsRuns: measured.wallMsRuns };
			const hostNsOp = host.modes[mode.id]?.nsOp;
			if (result !== host && hostNsOp) row[`${result.name}-vs-host`] = Number((measured.nsOp / hostNsOp).toFixed(3));
		}
		return row;
	});
	const report = {
		date: new Date().toISOString(),
		node: process.version,
		hostCpu: os.cpus()[0]?.model ?? "unknown",
		kernel: { path: kernel, sha256: createHash("sha256").update(readFileSync(kernel)).digest("hex") },
		rounds,
		note: "ns/op is host wall time after subtracting the paired noop fork/exec baseline; guest-internal clocks are intentionally not used",
		rows,
	};
	const text = `${JSON.stringify(report, null, 2)}\n`;
	if (jsonPath) writeFileSync(jsonPath, text);
	process.stdout.write(text);
} finally {
	await rm(tmp, { recursive: true, force: true });
}
