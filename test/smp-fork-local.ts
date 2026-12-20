// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Measure kw_fork_local's serial-parallel placement tradeoff on the SMP kernel.
// Modes are interleaved in one guest so host noise hits all three; serial loops
// expose an idle sibling CPU, parallel loops keep every CPU occupied.
//
//   node test/smp-fork-local.ts [--kernel k.wasm] [--initrd base.cpio]
//     [--cpus 2] [--rounds 5] [--serial 1000] [--parallel 500] [--json out]
import { readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import { createKernel } from "../js/node.ts";

const argv = process.argv.slice(2);
function opt(flag: string, fallback = ""): string {
	const i = argv.indexOf(flag);
	if (i < 0) return fallback;
	const v = argv[i + 1];
	if (!v || v.startsWith("--")) throw new Error(`${flag} requires a value`);
	return v;
}
const cpus = Number(opt("--cpus", "2"));
const rounds = Number(opt("--rounds", "5"));
const serial = Number(opt("--serial", "1000"));
const parallel = Number(opt("--parallel", "500"));
const json = opt("--json");
if (!Number.isInteger(cpus) || cpus < 1 || cpus > 16) throw new Error("--cpus requires an integer from 1 to 16");
if (!Number.isInteger(rounds) || rounds < 1) throw new Error("--rounds requires a positive integer");
if (!Number.isInteger(serial) || serial < 1 || !Number.isInteger(parallel) || parallel < 1) throw new Error("loop counts require positive integers");

const kernel = opt("--kernel") || undefined;
const initrdPath = opt("--initrd");
const initrd = initrdPath ? readFileSync(initrdPath) : undefined;
const vm = await createKernel({
	...(kernel ? { kernel } : {}),
	...(initrd ? { initrd } : {}),
	memoryMiB: 1024,
	cpus,
	worker: true,
	vsock: true,
	log: () => {},
});
try {
	for (let i = 0; i < 100; i++) {
		const nproc = Number((await vm.exec("nproc", [], { timeout: 10000 })).stdout.trim());
		if (nproc === cpus) break;
		await new Promise((resolve) => setTimeout(resolve, 50));
		if (i === 99) throw new Error(`expected ${cpus} CPUs online`);
	}

	const pre = "now() { read u _ < /proc/uptime; echo $(( ${u%.*} * 1000 + 1${u#*.}0 - 1000 )); }; ";
	async function measure(kind: "serial" | "parallel", mode: number): Promise<number> {
		const script = kind === "serial"
			? `echo ${mode} > /sys/module/kernel/parameters/kw_fork_local; s=$(now); for i in $(seq ${serial}); do /bin/true; done; e=$(now); echo $((e-s))`
			: `echo ${mode} > /sys/module/kernel/parameters/kw_fork_local; s=$(now); pids=""; for c in $(seq ${cpus}); do (for i in $(seq ${parallel}); do /bin/true; done) & pids="$pids $!"; done; failed=0; for p in $pids; do wait "$p" || failed=1; done; e=$(now); [ "$failed" = 0 ] || exit 1; echo $((e-s))`;
		const r = await vm.exec("sh", ["-c", pre + script], { timeout: 120000 });
		if (r.exitCode !== 0) throw new Error(`${kind} mode ${mode}: exit ${r.exitCode}: ${r.stderr}`);
		const ms = Number(r.stdout.trim());
		if (!Number.isFinite(ms)) throw new Error(`${kind} mode ${mode}: bad output ${JSON.stringify(r.stdout)}`);
		return ms;
	}
	const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[xs.length >> 1]!;
	type Mode = "0" | "1" | "2";
	type Kind = "serial" | "parallel";
	const out: Record<Kind, Record<Mode, number[]>> = { serial: { "0": [], "1": [], "2": [] }, parallel: { "0": [], "1": [], "2": [] } };
	// One cold pass fills decode/JIT caches before the measured interleaving.
	await measure("serial", 1);
	await measure("parallel", 1);
	for (let round = 0; round < rounds; round++) {
		for (const kind of ["serial", "parallel"] as const) {
			for (const mode of [1, 0, 2]) out[kind][String(mode) as Mode].push(await measure(kind, mode));
		}
	}
	const summarize = (modes: Record<Mode, number[]>) => Object.fromEntries(Object.entries(modes).map(([mode, xs]) => [mode, { samples: xs, median: median(xs) }])) as Record<Mode, { samples: number[]; median: number }>;
	const summary: Record<Kind, Record<Mode, { samples: number[]; median: number }>> = { serial: summarize(out.serial), parallel: summarize(out.parallel) };
	console.log(`host: ${os.cpus()[0]?.model}, ${os.availableParallelism()} threads, Node ${process.version}, ${rounds} rounds, serial ${serial} fork+exec, parallel ${cpus}x${parallel}`);
	for (const kind of ["serial", "parallel"] as const) {
		const modes = summary[kind]!;
		console.log(`${kind}: mode1 ${modes["1"]!.median} ms [${out[kind]["1"]!.join(" ")}], mode0 ${modes["0"]!.median} ms [${out[kind]["0"]!.join(" ")}], mode2 ${modes["2"]!.median} ms [${out[kind]["2"]!.join(" ")}]`);
	}
	if (json) writeFileSync(json, JSON.stringify({ host: os.cpus()[0]?.model, threads: os.availableParallelism(), node: process.version, cpus, rounds, serial, parallel, summary }, null, 2));
} finally {
	await vm.stop().catch(() => {});
}
