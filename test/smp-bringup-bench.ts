// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Measure how smpBringup changes the time from createKernel() to the first
// program's completion in an SMP guest. Interleaves modes across rounds so
// host noise affects all three.
//
//   node test/smp-bringup-bench.ts [--quick]
//   CPUS=2 ROUNDS=5 node test/smp-bringup-bench.ts
//   UNKERNEL_BENCH_KERNEL=/path/to/unkernel.wasm node test/smp-bringup-bench.ts
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createKernel } from "../js/node.ts";

const quick = process.argv.includes("--quick");
const cpus = Math.max(2, Number(process.env.CPUS ?? (quick ? 2 : 4)) || 2);
const rounds = Math.max(1, Number(process.env.ROUNDS ?? (quick ? 1 : 3)) || 1);
const cmdline = process.env.BASE ?? "console=hvc0 rdinit=/init";
const kernel = process.env.UNKERNEL_BENCH_KERNEL;
const fallback = fileURLToPath(new URL("../vendor/build/bundle/unkernel.wasm", import.meta.url));
if (!kernel && !existsSync(fallback)) {
	console.log(`kernel bundle not found: ${fallback}`);
	console.log("build the bundle first or set UNKERNEL_BENCH_KERNEL");
	process.exit(0);
}

type Mode = "deferred" | "boot" | "first-idle";
const modes: Mode[] = ["deferred", "boot", "first-idle"];
const samples = new Map<Mode, Array<{ ms: number; uptime: number; nproc: number }>>(modes.map((mode) => [mode, []]));
const median = (values: number[]) => values.slice().sort((a, b) => a - b)[Math.floor(values.length / 2)]!;

async function run(mode: Mode): Promise<{ ms: number; uptime: number; nproc: number }> {
	const started = performance.now();
	const vm = await createKernel({
		...(kernel ? { kernel } : {}),
		cpus,
		memoryMiB: 512,
		cmdline,
		smpBringup: mode,
		log: () => {},
		onOutput: () => {},
	});
	try {
		const result = await vm.exec("/bin/sh", ["-c", "cat /proc/uptime; nproc"]);
		const ms = performance.now() - started;
		const lines = result.stdout.trim().split(/\s+/);
		const uptime = Number(lines[0] ?? NaN);
		const nproc = Number(lines[lines.length - 1] ?? NaN);
		if (!Number.isFinite(uptime) || !Number.isFinite(nproc)) throw new Error(`unexpected benchmark output: ${JSON.stringify(result.stdout)}`);
		return { ms, uptime, nproc };
	} finally {
		await vm.stop({ reason: "smp-bringup-bench" }).catch(() => {});
	}
}

console.log(`first-program completion by smpBringup: ${cpus} CPUs, ${rounds} interleaved round(s), ${cmdline}`);
for (let round = 0; round < rounds; round++) {
	for (const mode of modes) samples.get(mode)!.push(await run(mode));
}
for (const mode of modes) {
	const rows = samples.get(mode)!;
	const times = rows.map((row) => row.ms);
	const uptimes = rows.map((row) => row.uptime);
	const nprocs = rows.map((row) => row.nproc);
	console.log(`${mode.padEnd(10)} first program median ${median(times).toFixed(0)} ms (${times.map((ms) => ms.toFixed(0)).join(", ")})  guest uptime median ${median(uptimes).toFixed(2)} s  first-program nproc median ${median(nprocs).toFixed(0)}`);
}
