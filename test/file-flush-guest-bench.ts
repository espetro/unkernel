// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Real-kernel FileDisk flush responsiveness benchmark. A guest writes 128
// MiB to a raw file-backed disk with conv=fsync. The measurement is host
// event-loop lag during the whole guest operation: it is not an isolated
// fdatasync measurement, because guest writeback and synchronous disk writes
// are part of the workload too.
//
//   node test/file-flush-guest-bench.ts [--quick]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createKernel } from "../js/node.ts";
import { FileDisk } from "../js/node/disk.ts";

const quick = process.argv.includes("--quick");
const WRITE_MIB = quick ? 32 : 128;
const DISK_MIB = WRITE_MIB + 32;
const ROUNDS = quick ? 1 : 3;

function lagMonitor(): { stop(): number } {
	let tick = performance.now();
	let maxLag = 0;
	const timer = setInterval(() => {
		const now = performance.now();
		maxLag = Math.max(maxLag, now - tick - 1);
		tick = now;
	}, 1);
	return {
		stop(): number {
			clearInterval(timer);
			return maxLag;
		},
	};
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kwguestflush-bench-"));
const file = path.join(dir, "disk.img");
try {
	const fd = fs.openSync(file, "w");
	try {
		const zero = new Uint8Array(4 * 1024 * 1024);
		for (let off = 0; off < DISK_MIB << 20; off += zero.length) fs.writeSync(fd, zero);
		fs.fdatasyncSync(fd);
	} finally {
		fs.closeSync(fd);
	}

	const disk = new FileDisk(file);
	const vm = await createKernel({ disks: [disk], log: () => {} });
	try {
		const rows: Array<{ wallMs: number; lagMs: number; guestMs: number }> = [];
		for (let round = 0; round < ROUNDS; round++) {
			const monitor = lagMonitor();
			const t = performance.now();
			const r = await vm.exec("dd", ["if=/dev/zero", "of=/dev/wda", "bs=1M", `count=${WRITE_MIB}`, "conv=fsync"], { encoding: "utf8", timeout: 30000 });
			const wallMs = performance.now() - t;
			await new Promise((resolve) => setTimeout(resolve, 8));
			const lagMs = monitor.stop();
			if (r.exitCode !== 0) throw new Error(`dd failed: ${r.stderr}`);
			const seconds = Number(/copied, ([0-9.]+) seconds/.exec(r.stderr)?.[1]);
			rows.push({ wallMs, lagMs, guestMs: seconds * 1000 });
			console.log(`round${round}: host wall ${wallMs.toFixed(1)} ms, guest-reported ${(seconds * 1000).toFixed(1)} ms, host event-loop lag ${lagMs.toFixed(1)} ms`);
		}
		const median = (xs: number[]) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
		console.log(`${WRITE_MIB} MiB guest raw-disk write plus fsync, ${ROUNDS} round(s), ${new Date().toISOString().slice(0, 10)}`);
		console.log(`median host wall ${median(rows.map((r) => r.wallMs)).toFixed(1)} ms, guest-reported ${median(rows.map((r) => r.guestMs)).toFixed(1)} ms, event-loop lag ${median(rows.map((r) => r.lagMs)).toFixed(1)} ms`);
	} finally {
		await vm.stop().catch(() => {});
	}
} finally {
	fs.rmSync(dir, { recursive: true, force: true });
}
