// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Host-side FileDisk flush responsiveness benchmark: fdatasyncSync blocks the
// calling thread (the old FileDisk behavior), while FileDisk.flush() runs on
// Node's thread pool. Event-loop lag is the largest observed delay of a 1 ms
// timer while the flush is in flight.
//
//   node test/file-flush-bench.ts [--quick]
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { FileDisk } from "../js/node/disk.ts";

const quick = process.argv.includes("--quick");
const SIZE = (quick ? 64 : 128) << 20;
const ROUNDS = quick ? 1 : 3;
const CHUNK = 4 << 20;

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

function fill(pathname: string, byte: number): void {
	const fd = fs.openSync(pathname, "w");
	try {
		const buf = new Uint8Array(CHUNK).fill(byte);
		for (let off = 0; off < SIZE; off += buf.length) fs.writeSync(fd, buf, 0, Math.min(buf.length, SIZE - off), off);
	} finally {
		fs.closeSync(fd);
	}
}

async function measure(mode: "sync" | "async", round: number): Promise<{ flushMs: number; lagMs: number }> {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kwflush-bench-"));
	const file = path.join(dir, "disk.img");
	try {
		fill(file, round + (mode === "sync" ? 1 : 2));
		const monitor = lagMonitor();
		const t0 = performance.now();
		if (mode === "sync") {
			const fd = fs.openSync(file, "r+");
			try {
				fs.fdatasyncSync(fd);
			} finally {
				fs.closeSync(fd);
			}
		} else {
			const disk = new FileDisk(file);
			try {
				await disk.flush();
			} finally {
				disk.close();
			}
		}
		const flushMs = performance.now() - t0;
		// Let the 1 ms timer fire after a blocking sync flush before reading its lag.
		await new Promise((resolve) => setTimeout(resolve, 8));
		return { flushMs, lagMs: monitor.stop() };
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
}

const median = (xs: number[]) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
const rows: Array<{ mode: "sync" | "async"; flushMs: number; lagMs: number }> = [];
for (let round = 0; round < ROUNDS; round++) {
	for (const mode of round % 2 ? ["async", "sync"] as const : ["sync", "async"] as const) {
		rows.push({ mode, ...(await measure(mode, round)) });
	}
}
console.log(`${SIZE >> 20} MiB dirty data per flush, ${ROUNDS} round(s) per mode, ${new Date().toISOString().slice(0, 10)}`);
for (const mode of ["sync", "async"] as const) {
	const xs = rows.filter((r) => r.mode === mode);
	console.log(`${mode === "sync" ? "fdatasyncSync" : "FileDisk.flush()"}: wall ${median(xs.map((r) => r.flushMs)).toFixed(1)} ms, event-loop lag ${median(xs.map((r) => r.lagMs)).toFixed(1)} ms`);
}
