// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Microbenchmark of ModuleCache's compiled-module reuse. The module is a
// generated wasm32 binary with many tiny functions; this measures host-side
// compilation avoidance, not kwwasi protocol or guest CPU performance.
//
//   node test/wasi-cache-bench.ts [--quick]

import { performance } from "node:perf_hooks";
import { ModuleCache, type WasiExecStats } from "../js/core/wasi-exec.ts";

const quick = process.argv.includes("--quick");
const FUNCTIONS = quick ? 5000 : 20000;
const ROUNDS = quick ? 20 : 100;

function u32v(n: number): number[] {
	const out: number[] = [];
	do {
		let b = n & 127;
		n >>>= 7;
		if (n) b |= 128;
		out.push(b);
	} while (n);
	return out;
}

function section(id: number, payload: number[]): number[] {
	return [id, ...u32v(payload.length), ...payload];
}

function moduleWithFunctions(count: number): Uint8Array {
	const type = section(1, [1, 0x60, 0, 0]);
	const funcs = section(3, [...u32v(count), ...Array(count).fill(0) as number[]]);
	const codePayload = [...u32v(count)];
	for (let i = 0; i < count; i++) codePayload.push(2, 0, 0x0b);
	const code = section(10, codePayload);
	return new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, ...type, ...funcs, ...code]);
}

function stats(): WasiExecStats {
	return { started: 0, running: 0, threads: 0, failed: 0, rejected: 0, failureCodes: {}, requests: 0, received: 0, cached: 0, moduleLookups: 0, moduleHits: 0, compileLookups: 0, compileHits: 0, workers: 0, idle: 0, channels: 0, busyMs: 0 };
}

function median(xs: number[]): number {
	return [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
}

const bytes = moduleWithFunctions(FUNCTIONS);
const cold: number[] = [];
for (let i = 0; i < ROUNDS; i++) {
	const copy = bytes.slice();
	const t = performance.now();
	await WebAssembly.compile(copy);
	cold.push(performance.now() - t);
}

const s = stats();
const cache = new ModuleCache(4, bytes.length * 2, s);
await (await cache.compile(bytes)).module;
const warm: number[] = [];
for (let i = 0; i < ROUNDS; i++) {
	const t = performance.now();
	const hit = await cache.compile(bytes.slice());
	await hit.module;
	warm.push(performance.now() - t);
}

console.log(`${FUNCTIONS} tiny wasm functions, ${bytes.length} bytes, ${ROUNDS} round(s), ${new Date().toISOString().slice(0, 10)}`);
console.log(`direct WebAssembly.compile median ${median(cold).toFixed(3)} ms`);
console.log(`ModuleCache byte-hit median ${median(warm).toFixed(3)} ms (${s.compileHits} hit(s) counted)`);
