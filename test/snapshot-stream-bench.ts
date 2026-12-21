// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Snapshot streaming serialization benchmark. The encode comparison measures
// serialization only (a null sink): streaming still has to write the same
// bytes to its real destination, but does not allocate/copy them into one
// contiguous output first.
//
//   node test/snapshot-stream-bench.ts [--quick] [--overlay] [--size-mib N]   (--expose-gc for steadier allocation deltas)
import { decodeSnapshot, decodeSnapshotParts, encodeSnapshot, encodeSnapshotParts, type KernelSnapshot } from "../js/core/snapshot.ts";

const quick = process.argv.includes("--quick");
const withOverlay = process.argv.includes("--overlay");
const sizeArg = process.argv[process.argv.indexOf("--size-mib") + 1];
const sizeMiB = sizeArg === undefined ? (quick ? 64 : 256) : Number(sizeArg);
if (!Number.isSafeInteger(sizeMiB) || sizeMiB < 16 || sizeMiB > 1024) throw new Error("--size-mib expects an integer between 16 and 1024");
const SIZE = sizeMiB << 20;
const ROUNDS = quick ? 1 : 3;
const CHUNK = 65536;
const PART = 1024 * 1024;

function fixture(): KernelSnapshot {
	const memory = new Uint8Array(SIZE);
	for (let c = 0; c < memory.length / CHUNK; c++) memory[c * CHUNK + 19] = 1 + (c & 127);
	return {
		version: 1, fingerprint: "snapshot-stream-bench", cpus: 1, memory64: false, memory,
		freeBytes: 0, monotonicMs: 1, consoleSize: 0, input: new Uint8Array(0), disks: [], devices: {},
	};
}

function mib(bytes: number): string {
	return (bytes / (1 << 20)).toFixed(1);
}

function median(xs: number[]): number {
	return xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
}

function collectGarbage(): void {
	(globalThis as { gc?: () => void }).gc?.();
}

function split(bytes: Uint8Array, n: number): Uint8Array[] {
	const out: Uint8Array[] = [];
	for (let at = 0; at < bytes.length; at += n) out.push(bytes.subarray(at, Math.min(bytes.length, at + n)));
	return out;
}

const snap = fixture();
if (withOverlay) {
	const blocks = new Map<number, Uint8Array>();
	for (let b = 0; b < SIZE / 4 / 4096; b++) {
		const block = new Uint8Array(4096);
		block[13] = 1 + (b & 127);
		blocks.set(b, block);
	}
	snap.disks = [{ name: "bench-disk", identity: "bench-disk-id", gen: 1, overlay: blocks }];
}
console.log(`${SIZE >> 20} MiB snapshot memory${withOverlay ? ` plus a ${SIZE / 4 >> 20} MiB fork-disk overlay` : ""}, every 64 KiB chunk non-zero, ${ROUNDS} round(s), ${new Date().toISOString().slice(0, 10)}`);

const contiguousEncode: number[] = [];
const contiguousAlloc: number[] = [];
let encoded: Uint8Array = new Uint8Array(0);
for (let i = 0; i < ROUNDS; i++) {
	collectGarbage();
	const before = process.memoryUsage().arrayBuffers;
	const t = performance.now();
	const out = encodeSnapshot(snap);
	contiguousEncode.push(performance.now() - t);
	contiguousAlloc.push(process.memoryUsage().arrayBuffers - before);
	encoded = out;
}

const streamingEncode: number[] = [];
let streamedBytes = 0;
let maxPart = 0;
for (let i = 0; i < ROUNDS; i++) {
	const t = performance.now();
	let bytes = 0;
	let max = 0;
	for (const part of encodeSnapshotParts(snap)) {
		bytes += part.length;
		max = Math.max(max, part.length);
	}
	streamingEncode.push(performance.now() - t);
	streamedBytes = bytes;
	maxPart = max;
}

const contiguousDecode: number[] = [];
const streamingDecode: number[] = [];
for (let i = 0; i < ROUNDS; i++) {
	let t = performance.now();
	const a = decodeSnapshot(encoded);
	contiguousDecode.push(performance.now() - t);
	t = performance.now();
	const b = await decodeSnapshotParts(split(encoded, PART));
	streamingDecode.push(performance.now() - t);
	if (a.memory.length !== b.memory.length) throw new Error("decode size mismatch");
}

console.log(`encode contiguous: ${median(contiguousEncode).toFixed(1)} ms, retained output allocation ${mib(median(contiguousAlloc))} MiB of ${mib(encoded.length)} MiB encoded`);
console.log(`encode streaming/null sink: ${median(streamingEncode).toFixed(1)} ms, max part ${mib(maxPart)} MiB, ${mib(streamedBytes)} MiB encoded without a contiguous output`);
console.log(`decode contiguous: ${median(contiguousDecode).toFixed(1)} ms; decode streaming (${PART >> 20} MiB parts): ${median(streamingDecode).toFixed(1)} ms`);
