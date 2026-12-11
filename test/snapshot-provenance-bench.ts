// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Snapshot digest/provenance verification overhead benchmark. The workload is
// deliberately dense (every 64 KiB memory chunk present), the worst case for
// the per-chunk structural digest.
//
//   node test/snapshot-provenance-bench.ts [--quick]
import { decodeSnapshotParts, encodeSnapshot, snapshotDigest, type KernelSnapshot } from "../js/core/snapshot.ts";

const quick = process.argv.includes("--quick");
const SIZE = (quick ? 16 : 64) << 20;
const ROUNDS = quick ? 1 : 7;
const CHUNK = 65536;

const memory = new Uint8Array(SIZE);
for (let c = 0; c < memory.length / CHUNK; c++) memory[c * CHUNK + 19] = 1 + (c & 127);
const snap: KernelSnapshot = {
	version: 1, fingerprint: "snapshot-provenance-bench", cpus: 1, memory64: false, memory,
	freeBytes: 0, monotonicMs: 1, consoleSize: 0, input: new Uint8Array(0), disks: [], devices: {},
};

function median(xs: number[]): number {
	return xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
}

console.log(`${SIZE >> 20} MiB dense snapshot memory, ${ROUNDS} round(s), ${new Date().toISOString().slice(0, 10)}`);
const digestTimes: number[] = [];
const plainTimes: number[] = [];
const verifiedTimes: number[] = [];
for (let round = 0; round < ROUNDS; round++) {
	let t = performance.now();
	const digest = await snapshotDigest(snap);
	digestTimes.push(performance.now() - t);
	const bytes = encodeSnapshot(snap);
	t = performance.now();
	await decodeSnapshotParts([bytes]);
	plainTimes.push(performance.now() - t);
	t = performance.now();
	await decodeSnapshotParts([bytes], { digest });
	verifiedTimes.push(performance.now() - t);
}
const plain = median(plainTimes);
const verified = median(verifiedTimes);
console.log(`digest encoded snapshot in memory: ${median(digestTimes).toFixed(1)} ms`);
console.log(`streaming decode unverified: ${plain.toFixed(1)} ms; verified: ${verified.toFixed(1)} ms; overhead ${(verified - plain).toFixed(1)} ms (${((verified - plain) / plain * 100).toFixed(1)}%)`);
