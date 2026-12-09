// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Manual semantic snapshot-storage benchmark: repeated checkpoints of a
// mostly unchanged memory image through a file-backed content-addressed
// chunk store. Not a CI test.

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChunkStore } from "../js/core/chunk-store.ts";
import { SNAPSHOT_MEMORY_CHUNK_BYTES, readSnapshotChunks, writeSnapshotChunks } from "../js/core/chunk-store-snapshot.ts";
import { markSnapshotMemoryUsedChunks, type KernelSnapshot } from "../js/core/snapshot.ts";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";

const C = SNAPSHOT_MEMORY_CHUNK_BYTES;
const memoryBytes = Number(process.env.BENCH_MEMORY_BYTES ?? 128 * 1024 * 1024);
const nonzeroChunks = Number(process.env.BENCH_NONZERO_CHUNKS ?? 256);
const generations = Number(process.env.BENCH_GENERATIONS ?? 8);
const concurrency = process.env.BENCH_CONCURRENCY === undefined ? undefined : Number(process.env.BENCH_CONCURRENCY);
const ioOptions = concurrency === undefined ? {} : { concurrency };
if (memoryBytes % C) throw new Error("BENCH_MEMORY_BYTES must be a multiple of 65536");
const memoryChunkCount = memoryBytes / C;
if (!Number.isInteger(nonzeroChunks) || nonzeroChunks < 1 || nonzeroChunks > memoryChunkCount) throw new Error("BENCH_NONZERO_CHUNKS outside the memory");
if (!Number.isInteger(generations) || generations < 1) throw new Error("BENCH_GENERATIONS must be a positive integer");

function median(values: number[]): number {
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

function mib(bytes: number): string {
	return `${(bytes / 1024 / 1024).toFixed(1)} MiB`;
}

const memory = new Uint8Array(memoryBytes);
for (let chunk = 0; chunk < nonzeroChunks; chunk++) {
	const off = chunk * C;
	for (let i = 0; i < C; i += 4096) memory[off + i] = (chunk + i / 4096) & 0xff;
}
const usedChunks = new Uint8Array(memoryChunkCount);
usedChunks.fill(1, 0, nonzeroChunks);
markSnapshotMemoryUsedChunks(memory, usedChunks);

const snapshot: KernelSnapshot = {
	version: 1,
	fingerprint: "snapshot-chunk-benchmark",
	cpus: 1,
	memory64: false,
	memory,
	freeBytes: (memoryChunkCount - nonzeroChunks) * C,
	monotonicMs: 1000,
	consoleSize: (24 << 16) | 80,
	input: new Uint8Array(),
	disks: [],
	devices: {},
};

const dir = await mkdtemp(join(tmpdir(), "unkernel-snapshot-chunks-bench-"));
try {
	const backend = new FileChunkStoreBackend(dir);
	const store = new ChunkStore(backend);
	console.log(`snapshot chunk benchmark, ${new Date().toISOString().slice(0, 10)}`);
	console.log(`${mib(memoryBytes)} memory; ${nonzeroChunks}/${memoryChunkCount} chunks nonzero (${mib(nonzeroChunks * C)} logical memory payload)`);
	const first = await writeSnapshotChunks(store, snapshot, ioOptions);
	console.log(`first save: ${first.stats.totalMs.toFixed(1)} ms; wrote ${mib(first.stats.writtenMemoryBytes)} in ${first.stats.writtenMemoryChunks} memory chunks (scan ${first.stats.scanMs.toFixed(1)} ms, store ${first.stats.writeMs.toFixed(1)} ms)`);
	const identical = await writeSnapshotChunks(store, snapshot, ioOptions);
	console.log(`identical save: ${identical.stats.totalMs.toFixed(1)} ms; reused ${identical.stats.reusedMemoryChunks}/${identical.stats.memoryChunks} memory chunks and wrote ${identical.stats.writtenMemoryBytes} memory bytes`);
	const times: number[] = [];
	for (let generation = 0; generation < generations; generation++) {
		memory[(generation % nonzeroChunks) * C + generation] = generation + 1;
		snapshot.monotonicMs += 1;
		const result = await writeSnapshotChunks(store, snapshot, ioOptions);
		assert.equal(result.stats.writtenMemoryChunks, 1);
		assert.equal(result.stats.writtenMemoryBytes, C);
		times.push(result.stats.totalMs);
	}
	const standardPayload = nonzeroChunks * (C + 4);
	console.log(`${generations} one-byte-changed generations: median ${median(times).toFixed(1)} ms; each wrote ${mib(C)} of new memory payload versus about ${mib(standardPayload)} in the whole-snapshot format (${(standardPayload / C).toFixed(0)}x memory-payload reduction before manifest/input overhead)`);
	const readStarted = performance.now();
	const finalWrite = await writeSnapshotChunks(store, snapshot, ioOptions);
	const loaded = await readSnapshotChunks(store, finalWrite.key, ioOptions);
	const readMs = performance.now() - readStarted;
	assert.ok(Buffer.from(loaded.memory.buffer, loaded.memory.byteOffset, loaded.memory.byteLength).equals(Buffer.from(memory.buffer, memory.byteOffset, memory.byteLength)));
	console.log(`digest-verified load: ${readMs.toFixed(1)} ms; backend usage ${JSON.stringify(await backend.usage?.())}`);
} finally {
	await rm(dir, { recursive: true, force: true });
}
