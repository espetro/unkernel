// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Manual semantic-snapshot compression benchmark. Pass a snapshot written by
// the CLI's {suspend=FILE}; the memory backend isolates codec/hash cost from
// filesystem or object-store latency. The optional randomChunks argument replaces
// that many leading memory chunks with deterministic incompressible bytes:
//   node test/snapshot-chunks-compress-bench.ts /tmp/uksnap [rounds] [randomChunks]

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { ChunkStore, MemoryChunkStoreBackend } from "../js/core/chunk-store.ts";
import { readSnapshotChunks, writeSnapshotChunks, type SnapshotChunkCompression } from "../js/core/chunk-store-snapshot.ts";
import { decodeSnapshot, markSnapshotMemoryUsedChunks, snapshotMemoryUsedChunks } from "../js/core/snapshot.ts";

const file = process.argv[2];
if (!file) throw new Error("usage: node test/snapshot-chunks-compress-bench.ts SNAPSHOT [rounds] [randomChunks]");
const rounds = Math.max(1, Number(process.argv[3] ?? 3) || 3);
const snapshot = decodeSnapshot(readFileSync(file));
const randomChunks = Math.max(0, Number(process.argv[4] ?? 0) || 0);
if (randomChunks * 65536 > snapshot.memory.byteLength) throw new RangeError(`randomChunks ${randomChunks} exceeds snapshot memory chunks`);
if (randomChunks) {
	const used = snapshotMemoryUsedChunks(snapshot.memory) ?? new Uint8Array(Math.ceil(snapshot.memory.byteLength / 65536)).fill(1);
	for (let chunk = 0; chunk < randomChunks; chunk++) used[chunk] = 1;
	markSnapshotMemoryUsedChunks(snapshot.memory, used);
}
for (let chunk = 0; chunk < randomChunks; chunk++) {
	const bytes = snapshot.memory.subarray(chunk * 65536, (chunk + 1) * 65536);
	for (let at = 0, counter = 0; at < bytes.byteLength; counter += 1) {
		const digest = createHash("sha256").update(`snapshot-random-memory-${chunk}-${counter}`).digest();
		const target = bytes.subarray(at, Math.min(bytes.byteLength, at + 32));
		at += digest.copy(target, 0, 0, target.byteLength);
	}
}

function median(values: number[]): number {
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

const rows: Record<SnapshotChunkCompression, { writeMs: number[]; readMs: number[]; payloadBytes: number; logicalBytes: number; chunks: number; compressedChunks: number; overlayPayloadBytes: number; overlayLogicalBytes: number; compressedOverlayObjects: number; usageBytes: number }> = {
	none: { writeMs: [], readMs: [], payloadBytes: 0, logicalBytes: 0, chunks: 0, compressedChunks: 0, overlayPayloadBytes: 0, overlayLogicalBytes: 0, compressedOverlayObjects: 0, usageBytes: 0 },
	deflate: { writeMs: [], readMs: [], payloadBytes: 0, logicalBytes: 0, chunks: 0, compressedChunks: 0, overlayPayloadBytes: 0, overlayLogicalBytes: 0, compressedOverlayObjects: 0, usageBytes: 0 },
};

for (let round = 0; round < rounds; round++) {
	for (const mode of ["none", "deflate"] as const) {
		const backend = new MemoryChunkStoreBackend(`bench-${mode}`);
		const store = new ChunkStore(backend);
		const writeStarted = performance.now();
		const written = await writeSnapshotChunks(store, snapshot, { compression: mode, concurrency: 8 });
		const writeMs = performance.now() - writeStarted;
		const readStarted = performance.now();
		const loaded = await readSnapshotChunks(store, written.key, { concurrency: 8 });
		const readMs = performance.now() - readStarted;
		if (loaded.memory.byteLength !== snapshot.memory.byteLength) throw new Error("benchmark restore changed memory size");
		if (round === 0) {
			const wantMemory = Buffer.from(snapshot.memory.buffer, snapshot.memory.byteOffset, snapshot.memory.byteLength);
			const gotMemory = Buffer.from(loaded.memory.buffer, loaded.memory.byteOffset, loaded.memory.byteLength);
			if (!wantMemory.equals(gotMemory)) throw new Error(`benchmark ${mode} restore changed memory contents`);
		}
		const row = rows[mode];
		row.writeMs.push(writeMs);
		row.readMs.push(readMs);
		row.payloadBytes = written.stats.memoryPayloadBytes;
		row.logicalBytes = written.stats.memoryChunks * 65536;
		row.chunks = written.stats.memoryChunks;
		row.compressedChunks = written.stats.compressedMemoryChunks;
		row.overlayPayloadBytes = written.stats.overlayPayloadBytes;
		row.overlayLogicalBytes = written.stats.overlayBytes;
		row.compressedOverlayObjects = written.stats.compressedOverlayObjects;
		row.usageBytes = (await backend.usage?.() ?? { bytes: 0 }).bytes;
	}
}

console.log(JSON.stringify({
	file,
	rounds,
	memoryBytes: snapshot.memory.byteLength,
	randomChunks,
	results: Object.fromEntries(Object.entries(rows).map(([mode, row]) => [mode, {
		chunks: row.chunks,
		compressedChunks: row.compressedChunks,
		overlayPayloadBytes: row.overlayPayloadBytes,
		overlayLogicalBytes: row.overlayLogicalBytes,
		compressedOverlayObjects: row.compressedOverlayObjects,
		logicalBytes: row.logicalBytes,
		payloadBytes: row.payloadBytes,
		usageBytes: row.usageBytes,
		payloadRatio: row.payloadBytes / row.logicalBytes,
		writeMedianMs: median(row.writeMs),
		readMedianMs: median(row.readMs),
		writeLogicalMiBs: row.logicalBytes / 1048576 / (median(row.writeMs) / 1000),
		readLogicalMiBs: row.logicalBytes / 1048576 / (median(row.readMs) / 1000),
	}])),
}, null, 2));
