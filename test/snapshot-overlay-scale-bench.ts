// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Manual forked-overlay compression scaling benchmark. It uses deterministic
// pseudorandom 4 KiB overlay blocks so no kernel boot or customer data is
// needed:
//   node test/snapshot-overlay-scale-bench.ts [rounds]

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { ChunkStore, MemoryChunkStoreBackend } from "../js/core/chunk-store.ts";
import { readSnapshotChunks, writeSnapshotChunks, type SnapshotChunkCompression } from "../js/core/chunk-store-snapshot.ts";
import type { KernelSnapshot } from "../js/core/snapshot.ts";

const rounds = Math.max(1, Number(process.argv[2] ?? 2) || 2);
const sizesMiB = [0, 1, 4, 8, 16] as const;

function median(values: number[]): number {
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

function deterministicBytes(bytes: number): Uint8Array {
	const out = new Uint8Array(bytes);
	for (let at = 0, counter = 0; at < bytes; counter += 1) {
		const digest = createHash("sha256").update(`unkernel-overlay-scale-${counter}`).digest();
		at += digest.copy(out.subarray(at, Math.min(bytes, at + 32)), 0, 0, Math.min(32, bytes - at));
	}
	return out;
}

function overlayFor(mib: number): Map<number, Uint8Array> {
	const overlay = new Map<number, Uint8Array>();
	if (!mib) {
		const compressible = new Uint8Array(4096);
		compressible[0] = 1;
		overlay.set(0, compressible);
		return overlay;
	}
	const data = deterministicBytes(mib * 1048576);
	for (let block = 0; block < mib * 256; block += 1) overlay.set(block, data.subarray(block * 4096, (block + 1) * 4096));
	return overlay;
}

function fixture(overlay: Map<number, Uint8Array>): KernelSnapshot {
	const memory = new Uint8Array(65536);
	return {
		version: 1,
		fingerprint: "overlay-scale-bench",
		cpus: 1,
		memory64: false,
		memory,
		freeBytes: 4096,
		monotonicMs: 1,
		consoleSize: (24 << 16) | 80,
		input: new Uint8Array(),
		disks: [{ name: "data", identity: "overlay-scale-data", gen: 1, stamp: "stamp", overlay }],
		devices: {},
		ttys: [],
	};
}

const rows = [];
for (const mib of sizesMiB) {
	const overlay = overlayFor(mib);
	const snapshot = fixture(overlay);
	for (const compression of ["none", "deflate"] as SnapshotChunkCompression[]) {
		const writeMs: number[] = [];
		const readMs: number[] = [];
		let stats: Awaited<ReturnType<typeof writeSnapshotChunks>>["stats"] | undefined;
		for (let round = 0; round < rounds; round += 1) {
			const store = new ChunkStore(new MemoryChunkStoreBackend(`overlay-scale-${compression}-${mib}-${round}`));
			const writeStarted = performance.now();
			const written = await writeSnapshotChunks(store, snapshot, { compression, concurrency: 8 });
			writeMs.push(performance.now() - writeStarted);
			const readStarted = performance.now();
			const loaded = await readSnapshotChunks(store, written.key, { concurrency: 8 });
			readMs.push(performance.now() - readStarted);
			const loadedOverlay = loaded.disks[0]?.overlay;
			assert.ok(loadedOverlay instanceof Map);
			assert.equal(loadedOverlay.size, overlay.size);
			for (const [block, want] of overlay) {
				const got = loadedOverlay.get(block);
				assert.ok(got);
				assert.equal(Buffer.compare(Buffer.from(want), Buffer.from(got)), 0, `overlay block ${block} changed at ${mib} MiB`);
			}
			stats = written.stats;
		}
		assert.ok(stats);
		rows.push({
			stateBytes: mib * 1048576,
			compression,
			overlayBlocks: overlay.size,
			overlayLogicalBytes: stats.overlayBytes,
			overlayPayloadBytes: stats.overlayPayloadBytes,
			payloadRatio: stats.overlayPayloadBytes / stats.overlayBytes,
			compressedOverlayObjects: stats.compressedOverlayObjects,
			writeMedianMs: median(writeMs),
			readMedianMs: median(readMs),
			exactRoundTrips: rounds,
		});
	}
}
console.log(JSON.stringify({ rounds, rows }, null, 2));
