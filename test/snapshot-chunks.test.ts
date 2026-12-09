// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ChunkManifestError, ChunkStore, MemoryChunkStoreBackend } from "../js/core/chunk-store.ts";
import { SNAPSHOT_MEMORY_CHUNK_BYTES, readSnapshotChunks, validateSnapshotChunkManifest, writeSnapshotChunks } from "../js/core/chunk-store-snapshot.ts";
import type { KernelSnapshot } from "../js/core/snapshot.ts";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";

const C = SNAPSHOT_MEMORY_CHUNK_BYTES;

function fixture(chunks = 4): KernelSnapshot {
	const memory = new Uint8Array(chunks * C);
	memory[0] = 1;
	memory[C - 1] = 2;
	memory[2 * C] = 3;
	memory[2 * C + 1024] = 4;
	return {
		version: 1,
		fingerprint: "test-kernel",
		cpus: 2,
		memory64: false,
		memory,
		freeBytes: 4096,
		monotonicMs: 123.5,
		consoleSize: (24 << 16) | 80,
		input: new Uint8Array([107, 119, 10]),
		disks: [{ name: "root", identity: "test-root", gen: 7, stamp: "stamp" }],
		devices: { network: { mac: [2, 0, 0, 0, 0, 1] } },
		ttys: [{ id: "tty-one", pid: 20, pts: 3, cols: 80, rows: 24 }],
	};
}

test("snapshot chunks round-trip memory, input and metadata through memory and file backends", async () => {
	const memoryStore = new ChunkStore(new MemoryChunkStoreBackend());
	const first = await writeSnapshotChunks(memoryStore, fixture());
	assert.match(first.key, /^sha256:[0-9a-f]{64}$/);
	assert.deepEqual(first.manifest.chunks.map((chunk) => chunk.index), [0, 2]);
	assert.equal(first.stats.memoryChunks, 2);
	assert.equal(first.stats.zeroChunks, 2);
	const loadedMemory = await readSnapshotChunks(memoryStore, first.key);
	const want = fixture();
	assert.deepEqual(loadedMemory.memory, want.memory);
	assert.deepEqual(loadedMemory.input, want.input);
	assert.deepEqual({ ...loadedMemory, memory: undefined, input: undefined }, { ...want, memory: undefined, input: undefined });

	const dir = await mkdtemp(join(tmpdir(), "unkernel-snapshot-chunks-"));
	try {
		const fileStore = new ChunkStore(new FileChunkStoreBackend(dir));
		const written = await writeSnapshotChunks(fileStore, fixture());
		const loadedFile = await readSnapshotChunks(fileStore, written.key);
		assert.deepEqual(loadedFile.memory, want.memory);
		assert.deepEqual(loadedFile.input, want.input);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("repeated and nearby checkpoints deduplicate unchanged memory chunks", async () => {
	const backend = new MemoryChunkStoreBackend();
	const store = new ChunkStore(backend);
	const snapshot = fixture();
	const first = await writeSnapshotChunks(store, snapshot);
	const before = backend.chunks.size;
	const second = await writeSnapshotChunks(store, snapshot);
	assert.equal(second.key, first.key);
	assert.equal(second.stats.reusedMemoryChunks, 2);
	assert.equal(second.stats.writtenMemoryChunks, 0);
	assert.equal(second.stats.writtenMemoryBytes, 0);
	assert.equal(backend.chunks.size, before);

	const changedMemory = snapshot.memory.slice();
	changedMemory[C + 10] = 9;
	const changed = await writeSnapshotChunks(store, { ...snapshot, memory: changedMemory, monotonicMs: snapshot.monotonicMs + 1 });
	assert.notEqual(changed.key, first.key);
	assert.equal(changed.stats.reusedMemoryChunks, 2);
	assert.equal(changed.stats.writtenMemoryChunks, 1);
	assert.equal(changed.stats.writtenMemoryBytes, C);
	// One new memory chunk and one new manifest; input and unchanged chunks are reused.
	assert.equal(backend.chunks.size, before + 2);
});


test("snapshot chunks round-trip forked disk overlays as content-addressed objects", async () => {
	const snapshot = fixture();
	const nonzero = new Uint8Array(4096);
	nonzero[0] = 9;
	nonzero[4095] = 8;
	snapshot.disks[0] = { ...snapshot.disks[0]!, overlay: new Map([[2, nonzero], [7, new Uint8Array(4096)]]) };
	const backend = new MemoryChunkStoreBackend();
	const store = new ChunkStore(backend);
	const written = await writeSnapshotChunks(store, snapshot);
	const manifestDisk = written.manifest.disks[0]!;
	assert.match(manifestDisk.overlayKey ?? "", /^sha256:[0-9a-f]{64}$/);
	assert.equal(manifestDisk.overlayBytes, 4116);
	assert.equal("overlay" in manifestDisk, false);
	assert.equal(written.stats.overlayObjects, 1);
	assert.equal(written.stats.overlayBytes, 4116);
	assert.equal(written.stats.writtenOverlayObjects, 1);
	assert.equal(written.stats.writtenOverlayBytes, 4116);

	const loaded = await readSnapshotChunks(store, written.key);
	const overlay = loaded.disks[0]!.overlay;
	assert.ok(overlay instanceof Map);
	assert.deepEqual(overlay.get(2), nonzero);
	assert.equal(overlay.get(7)?.byteLength, 0);

	const again = await writeSnapshotChunks(store, snapshot);
	assert.equal(again.key, written.key);
	assert.equal(again.stats.reusedOverlayObjects, 1);
	assert.equal(again.stats.writtenOverlayObjects, 0);
	assert.equal(again.stats.writtenOverlayBytes, 0);
});

test("snapshot chunks fail when a forked disk overlay object is missing", async () => {
	const snapshot = fixture();
	snapshot.disks[0] = { ...snapshot.disks[0]!, overlay: new Map([[0, new Uint8Array(4096)]]) };
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const written = await writeSnapshotChunks(store, snapshot);
	await store.delete(written.manifest.disks[0]!.overlayKey!);
	await assert.rejects(readSnapshotChunks(store, written.key), /is missing/);
});

test("snapshot chunks accept shared memory by copying digest input", async () => {
	const shared = fixture();
	const memory = new Uint8Array(new SharedArrayBuffer(shared.memory.byteLength));
	memory.set(shared.memory);
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const written = await writeSnapshotChunks(store, { ...shared, memory });
	const loaded = await readSnapshotChunks(store, written.key);
	assert.deepEqual(loaded.memory, shared.memory);
	assert.deepEqual(loaded.input, shared.input);
});

test("bounded parallel snapshot chunk IO preserves chunk order and validates concurrency", async () => {
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const written = await writeSnapshotChunks(store, fixture(), { concurrency: 8 });
	assert.deepEqual(written.manifest.chunks.map((chunk) => chunk.index), [0, 2]);
	const loaded = await readSnapshotChunks(store, written.key, { concurrency: 8 });
	assert.deepEqual(loaded.memory, fixture().memory);
	await assert.rejects(writeSnapshotChunks(store, fixture(), { concurrency: 0 }), /concurrency/);
	await assert.rejects(readSnapshotChunks(store, written.key, { concurrency: 33 }), /concurrency/);
});

test("missing and malformed snapshot objects fail strictly", async () => {
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	await assert.rejects(readSnapshotChunks(store, `sha256:${"0".repeat(64)}`), /chunk sha256:0+ is missing/);
	const written = await writeSnapshotChunks(store, fixture());
	const manifestKey = written.manifest.chunks[0]!.key;
	await store.delete(manifestKey);
	await assert.rejects(readSnapshotChunks(store, written.key), /is missing/);
});

test("snapshot manifest validation rejects malformed input strictly", () => {
	const valid = validateSnapshotChunkManifest({
		schemaVersion: 1,
		snapshotVersion: 1,
		fingerprint: "kernel",
		cpus: 1,
		memory64: false,
		memoryBytes: 2 * C,
		freeBytes: 0,
		monotonicMs: 0,
		consoleSize: 0,
		inputBytes: 0,
		chunks: [{ index: 1, key: `sha256:${"a".repeat(64)}` }],
		disks: [],
		devices: {},
	});
	assert.equal(valid.chunks[0]!.index, 1);
	const key = `sha256:${"b".repeat(64)}`;
	const base = { ...valid, chunks: [{ index: 0, key }] } as Record<string, unknown>;
	for (const bad of [
		{ ...base, extra: true },
		{ ...base, memoryBytes: C + 1 },
		{ ...base, freeBytes: 3 * C },
		{ ...base, inputBytes: 1 },
		{ ...base, inputBytes: 0, inputKey: key },
		{ ...base, chunks: [{ index: 2, key }] },
		{ ...base, chunks: [{ index: 0, key }, { index: 0, key }] },
		{ ...base, chunks: [{ index: 0, key, extra: 1 }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlay: {} }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlayKey: "bad", overlayBytes: 4 }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlayKey: key }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlayBytes: 4 }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, extra: true }] },
	]) assert.throws(() => validateSnapshotChunkManifest(bad), ChunkManifestError);
	assert.deepEqual(validateSnapshotChunkManifest({
		...base,
		disks: [{ name: "root", identity: "id", gen: 0, overlayKey: key, overlayBytes: 4 }],
	}).disks[0], { name: "root", identity: "id", gen: 0, overlayKey: key, overlayBytes: 4 });
});
