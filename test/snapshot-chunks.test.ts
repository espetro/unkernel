// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ChunkManifestError, ChunkStore, MemoryChunkStoreBackend } from "../js/core/chunk-store.ts";
import { SNAPSHOT_MEMORY_CHUNK_BYTES, readSnapshotChunks, validateSnapshotChunkManifest, writeSnapshotChunks } from "../js/core/chunk-store-snapshot.ts";
import type { KernelSnapshot } from "../js/core/snapshot.ts";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";
import { readCliSnapshotChunks, writeCliSnapshotChunks } from "../js/node/snapshot-chunks-cli.ts";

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

test("compressed snapshot chunks preserve forked disk overlays exactly", async () => {
	const snapshot = fixture();
	const nonzero = new Uint8Array(4096);
	nonzero.fill(7);
	snapshot.disks[0] = { ...snapshot.disks[0]!, overlay: new Map([[5, nonzero]]) };
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const written = await writeSnapshotChunks(store, snapshot, { compression: "deflate", concurrency: 2 });
	const disk = written.manifest.disks[0]!;
	assert.equal(written.manifest.schemaVersion, 2);
	assert.ok(written.stats.compressedMemoryChunks > 0);
	assert.equal(written.stats.overlayObjects, 1);
	assert.equal(disk.overlayBytes, 4108);
	assert.equal(disk.overlayEncoding, "deflate");
	assert.equal(written.stats.compressedOverlayObjects, 1);
	assert.ok(written.stats.overlayPayloadBytes < written.stats.overlayBytes, `${written.stats.overlayPayloadBytes} should compress below ${written.stats.overlayBytes}`);
	assert.equal(written.stats.writtenOverlayBytes, written.stats.overlayPayloadBytes);
	const loaded = await readSnapshotChunks(store, written.key, { concurrency: 2 });
	assert.deepEqual(loaded.disks[0]!.overlay?.get(5), nonzero);
	assert.deepEqual(loaded.memory, snapshot.memory);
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


async function deflateForTest(bytes: Uint8Array): Promise<Uint8Array> {
	const stream = new Blob([bytes as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new CompressionStream("deflate") as unknown as ReadableWritablePair<Uint8Array, Uint8Array>);
	return new Uint8Array(await new Response(stream).arrayBuffer());
}

test("deflate-compressed chunks shrink compressible memory and round-trip exactly", async () => {
	const backend = new MemoryChunkStoreBackend();
	const store = new ChunkStore(backend);
	const written = await writeSnapshotChunks(store, fixture(), { compression: "deflate", concurrency: 2 });
	assert.equal(written.manifest.schemaVersion, 2);
	assert.equal(written.stats.compressedMemoryChunks, 2);
	assert.equal(written.stats.memoryPayloadBytes, written.manifest.chunks.reduce((n, chunk) => n + backend.chunks.get(chunk.key)!.byteLength, 0));
	assert.ok(written.stats.memoryPayloadBytes < 1024, `payload ${written.stats.memoryPayloadBytes} should be far below two raw chunks`);
	assert.equal(written.manifest.chunks.every((chunk) => chunk.encoding === "deflate"), true);
	const loaded = await readSnapshotChunks(store, written.key, { concurrency: 2 });
	assert.deepEqual(loaded.memory, fixture().memory);
	assert.deepEqual(loaded.input, fixture().input);

	const second = await writeSnapshotChunks(store, fixture(), { compression: "deflate" });
	assert.equal(second.stats.reusedMemoryChunks, 2);
	assert.equal(second.stats.writtenMemoryBytes, 0);
});

test("deflate compression covers forked disk overlays exactly", async () => {
	const snapshot = fixture();
	const compressible = new Uint8Array(4096).fill(1);
	snapshot.disks[0] = { ...snapshot.disks[0]!, overlay: new Map([[3, compressible]]) };
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const written = await writeSnapshotChunks(store, snapshot, { compression: "deflate", concurrency: 2 });
	const disk = written.manifest.disks[0]!;
	assert.equal(written.manifest.schemaVersion, 2);
	assert.equal(disk.overlayEncoding, "deflate");
	assert.equal(disk.overlayBytes, 4108);
	assert.equal(written.stats.compressedOverlayObjects, 1);
	assert.ok(written.stats.overlayPayloadBytes < written.stats.overlayBytes, `${written.stats.overlayPayloadBytes} should compress below ${written.stats.overlayBytes}`);
	assert.equal(written.stats.writtenOverlayBytes, written.stats.overlayPayloadBytes);
	const loaded = await readSnapshotChunks(store, written.key, { concurrency: 2 });
	assert.deepEqual(loaded.disks[0]!.overlay!.get(3), compressible);
});

test("large compression probes preserve compressible and incompressible overlay decisions", async () => {
	const deterministic = new Uint8Array(1048576);
	for (let at = 0, counter = 0; at < deterministic.byteLength; counter += 1) {
		const digest = createHash("sha256").update(`snapshot-compression-probe-${counter}`).digest();
		at += digest.copy(deterministic.subarray(at, Math.min(deterministic.byteLength, at + 32)), 0, 0, Math.min(32, deterministic.byteLength - at));
	}
	const writeOverlay = async (fill: (block: number) => Uint8Array) => {
		const snapshot = fixture(1);
		const overlay = new Map<number, Uint8Array>();
		for (let block = 0; block < 256; block += 1) overlay.set(block, fill(block));
		snapshot.disks[0] = { ...snapshot.disks[0]!, overlay };
		const store = new ChunkStore(new MemoryChunkStoreBackend());
		return writeSnapshotChunks(store, snapshot, { compression: "deflate" });
	};
	const compressible = await writeOverlay(() => new Uint8Array(4096).fill(7));
	assert.equal(compressible.stats.compressedOverlayObjects, 1);
	assert.ok(compressible.stats.overlayPayloadBytes < compressible.stats.overlayBytes / 2);
	const incompressible = await writeOverlay((block) => deterministic.subarray(block * 4096, (block + 1) * 4096));
	assert.equal(incompressible.stats.compressedOverlayObjects, 0);
	assert.equal(incompressible.stats.overlayPayloadBytes, incompressible.stats.overlayBytes);
});

test("compression probes still compress high-entropy repeated memory", async () => {
	const snapshot = fixture(2);
	const block = new Uint8Array(4096);
	for (let at = 0, counter = 0; at < block.byteLength; counter += 1) {
		const digest = createHash("sha256").update(`snapshot-repeated-memory-${counter}`).digest();
		const target = block.subarray(at, Math.min(block.byteLength, at + 32));
		at += digest.copy(target, 0, 0, target.byteLength);
	}
	for (let at = 0; at < C; at += block.byteLength) snapshot.memory.set(block, at);
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const written = await writeSnapshotChunks(store, snapshot, { compression: "deflate" });
	assert.equal(written.manifest.chunks.find((chunk) => chunk.index === 0)?.encoding, "deflate");
	assert.ok(written.stats.memoryPayloadBytes < C, `payload ${written.stats.memoryPayloadBytes} should compress repeated memory`);
	const loaded = await readSnapshotChunks(store, written.key);
	assert.deepEqual(loaded.memory, snapshot.memory);
});

test("incompressible chunks stay raw and schema-1 compatible even when compression is requested", async () => {
	const snapshot = fixture();
	let seed = 0x12345678;
	for (const base of [0, 2 * C]) {
		for (let i = 0; i < C; i++) {
			seed = (seed * 1664525 + 1013904223) >>> 0;
			snapshot.memory[base + i] = seed >>> 24;
		}
	}
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const written = await writeSnapshotChunks(store, snapshot, { compression: "deflate" });
	assert.equal(written.manifest.schemaVersion, 1);
	assert.equal(written.stats.compressedMemoryChunks, 0);
	assert.equal(written.manifest.chunks.find((chunk) => chunk.index === 0)?.encoding, undefined);
	assert.deepEqual((await readSnapshotChunks(store, written.key)).memory, snapshot.memory);
});

test("compressed payload validation rejects overflow and corrupt deflate data", async () => {
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const oversized = await store.put(await deflateForTest(new Uint8Array(C + 1)));
	const manifest = {
		schemaVersion: 2,
		snapshotVersion: 1,
		fingerprint: "kernel",
		cpus: 1,
		memory64: false,
		memoryBytes: C,
		freeBytes: 0,
		monotonicMs: 0,
		consoleSize: 0,
		inputBytes: 0,
		chunks: [{ index: 0, key: oversized.key, encoding: "deflate" }],
		disks: [],
		devices: {},
	};
	const key = (await store.put(new TextEncoder().encode(JSON.stringify(manifest)))).key;
	await assert.rejects(readSnapshotChunks(store, key), /decompresses beyond/);

	const truncated = await store.put((await deflateForTest(new Uint8Array(C))).slice(0, 5));
	const corruptKey = (await store.put(new TextEncoder().encode(JSON.stringify({ ...manifest, chunks: [{ index: 0, key: truncated.key, encoding: "deflate" }] })))).key;
	await assert.rejects(readSnapshotChunks(store, corruptKey), /deflate|decompresses/);

	const disk = { name: "root", identity: "id", gen: 0, overlayBytes: 4, overlayEncoding: "deflate" };
	const oversizedOverlay = await store.put(await deflateForTest(new Uint8Array(5)));
	const oversizedOverlayKey = (await store.put(new TextEncoder().encode(JSON.stringify({ ...manifest, chunks: [], disks: [{ ...disk, overlayKey: oversizedOverlay.key }] })))).key;
	await assert.rejects(readSnapshotChunks(store, oversizedOverlayKey), /decompresses beyond/);
	const truncatedOverlay = await store.put((await deflateForTest(new Uint8Array(4))).slice(0, 5));
	const corruptOverlayKey = (await store.put(new TextEncoder().encode(JSON.stringify({ ...manifest, chunks: [], disks: [{ ...disk, overlayKey: truncatedOverlay.key }] })))).key;
	await assert.rejects(readSnapshotChunks(store, corruptOverlayKey), /deflate|decompresses|invalid/);
});

test("CLI checkpoint helpers commit latest only after a complete manifest", async () => {
	const dir = await mkdtemp(join(tmpdir(), "unkernel-cli-snapshot-chunks-"));
	try {
		const first = await writeCliSnapshotChunks(dir, fixture());
		assert.equal((await readFile(join(dir, "latest"), "utf8")).trim(), first.key);
		const latest = await readCliSnapshotChunks(dir);
		assert.equal(latest.fingerprint, "test-kernel");
		assert.deepEqual(latest.memory, fixture().memory);

		const changed = fixture();
		changed.monotonicMs += 1;
		changed.memory[0] = 99;
		const second = await writeCliSnapshotChunks(dir, changed);
		assert.notEqual(second.key, first.key);
		assert.equal((await readFile(join(dir, "latest"), "utf8")).trim(), second.key);
		assert.equal((await readCliSnapshotChunks(dir)).monotonicMs, changed.monotonicMs);
		assert.equal((await readCliSnapshotChunks(dir, first.key)).monotonicMs, fixture().monotonicMs);

		const compressed = await writeCliSnapshotChunks(dir, fixture(), { compression: "deflate" });
		assert.equal(compressed.manifest.schemaVersion, 2);
		assert.ok(compressed.stats.compressedMemoryChunks > 0);
		assert.deepEqual((await readCliSnapshotChunks(dir)).memory, fixture().memory);

		await assert.rejects(writeCliSnapshotChunks(dir, fixture(), { signal: AbortSignal.abort() }), /aborted|abort/i);
		assert.equal((await readFile(join(dir, "latest"), "utf8")).trim(), compressed.key, "an aborted commit is not visible as latest");
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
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
	const compressed = validateSnapshotChunkManifest({ ...valid, schemaVersion: 2, chunks: [{ index: 1, key: `sha256:${"a".repeat(64)}`, encoding: "deflate" }] });
	assert.equal(compressed.chunks[0]?.encoding, "deflate");
	const compressedOverlay = validateSnapshotChunkManifest({ ...valid, schemaVersion: 2, disks: [{ name: "root", identity: "id", gen: 0, overlayKey: `sha256:${"a".repeat(64)}`, overlayBytes: 4, overlayEncoding: "deflate" }] });
	assert.equal(compressedOverlay.disks[0]?.overlayEncoding, "deflate");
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
		{ ...base, chunks: [{ index: 0, key, encoding: "deflate" }] },
		{ ...base, schemaVersion: 2, inputEncoding: "deflate" },
		{ ...base, schemaVersion: 2, chunks: [{ index: 0, key, encoding: "gzip" }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlay: {} }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlayKey: "bad", overlayBytes: 4 }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlayKey: key }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlayBytes: 4 }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, extra: true }] },
		{ ...base, disks: [{ name: "root", identity: "id", gen: 0, overlayEncoding: "deflate" }] },
		{ ...base, schemaVersion: 2, disks: [{ name: "root", identity: "id", gen: 0, overlayEncoding: "deflate" }] },
		{ ...base, schemaVersion: 2, disks: [{ name: "root", identity: "id", gen: 0, overlayKey: key, overlayBytes: 4, overlayEncoding: "gzip" }] },

	]) assert.throws(() => validateSnapshotChunkManifest(bad), ChunkManifestError);
	assert.deepEqual(validateSnapshotChunkManifest({
		...base,
		disks: [{ name: "root", identity: "id", gen: 0, overlayKey: key, overlayBytes: 4 }],
	}).disks[0], { name: "root", identity: "id", gen: 0, overlayKey: key, overlayBytes: 4 });
});
