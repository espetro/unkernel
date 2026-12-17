// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Conformance and strict-format tests for the content-addressed chunk-store
// port. The same behavioral suite runs against memory and file backends;
// object/cloud adapters should reuse these cases before being trusted for
// snapshots or disk generations.
//
//   node --test test/chunk-store.test.ts

import assert from "node:assert/strict";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	CHUNK_STORE_SCHEMA_VERSION,
	ChunkManifestError,
	ChunkStore,
	ChunkStoreIntegrityError,
	ChunkStoreKeyError,
	ChunkStoreMissingError,
	MemoryChunkStoreBackend,
	readChunked,
	readChunkedParts,
	validateChunkManifest,
	writeChunkedParts,
	type ChunkStoreBackend,
} from "../js/core/chunk-store.ts";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";

function patterned(bytes: number, seed = 0): Uint8Array {
	const out = new Uint8Array(bytes);
	let x = (seed + 1) >>> 0;
	for (let i = 0; i < bytes; i++) {
		x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
		out[i] = x >>> 24;
	}
	return out;
}

function split(data: Uint8Array, sizes: number[]): Uint8Array[] {
	const parts: Uint8Array[] = [];
	let at = 0;
	for (const size of sizes) {
		if (at >= data.byteLength) break;
		parts.push(data.subarray(at, Math.min(data.byteLength, at + size)));
		at += size;
	}
	if (at < data.byteLength) parts.push(data.subarray(at));
	return parts;
}

async function* asyncParts(parts: Uint8Array[]): AsyncGenerator<Uint8Array> {
	for (const part of parts) yield part;
}

async function conformance(name: string, make: () => Promise<{ backend: ChunkStoreBackend; cleanup?: () => Promise<void> }>) {
	test(`${name}: put/get verifies content and copies bytes`, async () => {
		const { backend, cleanup } = await make();
		try {
			const store = new ChunkStore(backend);
			const input = patterned(128, 1);
			const put = await store.put(input);
			assert.match(put.key, /^sha256:[0-9a-f]{64}$/);
			input.fill(255);
			const first = await store.get(put.key);
			assert.deepEqual([...first.slice(0, 8)], [...patterned(8, 1)]);
			first.fill(0);
			assert.notDeepEqual(await store.get(put.key), first);
			assert.equal(await store.has(put.key), true);
		} finally {
			await cleanup?.();
		}
	});

	test(`${name}: chunked objects round-trip and repeated chunks deduplicate`, async () => {
		const { backend, cleanup } = await make();
		try {
			const store = new ChunkStore(backend);
			const data = patterned(1024 * 1024 + 123, 2);
			const first = await writeChunkedParts(store, split(data, [1, 4096, 65537, 128]), { chunkSize: 256 * 1024 });
			assert.equal(first.manifest.bytes, data.byteLength);
			assert.equal(first.manifest.chunks.length, 5);
			assert.equal(first.stats.chunksWritten, 5);
			assert.equal(first.stats.bytesWritten, data.byteLength);
			assert.deepEqual(await backend.usage?.(), { chunks: 5, bytes: data.byteLength });
			assert.deepEqual(await readChunked(store, first.manifest), data);
			const second = await writeChunkedParts(store, asyncParts(split(data, [999, 3, 128_000])), { chunkSize: 256 * 1024 });
			assert.equal(second.stats.chunksReused, 5);
			assert.equal(second.stats.bytesWritten, 0);
			assert.deepEqual(second.manifest, first.manifest);
		} finally {
			await cleanup?.();
		}
	});

	test(`${name}: corrupted stored bytes fail digest verification`, async () => {
		const { backend, cleanup } = await make();
		try {
			const store = new ChunkStore(backend);
			const { key } = await store.put(new Uint8Array([1, 2, 3]));
			if (backend instanceof MemoryChunkStoreBackend) {
				backend.chunks.set(key, new Uint8Array([1, 2, 4]));
			} else {
				await backend.delete?.(key);
				await backend.put(key, new Uint8Array([1, 2, 4]));
			}
			await assert.rejects(store.get(key), ChunkStoreIntegrityError);
		} finally {
			await cleanup?.();
		}
	});
}

await conformance("memory backend", async () => ({ backend: new MemoryChunkStoreBackend() }));
await conformance("file backend", async () => {
	const dir = await mkdtemp(join(tmpdir(), "unkernel-chunks-"));
	return { backend: new FileChunkStoreBackend(dir), cleanup: () => rm(dir, { recursive: true, force: true }) };
});

test("the empty object has a valid empty manifest", async () => {
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const result = await writeChunkedParts(store, []);
	assert.deepEqual(result.manifest, { schemaVersion: CHUNK_STORE_SCHEMA_VERSION, chunkSize: 1024 * 1024, bytes: 0, chunks: [] });
	assert.equal((await readChunked(store, result.manifest)).byteLength, 0);
});

test("missing chunks and invalid keys have deterministic errors", async () => {
	const store = new ChunkStore(new MemoryChunkStoreBackend());
	const missing = `sha256:${"0".repeat(64)}`;
	await assert.rejects(store.get(missing), ChunkStoreMissingError);
	await assert.rejects(store.get("../bad"), ChunkStoreKeyError);
	await assert.rejects(store.get("sha256:zz"), ChunkStoreKeyError);
});

test("manifest validation rejects malformed and extended input strictly", async () => {
	const key = `sha256:${"a".repeat(64)}`;
	const valid = { schemaVersion: 1, chunkSize: 4, bytes: 5, chunks: [{ key, bytes: 4 }, { key, bytes: 1 }] };
	assert.deepEqual(validateChunkManifest(valid), valid);
	const cases: Array<[unknown, string]> = [
		[null, "not an object"],
		[{ ...valid, schemaVersion: 2 }, "schemaVersion"],
		[{ ...valid, extra: true }, "unknown manifest field"],
		[{ ...valid, chunks: valid.chunks.slice(1) }, "chunk count"],
		[{ ...valid, chunks: [{ key, bytes: 3 }, { key, bytes: 1 }] }, "expected 4"],
		[{ ...valid, chunks: [{ key: "sha256:zz", bytes: 4 }, { key, bytes: 1 }] }, "invalid key"],
		[{ ...valid, chunks: [{ key, bytes: 4, extra: 1 }, { key, bytes: 1 }] }, "unknown field"],
	];
	for (const [input, message] of cases) assert.throws(() => validateChunkManifest(input), (error: unknown) => error instanceof ChunkManifestError && String(error).includes(message));
});

test("readChunkedParts rejects missing data before yielding later chunks", async () => {
	const backend = new MemoryChunkStoreBackend();
	const store = new ChunkStore(backend);
	const data = patterned(8, 3);
	const written = await writeChunkedParts(store, [data], { chunkSize: 4 });
	backend.chunks.delete(written.manifest.chunks[1]!.key);
	const iterator = readChunkedParts(store, written.manifest)[Symbol.asyncIterator]();
	assert.equal((await iterator.next()).value?.byteLength, 4);
	await assert.rejects(iterator.next(), ChunkStoreMissingError);
});



test("file backend accepts synchronous durability mode", async () => {
	const dir = await mkdtemp(join(tmpdir(), "unkernel-chunks-sync-"));
	try {
		const store = new ChunkStore(new FileChunkStoreBackend(dir, "sync-file-test", { sync: true }));
		const data = new Uint8Array(1024).fill(7);
		const { key } = await store.put(data);
		assert.deepEqual(await store.get(key), data);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file backend concurrent puts of the same content commit one chunk", async () => {
	const dir = await mkdtemp(join(tmpdir(), "unkernel-chunks-race-"));
	try {
		const backend = new FileChunkStoreBackend(dir);
		const store = new ChunkStore(backend);
		const data = patterned(4096, 9);
		await Promise.all(Array.from({ length: 8 }, () => store.put(data)));
		assert.deepEqual(await backend.usage(), { chunks: 1, bytes: data.byteLength });
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file backend writes fanout chunks atomically without temporary leftovers", async () => {
	const dir = await mkdtemp(join(tmpdir(), "unkernel-chunks-files-"));
	try {
		const backend = new FileChunkStoreBackend(dir);
		const store = new ChunkStore(backend);
		const data = patterned(8192, 4);
		const written = await writeChunkedParts(store, [data], { chunkSize: 1024 });
		assert.equal(written.stats.chunksWritten, 8);
		assert.equal((await readChunked(store, written.manifest)).byteLength, data.byteLength);
		const fanout = await readdir(dir);
		assert.ok(fanout.length > 1, "chunks should be split across fanout directories when digests differ");
		for (const sub of fanout) assert.deepEqual((await readdir(join(dir, sub))).filter((x) => x.endsWith(".tmp")), []);
		await store.delete(written.manifest.chunks[0]!.key);
		await assert.rejects(store.get(written.manifest.chunks[0]!.key), ChunkStoreMissingError);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});
