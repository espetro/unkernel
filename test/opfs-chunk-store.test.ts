// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Model tests for the OPFS chunk-store backend. The fake File System API
// implements the createWritable visibility contract (nothing is visible in
// the file until close), so conformance and torn-write behavior are testable
// in Node without pretending that this is browser performance validation.
//
//   node --test test/opfs-chunk-store.test.ts

import assert from "node:assert/strict";
import test from "node:test";
import { ChunkStore, ChunkStoreIntegrityError, readChunked, writeChunkedParts } from "../js/core/chunk-store.ts";
import { OpfsChunkStoreBackend } from "../js/web/chunk-store-opfs.ts";
import type { OpfsDirHandle, OpfsFileHandle, OpfsWritableFileStream } from "../js/web/opfs.ts";

const HEADER_BYTES = 16;

const named = (name: string, message: string) => Object.assign(new Error(message), { name });

function patterned(bytes: number, seed = 0): Uint8Array {
	const out = new Uint8Array(bytes);
	let x = (seed + 1) >>> 0;
	for (let i = 0; i < bytes; i++) {
		x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
		out[i] = x >>> 24;
	}
	return out;
}

class FakeFileHandle implements OpfsFileHandle {
	readonly kind = "file" as const;
	data = new Uint8Array(0);

	async getFile(): Promise<File> {
		return new File([this.data.slice()], "chunk");
	}

	async createWritable(): Promise<OpfsWritableFileStream> {
		let temp = new Uint8Array(0);
		let open = true;
		return {
			write: async (data) => {
				if (!open) throw named("InvalidStateError", "closed");
				const next = new Uint8Array(temp.byteLength + data.byteLength);
				next.set(temp, 0);
				next.set(data, temp.byteLength);
				temp = next;
			},
			close: async () => {
				if (!open) throw named("InvalidStateError", "closed");
				this.data = temp;
				open = false;
			},
			abort: async () => {
				open = false;
			},
		};
	}
}

class FakeDirHandle implements OpfsDirHandle {
	readonly kind = "directory" as const;
	readonly children = new Map<string, FakeDirHandle | FakeFileHandle>();

	async getDirectoryHandle(name: string, o: { create?: boolean } = {}): Promise<FakeDirHandle> {
		const existing = this.children.get(name);
		if (existing instanceof FakeDirHandle) return existing;
		if (existing) throw named("TypeMismatchError", `${name}: not a directory`);
		if (!o.create) throw named("NotFoundError", `${name}: not found`);
		const created = new FakeDirHandle();
		this.children.set(name, created);
		return created;
	}

	async getFileHandle(name: string, o: { create?: boolean } = {}): Promise<FakeFileHandle> {
		const existing = this.children.get(name);
		if (existing instanceof FakeFileHandle) return existing;
		if (existing) throw named("TypeMismatchError", `${name}: not a file`);
		if (!o.create) throw named("NotFoundError", `${name}: not found`);
		const created = new FakeFileHandle();
		this.children.set(name, created);
		return created;
	}

	async removeEntry(name: string): Promise<void> {
		if (!this.children.delete(name)) throw named("NotFoundError", `${name}: not found`);
	}

	async *keys(): AsyncIterable<string> {
		for (const key of this.children.keys()) yield key;
	}
}

function storedFile(parent: FakeDirHandle, id: string, key: string): FakeFileHandle {
	const hex = key.slice("sha256:".length);
	const base = parent.children.get(id);
	assert.ok(base instanceof FakeDirHandle);
	const fanout = base.children.get(hex.slice(0, 2));
	assert.ok(fanout instanceof FakeDirHandle);
	const file = fanout.children.get(hex.slice(2));
	assert.ok(file instanceof FakeFileHandle);
	return file;
}

test("OPFS chunks round-trip, deduplicate and report content-byte usage", async () => {
	const backend = new OpfsChunkStoreBackend("test", { dir: new FakeDirHandle() });
	const store = new ChunkStore(backend);
	const data = patterned(1024 * 1024 + 123, 2);
	const first = await writeChunkedParts(store, [data], { chunkSize: 256 * 1024 });
	assert.equal(first.stats.chunksWritten, 5);
	assert.deepEqual(await backend.usage(), { chunks: 5, bytes: data.byteLength });
	assert.deepEqual(await readChunked(store, first.manifest), data);
	const second = await writeChunkedParts(store, [data], { chunkSize: 256 * 1024 });
	assert.equal(second.stats.chunksReused, 5);
	assert.equal(second.stats.bytesWritten, 0);
	assert.deepEqual(second.manifest, first.manifest);
});

test("OPFS chunks copy input and output bytes", async () => {
	const parent = new FakeDirHandle();
	const backend = new OpfsChunkStoreBackend("copies", { dir: parent });
	const store = new ChunkStore(backend);
	const input = patterned(128, 3);
	const { key } = await store.put(input);
	assert.equal(storedFile(parent, "copies", key).data.byteLength, input.byteLength + HEADER_BYTES);
	input.fill(255);
	const first = await store.get(key);
	assert.deepEqual([...first], [...patterned(128, 3)]);
	first.fill(0);
	assert.deepEqual(await store.get(key), patterned(128, 3));
});

test("a torn OPFS chunk is missing, ignored by usage and repaired by a later put", async () => {
	const parent = new FakeDirHandle();
	const backend = new OpfsChunkStoreBackend("torn", { dir: parent });
	const store = new ChunkStore(backend);
	const data = patterned(1024, 4);
	const { key } = await store.put(data);
	const file = storedFile(parent, "torn", key);
	file.data = file.data.slice(0, file.data.length - 1);
	assert.equal(await backend.has(key), false);
	assert.equal(await backend.get(key), undefined);
	assert.deepEqual(await backend.usage(), { chunks: 0, bytes: 0 });
	await backend.put(key, data);
	assert.deepEqual(await store.get(key), data);
	assert.deepEqual(await backend.usage(), { chunks: 1, bytes: data.byteLength });
});

test("a full-length corrupt OPFS chunk remains visible enough for digest verification to fail", async () => {
	const parent = new FakeDirHandle();
	const backend = new OpfsChunkStoreBackend("corrupt", { dir: parent });
	const store = new ChunkStore(backend);
	const data = patterned(256, 5);
	const { key } = await store.put(data);
	const file = storedFile(parent, "corrupt", key);
	file.data[HEADER_BYTES]! ^= 1;
	assert.equal(await backend.has(key), true);
	await assert.rejects(store.get(key), ChunkStoreIntegrityError);
});

test("concurrent OPFS puts of the same content commit one valid chunk", async () => {
	const backend = new OpfsChunkStoreBackend("race", { dir: new FakeDirHandle() });
	const store = new ChunkStore(backend);
	const data = patterned(4096, 6);
	await Promise.all(Array.from({ length: 8 }, () => store.put(data)));
	assert.deepEqual(await backend.usage(), { chunks: 1, bytes: data.byteLength });
});

test("OPFS chunk-store ids are one safe directory segment", () => {
	for (const id of ["", "../chunks", "a/b", ".", ".."]) assert.throws(() => new OpfsChunkStoreBackend(id), /safe filename/);
});
