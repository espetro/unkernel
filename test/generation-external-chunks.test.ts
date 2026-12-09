// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Focused tests for generation catalogs bound to an external chunk store:
// split-brain reopen refusal, branch composition and ownership-checked external GC.
//
//   node --test test/generation-external-chunks.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CowDisk } from "../js/core/block.ts";
import { ChunkStore, MemoryChunkStoreBackend } from "../js/core/chunk-store.ts";
import { HttpChunkStoreBackend } from "../js/core/chunk-store-http.ts";
import { encodeKwsparse } from "../js/core/kwsparse.ts";
import { scanFileChunkStoreEntries } from "../js/node/chunk-store-file.ts";
import { collectFileOverlayGenerationGarbage, deleteFileOverlayGeneration, flattenFileOverlayGenerationChain, forkFileOverlayGeneration, listFileOverlayGenerations } from "../js/node/file-overlay-generations.ts";
import { openFileGenerationDataDisk } from "../js/node/generation-disk.ts";

const BLOCK = 4096;
const STORE_ID = "test-external-chunks";

function fill(byte: number): Uint8Array {
	return new Uint8Array(BLOCK).fill(byte);
}

function templateBytes(): Uint8Array {
	return encodeKwsparse({
		size: 8 * BLOCK,
		blocks: [
			[0, fill(1)],
			[2, fill(2)],
		],
	});
}

async function readBlock(disk: CowDisk, block: number): Promise<Uint8Array> {
	const out = new Uint8Array(BLOCK);
	await disk.read(block * BLOCK, [out]);
	return out;
}

async function tempdir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "unkernel-external-chunks-"));
}

function memoryStore(backend: MemoryChunkStoreBackend): ChunkStore {
	return new ChunkStore(backend);
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
	const parts: Buffer[] = [];
	for await (const part of req) parts.push(part as Buffer);
	return Buffer.concat(parts);
}

async function closeServer(server: Server): Promise<void> {
	server.closeAllConnections();
	await new Promise<void>((resolve) => server.close(() => resolve()));
}

async function httpStore(): Promise<{ backend: HttpChunkStoreBackend; objects: Map<string, Buffer>; close: () => Promise<void> }> {
	const objects = new Map<string, Buffer>();
	const server = createServer((req: IncomingMessage, res: ServerResponse) => {
		void (async () => {
			const url = new URL(req.url ?? "/", "http://fixture.invalid");
			if (req.method === "GET" && url.searchParams.get("list-type") === "2") {
				const prefix = url.searchParams.get("prefix") ?? "";
				const entries = [...objects.entries()].filter(([key]) => key.startsWith(prefix)).sort(([a], [b]) => a < b ? -1 : 1);
				const xml = `<ListBucketResult>${entries.map(([key, data]) => `<Contents><Key>${key}</Key><Size>${data.byteLength}</Size></Contents>`).join("")}<IsTruncated>false</IsTruncated></ListBucketResult>`;
				res.statusCode = 200;
				res.end(xml);
				return;
			}
			const key = decodeURIComponent(url.pathname.slice("/bucket/".length));
			if (req.method === "PUT") {
				objects.set(key, await readBody(req));
				res.statusCode = 200;
				res.end();
				return;
			}
			if (req.method === "DELETE") {
				res.statusCode = objects.delete(key) ? 204 : 404;
				res.end();
				return;
			}
			if (req.method === "HEAD") {
				res.statusCode = objects.has(key) ? 200 : 404;
				res.end();
				return;
			}
			if (req.method === "GET") {
				const data = objects.get(key);
				res.statusCode = data ? 200 : 404;
				res.end(data);
				return;
			}
			res.statusCode = 405;
			res.end();
		})().catch(() => {
			if (!res.headersSent) res.statusCode = 500;
			res.end();
		});
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", resolve);
	});
	const port = (server.address() as AddressInfo).port;
	return { backend: new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/bucket`, prefix: "objects", listObjects: true }), objects, close: () => closeServer(server) };
}

test("an external chunk catalog persists bytes outside .chunks and refuses split-brain reopen", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const first = await openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: backend, chunkStoreId: STORE_ID, log: () => {} });
		await first.disk.write(3 * BLOCK, [fill(7)]);
		await first.close();
		assert.equal((await scanFileChunkStoreEntries(join(dir, ".chunks"))).entries.length, 0);
		assert.equal((await backend.usage()).chunks > 0, true);

		const reopened = await openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: memoryStore(backend), chunkStoreId: STORE_ID, log: () => {} });
		assert.deepEqual(await readBlock(reopened.disk, 3), fill(7));
		await reopened.close();

		await assert.rejects(openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} }), /bound to external chunk store/);
		await assert.rejects(openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: memoryStore(backend), chunkStoreId: "another-store", log: () => {} }), /bound to external chunk store/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("forks and data-disk opens compose with the catalog-bound external store", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const opts = { chunkStore: memoryStore(backend), chunkStoreId: STORE_ID };
		const main = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		await main.disk.write(3 * BLOCK, [fill(7)]);
		await main.disk.flush();
		await forkFileOverlayGeneration(dir, main.chain, "child", { lock: main.lock, ...opts });
		await main.close();

		const child = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "child", ...opts, log: () => {} });
		assert.deepEqual(await readBlock(child.disk, 3), fill(7));
		await child.disk.write(3 * BLOCK, [fill(8)]);
		await child.close();

		const parent = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		assert.deepEqual(await readBlock(parent.disk, 3), fill(7));
		await flattenFileOverlayGenerationChain(dir, parent.chain, "flat", { lock: parent.lock, ...opts });
		await parent.close();
		const flat = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "flat", ...opts, log: () => {} });
		assert.deepEqual(await readBlock(flat.disk, 3), fill(7));
		await flat.close();
		const childAgain = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "child", ...opts, log: () => {} });
		assert.deepEqual(await readBlock(childAgain.disk, 3), fill(8));
		await childAgain.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("existing unbound catalogs cannot adopt an external chunk store", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const local = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await local.close();
		await assert.rejects(
			openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: memoryStore(backend), chunkStoreId: STORE_ID, log: () => {} }),
			/no external chunk-store binding/,
		);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("external catalogs require the GC ownership invariant and reject malformed binding metadata", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const opts = { chunkStore: memoryStore(backend), chunkStoreId: STORE_ID };
		const opened = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		await opened.close();
		await assert.rejects(collectFileOverlayGenerationGarbage(dir, { dryRun: true, ...opts }), /externalObjectsOwnedByCatalog/);

		await writeFile(join(dir, "catalog.json"), `${JSON.stringify({ schemaVersion: 1, chunkStore: { kind: "external", id: STORE_ID }, extra: true })}\n`);
		await assert.rejects(listFileOverlayGenerations(dir), /unknown catalog metadata field/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("external catalog GC reclaims unreferenced chunks only with the ownership invariant", async () => {
	const dir = await tempdir();
	const http = await httpStore();
	try {
		const backend = http.backend;
		const opts = { chunkStore: backend, chunkStoreId: STORE_ID };
		const main = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		await main.disk.write(3 * BLOCK, [fill(7)]);
		await main.disk.flush();
		await forkFileOverlayGeneration(dir, main.chain, "child", { lock: main.lock, ...opts });
		await main.close();

		const child = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "child", ...opts, log: () => {} });
		await child.disk.write(3 * BLOCK, [fill(8)]);
		await child.close();
		await deleteFileOverlayGeneration(dir, "child");

		const before = http.objects.size;
		assert.equal((await collectFileOverlayGenerationGarbage(dir, { dryRun: true, externalObjectsOwnedByCatalog: true, ...opts })).unreferencedChunks > 0, true);
		assert.equal(http.objects.size, before);
		const result = await collectFileOverlayGenerationGarbage(dir, { externalObjectsOwnedByCatalog: true, ...opts });
		assert.equal(result.deletedChunks, result.unreferencedChunks);
		assert.equal(result.deletedBytes, result.unreferencedBytes);
		assert.equal(result.deletedChunks > 0, true);
		assert.equal(http.objects.size, before - result.deletedChunks);

		const parent = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		assert.deepEqual(await readBlock(parent.disk, 3), fill(7));
		await parent.close();
	} finally {
		await http.close();
		await rm(dir, { recursive: true, force: true });
	}
});
