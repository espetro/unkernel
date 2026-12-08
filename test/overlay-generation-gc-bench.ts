// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-backed overlay-generation garbage-collection benchmark. It builds a
// sealed chain in which every generation contains one overwritten save (pure
// garbage) and one live save, then measures a strict catalog scan and reclaim
// pass. `--http` uses a loopback S3-list-capable object endpoint for the external-backend path. This is host file/object adapter performance, not cloud throughput or guest kernel I/O.
//
//   node test/overlay-generation-gc-bench.ts [--quick] [--http]

import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { HttpChunkStoreBackend } from "../js/core/chunk-store-http.ts";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";
import { collectFileOverlayGenerationGarbage, createFileOverlayGeneration, deleteFileOverlayGeneration, forkFileOverlayGeneration, openFileOverlayGenerationChain } from "../js/node/file-overlay-generations.ts";

const quick = process.argv.includes("--quick");
const http = process.argv.includes("--http");
const DEPTH = quick ? 8 : 24;
const BLOCKS = quick ? 8 : 64;
const B = 4096;
const id = (i: number) => `gen-${String(i).padStart(3, "0")}`;

async function readBody(req: IncomingMessage): Promise<Buffer> {
	const parts: Buffer[] = [];
	for await (const part of req) parts.push(part as Buffer);
	return Buffer.concat(parts);
}

async function startHttpStore(): Promise<{ backend: HttpChunkStoreBackend; server: Server; objects: Map<string, Buffer> }> {
	const objects = new Map<string, Buffer>();
	const server = createServer((req: IncomingMessage, res: ServerResponse) => {
		void (async () => {
			const url = new URL(req.url ?? "/", "http://bench.invalid");
			if (req.method === "GET" && url.searchParams.get("list-type") === "2") {
				const prefix = url.searchParams.get("prefix") ?? "";
				const entries = [...objects.entries()].filter(([key]) => key.startsWith(prefix)).sort(([a], [b]) => a < b ? -1 : 1);
				res.end(`<ListBucketResult>${entries.map(([key, data]) => `<Contents><Key>${key}</Key><Size>${data.byteLength}</Size></Contents>`).join("")}<IsTruncated>false</IsTruncated></ListBucketResult>`);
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
	return { backend: new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/bucket`, prefix: "objects", listObjects: true }), server, objects };
}

function blocks(v: number): Array<[number, Uint8Array]> {
	return Array.from({ length: BLOCKS }, (_, block) => {
		const data = new Uint8Array(B).fill(v);
		data[1] = block & 0xff;
		return [block, data];
	});
}

const dir = await mkdtemp(join(tmpdir(), "unkernel-overlay-gc-bench-"));
const remote = http ? await startHttpStore() : undefined;
try {
	const catalogOpts = remote ? { chunkStore: remote.backend, chunkStoreId: "overlay-gc-bench-http" } : {};
	const t0 = performance.now();
	await createFileOverlayGeneration(dir, id(0), catalogOpts);
	let chain = await openFileOverlayGenerationChain(dir, id(0), catalogOpts);
	await chain.open("base");
	for (let i = 0; i < DEPTH; i++) {
		// The first save is overwritten in the same generation and becomes
		// collectable. The second remains visible in that immutable generation.
		await chain.save(blocks((i * 2) % 240), []);
		await chain.save(blocks((i * 2 + 1) % 240), []);
		if (i + 1 < DEPTH) {
			chain = await forkFileOverlayGeneration(dir, chain, id(i + 1), catalogOpts);
			await chain.open("base");
		}
	}
	const setupMs = performance.now() - t0;
	const fileBackend = remote ? undefined : new FileChunkStoreBackend(join(dir, ".chunks"));
	const before = fileBackend ? await fileBackend.usage() : { chunks: remote!.objects.size, bytes: [...remote!.objects.values()].reduce((n, data) => n + data.byteLength, 0) };

	const tDry = performance.now();
	const dry = await collectFileOverlayGenerationGarbage(dir, { dryRun: true, externalObjectsOwnedByCatalog: http, ...catalogOpts });
	assert.equal(dry.unreferencedChunks, DEPTH);
	assert.equal(dry.deletedChunks, 0);
	const dryMs = performance.now() - tDry;
	const tGc = performance.now();
	const result = await collectFileOverlayGenerationGarbage(dir, { externalObjectsOwnedByCatalog: http, ...catalogOpts });
	const gcMs = performance.now() - tGc;
	const after = fileBackend ? await fileBackend.usage() : { chunks: remote!.objects.size, bytes: [...remote!.objects.values()].reduce((n, data) => n + data.byteLength, 0) };
	assert.equal(result.deletedChunks, DEPTH);
	assert.equal(after.chunks, DEPTH);

	const tDelete = performance.now();
	await deleteFileOverlayGeneration(dir, id(DEPTH - 1));
	const deleteMs = performance.now() - tDelete;
	console.log(`${http ? "http-object" : "file"} backend; ${DEPTH} generations x ${BLOCKS} blocks/save (${((before.bytes) / 1048576).toFixed(1)} MiB stored before), ${new Date().toISOString().slice(0, 10)}`);
	console.log(`setup ${setupMs.toFixed(1)} ms; dry scan ${dryMs.toFixed(1)} ms; reclaim ${gcMs.toFixed(1)} ms; leaf delete ${deleteMs.toFixed(1)} ms`);
	console.log(`chunks before/after ${before.chunks}/${after.chunks}; bytes before/after ${before.bytes}/${after.bytes}; deleted ${result.deletedChunks} chunks (${result.deletedBytes} bytes)`);
} finally {
	if (remote) {
		remote.server.closeAllConnections();
		await new Promise<void>((resolve) => remote.server.close(() => resolve()));
	}
	await rm(dir, { recursive: true, force: true });
}
