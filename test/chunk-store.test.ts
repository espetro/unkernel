// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Conformance and strict-format tests for the content-addressed chunk-store
// port. The same behavioral suite runs against memory and file backends;
// object/cloud adapters should reuse these cases before being trusted for
// snapshots or disk generations.
//
//   node --test test/chunk-store.test.ts

import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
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
import { HttpChunkStoreBackend, HttpChunkStoreError } from "../js/core/chunk-store-http.ts";
import { sigV4Fetch } from "../js/core/sigv4.ts";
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

async function listed(store: ChunkStore): Promise<Array<{ key: string; bytes: number }>> {
	const out: Array<{ key: string; bytes: number }> = [];
	for await (const entry of store.list()) out.push(entry);
	return out;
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
			const usage = await backend.usage?.();
			if (usage) assert.deepEqual(usage, { chunks: 5, bytes: data.byteLength });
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

interface HttpObjectFixture {
	backend: HttpChunkStoreBackend;
	server: Server;
	objects: Map<string, Buffer>;
	requests: Array<{ method?: string; url?: string; authorization?: string | string[] }>;
	cleanup: () => Promise<void>;
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
	const parts: Buffer[] = [];
	for await (const part of req) parts.push(part as Buffer);
	return Buffer.concat(parts);
}

async function startServer(listener: (req: IncomingMessage, res: ServerResponse) => Promise<void>): Promise<Server> {
	const server = createServer((req, res) => {
		listener(req, res).catch(() => {
			if (!res.headersSent) res.statusCode = 500;
			res.end();
		});
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", resolve);
	});
	return server;
}

async function closeServer(server: Server): Promise<void> {
	server.closeAllConnections();
	await new Promise<void>((resolve) => server.close(() => resolve()));
}

async function httpObjectFixture(): Promise<HttpObjectFixture> {
	const objects = new Map<string, Buffer>();
	const requests: HttpObjectFixture["requests"] = [];
	const server = await startServer(async (req, res) => {
		requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization });
		const key = new URL(req.url ?? "/", "http://fixture.invalid").pathname;
		if (req.method === "PUT") {
			objects.set(key, await readBody(req));
			res.statusCode = 200;
			res.end();
			return;
		}
		if (req.method === "DELETE") {
			const existed = objects.delete(key);
			res.statusCode = existed ? 204 : 404;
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
	});
	const port = (server.address() as AddressInfo).port;
	const backend = new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/bucket`, prefix: "objects" });
	return { backend, server, objects, requests, cleanup: () => closeServer(server) };
}

await conformance("http object backend", async () => {
	const fixture = await httpObjectFixture();
	return { backend: fixture.backend, cleanup: fixture.cleanup };
});

test("memory and file backends list committed chunk entries", async () => {
	const data = patterned(128, 11);
	const memory = new ChunkStore(new MemoryChunkStoreBackend());
	const put = await memory.put(data);
	assert.deepEqual(await listed(memory), [{ key: put.key, bytes: data.byteLength }]);

	const dir = await mkdtemp(join(tmpdir(), "unkernel-chunks-list-"));
	try {
		const file = new ChunkStore(new FileChunkStoreBackend(dir));
		assert.deepEqual(await listed(file), []);
		const filePut = await file.put(data);
		assert.deepEqual(await listed(file), [{ key: filePut.key, bytes: data.byteLength }]);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("http object backend lists S3 objects across continuation pages", async () => {
	const digestA = `aa${"a".repeat(62)}`;
	const digestB = `bb${"b".repeat(62)}`;
	const digestC = `cc${"c".repeat(62)}`;
	const entryXml = (digest: string, bytes: number) => `<Contents><Key>objects/${digest.slice(0, 2)}/${digest}</Key><Size>${bytes}</Size></Contents>`;
	const pages = [
		`<ListBucketResult>${entryXml(digestA, 3)}${entryXml(digestB, 4)}<IsTruncated>true</IsTruncated><NextContinuationToken>tok&amp;1</NextContinuationToken></ListBucketResult>`,
		`<ListBucketResult>${entryXml(digestC, 5)}<IsTruncated>false</IsTruncated></ListBucketResult>`,
	];
	const urls: string[] = [];
	const backend = new HttpChunkStoreBackend({
		baseUrl: "https://objects.example/bucket/",
		prefix: "objects",
		listObjects: true,
		fetchFn: async (input) => {
			urls.push(input);
			return new Response(pages[urls.length - 1], { status: 200 });
		},
	});
	const store = new ChunkStore(backend);
	assert.deepEqual(await listed(store), [
		{ key: `sha256:${digestA}`, bytes: 3 },
		{ key: `sha256:${digestB}`, bytes: 4 },
		{ key: `sha256:${digestC}`, bytes: 5 },
	]);
	assert.equal(urls.length, 2);
	const first = new URL(urls[0]!);
	assert.equal(first.pathname, "/bucket");
	assert.equal(first.searchParams.get("list-type"), "2");
	assert.equal(first.searchParams.get("prefix"), "objects/");
	assert.equal(new URL(urls[1]!).searchParams.get("continuation-token"), "tok&1");
});

test("SigV4 signing wraps list requests without special-casing query parameters", async () => {
	const empty = `<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`;
	const seen: Array<{ url: string; authorization: unknown; payload: unknown }> = [];
	const signingFetch = sigV4Fetch({
		accessKeyId: "AKIDEXAMPLE",
		secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		region: "us-east-1",
		now: () => new Date("2015-08-30T12:36:00Z"),
	}, async (input, init) => {
		const headers = new Headers(init?.headers);
		seen.push({ url: input, authorization: headers.get("authorization"), payload: headers.get("x-amz-content-sha256") });
		return new Response(empty, { status: 200 });
	});
	const store = new ChunkStore(new HttpChunkStoreBackend({ baseUrl: "https://example-bucket.s3.us-east-1.amazonaws.com/", prefix: "objects", listObjects: true, fetchFn: signingFetch }));
	assert.deepEqual(await listed(store), []);
	assert.equal(seen.length, 1);
	assert.equal(typeof seen[0]!.authorization, "string");
	assert.match(String(seen[0]!.authorization), /^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/20150830\/us-east-1\/s3\/aws4_request, SignedHeaders=/);
	assert.equal(seen[0]!.payload, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	assert.equal(new URL(seen[0]!.url).searchParams.get("list-type"), "2");
});

test("http object backend listing is opt-in and strict about foreign object keys", async () => {
	const xml = `<ListBucketResult><Contents><Key>objects/not-a-chunk</Key><Size>1</Size></Contents><IsTruncated>false</IsTruncated></ListBucketResult>`;
	const disabled = new ChunkStore(new HttpChunkStoreBackend({ baseUrl: "https://objects.example/", prefix: "objects" }));
	await assert.rejects(listed(disabled), /listing is disabled/);
	const invalid = new ChunkStore(new HttpChunkStoreBackend({ baseUrl: "https://objects.example/", prefix: "objects", listObjects: true, fetchFn: async () => new Response(xml, { status: 200 }) }));
	await assert.rejects(listed(invalid), /outside the chunk key layout/);
});

test("http object backend writes fanout object keys and caller headers", async () => {
	const fixture = await httpObjectFixture();
	try {
		const port = (fixture.server.address() as AddressInfo).port;
		const backend = new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/bucket?ignored=1`, prefix: "objects", headers: { authorization: "Bearer fixture" } });
		const store = new ChunkStore(backend);
		const data = patterned(1024, 8);
		const { key } = await store.put(data);
		assert.deepEqual(await store.get(key), data);
		const write = fixture.requests.find((request) => request.method === "PUT");
		assert.ok(write);
		assert.equal(write.authorization, "Bearer fixture");
		assert.match(write.url ?? "", /^\/bucket\/objects\/[0-9a-f]{2}\/[0-9a-f]{64}$/);
		assert.deepEqual([...fixture.objects.keys()], [new URL(write.url ?? "", "http://fixture.invalid").pathname]);
	} finally {
		await fixture.cleanup();
	}
});

test("http object backend errors carry status without endpoint or response secrets", async () => {
	const secret = "secret-signed-url-material";
	const server = await startServer(async (_req, res) => {
		res.statusCode = 500;
		res.end(secret);
	});
	try {
		const port = (server.address() as AddressInfo).port;
		const backend = new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/${secret}/` });
		const key = `sha256:${"0".repeat(64)}`;
		await assert.rejects(backend.get(key), (error: unknown) => error instanceof HttpChunkStoreError && error.status === 500 && !error.message.includes(secret));
		const failing = new HttpChunkStoreBackend({ baseUrl: "http://localhost/", fetchFn: async () => { throw new Error(secret); } });
		await assert.rejects(failing.get(key), (error: unknown) => error instanceof HttpChunkStoreError && error.status === 0 && !error.message.includes(secret));
	} finally {
		await closeServer(server);
	}
});

test("http object backend retries unauthorized once with refreshed headers", async () => {
	let token = "Bearer stale";
	const seen: string[] = [];
	const server = await startServer(async (req, res) => {
		seen.push(String(req.headers.authorization));
		if (req.headers.authorization !== "Bearer fresh") {
			token = "Bearer fresh";
			res.statusCode = 401;
			res.end();
			return;
		}
		res.statusCode = 200;
		res.end("ok");
	});
	try {
		const port = (server.address() as AddressInfo).port;
		const key = `sha256:${"0".repeat(64)}`;
		const retrying = new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/`, headers: () => ({ authorization: token }), retryUnauthorized: true });
		assert.equal((await retrying.get(key))?.byteLength, 2);
		assert.deepEqual(seen, ["Bearer stale", "Bearer fresh"]);
		seen.length = 0;
		token = "Bearer stale";
		const plain = new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/`, headers: () => ({ authorization: token }) });
		await assert.rejects(plain.get(key), (error: unknown) => error instanceof HttpChunkStoreError && error.status === 401);
		assert.deepEqual(seen, ["Bearer stale"]);
	} finally {
		await closeServer(server);
	}
});

test("http object backend refuses a write returned as missing", async () => {
	const server = await startServer(async (_req, res) => {
		res.statusCode = 404;
		res.end();
	});
	try {
		const port = (server.address() as AddressInfo).port;
		const backend = new HttpChunkStoreBackend({ baseUrl: `http://127.0.0.1:${port}/` });
		await assert.rejects(backend.put(`sha256:${"0".repeat(64)}`, new Uint8Array(1)), (error: unknown) => error instanceof HttpChunkStoreError && error.status === 404);
	} finally {
		await closeServer(server);
	}
});

test("http object backend validates prefixes and tolerates deleting a missing object", async () => {
	for (const prefix of ["../x", "a//b", "/a", "a/../b", ".", ".."]) {
		assert.throws(() => new HttpChunkStoreBackend({ baseUrl: "http://localhost/", prefix }), /invalid HTTP chunk store prefix/);
	}
	for (const prefix of ["-bad", "tenant one", "ümlaut"]) {
		assert.doesNotThrow(() => new HttpChunkStoreBackend({ baseUrl: "http://localhost/", prefix }));
	}
	const fixture = await httpObjectFixture();
	try {
		await fixture.backend.delete(`sha256:${"0".repeat(64)}`);
	} finally {
		await fixture.cleanup();
	}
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
