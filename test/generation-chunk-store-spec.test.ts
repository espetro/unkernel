// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Worker-serializable external chunk-store specs for generation data disks:
// HTTP object placement, environment-resolved headers and strict config
// failures. Uses a real loopback HTTP object endpoint, not a mock ChunkStore.
//
//   node --test test/generation-chunk-store-spec.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { CowDisk } from "../js/core/block.ts";
import { buildDisks } from "../js/core/devices.ts";
import type { FileGenerationDiskSpec } from "../js/core/devices.ts";
import { encodeKwsparse } from "../js/core/kwsparse.ts";
import { scanFileChunkStoreEntries } from "../js/node/chunk-store-file.ts";
import { fileGenerationChunkStoreOptions, nodeDevices } from "../js/node/devices.ts";

const BLOCK = 4096;
const ENV_NAME = "UNKERNEL_TEST_OBJECT_HEADER";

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

async function tempdir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "unkernel-generation-chunk-spec-"));
}

async function closeServer(server: Server): Promise<void> {
	server.closeAllConnections();
	await new Promise<void>((resolve) => server.close(() => resolve()));
}

async function startObjects(): Promise<{ server: Server; objects: Map<string, Buffer>; authorizations: string[]; close: () => Promise<void> }> {
	const objects = new Map<string, Buffer>();
	const authorizations: string[] = [];
	const server = createServer((req, res) => {
		const key = new URL(req.url ?? "/", "http://objects.invalid").pathname;
		if (typeof req.headers.authorization === "string") authorizations.push(req.headers.authorization);
		if (req.method === "PUT") {
			const parts: Buffer[] = [];
			req.on("data", (part) => parts.push(part));
			req.on("end", () => {
				objects.set(key, Buffer.concat(parts));
				res.statusCode = 204;
				res.end();
			});
			return;
		}
		if (req.method === "GET") {
			const data = objects.get(key);
			if (!data) {
				res.statusCode = 404;
				res.end();
			} else {
				res.statusCode = 200;
				res.end(data);
			}
			return;
		}
		if (req.method === "HEAD") {
			res.statusCode = objects.has(key) ? 200 : 404;
			res.end();
			return;
		}
		if (req.method === "DELETE") {
			objects.delete(key);
			res.statusCode = 204;
			res.end();
			return;
		}
		res.statusCode = 405;
		res.end();
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	return { server, objects, authorizations, close: () => closeServer(server) };
}

function deviceCtx() {
	return {
		module: new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])),
		log: () => {},
		onDiskError: () => {},
	};
}

async function closeBuilt(disk: unknown): Promise<void> {
	await (disk as CowDisk & { close?: () => Promise<void> }).close?.();
}

test("a structured-cloned HTTP chunk-store spec stores and rereads generation bytes through the object endpoint", async () => {
	const dir = await tempdir();
	const objects = await startObjects();
	const old = process.env[ENV_NAME];
	process.env[ENV_NAME] = "Bearer test-object-token";
	try {
		const port = (objects.server.address() as AddressInfo).port;
		const spec: FileGenerationDiskSpec = {
			kind: "file-generations",
			dir,
			generation: "spec-objects",
			template: templateBytes(),
			chunkStore: {
				kind: "http",
				id: "spec-objects-v1",
				baseUrl: `http://127.0.0.1:${port}/bucket/`,
				prefix: "tenant-a/chunks",
				headerEnv: { authorization: ENV_NAME },
			},
		};
		const cloned = structuredClone(spec);
		const first = await buildDisks([cloned], nodeDevices, deviceCtx());
		assert.equal(first.skipped.length, 0);
		const disk = first.disks[0]!;
		assert.ok(disk instanceof CowDisk);
		await disk.write(3 * BLOCK, [fill(7)]);
		await disk.flush();
		await closeBuilt(disk);
		assert.equal(objects.objects.size > 0, true);
		assert.equal((await scanFileChunkStoreEntries(join(dir, ".chunks"))).entries.length, 0);
		assert.equal(objects.authorizations.includes("Bearer test-object-token"), true);
		assert.equal([...objects.objects.keys()].every((key) => /^\/bucket\/tenant-a\/chunks\/[0-9a-f]{2}\/[0-9a-f]{64}$/.test(key)), true);

		const second = await buildDisks([structuredClone(spec)], nodeDevices, deviceCtx());
		const reopened = second.disks[0]!;
		assert.ok(reopened instanceof CowDisk);
		const out = new Uint8Array(BLOCK);
		await reopened.read(3 * BLOCK, [out]);
		assert.deepEqual(out, fill(7));
		await closeBuilt(reopened);
	} finally {
		if (old === undefined) delete process.env[ENV_NAME];
		else process.env[ENV_NAME] = old;
		await objects.close();
		await rm(dir, { recursive: true, force: true });
	}
});

test("environment-backed headers fail closed without exposing values", () => {
	delete process.env[ENV_NAME];
	assert.throws(
		() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headerEnv: { authorization: ENV_NAME } }),
		(error: unknown) => error instanceof Error && error.message.includes(`needs environment variable ${ENV_NAME}`) && !error.message.includes("test-object-token"),
	);
});

test("chunk-store specs reject invalid URLs, duplicate headers and header injection", () => {
	assert.throws(() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "not-a-url" }), /absolute http\(s\) URL/);
	assert.throws(() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "file:///tmp/objects" }), /absolute http\(s\) URL/);
	assert.throws(() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://user:pass@127.0.0.1/" }), /must not carry credentials/);
	process.env[ENV_NAME] = "test";
	try {
		assert.throws(
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headers: { authorization: "direct" }, headerEnv: { authorization: ENV_NAME } }),
			/configured twice/,
		);
	} finally {
		delete process.env[ENV_NAME];
	}
	assert.throws(
		() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headers: { "x-test": "bad\nvalue" } }),
		/invalid value/,
	);
	assert.throws(
		() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headers: { "X-Test": "one", "x-test": "two" } }),
		/duplicate header/,
	);
	process.env[ENV_NAME] = "bad\nvalue";
	try {
		assert.throws(
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headerEnv: { authorization: ENV_NAME } }),
			/invalid value/,
		);
	} finally {
		delete process.env[ENV_NAME];
	}
});

test("the CLI rejects incomplete chunk-store configuration before booting", () => {
	const cli = fileURLToPath(new URL("../js/cli.ts", import.meta.url));
	const cases: Array<[string[], RegExp]> = [
		[["--distro", "none", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects"], /needs --data-generations/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/"], /required together/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects", "--data-chunk-store-header"], /HEADER=ENVVAR/],
	];
	for (const [args, message] of cases) {
		const result = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
		assert.equal(result.status, 1, result.stderr || result.stdout);
		assert.match(result.stderr, message);
	}
});
