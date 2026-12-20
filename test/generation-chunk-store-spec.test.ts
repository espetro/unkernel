// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Worker-serializable external chunk-store specs for generation data disks:
// HTTP object placement, environment-resolved headers and strict config
// failures. Uses a real loopback HTTP object endpoint, not a mock ChunkStore.
//
//   node --test test/generation-chunk-store-spec.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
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
const SIGV4_ACCESS_ENV = "UNKERNEL_TEST_SIGV4_ACCESS";
const SIGV4_SECRET_ENV = "UNKERNEL_TEST_SIGV4_SECRET";
const SIGV4_SESSION_ENV = "UNKERNEL_TEST_SIGV4_SESSION";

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

async function startObjects(opts: { authorize?: (authorization: string | undefined) => boolean; onUnauthorized?: () => unknown | Promise<unknown> } = {}): Promise<{ server: Server; objects: Map<string, Buffer>; authorizations: string[]; close: () => Promise<void> }> {
	const objects = new Map<string, Buffer>();
	const authorizations: string[] = [];
	const server = createServer(async (req, res) => {
		const url = new URL(req.url ?? "/", "http://objects.invalid");
		const key = url.pathname;
		if (req.method === "GET" && url.searchParams.get("list-type") === "2") {
			const prefix = url.searchParams.get("prefix") ?? "";
			const entries = [...objects.entries()].map(([objectKey, data]) => [objectKey.startsWith("/bucket/") ? objectKey.slice("/bucket/".length) : objectKey.slice(1), data] as const)
				.filter(([objectKey]) => objectKey.startsWith(prefix))
				.sort(([a], [b]) => a < b ? -1 : 1);
			res.statusCode = 200;
			res.end(`<ListBucketResult>${entries.map(([objectKey, data]) => `<Contents><Key>${objectKey}</Key><Size>${data.byteLength}</Size></Contents>`).join("")}<IsTruncated>false</IsTruncated></ListBucketResult>`);
			return;
		}
		if (opts.authorize && !opts.authorize(req.headers.authorization)) {
			if (typeof req.headers.authorization === "string") authorizations.push(req.headers.authorization);
			await opts.onUnauthorized?.();
			res.statusCode = 401;
			res.end();
			return;
		}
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
				listObjects: true,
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
		const resolved = fileGenerationChunkStoreOptions(spec.chunkStore).chunkStore;
		assert.ok(resolved);
		const listed = [];
		for await (const entry of resolved.list!()) listed.push(entry);
		assert.equal(listed.length, objects.objects.size);
		assert.equal(listed.every((entry) => entry.bytes > 0), true);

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
	assert.throws(() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", listObjects: 1 as never }), /listObjects must be boolean/);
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

function headersFileText(token: string): string {
	return `${JSON.stringify({ schemaVersion: 1, headers: { authorization: token } })}\n`;
}

test("a rotating headers file is read when a disk reopens", async () => {
	const dir = await tempdir();
	const credsDir = await tempdir();
	const creds = join(credsDir, "object-headers.json");
	let accepted = "Bearer rotating-one";
	const objects = await startObjects({ authorize: (authorization) => authorization === accepted });
	try {
		await writeFile(creds, headersFileText(accepted));
		const port = (objects.server.address() as AddressInfo).port;
		const spec: FileGenerationDiskSpec = {
			kind: "file-generations",
			dir,
			generation: "rotating-objects",
			template: templateBytes(),
			chunkStore: {
				kind: "http",
				id: "rotating-objects-v1",
				baseUrl: `http://127.0.0.1:${port}/bucket/`,
				prefix: "tenant-a/chunks",
				headersFile: creds,
			},
		};
		const first = await buildDisks([structuredClone(spec)], nodeDevices, deviceCtx());
		const disk = first.disks[0]!;
		assert.ok(disk instanceof CowDisk);
		await disk.write(3 * BLOCK, [fill(8)]);
		await disk.flush();
		await closeBuilt(disk);
		assert.equal(objects.authorizations.includes("Bearer rotating-one"), true);

		accepted = "Bearer rotating-two";
		await writeFile(creds, headersFileText(accepted));
		const second = await buildDisks([structuredClone(spec)], nodeDevices, deviceCtx());
		const reopened = second.disks[0]!;
		assert.ok(reopened instanceof CowDisk);
		const out = new Uint8Array(BLOCK);
		await reopened.read(3 * BLOCK, [out]);
		assert.deepEqual(out, fill(8));
		await closeBuilt(reopened);
		assert.equal(objects.authorizations.includes("Bearer rotating-two"), true);
	} finally {
		await objects.close();
		await rm(credsDir, { recursive: true, force: true });
		await rm(dir, { recursive: true, force: true });
	}
});

test("a 401 retries once after the headers file rotates", async () => {
	const dir = await tempdir();
	const credsDir = await tempdir();
	const creds = join(credsDir, "object-headers.json");
	let rotated = false;
	const objects = await startObjects({
		authorize: (authorization) => authorization === "Bearer rotated-token",
		onUnauthorized: async () => {
			if (!rotated) {
				rotated = true;
				await writeFile(creds, headersFileText("Bearer rotated-token"));
			}
		},
	});
	try {
		await writeFile(creds, headersFileText("Bearer stale-token"));
		const port = (objects.server.address() as AddressInfo).port;
		const spec: FileGenerationDiskSpec = {
			kind: "file-generations",
			dir,
			generation: "retry-objects",
			template: templateBytes(),
			chunkStore: { kind: "http", id: "retry-objects-v1", baseUrl: `http://127.0.0.1:${port}/`, headersFile: creds },
		};
		const built = await buildDisks([structuredClone(spec)], nodeDevices, deviceCtx());
		const disk = built.disks[0]!;
		assert.ok(disk instanceof CowDisk);
		await disk.write(3 * BLOCK, [fill(9)]);
		await disk.flush();
		await closeBuilt(disk);
		assert.equal(rotated, true);
		const stale = objects.authorizations.indexOf("Bearer stale-token");
		const fresh = objects.authorizations.indexOf("Bearer rotated-token");
		assert.equal(stale >= 0 && fresh > stale, true);
	} finally {
		await objects.close();
		await rm(credsDir, { recursive: true, force: true });
		await rm(dir, { recursive: true, force: true });
	}
});

test("headers files are strict and do not expose secret values in errors", async () => {
	const credsDir = await tempdir();
	try {
		const missing = join(credsDir, "missing.json");
		assert.throws(
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headersFile: missing }),
			(error: unknown) => error instanceof Error && error.message.includes("headersFile cannot be read") && !error.message.includes("secret"),
		);
		const malformed = join(credsDir, "malformed.json");
		await writeFile(malformed, `${JSON.stringify({ schemaVersion: 1, headers: { authorization: "secret-file-token" }, extra: true })}\n`);
		assert.throws(
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headersFile: malformed }),
			(error: unknown) => error instanceof Error && error.message.includes("unknown field extra") && !error.message.includes("secret-file-token"),
		);
		const collision = join(credsDir, "collision.json");
		await writeFile(collision, headersFileText("Bearer file-token"));
		assert.throws(
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headers: { Authorization: "Bearer direct" }, headersFile: collision }),
			/configured twice/,
		);
	} finally {
		await rm(credsDir, { recursive: true, force: true });
	}
});

test("a structured-cloned SigV4 spec signs object requests with environment-resolved credentials", async () => {
	const dir = await tempdir();
	const objects = await startObjects();
	const oldAccess = process.env[SIGV4_ACCESS_ENV];
	const oldSecret = process.env[SIGV4_SECRET_ENV];
	const oldSession = process.env[SIGV4_SESSION_ENV];
	process.env[SIGV4_ACCESS_ENV] = "test-access-key";
	process.env[SIGV4_SECRET_ENV] = "test-secret-key";
	process.env[SIGV4_SESSION_ENV] = "test-session-token";
	try {
		const port = (objects.server.address() as AddressInfo).port;
		const spec: FileGenerationDiskSpec = {
			kind: "file-generations",
			dir,
			generation: "sigv4-objects",
			template: templateBytes(),
			chunkStore: {
				kind: "http",
				id: "sigv4-objects-v1",
				baseUrl: `http://127.0.0.1:${port}/bucket/`,
				signing: {
					kind: "sigv4",
					region: "auto",
					accessKeyEnv: SIGV4_ACCESS_ENV,
					secretKeyEnv: SIGV4_SECRET_ENV,
					sessionTokenEnv: SIGV4_SESSION_ENV,
				},
			},
		};
		const built = await buildDisks([structuredClone(spec)], nodeDevices, deviceCtx());
		const disk = built.disks[0]!;
		assert.ok(disk instanceof CowDisk);
		await disk.write(3 * BLOCK, [fill(10)]);
		await disk.flush();
		await closeBuilt(disk);
		const signed = objects.authorizations.find((value) => value.startsWith("AWS4-HMAC-SHA256 "));
		assert.ok(signed);
		assert.match(signed, /Credential=test-access-key\/\d{8}\/auto\/s3\/aws4_request/);
		assert.match(signed, /SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token/);
		assert.equal((await scanFileChunkStoreEntries(join(dir, ".chunks"))).entries.length, 0);
	} finally {
		for (const [name, old] of [[SIGV4_ACCESS_ENV, oldAccess], [SIGV4_SECRET_ENV, oldSecret], [SIGV4_SESSION_ENV, oldSession]] as const) {
			if (old === undefined) delete process.env[name];
			else process.env[name] = old;
		}
		await objects.close();
		await rm(dir, { recursive: true, force: true });
	}
});

test("SigV4 specs fail closed for missing credentials and authorization conflicts", () => {
	delete process.env[SIGV4_ACCESS_ENV];
	delete process.env[SIGV4_SECRET_ENV];
	const signing = { kind: "sigv4" as const, region: "auto", accessKeyEnv: SIGV4_ACCESS_ENV, secretKeyEnv: SIGV4_SECRET_ENV };
	assert.throws(
		() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", signing }),
		(error: unknown) => error instanceof Error && error.message.includes(`needs environment variable ${SIGV4_ACCESS_ENV}`) && !error.message.includes("test-secret-key"),
	);
	process.env[SIGV4_ACCESS_ENV] = "test-access-key";
	process.env[SIGV4_SECRET_ENV] = "test-secret-key";
	try {
		assert.throws(
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", headers: { authorization: "Bearer conflict" }, signing }),
			/produced by SigV4 signing/,
		);
	} finally {
		delete process.env[SIGV4_ACCESS_ENV];
		delete process.env[SIGV4_SECRET_ENV];
	}
});

test("a rotating SigV4 credentials file is reread once after object credentials are rejected", async () => {
	const dir = await tempdir();
	const credentialsPath = join(tmpdir(), `unkernel-sigv4-credentials-${process.pid}-${Date.now()}.json`);
	const objects = await startObjects({
		authorize: (authorization) => authorization?.includes("Credential=fresh-access/") === true,
		onUnauthorized: async () => {
			await writeFile(credentialsPath, JSON.stringify({ schemaVersion: 1, accessKeyId: "fresh-access", secretAccessKey: "fresh-secret", sessionToken: "fresh-session" }));
		},
	});
	await writeFile(credentialsPath, JSON.stringify({ schemaVersion: 1, accessKeyId: "stale-access", secretAccessKey: "stale-secret", sessionToken: "stale-session" }));
	try {
		const port = (objects.server.address() as AddressInfo).port;
		const spec: FileGenerationDiskSpec = {
			kind: "file-generations",
			dir,
			generation: "sigv4-rotation",
			template: templateBytes(),
			chunkStore: {
				kind: "http",
				id: "sigv4-rotation-v1",
				baseUrl: `http://127.0.0.1:${port}/bucket/`,
				signing: { kind: "sigv4", region: "auto", credentialsFile: credentialsPath },
			},
		};
		const built = await buildDisks([structuredClone(spec)], nodeDevices, deviceCtx());
		const disk = built.disks[0]!;
		assert.ok(disk instanceof CowDisk);
		await disk.write(3 * BLOCK, [fill(11)]);
		await disk.flush();
		await closeBuilt(disk);
		const credentialIds = objects.authorizations.map((value) => value.match(/Credential=([^/]+)/)?.[1]);
		assert.deepEqual(credentialIds.slice(0, 2), ["stale-access", "fresh-access"]);
		assert.ok(objects.authorizations.some((value) => value.includes("x-amz-security-token")));
	} finally {
		await rm(credentialsPath, { force: true });
		await objects.close();
		await rm(dir, { recursive: true, force: true });
	}
});

test("a malformed rotated SigV4 credentials file fails with its safe configuration error", async () => {
	const dir = await tempdir();
	const credentialsPath = join(tmpdir(), `unkernel-sigv4-malformed-${process.pid}-${Date.now()}.json`);
	let accepting = true;
	const objects = await startObjects({
		authorize: () => accepting,
		onUnauthorized: async () => {
			await writeFile(credentialsPath, "not json");
		},
	});
	await writeFile(credentialsPath, JSON.stringify({ schemaVersion: 1, accessKeyId: "stale-access", secretAccessKey: "stale-secret" }));
	try {
		const port = (objects.server.address() as AddressInfo).port;
		const spec: FileGenerationDiskSpec = {
			kind: "file-generations",
			dir,
			generation: "sigv4-bad-rotation",
			template: templateBytes(),
			chunkStore: {
				kind: "http",
				id: "sigv4-bad-rotation-v1",
				baseUrl: `http://127.0.0.1:${port}/`,
				signing: { kind: "sigv4", region: "auto", credentialsFile: credentialsPath },
			},
		};
		const built = await buildDisks([spec], nodeDevices, deviceCtx());
		const disk = built.disks[0]!;
		assert.ok(disk instanceof CowDisk);
		accepting = false;
		await disk.write(3 * BLOCK, [fill(12)]);
		await assert.rejects(async () => { await disk.flush(); }, /signing credentialsFile must contain JSON/);
		await assert.rejects(async () => { await closeBuilt(disk); }, /signing credentialsFile must contain JSON/);
	} finally {
		await rm(credentialsPath, { force: true });
		await objects.close();
		await rm(dir, { recursive: true, force: true });
	}
});

test("SigV4 credentials files are strict and cannot be mixed with credential environment variables", async () => {
	const credentialsPath = join(tmpdir(), `unkernel-sigv4-bad-credentials-${process.pid}.json`);
	await writeFile(credentialsPath, JSON.stringify({ schemaVersion: 1, accessKeyId: "file-access", secretAccessKey: "file-secret-value", unexpected: true }));
	try {
		const signing = { kind: "sigv4" as const, region: "auto", credentialsFile: credentialsPath };
		assert.throws(
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", signing }),
			(error: unknown) => error instanceof Error && error.message.includes("unknown field") && !error.message.includes("file-secret-value"),
		);
		assert.throws(
			// The union rejects this at compile time; the runtime validator must still fail closed.
			() => fileGenerationChunkStoreOptions({ kind: "http", id: "objects", baseUrl: "http://127.0.0.1/", signing: { ...signing, accessKeyEnv: SIGV4_ACCESS_ENV } as never }),
			/cannot be combined/,
		);
	} finally {
		await rm(credentialsPath, { force: true });
	}
});

test("the CLI rejects incomplete chunk-store configuration before booting", () => {
	const cli = fileURLToPath(new URL("../js/cli.ts", import.meta.url));
	const cases: Array<[string[], RegExp]> = [
		[["--distro", "none", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects"], /needs --data-generations/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/"], /required together/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects", "--data-chunk-store-header"], /HEADER=ENVVAR/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects", "--data-chunk-store-headers-file", join(tmpdir(), `unkernel-missing-headers-${process.pid}.json`)], /headersFile cannot be read/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects", "--data-chunk-store-sigv4", "auto"], /needs --data-chunk-store-sigv4-credentials-file FILE or both/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects", "--data-chunk-store-sigv4", "auto", "--data-chunk-store-sigv4-access-key-env", `UNKERNEL_MISSING_ACCESS_${process.pid}`, "--data-chunk-store-sigv4-secret-key-env", `UNKERNEL_MISSING_SECRET_${process.pid}`], /signing access key needs environment variable/],
		[["--distro", "none", "--data-generations", "/tmp/unkernel-cli-unused", "--data-chunk-store-url", "http://127.0.0.1/", "--data-chunk-store-id", "objects", "--data-chunk-store-sigv4", "auto", "--data-chunk-store-sigv4-credentials-file", join(tmpdir(), `unkernel-missing-sigv4-${process.pid}.json`)], /signing credentialsFile cannot be read/],
	];
	for (const [args, message] of cases) {
		const result = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
		assert.equal(result.status, 1, result.stderr || result.stdout);
		assert.match(result.stderr, message);
	}
});
