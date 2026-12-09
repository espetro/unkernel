// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// S3-compatible object chunk-store integration benchmark. Unlike the loopback
// object-store benchmark, this exercises SigV4 signing and ListObjectsV2
// against a caller-supplied endpoint. It writes, digest-verifies, rewrites,
// lists and deletes one unique run prefix; credentials come only from the
// environment and are never printed.
//
//   node test/chunk-store-s3-bench.ts --base-url URL [--region us-east-1] [--mib 16] [--rounds 3] [--unsigned-payload]
//
// LocalStack example, after creating the bucket with an independent client:
//   docker run -d --rm -p 127.0.0.1:4566:4566 -e SERVICES=s3 localstack/localstack:3.8
//   AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=testsecret aws --endpoint-url http://127.0.0.1:4566 s3 mb s3://bench
//   AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=testsecret node test/chunk-store-s3-bench.ts --base-url http://127.0.0.1:4566/bench
// AWS S3 normally uses a virtual-hosted base URL such as
// https://BUCKET.s3.REGION.amazonaws.com . This is a manual benchmark, not a
// CI test: object-store availability, latency and credentials are external.

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { ChunkStore, readChunkedParts, writeChunkedParts } from "../js/core/chunk-store.ts";
import { fileGenerationChunkStoreOptions } from "../js/node/devices.ts";

interface Args {
	baseUrl?: string;
	region: string;
	mib: number;
	rounds: number;
	unsignedPayload: boolean;
}

function parseArgs(argv: readonly string[]): Args {
	const out: Args = { region: "us-east-1", mib: 16, rounds: 3, unsignedPayload: false };
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i]!;
		const value = () => {
			if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
			return argv[++i]!;
		};
		if (arg === "--base-url") out.baseUrl = value();
		else if (arg === "--region") out.region = value();
		else if (arg === "--mib") out.mib = Number(value());
		else if (arg === "--rounds") out.rounds = Number(value());
		else if (arg === "--unsigned-payload") out.unsignedPayload = true;
		else throw new Error(`unknown argument ${arg}`);
	}
	if (!out.baseUrl) throw new Error("--base-url is required");
	if (!Number.isSafeInteger(out.mib) || out.mib < 1) throw new Error("--mib must be a positive integer");
	if (!Number.isSafeInteger(out.rounds) || out.rounds < 1) throw new Error("--rounds must be a positive integer");
	return out;
}

function usage(error: unknown): never {
	console.error(`${(error as Error).message}\nusage: node test/chunk-store-s3-bench.ts --base-url URL [--region us-east-1] [--mib 16] [--rounds 3] [--unsigned-payload]`);
	process.exit(2);
}

let args: Args;
try {
	args = parseArgs(process.argv.slice(2));
} catch (error) {
	usage(error);
}

const accessKeyEnv = "AWS_ACCESS_KEY_ID";
const secretKeyEnv = "AWS_SECRET_ACCESS_KEY";
const sessionTokenEnv = "AWS_SESSION_TOKEN";
if (!process.env[accessKeyEnv] || !process.env[secretKeyEnv]) {
	console.error(`${accessKeyEnv} and ${secretKeyEnv} must be set; values are read from the environment and never printed`);
	process.exit(2);
}

const runId = `${Date.now().toString(36)}-${process.pid.toString(36)}`;
const prefix = `unkernel-bench/${runId}`;
const resolved = fileGenerationChunkStoreOptions({
	kind: "http",
	id: `s3-bench-${runId}`,
	baseUrl: args.baseUrl!,
	prefix,
	listObjects: true,
	signing: {
		kind: "sigv4",
		region: args.region,
		accessKeyEnv,
		secretKeyEnv,
		...(process.env[sessionTokenEnv] ? { sessionTokenEnv } : {}),
		...(args.unsignedPayload ? { unsignedPayload: true } : {}),
	},
});
assert(resolved.chunkStore);
const store = new ChunkStore(resolved.chunkStore);
const logicalBytes = args.mib * 1024 * 1024;
const data = new Uint8Array(logicalBytes);
let seed = 1;
for (let i = 0; i < data.length; i++) {
	seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
	data[i] = seed >>> 24;
}
const mibRate = (bytes: number, ms: number) => (bytes / 1024 / 1024 / (ms / 1000)).toFixed(1);
const median = (values: number[]) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!;

const writtenKeys: string[] = [];
let cleaned = false;
async function cleanup(): Promise<void> {
	if (cleaned) return;
	cleaned = true;
	const started = performance.now();
	let deleted = 0;
	for (const key of writtenKeys.splice(0)) {
		await store.delete(key);
		deleted++;
	}
	console.log(`cleanup: deleted ${deleted} objects in ${(performance.now() - started).toFixed(1)} ms`);
}

try {
	const writes: number[] = [];
	const reads: number[] = [];
	const rewrites: number[] = [];
	const lists: number[] = [];
	let chunks = 0;
	for (let round = 0; round < args.rounds; round++) {
		// Vary the bytes so every round measures real object writes; a repeated
		// write of the same bytes is the separate deduplicated-rewrite measurement.
		const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
		for (let at = 0; at < data.length; at += 1024 * 1024) view.setUint32(at, round, true);
		let started = performance.now();
		const written = await writeChunkedParts(store, [data]);
		writes.push(performance.now() - started);
		chunks = written.manifest.chunks.length;
		writtenKeys.push(...written.manifest.chunks.map((chunk) => chunk.key));

		started = performance.now();
		let readBytes = 0;
		for await (const part of readChunkedParts(store, written.manifest)) readBytes += part.byteLength;
		assert.equal(readBytes, logicalBytes);
		reads.push(performance.now() - started);

		started = performance.now();
		const rewritten = await writeChunkedParts(store, [data]);
		assert.equal(rewritten.stats.chunksReused, chunks);
		assert.equal(rewritten.stats.bytesWritten, 0);
		rewrites.push(performance.now() - started);

	}
	{
		const started = performance.now();
		let listed = 0;
		let listedBytes = 0;
		for await (const entry of store.list()) {
			listed++;
			listedBytes += entry.bytes;
		}
		assert.equal(listed, chunks * args.rounds);
		assert.equal(listedBytes, logicalBytes * args.rounds);
		lists.push(performance.now() - started);
	}
	console.log(`s3-compatible object chunk store, ${new Date().toISOString().slice(0, 10)}`);
	console.log(`${args.mib} MiB logical per round in ${chunks} content-addressed chunks; rounds ${args.rounds}; region ${args.region}; unsignedPayload ${args.unsignedPayload}`);
	console.log(`write median ${median(writes).toFixed(1)} ms (${mibRate(logicalBytes, median(writes))} MiB/s); verified read median ${median(reads).toFixed(1)} ms (${mibRate(logicalBytes, median(reads))} MiB/s)`);
	console.log(`deduplicated rewrite median ${median(rewrites).toFixed(1)} ms; list median ${median(lists).toFixed(1)} ms; writes [${writes.map((v) => v.toFixed(1)).join(", ")}] reads [${reads.map((v) => v.toFixed(1)).join(", ")}]`);
} finally {
	await cleanup().catch((error) => console.error(`cleanup failed: ${(error as Error).message}`));
	await store.close();
}
