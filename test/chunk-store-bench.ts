// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Content-addressed chunk-store microbenchmark. It measures hashing,
// deduplication, backend writes and verified reads for one fixed 64 MiB
// object; it is a storage-port regression check, not a snapshot end-to-end
// benchmark.
//
//   node test/chunk-store-bench.ts

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { ChunkStore, MemoryChunkStoreBackend, readChunkedParts, writeChunkedParts } from "../js/core/chunk-store.ts";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";

const bytes = 64 * 1024 * 1024;
const data = new Uint8Array(bytes);
let x = 1;
for (let i = 0; i < bytes; i++) {
	x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
	data[i] = x >>> 24;
}

async function measure(label: string, store: ChunkStore): Promise<void> {
	let started = performance.now();
	const first = await writeChunkedParts(store, [data]);
	const writeMs = performance.now() - started;
	started = performance.now();
	let readBytes = 0;
	for await (const part of readChunkedParts(store, first.manifest)) readBytes += part.byteLength;
	const readMs = performance.now() - started;
	started = performance.now();
	const second = await writeChunkedParts(store, [data]);
	const rewriteMs = performance.now() - started;
	console.log(`${label}: write ${(bytes / 1024 / 1024 / (writeMs / 1000)).toFixed(1)} MiB/s, verified read ${(readBytes / 1024 / 1024 / (readMs / 1000)).toFixed(1)} MiB/s, rewrite ${rewriteMs.toFixed(1)} ms (${second.stats.chunksReused}/${second.stats.chunks} chunks reused, ${second.stats.bytesWritten} bytes written)`);
}

await measure("memory backend", new ChunkStore(new MemoryChunkStoreBackend()));
const dir = await mkdtemp(join(tmpdir(), "unkernel-chunk-bench-"));
try {
	await measure("file backend", new ChunkStore(new FileChunkStoreBackend(dir)));
} finally {
	await rm(dir, { recursive: true, force: true });
}
const syncDir = await mkdtemp(join(tmpdir(), "unkernel-chunk-sync-bench-"));
try {
	await measure("file backend sync", new ChunkStore(new FileChunkStoreBackend(syncDir, "file-chunks", { sync: true })));
} finally {
	await rm(syncDir, { recursive: true, force: true });
}
