// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-backed overlay generation microbenchmark. It measures metadata-only
// fork cost and reopen/read behavior over a 32-generation chain. Bytes copied
// at fork are zero by construction: the child references immutable parents
// and writes only to its new head layer.
//
//   node test/overlay-generations-bench.ts

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";
import { FileOverlayStore } from "../js/node/file-overlay-store.ts";
import { createFileOverlayGeneration, forkFileOverlayGeneration, openFileOverlayGenerationChain } from "../js/node/file-overlay-generations.ts";

const B = 4096;
const concurrency = process.env.BENCH_CONCURRENCY === undefined ? undefined : Number(process.env.BENCH_CONCURRENCY);
const dir = await mkdtemp(join(tmpdir(), "unkernel-generation-bench-"));
try {
	const ioBlocks: Array<[number, Uint8Array]> = [];
	let state = 1;
	for (let i = 0; i < 1024; i++) {
		const data = new Uint8Array(B);
		for (let j = 0; j < B; j += 64) {
			state = (state * 1103515245 + 12345) >>> 0;
			data[j] = state >>> 24;
		}
		ioBlocks.push([i, data]);
	}
	const measureIo = async (sync: boolean): Promise<string> => {
		const ioDir = join(dir, sync ? "io-sync" : "io-unsynced");
		const io = new FileOverlayStore(ioDir, { sync, ...(concurrency === undefined ? {} : { concurrency }) });
		await io.open("bench-io");
		const writeStarted = performance.now();
		await io.save(ioBlocks, [], { gen: 1 });
		const writeMs = performance.now() - writeStarted;
		const reopenIoStarted = performance.now();
		const reopenedIo = new FileOverlayStore(ioDir, { sync, ...(concurrency === undefined ? {} : { concurrency }) });
		await reopenedIo.open("bench-io");
		const reopenIoMs = performance.now() - reopenIoStarted;
		const readIoStarted = performance.now();
		const ioRead = await reopenedIo.getBlocks(ioBlocks.filter((_, i) => i % 4 === 0).map(([block]) => block));
		const readIoMs = performance.now() - readIoStarted;
		if (ioRead.size !== 256) throw new Error(`benchmark read ${ioRead.size} blocks`);
		return `${sync ? "synced" : "unsynced"} write ${writeMs.toFixed(2)} ms (${(4 * 1024 / writeMs).toFixed(1)} MiB/s), reopen ${reopenIoMs.toFixed(2)} ms, read ${readIoMs.toFixed(2)} ms (${(1024 / readIoMs).toFixed(1)} MiB/s)`;
	};
	const ioSync = await measureIo(true);
	const ioUnsynced = await measureIo(false);

	await createFileOverlayGeneration(dir, "gen-000");
	let chain = await openFileOverlayGenerationChain(dir, "gen-000");
	await chain.open("bench-base");
	const sharedBlock = new Uint8Array(B).fill(7);
	await chain.save([[0, sharedBlock]], [], { gen: 1 });
	const forkTimes: number[] = [];
	for (let i = 1; i <= 32; i++) {
		const started = performance.now();
		chain = await forkFileOverlayGeneration(dir, chain, `gen-${String(i).padStart(3, "0")}`);
		forkTimes.push(performance.now() - started);
		await chain.open("bench-base");
		await chain.save([[i, sharedBlock]], [], { gen: i + 1 });
	}
	const sorted = [...forkTimes].sort((a, b) => a - b);
	const reopenStarted = performance.now();
	const reopened = await openFileOverlayGenerationChain(dir, chain.generation().id);
	await reopened.open("bench-base");
	const reopenMs = performance.now() - reopenStarted;
	const readStarted = performance.now();
	const got = await reopened.getBlocks([0, 16, 32]);
	const readMs = performance.now() - readStarted;
	const usage = await reopened.usage();
	const physical = await new FileChunkStoreBackend(join(dir, ".chunks")).usage();
	console.log(`32 file-backed overlay generation forks, 2026-12-08`);
	console.log(`file overlay I/O, 4 MiB write as 1024 blocks and 1 MiB logical read: ${ioSync}; ${ioUnsynced}`);
	console.log(`fork metadata time: median ${sorted[16]!.toFixed(2)} ms, min ${sorted[0]!.toFixed(2)} ms, max ${sorted.at(-1)!.toFixed(2)} ms; bytes copied per fork: 0`);
	console.log(`reopen 33-layer chain: ${reopenMs.toFixed(2)} ms; resolved 3 blocks in ${readMs.toFixed(2)} ms (${[...got.keys()].join(",")})`);
	console.log(`usage: ${usage.bytes} logical bytes in ${usage.chunks} overlay records across ${usage.layers.length} layers; shared physical chunks: ${physical.bytes} bytes in ${physical.chunks} chunk`);
} finally {
	await rm(dir, { recursive: true, force: true });
}
