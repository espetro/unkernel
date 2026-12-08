// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-backed overlay-generation garbage-collection benchmark. It builds a
// sealed chain in which every generation contains one overwritten save (pure
// garbage) and one live save, then measures a strict catalog scan and reclaim
// pass. This is host file/chunk-store performance, not guest kernel I/O.
//
//   node test/overlay-generation-gc-bench.ts [--quick]

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";
import { collectFileOverlayGenerationGarbage, createFileOverlayGeneration, deleteFileOverlayGeneration, forkFileOverlayGeneration, openFileOverlayGenerationChain } from "../js/node/file-overlay-generations.ts";

const quick = process.argv.includes("--quick");
const DEPTH = quick ? 8 : 24;
const BLOCKS = quick ? 8 : 64;
const B = 4096;
const id = (i: number) => `gen-${String(i).padStart(3, "0")}`;

function blocks(v: number): Array<[number, Uint8Array]> {
	return Array.from({ length: BLOCKS }, (_, block) => {
		const data = new Uint8Array(B).fill(v);
		data[1] = block & 0xff;
		return [block, data];
	});
}

const dir = await mkdtemp(join(tmpdir(), "unkernel-overlay-gc-bench-"));
try {
	const t0 = performance.now();
	await createFileOverlayGeneration(dir, id(0));
	let chain = await openFileOverlayGenerationChain(dir, id(0));
	await chain.open("base");
	for (let i = 0; i < DEPTH; i++) {
		// The first save is overwritten in the same generation and becomes
		// collectable. The second remains visible in that immutable generation.
		await chain.save(blocks((i * 2) % 240), []);
		await chain.save(blocks((i * 2 + 1) % 240), []);
		if (i + 1 < DEPTH) {
			chain = await forkFileOverlayGeneration(dir, chain, id(i + 1));
			await chain.open("base");
		}
	}
	const setupMs = performance.now() - t0;
	const backend = new FileChunkStoreBackend(join(dir, ".chunks"));
	const before = await backend.usage();

	const tDry = performance.now();
	const dry = await collectFileOverlayGenerationGarbage(dir, { dryRun: true });
	assert.equal(dry.unreferencedChunks, DEPTH);
	assert.equal(dry.deletedChunks, 0);
	const dryMs = performance.now() - tDry;
	const tGc = performance.now();
	const result = await collectFileOverlayGenerationGarbage(dir);
	const gcMs = performance.now() - tGc;
	const after = await backend.usage();
	assert.equal(result.deletedChunks, DEPTH);
	assert.equal(after.chunks, DEPTH);

	const tDelete = performance.now();
	await deleteFileOverlayGeneration(dir, id(DEPTH - 1));
	const deleteMs = performance.now() - tDelete;
	console.log(`${DEPTH} generations x ${BLOCKS} blocks/save (${((before.bytes) / 1048576).toFixed(1)} MiB stored before), ${new Date().toISOString().slice(0, 10)}`);
	console.log(`setup ${setupMs.toFixed(1)} ms; dry scan ${dryMs.toFixed(1)} ms; reclaim ${gcMs.toFixed(1)} ms; leaf delete ${deleteMs.toFixed(1)} ms`);
	console.log(`chunks before/after ${before.chunks}/${after.chunks}; bytes before/after ${before.bytes}/${after.bytes}; deleted ${result.deletedChunks} chunks (${result.deletedBytes} bytes)`);
} finally {
	await rm(dir, { recursive: true, force: true });
}
