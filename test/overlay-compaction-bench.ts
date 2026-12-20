// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-overlay checkpoint-compaction benchmark. Repeatedly overwriting one
// block is the worst case for batch-count/open-cost growth and produces pure
// chunk garbage; this measures host metadata/replay cost, not guest kernel I/O.
//
//   node test/overlay-compaction-bench.ts [--quick]

import assert from "node:assert/strict";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";
import { collectFileOverlayGenerationGarbage, compactFileOverlayGenerationHead, createFileOverlayGeneration, openFileOverlayGenerationChain } from "../js/node/file-overlay-generations.ts";

const quick = process.argv.includes("--quick");
const SAVES = quick ? 32 : 128;
const OPENS = quick ? 10 : 30;
const B = 4096;

function median(xs: number[]): number {
	return [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
}

async function openMs(rootDir: string): Promise<number> {
	const t = performance.now();
	const chain = await openFileOverlayGenerationChain(rootDir, "gen-a");
	await chain.open("base");
	return performance.now() - t;
}

const dir = await mkdtemp(join(tmpdir(), "unkernel-overlay-compact-bench-"));
try {
	await createFileOverlayGeneration(dir, "gen-a");
	const chain = await openFileOverlayGenerationChain(dir, "gen-a");
	await chain.open("base");
	const generationDir = join(dir, "gen-a");
	const t0 = performance.now();
	for (let i = 0; i < SAVES; i++) await chain.save([[1, new Uint8Array(B).fill(i % 251)]], [], { gen: i + 1 });
	const setupMs = performance.now() - t0;
	const beforeOpens: number[] = [];
	for (let i = 0; i < OPENS; i++) beforeOpens.push(await openMs(dir));
	const batchesBefore = (await readdir(join(generationDir, "batches"))).filter((name) => name.endsWith(".json")).length;

	const tCompact = performance.now();
	const compacted = await compactFileOverlayGenerationHead(chain);
	const compactMs = performance.now() - tCompact;
	const afterOpens: number[] = [];
	for (let i = 0; i < OPENS; i++) afterOpens.push(await openMs(dir));
	const batchesAfter = (await readdir(join(generationDir, "batches"))).filter((name) => name.endsWith(".json")).length;
	const chunksBeforeGc = await new FileChunkStoreBackend(join(dir, ".chunks")).usage();

	const tGc = performance.now();
	const gc = await collectFileOverlayGenerationGarbage(dir);
	const gcMs = performance.now() - tGc;
	const chunksAfterGc = await new FileChunkStoreBackend(join(dir, ".chunks")).usage();
	const reopened = await openFileOverlayGenerationChain(dir, "gen-a");
	const index = await reopened.open("base");
	assert.equal(index.gen, SAVES);
	assert.equal((await reopened.getBlocks([1])).get(1)?.[0], (SAVES - 1) % 251);
	assert.equal(gc.deletedChunks, SAVES - 1);
	assert.equal(chunksAfterGc.chunks, 1);
	console.log(`${SAVES} overwriting saves, ${OPENS} opens per phase, ${new Date().toISOString().slice(0, 10)}`);
	console.log(`setup ${setupMs.toFixed(1)} ms; open median before/after ${median(beforeOpens).toFixed(2)}/${median(afterOpens).toFixed(2)} ms; compact ${compactMs.toFixed(1)} ms`);
	console.log(`manifest files before/after ${batchesBefore}/${batchesAfter}; checkpoint ${compacted.checkpointBytes} bytes; GC ${gcMs.toFixed(1)} ms, chunks ${chunksBeforeGc.chunks}/${chunksAfterGc.chunks} before/after`);
} finally {
	await rm(dir, { recursive: true, force: true });
}
