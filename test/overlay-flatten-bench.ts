// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Manual benchmark for file-backed overlay chain flattening. Not part of the
// default test run because it builds a fsynced generation chain on disk.
//
//   node test/overlay-flatten-bench.ts

import assert from "node:assert/strict";
import { mkdtemp, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanFileChunkStoreEntries } from "../js/node/chunk-store-file.ts";
import { createFileOverlayGeneration, flattenFileOverlayGenerationChain, forkFileOverlayGeneration, openFileOverlayGenerationChain } from "../js/node/file-overlay-generations.ts";

const B = 4096;
const fill = (v: number) => new Uint8Array(B).fill(v);

async function openTimed(rootDir: string, id: string): Promise<number> {
	const t = process.hrtime.bigint();
	const chain = await openFileOverlayGenerationChain(rootDir, id);
	await chain.open("base");
	return Number(process.hrtime.bigint() - t) / 1e6;
}

async function medianOpen(rootDir: string, id: string, rounds: number): Promise<number> {
	const times: number[] = [];
	for (let i = 0; i < rounds; i++) times.push(await openTimed(rootDir, id));
	times.sort((a, b) => a - b);
	return times[Math.floor(times.length / 2)]!;
}

async function treeStats(dir: string): Promise<{ files: number; bytes: number }> {
	let files = 0, bytes = 0;
	for (const entry of await readdir(dir, { withFileTypes: true })) {
		const path = join(dir, entry.name);
		if (entry.isDirectory()) {
			const nested = await treeStats(path);
			files += nested.files;
			bytes += nested.bytes;
		} else if (entry.isFile()) {
			files++;
			bytes += (await stat(path)).size;
		}
	}
	return { files, bytes };
}

const depth = 32;
const rounds = 20;
const dir = await mkdtemp(join(tmpdir(), "unkernel-flatten-bench-"));
try {
	await createFileOverlayGeneration(dir, "gen-000");
	let chain = await openFileOverlayGenerationChain(dir, "gen-000");
	await chain.open("base");
	let head = "gen-000";
	for (let i = 0; i < depth - 1; i++) {
		await chain.save([[i % 8, fill(i + 1)]], [], { gen: i + 1 });
		head = `gen-${String(i + 1).padStart(3, "0")}`;
		chain = await forkFileOverlayGeneration(dir, chain, head);
		await chain.open("base");
	}
	await chain.save([[0, fill(99)]], [], { gen: depth });

	const sourceIds = chain.layers.map((layer) => layer.id);
	let sourceFiles = 0, sourceBytes = 0;
	for (const id of sourceIds) {
		const stats = await treeStats(join(dir, id));
		sourceFiles += stats.files;
		sourceBytes += stats.bytes;
	}
	const chunksBefore = await scanFileChunkStoreEntries(join(dir, ".chunks"));
	const sourceOpen = await medianOpen(dir, head, rounds);

	const started = process.hrtime.bigint();
	const flattened = await flattenFileOverlayGenerationChain(dir, chain, "flat");
	const flattenMs = Number(process.hrtime.bigint() - started) / 1e6;
	const flatOpen = await medianOpen(dir, "flat", rounds);
	const flatStats = await treeStats(join(dir, "flat"));
	const chunksAfter = await scanFileChunkStoreEntries(join(dir, ".chunks"));
	assert.equal(chunksAfter.entries.length, chunksBefore.entries.length, "flattening must not copy chunk bytes");
	assert.equal(chunksAfter.entries.reduce((n, entry) => n + entry.bytes, 0), chunksBefore.entries.reduce((n, entry) => n + entry.bytes, 0));

	const flatChain = flattened.chain;
	await flatChain.open("base");
	const wantValues = new Array<number>(8);
	for (let i = 0; i < depth - 1; i++) wantValues[i % 8] = i + 1;
	wantValues[0] = 99;
	for (let block = 0; block < 8; block++) assert.deepEqual((await flatChain.getBlocks([block])).get(block), fill(wantValues[block]!));

	console.log(`${depth} generations, ${rounds} reopen rounds per shape, 2026-12-08`);
	console.log(`source reopen median ${sourceOpen.toFixed(2)} ms; flattened reopen median ${flatOpen.toFixed(2)} ms (${(sourceOpen / flatOpen).toFixed(1)}x faster)`);
	console.log(`flatten ${flattenMs.toFixed(2)} ms once; records ${flattened.records}, chunk references ${flattened.chunkReferences}, logical bytes ${flattened.logicalBytes}`);
	console.log(`source metadata ${sourceFiles} files/${sourceBytes} bytes; flattened ${flatStats.files} files/${flatStats.bytes} bytes; chunk objects copied 0`);
} finally {
	await rm(dir, { recursive: true, force: true });
}
