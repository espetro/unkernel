// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Deterministic random differential coverage for file-backed overlay
// generations: every save/fork/reopen/compaction/flattening is compared with a small
// in-memory model of the records a CowDisk should see. Zero-length entries
// are intentional: they are the shadow records that hide parent blocks.
//
//   node --test test/overlay-generation-random.test.ts

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { LayeredOverlayStore } from "../js/core/overlay-generations.ts";
import { collectFileOverlayGenerationGarbage, compactFileOverlayGenerationHead, createFileOverlayGeneration, flattenFileOverlayGenerationChain, forkFileOverlayGeneration, openFileOverlayGenerationChain } from "../js/node/file-overlay-generations.ts";

const B = 4096;

function prng(seed: number): () => number {
	let x = seed >>> 0;
	return () => {
		x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
		return x / 0x100000000;
	};
}

function dataFor(seed: number, block: number, bytes: number): Uint8Array {
	const out = new Uint8Array(bytes);
	for (let i = 0; i < bytes; i++) out[i] = (seed * 31 + block * 17 + i * 13) & 0xff;
	return out;
}

async function verify(chain: LayeredOverlayStore, model: ReadonlyMap<number, Uint8Array>): Promise<void> {
	const keys = [...model.keys()].sort((a, b) => a - b);
	for (let at = 0; at < keys.length; at += 13) {
		const part = keys.slice(at, at + 13);
		const got = await chain.getBlocks(part);
		assert.equal(got.size, part.length, `missing records in generation ${chain.head.id}`);
		for (const block of part) assert.deepEqual(got.get(block), model.get(block), `block ${block} in generation ${chain.head.id}`);
	}
}

async function randomFileGeneration(seed: number, ops: number): Promise<{ ms: number; forks: number; compactions: number; flattens: number; records: number }> {
	const dir = await mkdtemp(join(tmpdir(), "unkernel-overlay-random-"));
	const rnd = prng(seed);
	const started = performance.now();
	let forks = 0, compactions = 0, flattens = 0, saveSerial = 0;
	try {
		await createFileOverlayGeneration(dir, "gen-0");
		let current = "gen-0";
		let chain = await openFileOverlayGenerationChain(dir, current);
		await chain.open("base");
		const model = new Map<number, Uint8Array>();
		for (let op = 0; op < ops; op++) {
			const entries = 1 + Math.floor(rnd() * 5);
			const chosen = new Set<number>();
			const puts: Array<[number, Uint8Array]> = [];
			const dels: number[] = [];
			for (let i = 0; i < entries; i++) {
				const block = Math.floor(rnd() * 64);
				if (chosen.has(block)) continue;
				chosen.add(block);
				if (rnd() < 0.22) {
					dels.push(block);
					model.set(block, new Uint8Array(0));
				} else {
					const bytes = [1, 37, 512, B][Math.floor(rnd() * 4)]!;
					const data = dataFor(seed + ++saveSerial, block, bytes);
					puts.push([block, data]);
					model.set(block, data);
				}
			}
			await chain.save(puts, dels, { gen: op + 1 });
			if ((op + 1) % 13 === 0) {
				const next = `gen-${++forks}`;
				chain = await forkFileOverlayGeneration(dir, chain, next);
				await chain.open("base");
				current = next;
			}
			if ((op + 1) % 17 === 0) {
				chain = await openFileOverlayGenerationChain(dir, current);
				await chain.open("base");
				await verify(chain, model);
			}
			if ((op + 1) % 31 === 0) {
				await compactFileOverlayGenerationHead(chain);
				compactions++;
				chain = await openFileOverlayGenerationChain(dir, current);
				await chain.open("base");
				await verify(chain, model);
			}
			if ((op + 1) % 41 === 0) {
				const flat = `flat-${++flattens}`;
				const flattened = await flattenFileOverlayGenerationChain(dir, chain, flat);
				chain = flattened.chain;
				await chain.open("base");
				current = flat;
				await verify(chain, model);
			}
		}
		await compactFileOverlayGenerationHead(chain);
		compactions++;
		await collectFileOverlayGenerationGarbage(dir);
		chain = await openFileOverlayGenerationChain(dir, current);
		await chain.open("base");
		await verify(chain, model);
		return { ms: performance.now() - started, forks, compactions, flattens, records: model.size };
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
}

for (const seed of [1, 2, 3]) {
	test(`random file-backed generation chain converges to the reference model (seed ${seed})`, async () => {
		const result = await randomFileGeneration(seed, 120);
		assert.equal(result.forks, 9);
		assert.equal(result.flattens, 2);
		assert.ok(result.records > 0);
	});
}
