// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Focused tests for generation catalogs bound to an external chunk store:
// split-brain reopen refusal, branch composition and the explicit GC boundary.
//
//   node --test test/generation-external-chunks.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CowDisk } from "../js/core/block.ts";
import { ChunkStore, MemoryChunkStoreBackend } from "../js/core/chunk-store.ts";
import { encodeKwsparse } from "../js/core/kwsparse.ts";
import { scanFileChunkStoreEntries } from "../js/node/chunk-store-file.ts";
import { collectFileOverlayGenerationGarbage, flattenFileOverlayGenerationChain, forkFileOverlayGeneration, listFileOverlayGenerations } from "../js/node/file-overlay-generations.ts";
import { openFileGenerationDataDisk } from "../js/node/generation-disk.ts";

const BLOCK = 4096;
const STORE_ID = "test-external-chunks";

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

async function readBlock(disk: CowDisk, block: number): Promise<Uint8Array> {
	const out = new Uint8Array(BLOCK);
	await disk.read(block * BLOCK, [out]);
	return out;
}

async function tempdir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "unkernel-external-chunks-"));
}

function memoryStore(backend: MemoryChunkStoreBackend): ChunkStore {
	return new ChunkStore(backend);
}

test("an external chunk catalog persists bytes outside .chunks and refuses split-brain reopen", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const first = await openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: backend, chunkStoreId: STORE_ID, log: () => {} });
		await first.disk.write(3 * BLOCK, [fill(7)]);
		await first.close();
		assert.equal((await scanFileChunkStoreEntries(join(dir, ".chunks"))).entries.length, 0);
		assert.equal((await backend.usage()).chunks > 0, true);

		const reopened = await openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: memoryStore(backend), chunkStoreId: STORE_ID, log: () => {} });
		assert.deepEqual(await readBlock(reopened.disk, 3), fill(7));
		await reopened.close();

		await assert.rejects(openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} }), /bound to external chunk store/);
		await assert.rejects(openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: memoryStore(backend), chunkStoreId: "another-store", log: () => {} }), /bound to external chunk store/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("forks and data-disk opens compose with the catalog-bound external store", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const opts = { chunkStore: memoryStore(backend), chunkStoreId: STORE_ID };
		const main = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		await main.disk.write(3 * BLOCK, [fill(7)]);
		await main.disk.flush();
		await forkFileOverlayGeneration(dir, main.chain, "child", { lock: main.lock, ...opts });
		await main.close();

		const child = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "child", ...opts, log: () => {} });
		assert.deepEqual(await readBlock(child.disk, 3), fill(7));
		await child.disk.write(3 * BLOCK, [fill(8)]);
		await child.close();

		const parent = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		assert.deepEqual(await readBlock(parent.disk, 3), fill(7));
		await flattenFileOverlayGenerationChain(dir, parent.chain, "flat", { lock: parent.lock, ...opts });
		await parent.close();
		const flat = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "flat", ...opts, log: () => {} });
		assert.deepEqual(await readBlock(flat.disk, 3), fill(7));
		await flat.close();
		const childAgain = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "child", ...opts, log: () => {} });
		assert.deepEqual(await readBlock(childAgain.disk, 3), fill(8));
		await childAgain.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("existing unbound catalogs cannot adopt an external chunk store", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const local = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await local.close();
		await assert.rejects(
			openFileGenerationDataDisk({ dir, template: templateBytes(), chunkStore: memoryStore(backend), chunkStoreId: STORE_ID, log: () => {} }),
			/no external chunk-store binding/,
		);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("external catalogs fail closed for portable GC and malformed binding metadata", async () => {
	const dir = await tempdir();
	try {
		const backend = new MemoryChunkStoreBackend("external-test");
		const opts = { chunkStore: memoryStore(backend), chunkStoreId: STORE_ID };
		const opened = await openFileGenerationDataDisk({ dir, template: templateBytes(), ...opts, log: () => {} });
		await opened.close();
		await assert.rejects(collectFileOverlayGenerationGarbage(dir, { dryRun: true, ...opts }), /cannot list objects/);

		await writeFile(join(dir, "catalog.json"), `${JSON.stringify({ schemaVersion: 1, chunkStore: { kind: "external", id: STORE_ID }, extra: true })}\n`);
		await assert.rejects(listFileOverlayGenerations(dir), /unknown catalog metadata field/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});
