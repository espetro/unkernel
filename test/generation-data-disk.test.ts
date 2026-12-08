// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Focused tests for template-backed Node data disks on overlay generation
// catalogs: no kernel boot, just block IO, persistence, identity mismatches
// and the worker-crossing device spec.
//
//   node --test test/generation-data-disk.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CowDisk } from "../js/core/block.ts";
import { buildDisks } from "../js/core/devices.ts";
import { encodeKwsparse } from "../js/core/kwsparse.ts";
import { nodeDevices } from "../js/node/devices.ts";
import { scanFileChunkStoreEntries } from "../js/node/chunk-store-file.ts";
import { forkFileOverlayGeneration } from "../js/node/file-overlay-generations.ts";
import { openFileGenerationDataDisk } from "../js/node/generation-disk.ts";

const BLOCK = 4096;
function fill(byte: number): Uint8Array {
	return new Uint8Array(BLOCK).fill(byte);
}

function templateBytes({ size = 8 * BLOCK, first = 1 }: { size?: number; first?: number } = {}): Uint8Array {
	return encodeKwsparse({
		size,
		blocks: [
			[0, fill(first)],
			[2, fill(2)],
		],
	});
}

async function readBlock(disk: CowDisk, block: number): Promise<Uint8Array> {
	const out = new Uint8Array(BLOCK);
	await disk.read(block * BLOCK, [out]);
	return out;
}

async function writeBlock(disk: CowDisk, block: number, data: Uint8Array): Promise<void> {
	await disk.write(block * BLOCK, [data]);
}

async function chunkCount(dir: string): Promise<number> {
	return (await scanFileChunkStoreEntries(join(dir, ".chunks"))).entries.length;
}

async function tempdir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "unkernel-generation-data-"));
}

test("a generation data disk seeds the template once and reads it back", async () => {
	const dir = await tempdir();
	try {
		const opened = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		assert.equal(opened.created, true);
		assert.equal(opened.generation, "main");
		assert.equal(await chunkCount(dir), 1, "the two template blocks are packed into one seeded chunk object");
		assert.equal(opened.seeded, true);
		assert.deepEqual(await readBlock(opened.disk, 0), fill(1));
		assert.deepEqual(await readBlock(opened.disk, 1), new Uint8Array(BLOCK));
		assert.deepEqual(await readBlock(opened.disk, 2), fill(2));
		assert.equal(opened.disk.persistent, true);
		assert.match(opened.disk.snapshotState().identity, /^store file-overlay-generation:main kwdata-v1 size=32768 bs=4096 /);
		await opened.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("writes flush into the active generation and survive reopening the same catalog", async () => {
	const dir = await tempdir();
	try {
		const first = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		const changed = fill(7);
		await writeBlock(first.disk, 3, changed);
		await first.disk.flush();
		assert.equal(await chunkCount(dir), 2, "the seed chunk plus one written 4 KiB block are the only chunk objects");
		assert.equal(first.disk.gen, 1);
		assert.equal(first.disk.storedGen, 1);

		await first.close();
		const second = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		assert.equal(second.created, false);
		assert.deepEqual(await readBlock(second.disk, 3), changed);
		assert.deepEqual(await readBlock(second.disk, 0), fill(1), "the seeded template still reads back");
		assert.equal(second.disk.gen, 1, "the stored write generation is restored");
		await second.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("an existing catalog is self-contained, while a different disk size is refused", async () => {
	const dir = await tempdir();
	try {
		const first = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await writeBlock(first.disk, 3, fill(7));
		await first.disk.flush();

		// A newer kernel may carry a different template: an already seeded
		// catalog keeps its own initial image, as the browser data disk does.
		await first.close();
		const updated = await openFileGenerationDataDisk({ dir, template: templateBytes({ first: 9 }), log: () => {} });
		assert.equal(updated.seeded, false);
		assert.deepEqual(await readBlock(updated.disk, 0), fill(1));
		assert.deepEqual(await readBlock(updated.disk, 3), fill(7));
		await updated.close();

		await assert.rejects(openFileGenerationDataDisk({ dir, template: templateBytes({ size: 12 * BLOCK }), log: () => {} }), /saved data belongs to/);
		const again = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		assert.deepEqual(await readBlock(again.disk, 3), fill(7), "the refused catalog was left intact");
		await again.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("a forked generation opens through the same data-disk path without changing its parent", async () => {
	const dir = await tempdir();
	try {
		const main = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await writeBlock(main.disk, 3, fill(7));
		await main.disk.flush();
		await forkFileOverlayGeneration(dir, main.chain, "child", { lock: main.lock });
		await main.close();

		const child = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "child", log: () => {} });
		assert.deepEqual(await readBlock(child.disk, 3), fill(7));
		await writeBlock(child.disk, 3, fill(8));
		await writeBlock(child.disk, 4, fill(9));
		await child.disk.flush();
		await child.close();

		const parentAgain = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "main", log: () => {} });
		assert.deepEqual(await readBlock(parentAgain.disk, 3), fill(7));
		assert.deepEqual(await readBlock(parentAgain.disk, 4), new Uint8Array(BLOCK));
		await parentAgain.close();
		const childAgain = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "child", log: () => {} });
		assert.deepEqual(await readBlock(childAgain.disk, 3), fill(8));
		assert.deepEqual(await readBlock(childAgain.disk, 4), fill(9));
		await childAgain.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("snapshot mode keeps a run's writes in memory without changing the catalog generation", async () => {
	const dir = await tempdir();
	try {
		const first = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await writeBlock(first.disk, 3, fill(7));
		await first.disk.flush();
		const chunksBefore = await chunkCount(dir);
		await first.close();

		const snapshot = await openFileGenerationDataDisk({ dir, template: templateBytes(), snapshot: true, log: () => {} });
		assert.equal(snapshot.chain.head.id, "snapshot");
		assert.deepEqual(await readBlock(snapshot.disk, 3), fill(7), "the snapshot starts from the catalog generation");
		await writeBlock(snapshot.disk, 3, fill(8));
		await writeBlock(snapshot.disk, 4, fill(9));
		await snapshot.disk.flush();
		assert.deepEqual(await readBlock(snapshot.disk, 3), fill(8));
		assert.equal(await chunkCount(dir), chunksBefore, "snapshot writes create no catalog chunks");
		assert.equal(snapshot.disk.persistent, false, "process-local writes must not satisfy a machine snapshot");
		assert.throws(() => snapshot.disk.snapshotState(), /memory only/);
		await snapshot.close();

		const persistent = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		assert.equal(persistent.chain.head.id, "main");
		assert.equal(persistent.chain.sealed, false, "the persistent head was only sealed in the snapshot run's memory");
		assert.deepEqual(await readBlock(persistent.disk, 3), fill(7));
		assert.deepEqual(await readBlock(persistent.disk, 4), new Uint8Array(BLOCK));
		await persistent.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("a missing generation in a nonempty catalog is refused explicitly", async () => {
	const dir = await tempdir();
	try {
		const opened = await openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "main", log: () => {} });
		await opened.close();
		await assert.rejects(openFileGenerationDataDisk({ dir, template: templateBytes(), generation: "other", log: () => {} }), /choose an existing generation or fork one explicitly/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("a blank template seeds as an explicit zero marker without changing the disk contents", async () => {
	const dir = await tempdir();
	try {
		const blank = encodeKwsparse({ size: 8 * BLOCK, blocks: [] });
		const opened = await openFileGenerationDataDisk({ dir, template: blank, log: () => {} });
		assert.equal(opened.seeded, true);
		assert.deepEqual(await readBlock(opened.disk, 0), new Uint8Array(BLOCK));
		await opened.close();
		const again = await openFileGenerationDataDisk({ dir, template: blank, log: () => {} });
		assert.equal(again.seeded, false, "the zero marker is enough to avoid reseeding");
		await again.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("the worker-crossing file-generations spec builds the same disk shape", async () => {
	const dir = await tempdir();
	try {
		const errors: unknown[] = [];
		const built = await buildDisks([{ kind: "file-generations", dir, generation: "spec", template: templateBytes(), snapshot: true }], nodeDevices, {
			module: new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])),
			log: () => {},
			onDiskError: (_index, error) => errors.push(error),
		});
		assert.equal(built.skipped.length, 0);
		const disk = built.disks[0]!;
		assert.ok(disk instanceof CowDisk);
		assert.equal(disk.persistent, false);
		assert.equal((disk.store as unknown as { head: { id: string } }).head.id, "snapshot");
		await writeBlock(disk, 4, fill(8));
		await disk.flush();
		assert.deepEqual(errors, []);
		assert.deepEqual(await readBlock(disk, 4), fill(8));
		const close = (disk as CowDisk & { close?: () => Promise<void> }).close;
		assert.equal(typeof close, "function", "a spec-built disk releases its catalog lock with the kernel's owned disks");
		await close!();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});
