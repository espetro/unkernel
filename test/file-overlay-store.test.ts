// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-backed overlay generation tests: atomic batch persistence, recovery
// ordering, identity mismatch handling, content verification and file-backed
// fork chains. These use temporary directories only.
//
//   node --test test/file-overlay-store.test.ts

import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ZeroBase, CowDisk } from "../js/core/block.ts";
import { FileChunkStoreBackend, scanFileChunkStoreEntries } from "../js/node/chunk-store-file.ts";
import { FileOverlayStore } from "../js/node/file-overlay-store.ts";
import { collectFileOverlayGenerationGarbage, compactFileOverlayGenerationHead, createFileOverlayGeneration, deleteFileOverlayGeneration, flattenFileOverlayGenerationChain, forkFileOverlayGeneration, openFileOverlayGenerationChain, readFileOverlayGeneration, rewindFileOverlayGeneration } from "../js/node/file-overlay-generations.ts";

const B = 4096;
const fill = (v: number, n = B) => new Uint8Array(n).fill(v);

async function tempdir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "unkernel-overlay-"));
}

test("file overlay saves, reloads and deletes through atomic batch manifests", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		const index = await store.open("base");
		assert.equal(index.keys.size, 0);
		await store.save([[1, fill(3)], [2, fill(4)]], [], { gen: 2 });
		await store.save([], [2], { gen: 3 });
		assert.deepEqual((await store.getBlocks([1])).get(1), fill(3));
		assert.equal((await store.getBlocks([2])).size, 0);
		assert.deepEqual(store.usage(), { chunks: 1, bytes: B });

		const reopened = new FileOverlayStore(dir);
		const reopenedIndex = await reopened.open("base");
		assert.deepEqual([...reopenedIndex.keys], [1]);
		assert.equal(reopenedIndex.gen, 3);
		assert.equal(reopenedIndex.uid, index.uid);
		assert.deepEqual((await reopened.getBlocks([1])).get(1), fill(3));
		const batches = (await readdir(join(dir, "batches"))).filter((name) => name.endsWith(".json"));
		assert.deepEqual(batches, ["000000000001.json", "000000000002.json"]);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay preserves batch order for concurrent same-instance saves", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base");
		await Promise.all([
			store.save([[1, fill(1)]], [], { gen: 1 }),
			store.save([[1, fill(2)]], [], { gen: 2 }),
			store.save([[1, fill(3)]], [], { gen: 3 }),
		]);
		assert.deepEqual((await store.getBlocks([1])).get(1), fill(3));
		const reopened = new FileOverlayStore(dir);
		await reopened.open("base");
		assert.deepEqual((await reopened.getBlocks([1])).get(1), fill(3));
		assert.equal(reopened.gen, 3);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay packs one save into large chunks and groups reads by chunk", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base");
		const blocks: Array<[number, Uint8Array]> = [];
		for (let i = 0; i < 300; i++) {
			const data = fill(i % 251);
			data[0] = i & 0xff;
			blocks.push([i, data]);
		}
		await store.save(blocks, []);
		// 300 * 4 KiB is 1.17 MiB, so a packed save needs two 1 MiB-limited
		// chunk objects rather than 300 tiny ones.
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, "chunks")).usage(), { chunks: 2, bytes: 300 * B });
		const reopened = new FileOverlayStore(dir);
		await reopened.open("base");
		const got = await reopened.getBlocks([0, 1, 255, 256, 299]);
		for (const block of [0, 1, 255, 256, 299]) {
			const want = fill(block % 251);
			want[0] = block & 0xff;
			assert.deepEqual(got.get(block), want);
		}
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay validates IO concurrency and keeps packed batch order deterministic", async () => {
	const dir = await tempdir();
	try {
		assert.throws(() => new FileOverlayStore(dir, { concurrency: 0 }), /concurrency/);
		assert.throws(() => new FileOverlayStore(dir, { concurrency: 33 }), /concurrency/);
		const blocks: Array<[number, Uint8Array]> = [];
		for (let i = 0; i < 520; i++) {
			const data = fill(i % 251);
			data[0] = i & 0xff;
			blocks.push([i, data]);
		}
		const batches: string[] = [];
		for (const concurrency of [1, 8]) {
			const store = new FileOverlayStore(join(dir, `c${concurrency}`), { concurrency });
			await store.open("base");
			await store.save(blocks, []);
			batches.push(await readFile(join(dir, `c${concurrency}`, "batches", "000000000001.json"), "utf8"));
			const reopened = new FileOverlayStore(join(dir, `c${concurrency}`), { concurrency });
			await reopened.open("base");
			const got = await reopened.getBlocks(blocks.map(([block]) => block));
			assert.equal(got.size, blocks.length);
			const want = fill(519 % 251);
			want[0] = 519 & 0xff;
			assert.deepEqual(got.get(519), want);
		}
		assert.equal(batches[0], batches[1]);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay refuses or clears identity mismatches explicitly", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base-a");
		await store.save([[1, fill(1)]], []);
		const refused = await new FileOverlayStore(dir).open("base-b", { onMismatch: "refuse" });
		assert.equal(refused.mismatch, "base-a");
		const cleared = await new FileOverlayStore(dir).open("base-b", { onMismatch: "clear" });
		assert.equal(cleared.cleared, "base-a");
		assert.equal(cleared.keys.size, 0);
		const after = new FileOverlayStore(dir);
		await after.open("base-b");
		assert.equal((await after.getBlocks([1])).size, 0);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay rejects a missing batch sequence as corrupt input", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base");
		await store.save([[1, fill(1)]], []);
		await store.save([[2, fill(2)]], []);
		await rename(join(dir, "batches", "000000000001.json"), join(dir, "batches", "000000000003.json"));
		await rm(join(dir, "batches", "000000000002.json"), { force: true });
		// Renaming 1 to 3 collides with the natural next sequence; make the gap explicit.
		await rm(join(dir, "batches", "000000000003.json"), { force: true });
		await writeFile(join(dir, "batches", "000000000003.json"), `${JSON.stringify({ schemaVersion: 1, puts: [], dels: [] })}\n`);
		await assert.rejects(new FileOverlayStore(dir).open("base"), /sequence jumps/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay rejects malformed batch input", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base");
		await store.save([[1, fill(1)]], []);
		const path = join(dir, "batches", "000000000001.json");
		const batch = JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>;
		batch.extra = true;
		await writeFile(path, `${JSON.stringify(batch)}\n`);
		await assert.rejects(new FileOverlayStore(dir).open("base"), /unknown batch field/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file-backed generation chains persist fork layering and deletion shadows", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		const base = new ZeroBase(16 * B);
		const disk = await new CowDisk(base, { store: root, log: () => {} }).open();
		await disk.write(B, [fill(8)]);
		await disk.flush();
		const child = await forkFileOverlayGeneration(dir, root, "gen-b");
		const childDisk = await new CowDisk(base, { store: child, log: () => {} }).open();
		const out = new Uint8Array(B);
		await childDisk.read(B, [out]);
		assert.deepEqual(out, fill(8));
		await childDisk.writeZeroes(B, B);
		await childDisk.flush();

		const reopenedChild = await openFileOverlayGenerationChain(dir, "gen-b");
		const reopenedDisk = await new CowDisk(base, { store: reopenedChild, log: () => {} }).open();
		const reread = new Uint8Array(B);
		await reopenedDisk.read(B, [reread]);
		assert.deepEqual(reread, new Uint8Array(B));
		const usage = await reopenedChild.usage();
		assert.equal(usage.measured, true);
		assert.ok(usage.bytes >= B);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("flattening materializes a chain as a fresh root while sharing chunks and preserving logical state", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(8)], [2, fill(7)]], [], { gen: 1 });
		await root.save([[3, fill(6)]], [], { gen: 1 });
		const child = await forkFileOverlayGeneration(dir, root, "gen-b");
		await child.open("base");
		await child.save([[2, fill(9)], [4, fill(5)]], [1], { gen: 2 });

		const before = await scanFileChunkStoreEntries(join(dir, ".chunks"));
		assert.equal(before.entries.length, 3, "separate saves produce distinct packed chunks");
		const flattened = await flattenFileOverlayGenerationChain(dir, child, "flat");
		assert.equal(flattened.depthBefore, 2);
		assert.equal(flattened.records, 4);
		assert.equal(flattened.zeroRecords, 1);
		assert.equal(flattened.chunkReferences, 2);
		assert.equal(flattened.logicalBytes, 3 * B, "zero deletion shadows carry no chunk bytes");
		assert.ok(flattened.checkpointBytes > 0);
		const afterFlatten = await scanFileChunkStoreEntries(join(dir, ".chunks"));
		assert.deepEqual(afterFlatten.entries.map((entry) => [entry.key, entry.bytes]), before.entries.map((entry) => [entry.key, entry.bytes]), "flattening copies manifest references, not chunk bytes");

		const flat = flattened.chain;
		assert.equal(flat.layers.length, 1);
		const meta = await readFileOverlayGeneration(dir, "flat");
		assert.equal(meta.parent, undefined);
		assert.equal(meta.sealed, false);
		const index = await flat.open("base");
		assert.deepEqual([...index.keys].sort((a, b) => a - b), [1, 2, 3, 4]);
		assert.equal(index.gen, 2);
		const got = await flat.getBlocks([1, 2, 3, 4]);
		assert.equal(got.get(1)?.byteLength, 0, "the deletion shadow is part of the materialized key set");
		assert.deepEqual(got.get(2), fill(9));
		assert.deepEqual(got.get(3), fill(6));
		assert.deepEqual(got.get(4), fill(5));

		await flat.save([[3, fill(1)]], [], { gen: 3 });
		assert.deepEqual((await child.getBlocks([3])).get(3), fill(6), "flattening does not rewrite or seal the source chain");
		await assert.rejects(flattenFileOverlayGenerationChain(dir, child, "flat"), /already exists/);

		await deleteFileOverlayGeneration(dir, "gen-b");
		await deleteFileOverlayGeneration(dir, "gen-a");
		const gc = await collectFileOverlayGenerationGarbage(dir);
		assert.equal(gc.deletedChunks, 2, "the deleted source-only chunk and the flattened block overwritten after materialization are reclaimed");
		const reread = await openFileOverlayGenerationChain(dir, "flat");
		await reread.open("base");
		assert.deepEqual((await reread.getBlocks([2, 3])).get(2), fill(9));
		assert.deepEqual((await reread.getBlocks([2, 3])).get(3), fill(1));
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("flattening refuses missing chunk bytes before publishing a truncated generation", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(8)]], []);
		const key = (await scanFileChunkStoreEntries(join(dir, ".chunks"))).entries[0]!.key;
		const hex = key.slice("sha256:".length);
		await rm(join(dir, ".chunks", hex.slice(0, 2), hex.slice(2)));
		await assert.rejects(flattenFileOverlayGenerationChain(dir, root, "flat"), /missing chunk/);
		await assert.rejects(readFileOverlayGeneration(dir, "flat"), /missing/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file generation metadata seals parents while still allowing sibling branches", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(1)]], []);
		const left = await forkFileOverlayGeneration(dir, root, "gen-left");
		assert.equal((await readFileOverlayGeneration(dir, "gen-a")).sealed, true);
		const reopenedRoot = await openFileOverlayGenerationChain(dir, "gen-a");
		await reopenedRoot.open("base");
		await assert.rejects(reopenedRoot.save([[2, fill(2)]], []), /sealed/);
		const right = await rewindFileOverlayGeneration(dir, "gen-a", "gen-right");
		await left.open("base");
		await right.open("base");
		await left.save([[2, fill(2)]], []);
		await right.save([[2, fill(3)]], []);
		assert.deepEqual((await left.getBlocks([2])).get(2), fill(2));
		assert.deepEqual((await right.getBlocks([2])).get(2), fill(3));
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file generation layers share identical chunk bytes chain-wide", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(9)]], []);
		const child = await forkFileOverlayGeneration(dir, root, "gen-b");
		await child.open("base");
		await child.save([[2, fill(9)]], []);
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, ".chunks")).usage(), { chunks: 1, bytes: B });
		const logical = await child.usage();
		assert.equal(logical.bytes, 2 * B);
		assert.equal(logical.measured, true);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file generation catalogs reject malformed parent chains", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		await createFileOverlayGeneration(dir, "gen-b");
		await writeFile(join(dir, "gen-a", "generation.json"), `${JSON.stringify({ schemaVersion: 1, id: "gen-a", parent: "gen-b", createdAt: new Date().toISOString(), sealed: true })}\n`);
		await writeFile(join(dir, "gen-b", "generation.json"), `${JSON.stringify({ schemaVersion: 1, id: "gen-b", parent: "gen-a", createdAt: new Date().toISOString(), sealed: true })}\n`);
		await assert.rejects(openFileOverlayGenerationChain(dir, "gen-a"), /cycles/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("generation garbage collection removes chunks overwritten within one generation", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(1)]], []);
		await root.save([[1, fill(2)]], []);
		const compacted = await compactFileOverlayGenerationHead(root);
		assert.equal(compacted.batchesBefore, 2);
		assert.equal(compacted.batchesAfter, 0);
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, ".chunks")).usage(), { chunks: 2, bytes: 2 * B });

		const dry = await collectFileOverlayGenerationGarbage(dir, { dryRun: true });
		assert.equal(dry.unreferencedChunks, 1);
		assert.equal(dry.unreferencedBytes, B);
		assert.equal(dry.deletedChunks, 0);
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, ".chunks")).usage(), { chunks: 2, bytes: 2 * B });

		const result = await collectFileOverlayGenerationGarbage(dir);
		assert.equal(result.referencedChunks, 1);
		assert.equal(result.deletedChunks, 1);
		assert.equal(result.deletedBytes, B);
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, ".chunks")).usage(), { chunks: 1, bytes: B });
		assert.deepEqual((await root.getBlocks([1])).get(1), fill(2));
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("deleting a leaf generation lets garbage collection reclaim only its unique chunks", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(1)]], []);
		const left = await forkFileOverlayGeneration(dir, root, "gen-left");
		await left.open("base");
		await left.save([[2, fill(2)]], []);
		const right = await rewindFileOverlayGeneration(dir, "gen-a", "gen-right");
		await right.open("base");
		await right.save([[3, fill(3)]], []);
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, ".chunks")).usage(), { chunks: 3, bytes: 3 * B });

		await assert.rejects(deleteFileOverlayGeneration(dir, "gen-a"), /child generation/);
		await deleteFileOverlayGeneration(dir, "gen-left");
		await assert.rejects(readFileOverlayGeneration(dir, "gen-left"), /missing/);
		const result = await collectFileOverlayGenerationGarbage(dir);
		assert.equal(result.generations, 2);
		assert.equal(result.referencedChunks, 2);
		assert.equal(result.deletedChunks, 1);
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, ".chunks")).usage(), { chunks: 2, bytes: 2 * B });
		assert.deepEqual((await right.getBlocks([1, 3])).get(1), fill(1));
		assert.deepEqual((await right.getBlocks([1, 3])).get(3), fill(3));
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("generation garbage collection preserves shared branch chunks and removes interrupted write temporaries", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(9)]], []);
		const child = await forkFileOverlayGeneration(dir, root, "gen-b");
		await child.open("base");
		await child.save([[2, fill(9)]], []);
		// Identical content is one shared physical chunk even though two logical blocks use it.
		assert.deepEqual(await new FileChunkStoreBackend(join(dir, ".chunks")).usage(), { chunks: 1, bytes: B });
		const scan = await scanFileChunkStoreEntries(join(dir, ".chunks"));
		const fanout = scan.entries[0]!.key.slice("sha256:".length, "sha256:".length + 2);
		const temp = join(dir, ".chunks", fanout, ".interrupted.tmp");
		await writeFile(temp, "partial");
		const result = await collectFileOverlayGenerationGarbage(dir);
		assert.equal(result.deletedChunks, 0);
		assert.equal(result.tempFiles, 1);
		assert.equal(result.tempFilesRemoved, 1);
		assert.deepEqual(await scanFileChunkStoreEntries(join(dir, ".chunks")), { entries: scan.entries, tempFiles: [] });
		assert.deepEqual((await child.getBlocks([1, 2])).get(1), fill(9));
		assert.deepEqual((await child.getBlocks([1, 2])).get(2), fill(9));
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("generation garbage collection refuses corrupt catalogs before deleting anything", async () => {
	const dir = await tempdir();
	try {
		await createFileOverlayGeneration(dir, "gen-a");
		const root = await openFileOverlayGenerationChain(dir, "gen-a");
		await root.open("base");
		await root.save([[1, fill(1)]], []);
		await root.save([[1, fill(2)]], []);
		const scan = await scanFileChunkStoreEntries(join(dir, ".chunks"));
		// Remove the live fill(2) chunk. The overwritten fill(1) chunk is garbage,
		// but corruption must stop the pass before even that collectible chunk is deleted.
		const entries = scan.entries;
		let live;
		for (const entry of entries) {
			const data = await new FileChunkStoreBackend(join(dir, ".chunks")).get(entry.key);
			if (data?.[0] === 2) live = entry;
		}
		await new FileChunkStoreBackend(join(dir, ".chunks")).delete(live!.key);
		await assert.rejects(collectFileOverlayGenerationGarbage(dir), /missing chunk/);
		assert.equal((await scanFileChunkStoreEntries(join(dir, ".chunks"))).entries.length, 1);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});


test("file overlay compaction checkpoints final records and survives stale pre-commit batches", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base");
		const want = new Map<number, Uint8Array>();
		for (let i = 0; i < 20; i++) {
			const block = i % 3;
			const data = fill(i + 1);
			await store.save([[block, data]], [], { gen: i + 1 });
			want.set(block, data);
		}
		const stale = await readFile(join(dir, "batches", "000000000001.json"));
		const result = await store.compact();
		assert.equal(result.seq, 20);
		assert.equal(result.records, 3);
		assert.equal(result.batchesBefore, 20);
		assert.equal(result.batchesAfter, 0);
		assert.ok(result.checkpointBytes > 0);
		assert.deepEqual((await readdir(join(dir, "batches"))).filter((name) => name.endsWith(".json")), ["checkpoint.json"]);

		// A crash after the checkpoint commit may leave pre-commit batches behind;
		// replay ignores them even if their bytes disagree with the checkpoint.
		await writeFile(join(dir, "batches", "000000000001.json"), stale);
		const reopened = new FileOverlayStore(dir);
		const index = await reopened.open("base");
		assert.equal(index.gen, 20);
		assert.deepEqual([...index.keys].sort((a, b) => a - b), [0, 1, 2]);
		for (const [block, data] of want) assert.deepEqual((await reopened.getBlocks([block])).get(block), data);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay compaction chains later batches after the checkpoint sequence", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base");
		await store.save([[1, fill(1)]], [], { gen: 1 });
		await store.save([[1, fill(2)]], [], { gen: 2 });
		await store.save([[3, new Uint8Array(0)]], [], { gen: 3 });
		await store.compact();
		await store.save([[2, fill(3)]], [], { gen: 4 });
		assert.deepEqual((await readdir(join(dir, "batches"))).filter((name) => /^\d+\.json$/.test(name)), ["000000000004.json"]);
		const reopened = new FileOverlayStore(dir);
		const index = await reopened.open("base");
		assert.equal(index.gen, 4);
		assert.deepEqual((await reopened.getBlocks([1, 2])).get(1), fill(2));
		assert.deepEqual((await reopened.getBlocks([1, 2])).get(2), fill(3));
		assert.equal((await reopened.getBlocks([3])).get(3)?.byteLength, 0);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file overlay rejects malformed checkpoints and post-checkpoint sequence gaps", async () => {
	const dir = await tempdir();
	try {
		const store = new FileOverlayStore(dir);
		await store.open("base");
		await store.save([[1, fill(1)]], [], { gen: 1 });
		await store.save([[1, fill(2)]], [], { gen: 2 });
		await store.compact();
		await store.save([[2, fill(3)]], [], { gen: 3 });
		await rm(join(dir, "batches", "000000000003.json"));
		await writeFile(join(dir, "batches", "000000000005.json"), `${JSON.stringify({ schemaVersion: 1, writeGen: 5, puts: [], dels: [] })}\n`);
		await assert.rejects(new FileOverlayStore(dir).open("base"), /sequence jumps/);
		await rm(join(dir, "batches", "000000000005.json"), { force: true });

		const path = join(dir, "batches", "checkpoint.json");
		const checkpoint = JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>;
		checkpoint.extra = true;
		await writeFile(path, `${JSON.stringify(checkpoint)}\n`);
		await assert.rejects(new FileOverlayStore(dir).open("base"), /unknown checkpoint field/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});
