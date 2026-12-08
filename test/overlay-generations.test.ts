// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Copy-on-write overlay generation tests. These exercise the semantics that
// durable workspace rewind/fork depends on: newest-layer resolution, empty
// deletion shadows, immutable sealed heads, branching, write generations and
// observable storage usage.
//
//   node --test test/overlay-generations.test.ts

import assert from "node:assert/strict";
import test from "node:test";
import { CowDisk, SparseBase, ZeroBase } from "../js/core/block.ts";
import {
	LayeredOverlayStore,
	MemoryOverlayStore,
	OverlayGenerationSealedError,
	type OverlayGenerationLayer,
} from "../js/core/overlay-generations.ts";

const B = 4096;
const fill = (v: number, n = B) => new Uint8Array(n).fill(v);

function layer(id: string, store = new MemoryOverlayStore({ uid: `uid-${id}` }), parent?: string): OverlayGenerationLayer {
	return { id, ...(parent === undefined ? {} : { parent }), store, sealed: false };
}

async function readBlock(disk: CowDisk, block: number): Promise<Uint8Array> {
	const out = new Uint8Array(B);
	await disk.read(block * B, [out]);
	return out;
}

async function writeBlock(disk: CowDisk, block: number, data: Uint8Array): Promise<void> {
	await disk.write(block * B, [data]);
}

test("memory overlay saves atomically copy input and output bytes", async () => {
	const store = new MemoryOverlayStore({ uid: "mem" });
	await store.open("base");
	const input = fill(7);
	await store.save([[2, input]], [], { gen: 3 });
	input.fill(9);
	const got = (await store.getBlocks([2])).get(2)!;
	assert.deepEqual(got, fill(7));
	got.fill(1);
	assert.deepEqual((await store.getBlocks([2])).get(2)!, fill(7));
	assert.equal(store.gen, 3);
	assert.deepEqual(store.usage(), { chunks: 1, bytes: B });
});

test("memory overlay rejects duplicate or conflicting blocks in one save", async () => {
	const store = new MemoryOverlayStore();
	await store.open("base");
	await assert.rejects(store.save([[1, fill(1)], [1, fill(2)]], []), /duplicate/);
	await assert.rejects(store.save([[1, fill(1)]], [1]), /both put and deleted/);
});

test("newest generation layer resolves blocks without copying parent data", async () => {
	const parentStore = new MemoryOverlayStore({ uid: "parent" });
	const parent = new LayeredOverlayStore([layer("gen-a", parentStore)]);
	await parent.open("base");
	await parent.save([[1, fill(4)], [2, fill(5)]], [], { gen: 1 });
	const before = await parent.usage();
	const child = await parent.fork(() => new MemoryOverlayStore({ uid: "child" }), "gen-b");
	await child.open("base");
	assert.deepEqual((await child.getBlocks([1, 2])).get(1), fill(4));
	assert.deepEqual((await child.getBlocks([1, 2])).get(2), fill(5));
	assert.deepEqual(await child.usage(), { ...before, measured: true, layers: [
		{ id: "gen-a", chunks: 2, bytes: 2 * B, measured: true },
		{ id: "gen-b", chunks: 0, bytes: 0, measured: true },
	] });
});

test("sealed generations reject writes deterministically but can branch more than once", async () => {
	const root = new LayeredOverlayStore([layer("gen-a")]);
	await root.open("base");
	await root.save([[1, fill(1)]], []);
	const left = await root.fork(() => new MemoryOverlayStore(), "gen-left");
	await assert.rejects(root.save([[2, fill(2)]], []), OverlayGenerationSealedError);
	const right = await root.fork(() => new MemoryOverlayStore(), "gen-right");
	await left.open("base");
	await right.open("base");
	await left.save([[2, fill(2)]], []);
	await right.save([[2, fill(3)]], []);
	assert.deepEqual((await left.getBlocks([2])).get(2), fill(2));
	assert.deepEqual((await right.getBlocks([2])).get(2), fill(3));
	assert.equal(left.generation().parent, "gen-a");
	assert.equal(right.generation().parent, "gen-a");
});

test("a zeroed block shadows its parent record in a CowDisk generation child", async () => {
	const rootStore = new MemoryOverlayStore({ uid: "root" });
	const root = new LayeredOverlayStore([layer("gen-a", rootStore)]);
	const base = new ZeroBase(16 * B);
	const disk = await new CowDisk(base, { store: root, log: () => {} }).open();
	await writeBlock(disk, 1, fill(8));
	await disk.flush();
	assert.deepEqual(await readBlock(disk, 1), fill(8));

	const childStore = await root.fork(() => new MemoryOverlayStore({ uid: "child" }), "gen-b");
	const childDisk = await new CowDisk(base, { store: childStore, log: () => {} }).open();
	assert.deepEqual(await readBlock(childDisk, 1), fill(8));
	await childDisk.writeZeroes(B, B);
	await childDisk.flush();
	assert.deepEqual(await readBlock(childDisk, 1), new Uint8Array(B));
	const childHead = childStore.head.store as MemoryOverlayStore;
	assert.equal(childHead.blocks.get(1)?.byteLength, 0, "delete is an empty shadow record");
	assert.equal((await childStore.getBlocks([1])).get(1)?.byteLength, 0);
});

test("nonzero base content falls through only when no overlay generation records a block", async () => {
	const baseBlock = fill(6);
	const base = new SparseBase(16 * B, new Map([[0, baseBlock]]));
	const root = new LayeredOverlayStore([layer("gen-a")]);
	const disk = await new CowDisk(base, { store: root, log: () => {} }).open();
	assert.deepEqual(await readBlock(disk, 0), baseBlock);
	const child = await root.fork(() => new MemoryOverlayStore(), "gen-b");
	const childDisk = await new CowDisk(base, { store: child, log: () => {} }).open();
	assert.deepEqual(await readBlock(childDisk, 0), baseBlock);
	await writeBlock(childDisk, 0, fill(7));
	assert.deepEqual(await readBlock(childDisk, 0), fill(7));
});

test("write generation metadata survives across a fork chain", async () => {
	const root = new LayeredOverlayStore([layer("gen-a")]);
	const disk = await new CowDisk(new ZeroBase(16 * B), { store: root, log: () => {} }).open();
	await writeBlock(disk, 1, fill(1));
	await disk.flush();
	assert.ok(disk.gen > 0);
	const gen = disk.gen;
	const child = await root.fork(() => new MemoryOverlayStore(), "gen-b");
	const childDisk = await new CowDisk(new ZeroBase(16 * B), { store: child, log: () => {} }).open();
	assert.equal(childDisk.gen, gen);
});

test("generation metadata and clear failure are explicit", async () => {
	const root = new LayeredOverlayStore([layer("gen-a")]);
	await root.open("base");
	assert.deepEqual(root.generation(), { schemaVersion: 1, id: "gen-a", depth: 1, sealed: false, blocks: 0 });
	const child = await root.fork(() => new MemoryOverlayStore(), "gen-b");
	assert.equal(root.generation().sealed, true);
	assert.equal(child.generation().depth, 2);
	await assert.rejects(child.clear(), /reference/);
});

test("a mismatched generation chain refuses CowDisk's clear default without rewriting history", async () => {
	const backing = new MemoryOverlayStore();
	const root = new LayeredOverlayStore([layer("gen-a", backing)]);
	await root.open("base-a");
	await root.save([[1, fill(1)]], []);
	const reopened = new LayeredOverlayStore([layer("gen-a", backing)]);
	const st = await reopened.open("base-b", { onMismatch: "clear" });
	assert.equal(st.mismatch, "base-a");
	assert.deepEqual((await backing.getBlocks([1])).get(1), fill(1));
});

test("generation chain topology and read-only parent stores are enforced", async () => {
	assert.throws(() => new LayeredOverlayStore([{ id: "gen-b", parent: "gen-a", store: new MemoryOverlayStore(), sealed: false }]), /root/);
	assert.throws(() => new LayeredOverlayStore([
		{ id: "gen-a", store: new MemoryOverlayStore(), sealed: false },
		{ id: "gen-b", parent: "gen-c", store: new MemoryOverlayStore(), sealed: false },
	]), /does not parent/);
	const backing = new MemoryOverlayStore();
	const chain = new LayeredOverlayStore([
		{ id: "gen-a", store: backing, sealed: true },
		{ id: "gen-b", parent: "gen-a", store: new MemoryOverlayStore(), sealed: false },
	]);
	await chain.open("base");
	await assert.rejects(backing.save([[1, new Uint8Array(1)]], []), /read-only/);
});

test("invalid generation ids are rejected", async () => {
	const root = new LayeredOverlayStore([layer("gen-a")]);
	await assert.rejects(root.fork(() => new MemoryOverlayStore(), "../bad"), /invalid overlay generation id/);
});
