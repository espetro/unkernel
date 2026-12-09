// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node-only layout tests for CLI snapshot chunk garbage collection. These
// validate reachability, locking and dry-run behavior; they do not measure
// browser or kernel snapshot latency.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir, hostname } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { ChunkStore } from "../js/core/chunk-store.ts";
import { SNAPSHOT_MEMORY_CHUNK_BYTES } from "../js/core/chunk-store-snapshot.ts";
import type { KernelSnapshot } from "../js/core/snapshot.ts";
import { FileChunkStoreBackend } from "../js/node/chunk-store-file.ts";
import { collectCliSnapshotChunkGarbage } from "../js/node/snapshot-chunk-gc.ts";
import { acquireCliSnapshotLock } from "../js/node/snapshot-chunk-lock.ts";
import { readCliSnapshotChunks, writeCliSnapshotChunks } from "../js/node/snapshot-chunks-cli.ts";

const C = SNAPSHOT_MEMORY_CHUNK_BYTES;

function fixture(chunks = 4): KernelSnapshot {
	const memory = new Uint8Array(chunks * C);
	memory[0] = 1;
	memory[C - 1] = 2;
	memory[2 * C] = 3;
	memory[2 * C + 1024] = 4;
	return {
		version: 1,
		fingerprint: "test-kernel",
		cpus: 1,
		memory64: false,
		memory,
		freeBytes: 4096,
		monotonicMs: 123.5,
		consoleSize: (24 << 16) | 80,
		input: new Uint8Array([107, 119, 10]),
		disks: [],
		devices: {},
	};
}

async function tempStore(t: TestContext): Promise<string> {
	const dir = await mkdtemp(join(tmpdir(), "uk-snapshot-gc-"));
	t.after(() => rm(dir, { recursive: true, force: true }));
	return dir;
}

async function twoCheckpoints(dir: string, compression: "none" | "deflate" = "none") {
	const firstSnapshot = fixture();
	const first = await writeCliSnapshotChunks(dir, firstSnapshot, { compression });
	const secondSnapshot = fixture();
	secondSnapshot.memory[0] = 9;
	secondSnapshot.monotonicMs = 223.5;
	const second = await writeCliSnapshotChunks(dir, secondSnapshot, { compression });
	return { first, second };
}

test("GC keeps the latest root and shared chunks while deleting superseded unique objects", async (t) => {
	const dir = await tempStore(t);
	const { first, second } = await twoCheckpoints(dir);
	const dry = await collectCliSnapshotChunkGarbage(dir, { dryRun: true });
	assert.equal(dry.chunksBefore, 6);
	assert.equal(dry.chunksKept, 4);
	assert.equal(dry.unreachableChunks, 2);
	assert.equal(dry.chunksDeleted, 0);
	assert.equal((await readCliSnapshotChunks(dir, first.key)).memory[0], 1);

	const result = await collectCliSnapshotChunkGarbage(dir);
	assert.equal(result.unreachableChunks, 2);
	assert.equal(result.chunksDeleted, 2);
	assert.ok(result.bytesDeleted > 0);
	assert.equal(result.unknownEntries, 0);
	await assert.rejects(readCliSnapshotChunks(dir, first.key), /missing|not found|ENOENT/i);
	const restored = await readCliSnapshotChunks(dir, second.key);
	assert.equal(restored.monotonicMs, 223.5);
	assert.equal(restored.memory[0], 9);
	assert.equal(restored.memory[2 * C], 3);
});

test("--keep preserves an older restorable manifest root", async (t) => {
	const dir = await tempStore(t);
	const { first } = await twoCheckpoints(dir);
	const result = await collectCliSnapshotChunkGarbage(dir, { keep: [first.key] });
	assert.equal(result.unreachableChunks, 0);
	assert.equal(result.chunksDeleted, 0);
	const restored = await readCliSnapshotChunks(dir, first.key);
	assert.equal(restored.memory[0], 1);
});

test("GC keeps forked disk overlay objects reachable from a kept manifest", async (t) => {
	const dir = await tempStore(t);
	const overlayBytes = new Uint8Array(4096).fill(1);
	const firstSnapshot = fixture();
	firstSnapshot.disks = [{ name: "root", identity: "test-root", gen: 1, overlay: new Map([[3, overlayBytes]]) }];
	const first = await writeCliSnapshotChunks(dir, firstSnapshot);
	const second = await writeCliSnapshotChunks(dir, { ...fixture(), monotonicMs: 223.5 });
	const result = await collectCliSnapshotChunkGarbage(dir, { keep: [first.key] });
	assert.equal(result.unreachableChunks, 0);
	assert.deepEqual((await readCliSnapshotChunks(dir, first.key)).disks[0]!.overlay!.get(3), overlayBytes);
	assert.equal((await readCliSnapshotChunks(dir, second.key)).monotonicMs, 223.5);
});

test("compressed schema-2 roots remain reachable through GC", async (t) => {
	const dir = await tempStore(t);
	const { first, second } = await twoCheckpoints(dir, "deflate");
	assert.equal(first.manifest.schemaVersion, 2);
	const result = await collectCliSnapshotChunkGarbage(dir, { keep: [first.key] });
	assert.equal(result.unreachableChunks, 0);
	const restored = await readCliSnapshotChunks(dir, second.key);
	assert.equal(restored.memory[0], 9);
});

test("orphan chunks and stale temporary files are dry-run visible and then deleted", async (t) => {
	const dir = await tempStore(t);
	await twoCheckpoints(dir);
	const store = new ChunkStore(new FileChunkStoreBackend(dir, "test"));
	const orphan = await store.put(new Uint8Array([1, 2, 3]));
	const orphanHex = orphan.key.slice("sha256:".length);
	const orphanPath = join(dir, orphanHex.slice(0, 2), orphanHex.slice(2));
	const tempPath = join(dir, "latest.test.tmp");
	await writeFile(tempPath, "stale");
	const dry = await collectCliSnapshotChunkGarbage(dir, { dryRun: true });
	assert.equal(dry.unreachableChunks, 3);
	assert.equal(dry.tempFiles, 1);
	assert.equal(existsSync(orphanPath), true);
	assert.equal(existsSync(tempPath), true);
	const result = await collectCliSnapshotChunkGarbage(dir);
	assert.equal(result.chunksDeleted, 3);
	assert.equal(result.tempFilesDeleted, 1);
	assert.equal(existsSync(orphanPath), false);
	assert.equal(existsSync(tempPath), false);
});

test("an actively held lock blocks writers and garbage collection", async (t) => {
	const dir = await tempStore(t);
	const lock = await acquireCliSnapshotLock(dir, "write");
	await assert.rejects(writeCliSnapshotChunks(dir, fixture()), /locked by write pid/);
	await assert.rejects(collectCliSnapshotChunkGarbage(dir), /locked by write pid/);
	await lock.release();
	const written = await writeCliSnapshotChunks(dir, fixture());
	assert.match(written.key, /^sha256:[0-9a-f]{64}$/);
});

test("a dead same-host owner's stale lock is removed before writing", async (t) => {
	const dir = await tempStore(t);
	await writeFile(join(dir, "lock"), `${JSON.stringify({ schemaVersion: 1, operation: "write", pid: 99999999, host: hostname(), createdAt: new Date().toISOString() })}\n`);
	const written = await writeCliSnapshotChunks(dir, fixture());
	assert.match(written.key, /^sha256:[0-9a-f]{64}$/);
	assert.equal(existsSync(join(dir, "lock")), false);
});

test("GC refuses a store with no latest or explicit keep root", async (t) => {
	const dir = await tempStore(t);
	const store = new ChunkStore(new FileChunkStoreBackend(dir, "test"));
	const orphan = await store.put(new Uint8Array([1, 2, 3]));
	await assert.rejects(collectCliSnapshotChunkGarbage(dir), /no latest snapshot and no --keep/);
	const hex = orphan.key.slice("sha256:".length);
	assert.equal(existsSync(join(dir, hex.slice(0, 2), hex.slice(2))), true);
});

test("the CLI reports machine-readable GC results without booting a kernel", async (t) => {
	const dir = await tempStore(t);
	await twoCheckpoints(dir);
	const run = spawnSync(process.execPath, ["js/cli.ts", "snapshot-gc", dir, "--dry-run", "--json"], {
		cwd: new URL("..", import.meta.url).pathname,
		encoding: "utf8",
	});
	assert.equal(run.status, 0, run.stderr);
	const result = JSON.parse(run.stdout) as { schemaVersion: number; dryRun: boolean; unreachableChunks: number; chunksDeleted: number };
	assert.equal(result.schemaVersion, 1);
	assert.equal(result.dryRun, true);
	assert.equal(result.unreachableChunks, 2);
	assert.equal(result.chunksDeleted, 0);
	const help = spawnSync(process.execPath, ["js/cli.ts", "snapshot-gc", "--help"], {
		cwd: new URL("..", import.meta.url).pathname,
		encoding: "utf8",
	});
	assert.equal(help.status, 0);
	assert.match(help.stdout, /^Usage: unkernel snapshot-gc DIR/);
});
