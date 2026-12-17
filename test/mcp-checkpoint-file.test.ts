// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The MCP checkpoint file store's durability boundary, without a kernel.
//
//   node --test test/mcp-checkpoint-file.test.ts
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { readdir, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { KernelSnapshot } from "../js/core/snapshot.ts";
import { createMcpCheckpointFileStore } from "../js/node/mcp-checkpoint-file.ts";

function snapshot(fill: number): KernelSnapshot {
	const memory = new Uint8Array(64 * 1024);
	memory[0] = fill;
	memory[memory.length - 1] = fill + 1;
	return {
		version: 1,
		fingerprint: "mcp-checkpoint-test",
		memory64: false,
		memory,
		freeBytes: 123,
		monotonicMs: 456,
		consoleSize: 0,
		input: Uint8Array.of(7, 8, 9),
		disks: [],
		devices: {},
	};
}

function tempdir(): string {
	return mkdtempSync(join(tmpdir(), "kw-mcp-checkpoint-"));
}

test("checkpoint file store round-trips a snapshot atomically with owner-only permissions", async () => {
	const dir = tempdir();
	try {
		const store = createMcpCheckpointFileStore(dir);
		const first = snapshot(1);
		const saved = await store.save(first, new AbortController().signal);
		assert.ok(saved.bytes > first.memory.byteLength);
		const loaded = await store.load();
		assert.ok(loaded);
		assert.equal(loaded.fingerprint, first.fingerprint);
		assert.equal(loaded.memory.byteLength, first.memory.byteLength);
		assert.equal(loaded.memory[0], 1);
		assert.equal(loaded.memory[loaded.memory.length - 1], 2);
		assert.deepEqual([...loaded.input], [7, 8, 9]);
		assert.equal((await stat(join(dir, "latest.kwsnap"))).mode & 0o777, 0o600);
		assert.deepEqual((await readdir(dir)).filter((f) => f.endsWith(".tmp")), []);

		const second = snapshot(9);
		await store.save(second, new AbortController().signal);
		const replaced = await store.load();
		assert.equal(replaced?.memory[0], 9);
		assert.deepEqual((await readdir(dir)).filter((f) => f.endsWith(".tmp")), []);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("checkpoint file store reports a missing checkpoint and removes an aborted temporary write", async () => {
	const dir = tempdir();
	try {
		const store = createMcpCheckpointFileStore(dir);
		assert.equal(await store.load(), undefined);
		const ctrl = new AbortController();
		ctrl.abort(new Error("commit timed out"));
		await assert.rejects(store.save(snapshot(1), ctrl.signal), /commit timed out/);
		assert.deepEqual(await readdir(dir), []);
		assert.equal(await store.load(), undefined);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});
