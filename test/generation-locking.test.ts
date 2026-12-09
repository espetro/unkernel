// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Catalog writer-lock behavior: live exclusion, close flushing, composed
// management operations, stale-heartbeat recovery and dead-process recovery.
//
//   node --test test/generation-locking.test.ts

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { forkFileOverlayGeneration, openFileOverlayGenerationChain } from "../js/node/file-overlay-generations.ts";
import { lockFileOverlayGenerationCatalog } from "../js/node/file-overlay-generation-lock.ts";
import { openFileGenerationDataDisk } from "../js/node/generation-disk.ts";
import { encodeKwsparse } from "../js/core/kwsparse.ts";

const BLOCK = 4096;
const fill = (byte: number) => new Uint8Array(BLOCK).fill(byte);

function templateBytes(): Uint8Array {
	return encodeKwsparse({ size: 8 * BLOCK, blocks: [[0, fill(1)]] });
}

async function tempdir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "unkernel-generation-lock-"));
}

async function readBlock(disk: { read(off: number, views: Uint8Array[]): unknown }, block: number): Promise<Uint8Array> {
	const out = new Uint8Array(BLOCK);
	await disk.read(block * BLOCK, [out]);
	return out;
}

test("one generation data disk excludes another writer until close(), which flushes", async () => {
	const dir = await tempdir();
	try {
		const first = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await assert.rejects(openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} }), /locked: held by pid/);
		const data = fill(7);
		await first.disk.write(3 * BLOCK, [data]);
		await first.close();

		const second = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		assert.deepEqual(await readBlock(second.disk, 3), data, "close() flushed the pending write before releasing the lock");
		await second.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("catalog mutations compose with an open disk's lock instead of bypassing it", async () => {
	const dir = await tempdir();
	try {
		const opened = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await assert.rejects(forkFileOverlayGeneration(dir, opened.chain, "child"), /locked: held by pid/);
		await forkFileOverlayGeneration(dir, opened.chain, "child", { lock: opened.lock });
		await opened.close();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("file-backed chain saves use the catalog lock even without the data-disk wrapper", async () => {
	const dir = await tempdir();
	try {
		const opened = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		const chain = await openFileOverlayGenerationChain(dir, "main");
		await chain.open("kwdata-v1 size=32768 bs=4096");
		await assert.rejects(chain.save([[3, fill(7)]], []), /locked: held by pid/);
		await opened.close();

		await chain.save([[3, fill(7)]], []);
		assert.deepEqual((await chain.getBlocks([3])).get(3), fill(7));
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("a closed disk cannot save through the generation chain again", async () => {
	const dir = await tempdir();
	try {
		const opened = await openFileGenerationDataDisk({ dir, template: templateBytes(), log: () => {} });
		await opened.close();
		await opened.disk.write(3 * BLOCK, [fill(8)]);
		await assert.rejects((async () => { await opened.disk.flush(); })(), /lock .* is released/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("a stale live-owner heartbeat can be reclaimed and the losing owner fails closed", async () => {
	const dir = await tempdir();
	try {
		const first = await lockFileOverlayGenerationCatalog(dir, { staleMs: 30 });
		const ownerPath = join(dir, ".lock", "owner.json");
		const owner = JSON.parse(await readFile(ownerPath, "utf8")) as Record<string, unknown>;
		owner.heartbeatAt = new Date(Date.now() - 1_000).toISOString();
		await writeFile(ownerPath, `${JSON.stringify(owner)}\n`);

		const second = await lockFileOverlayGenerationCatalog(dir, { staleMs: 30, timeoutMs: 200 });
		assert.notEqual(second.token, first.token);
		await assert.rejects(first.assertOwner(), /was replaced|owned by another writer|was removed/);
		await second.release();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("a live owner process excludes another process until it releases", async () => {
	const dir = await tempdir();
	const moduleUrl = new URL("../js/node/file-overlay-generation-lock.ts", import.meta.url).href;
	const source = `import(${JSON.stringify(moduleUrl)}).then(async (m) => { const lock = await m.lockFileOverlayGenerationCatalog(${JSON.stringify(dir)}); console.log("ready"); process.stdin.on("data", () => { void lock.release().then(() => process.exit(0)); }); })`;
	const child = spawn(process.execPath, ["-e", source], { stdio: ["pipe", "pipe", "ignore"] });
	try {
		await new Promise<void>((resolve, reject) => {
			child.stdout.once("data", () => resolve());
			child.once("error", reject);
			child.once("exit", () => reject(new Error("lock owner exited before readiness")));
		});
		await assert.rejects(lockFileOverlayGenerationCatalog(dir), /locked: held by pid/);
		child.stdin.write("x");
		await new Promise<void>((resolve, reject) => {
			child.once("error", reject);
			child.once("exit", () => resolve());
		});
		const after = await lockFileOverlayGenerationCatalog(dir);
		await after.release();
	} finally {
		if (!child.killed) child.kill();
		await rm(dir, { recursive: true, force: true });
	}
});

test("a killed owner's lock is reclaimed without waiting for heartbeat expiry", async () => {
	const dir = await tempdir();
	try {
		const moduleUrl = new URL("../js/node/file-overlay-generation-lock.ts", import.meta.url).href;
		const source = `import(${JSON.stringify(moduleUrl)}).then(async (m) => { await m.lockFileOverlayGenerationCatalog(${JSON.stringify(dir)}); process.kill(process.pid, "SIGKILL"); })`;
		const child = spawn(process.execPath, ["-e", source], { stdio: "ignore" });
		const exit = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
			child.once("error", reject);
			child.once("exit", (code, signal) => resolve({ code, signal }));
		});
		assert.equal(exit.signal, "SIGKILL");

		const started = performance.now();
		const recovered = await lockFileOverlayGenerationCatalog(dir, { staleMs: 30_000 });
		const ms = performance.now() - started;
		assert.ok(ms < 1_000, `dead-owner recovery took ${ms.toFixed(1)} ms`);
		await recovered.release();
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});
