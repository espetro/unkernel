// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Focused ModuleCache metrics tests: compile reuse and identity hits without
// booting a kernel or speaking kwwasi's wire protocol.
//
//   node --test test/wasi-cache.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { ModuleCache, type WasiExecStats } from "../js/core/wasi-exec.ts";

const EMPTY_WASM = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);

function stats(): WasiExecStats {
	return { started: 0, running: 0, threads: 0, failed: 0, rejected: 0, failureCodes: {}, requests: 0, received: 0, cached: 0, moduleLookups: 0, moduleHits: 0, compileLookups: 0, compileHits: 0, workers: 0, idle: 0, channels: 0, busyMs: 0 };
}

test("compile() reuses identical module bytes and counts the hit", async () => {
	const s = stats();
	const cache = new ModuleCache(4, 1024, s);
	const first = await cache.compile(EMPTY_WASM);
	const second = await cache.compile(EMPTY_WASM.slice());
	assert.equal(second.key, first.key);
	assert.equal(await second.module, await first.module);
	assert.deepEqual([s.compileLookups, s.compileHits, s.cached], [2, 1, 1]);
});

test("a settled identity acquires the claimed compiled module without new bytes", async () => {
	const s = stats();
	const cache = new ModuleCache(4, 1024, s);
	const claimed = await cache.acquire("1,2,3");
	assert.ok("claim" in claimed);
	const compiled = await cache.compile(EMPTY_WASM);
	claimed.claim(compiled.key);

	const hit = await cache.acquire("1,2,3");
	assert.ok("module" in hit);
	assert.equal(await hit.module.module, (await compiled.module).module);
	assert.deepEqual([s.moduleLookups, s.moduleHits], [2, 1]);
});

test("a failed compile does not poison later identity lookups", async () => {
	const s = stats();
	const cache = new ModuleCache(4, 1024, s);
	const badClaim = await cache.acquire("bad");
	assert.ok("claim" in badClaim);
	const bad = await cache.compile(new Uint8Array([1, 2, 3]));
	await assert.rejects(bad.module);
	badClaim.claim(undefined);

	const retry = await cache.acquire("bad");
	assert.ok("claim" in retry);
	assert.deepEqual([s.moduleLookups, s.moduleHits], [2, 0]);
});
