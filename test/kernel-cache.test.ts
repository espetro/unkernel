// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Kernel/initrd URL fetch cache-mode plumbing. Node does not implement the
// browser HTTP cache itself; these tests pin the API and exact RequestCache
// values handed to fetch.
//
//   node --test test/kernel-cache.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { loadBytes, loadKernelModule } from "../js/core/load.ts";

const WASM = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);

async function withFetch(run: (seen: Array<RequestCache | undefined>) => Promise<void>): Promise<Array<RequestCache | undefined>> {
	const original = globalThis.fetch;
	const seen: Array<RequestCache | undefined> = [];
	globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
		seen.push(init?.cache);
		return new Response(WASM, { status: 200, headers: { "content-type": "application/wasm" } });
	}) as typeof fetch;
	try {
		await run(seen);
	} finally {
		globalThis.fetch = original;
	}
	return seen;
}

test("URL loads keep the mutable-development no-cache default", async () => {
	const seen = await withFetch(async () => {
		assert.deepEqual([...await loadBytes("https://example.test/kernel.wasm")], [...WASM]);
	});
	assert.deepEqual(seen, ["no-cache"]);
});

test("URL byte and streaming kernel loads pass an explicit cache mode to fetch", async () => {
	const seen = await withFetch(async () => {
		assert.deepEqual([...await loadBytes("https://example.test/initrd.cpio", { cache: "default" })], [...WASM]);
		assert.ok(await loadKernelModule("https://example.test/kernel.wasm", { cache: "force-cache" }) instanceof WebAssembly.Module);
	});
	assert.deepEqual(seen, ["default", "force-cache"]);
});
