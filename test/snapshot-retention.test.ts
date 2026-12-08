// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Regression tests for snapshot({ commit, hold }) retention: a hold must use
// kernel-lifetime exit state rather than adding per-snapshot reactions to
// Kernel.exited, whose closures can retain the whole snapshot scope.
//
//   node --test test/snapshot-retention.test.ts
//   node --expose-gc --test test/snapshot-retention.test.ts  (also runs the GC smoke)

import assert from "node:assert/strict";
import test from "node:test";
import { Kernel } from "../js/core/kernel.ts";
import type { KernelSnapshot } from "../js/core/snapshot.ts";
import { STACK_DROPPED } from "../js/core/wasi.ts";

function emptyModule(): WebAssembly.Module {
	return new WebAssembly.Module(new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]));
}

function snapOf(bytes = 64): KernelSnapshot {
	return {
		version: 1,
		fingerprint: "test",
		memory64: false,
		memory: new Uint8Array(bytes),
		monotonicMs: 0,
		consoleSize: 0,
		input: new Uint8Array(0),
		disks: [],
		devices: {},
	};
}

function waiter() {
	let resolve!: (s: KernelSnapshot) => void;
	let reject!: (e: Error) => void;
	const done = new Promise<KernelSnapshot>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { done, resolve, reject };
}

test("a continuing hold adds no reactions to Kernel.exited", async () => {
	const kernel = new Kernel({ module: emptyModule(), log: () => {}, write: () => {} });
	const original = kernel.exited.then.bind(kernel.exited);
	let reactions = 0;
	(kernel.exited as { then: unknown }).then = (...args: unknown[]) => {
		reactions++;
		return (original as (...args: unknown[]) => unknown)(...args);
	};
	try {
		for (let i = 0; i < 3; i++) {
			const snap = snapOf();
			const w = waiter();
			const rc = await kernel.holdForCommit({
				resolve: w.resolve,
				reject: w.reject,
				stop: true,
				commit: () => {},
				commitTimeoutMs: 1000,
				hold: () => "continue",
			}, snap, []);
			assert.equal(rc, 0);
			assert.strictEqual(await w.done, snap);
		}
		assert.equal(reactions, 0);
	} finally {
		(kernel.exited as { then: unknown }).then = original;
		kernel.stop({ reason: "test end" });
	}
});

test("the kernel-lifetime hold signal aborts when the kernel ends", async () => {
	const kernel = new Kernel({ module: emptyModule(), log: () => {}, write: () => {} });
	const snap = snapOf();
	const w = waiter();
	let holdStarted!: () => void;
	const started = new Promise<void>((resolve) => (holdStarted = resolve));
	let seen: AbortSignal | undefined;
	const rcPromise = kernel.holdForCommit({
		resolve: w.resolve,
		reject: w.reject,
		stop: true,
		commit: () => {},
		commitTimeoutMs: 1000,
		hold: (_snapshot, signal) => {
			seen = signal;
			holdStarted();
			return new Promise(() => {});
		},
	}, snap, []);
	await started;
	assert.ok(seen);
	assert.equal(seen.aborted, false);
	kernel.stop({ reason: "test end" });
	await kernel.exited;
	assert.equal(seen.aborted, true);
	assert.match((seen.reason as Error).message, /test end/);
	await assert.rejects(rcPromise, (error) => error === STACK_DROPPED);
	assert.strictEqual(await w.done, snap);
});

test("a completed hold does not retain its snapshot object", async (t) => {
	const gc = (globalThis as { gc?: () => void }).gc;
	if (!gc) {
		t.skip("run with node --expose-gc for the GC smoke");
		return;
	}
	const kernel = new Kernel({ module: emptyModule(), log: () => {}, write: () => {} });
	async function round(): Promise<WeakRef<KernelSnapshot>> {
		const snap = snapOf(8 * 1024 * 1024);
		const ref = new WeakRef(snap);
		const w = waiter();
		await kernel.holdForCommit({
			resolve: w.resolve,
			reject: w.reject,
			stop: true,
			commit: () => {},
			commitTimeoutMs: 1000,
			hold: () => "continue",
		}, snap, []);
		await w.done;
		return ref;
	}
	const refs = [] as Array<WeakRef<KernelSnapshot>>;
	for (let i = 0; i < 3; i++) refs.push(await round());
	for (let i = 0; i < 5; i++) {
		gc();
		await new Promise((resolve) => setTimeout(resolve, 0));
	}
	assert.equal(refs.some((ref) => ref.deref() !== undefined), false);
	kernel.stop({ reason: "test end" });
});
