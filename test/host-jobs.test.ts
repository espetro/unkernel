// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// HostJobPump unit tests: delayed external completion, command wrapping,
// cancellation, launcher failure, duplicate-token refusal and stats.
//
//   node --test test/host-jobs.test.ts

import assert from "node:assert/strict";
import test from "node:test";
import { CommandError, HostJobPump, type HostCommandContext } from "../js/core/index.ts";

function commandContext(signal = new AbortController().signal): HostCommandContext {
	return {
		name: "jobtest",
		args: ["one"],
		env: {},
		cwd: "/",
		pid: 1,
		uid: 0,
		gid: 0,
		isTTY: { stdin: false, stdout: false, stderr: false },
		cols: 0,
		rows: 0,
		stdin: new ReadableStream<Uint8Array>({ start: (c) => c.close() }),
		stdout: new WritableStream(),
		stderr: new WritableStream(),
		signal,
	};
}

test("a custom launcher can move execution into a separate invocation", async () => {
	const launched: string[] = [];
	const pump = new HostJobPump({ startJob: (token) => { launched.push(token); } });
	let ran = false;
	const result = pump.submit(() => {
		ran = true;
		return 7;
	});
	await pump.needed();
	assert.deepEqual(pump.stats, { submitted: 1, completed: 0, failed: 0, cancelled: 0, launchFailed: 0, queued: 1, starting: 0, running: 0 });
	await pump.pump();
	assert.equal(launched.length, 1);
	assert.equal(ran, false, "the starter arranged execution but did not run the job on the vsock path");
	assert.equal(pump.stats.starting, 1);
	await pump.run(launched[0]!);
	assert.equal(await result, 7);
	assert.equal(ran, true);
	assert.equal(pump.stats.completed, 1);
	assert.equal(pump.stats.queued + pump.stats.starting + pump.stats.running, 0);
	await assert.rejects(pump.run(launched[0]!), /unknown or already settled/);
});

test("the default pump executes independent jobs concurrently", async () => {
	const pump = new HostJobPump();
	let running = 0;
	let maxRunning = 0;
	const results = Array.from({ length: 8 }, (_, i) => pump.submit(async () => {
		running++;
		maxRunning = Math.max(maxRunning, running);
		await new Promise((resolve) => setTimeout(resolve, 1));
		running--;
		return i;
	}));
	await pump.pump();
	assert.deepEqual(await Promise.all(results), [0, 1, 2, 3, 4, 5, 6, 7]);
	assert.equal(maxRunning > 1, true);
});

test("wrapped commands receive a job signal and preserve their result", async () => {
	const pump = new HostJobPump();
	const outer = new AbortController();
	let inner: AbortSignal | undefined;
	const commands = pump.wrapCommands({
		jobtest: async (ctx) => {
			inner = ctx.signal;
			return `hello ${ctx.args[0]}\n`;
		},
	});
	const result = commands.jobtest!(commandContext(outer.signal)) as Promise<string>;
	await pump.needed();
	await pump.pump();
	assert.equal(await result, "hello one\n");
	assert.ok(inner);
	assert.notEqual(inner, outer.signal);
	assert.equal(inner!.aborted, false);
});

test("cancelling before a job runs removes it without executing the body", async () => {
	const pump = new HostJobPump();
	const outer = new AbortController();
	let ran = false;
	const result = pump.submit(() => { ran = true; }, { signal: outer.signal });
	outer.abort(new Error("stop before start"));
	await assert.rejects(result, /stop before start/);
	await pump.pump();
	assert.equal(ran, false);
	assert.equal(pump.stats.cancelled, 1);
	assert.equal(pump.stats.queued, 0);
});

test("cancelling a running job aborts its cooperative signal", async () => {
	const pump = new HostJobPump();
	const outer = new AbortController();
	let inner: AbortSignal | undefined;
	const result = pump.submit(({ signal }) => {
		inner = signal;
		return new Promise<number>((resolve) => signal.addEventListener("abort", () => resolve(9), { once: true }));
	}, { signal: outer.signal });
	const pumping = pump.pump();
	for (let i = 0; i < 20 && !inner; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	assert.ok(inner);
	outer.abort(new Error("guest went away"));
	assert.equal(inner!.aborted, true);
	assert.equal(await result, 9, "a running job remains cooperative: its body decides how cancellation ends");
	await pumping;
});


test("the default pump starts long-running work without occupying the pumping caller", async () => {
	const pump = new HostJobPump();
	let finish!: () => void;
	let settled = false;
	const result = pump.submit(() => new Promise<void>((resolve) => { finish = resolve; }));
	void result.then(() => { settled = true; }, () => { settled = true; });
	await pump.pump();
	await new Promise((resolve) => setTimeout(resolve, 0));
	assert.equal(settled, false, "pump() returned while the asynchronous job was still running");
	finish();
	await result;
	for (let i = 0; i < 20 && !settled; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	assert.equal(settled, true);
});

test("an asynchronously failing launcher rejects a job that never started", async () => {
	let rejectLauncher!: (error: unknown) => void;
	const failure = new Error("schedule failed later");
	const pump = new HostJobPump({ startJob: () => new Promise<void>((_, reject) => { rejectLauncher = reject; }) });
	const result = pump.submit(() => 1);
	await pump.pump();
	rejectLauncher(failure);
	await assert.rejects(result, (error: unknown) => error === failure);
	for (let i = 0; i < 20 && pump.stats.launchFailed !== 1; i++) await new Promise((resolve) => setTimeout(resolve, 0));
	assert.equal(pump.stats.launchFailed, 1);
});

test("job body failures settle the submitter without making run() itself fail", async () => {
	const pump = new HostJobPump();
	const failure = new Error("job broke");
	const result = pump.submit(() => { throw failure; });
	await pump.pump();
	await assert.rejects(result, (error: unknown) => error === failure);
	assert.equal(pump.stats.failed, 1);
});

test("launcher failure rejects only jobs that never started", async () => {
	const failure = new Error("cannot schedule");
	const pump = new HostJobPump({ startJob: () => { throw failure; } });
	const result = pump.submit(() => 1);
	await pump.pump();
	await assert.rejects(result, (error: unknown) => error === failure);
	assert.equal(pump.stats.launchFailed, 1);
	assert.equal(pump.stats.failed, 0);
});


test("duplicate execution and colliding token sources are refused deterministically", async () => {
	const pump = new HostJobPump({ randomToken: () => "same" });
	const result = pump.submit(() => 1);
	assert.throws(() => pump.submit(() => 2), /collisions/);
	const first = pump.run("same");
	await assert.rejects(pump.run("same"), /already running|unknown or already settled/);
	await first;
	assert.equal(await result, 1);

	const colliding = new HostJobPump({ randomToken: () => "collision" });
	colliding.submit(() => new Promise(() => {})).catch(() => {});
	assert.throws(() => colliding.submit(() => 2), /collisions/);
});

test("token validation and command handler validation fail closed", async () => {
	let n = 0;
	const pump = new HostJobPump({ randomToken: () => `fixed-${n++ % 2}` });
	const first = pump.submit(() => 1);
	const second = pump.submit(() => 2);
	await pump.pump();
	assert.equal(await first, 1);
	assert.equal(await second, 2);
	const empty = new HostJobPump({ randomToken: () => "" });
	assert.throws(() => empty.submit(() => 0), /must be a non-empty string/);
	assert.throws(() => new HostJobPump().wrapCommand(undefined as never), (error: unknown) => error instanceof CommandError && error.code === "EINVAL");
	await assert.rejects(pump.run("missing"), /unknown or already settled/);
});
