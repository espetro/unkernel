// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>

import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import type { HostCommandContext } from "../js/core/commands.ts";
import { hostNodeCommand } from "../js/node/host-node.ts";

function collect(): { stream: WritableStream<Uint8Array | string>; text(): string } {
	const chunks: Uint8Array[] = [];
	const enc = new TextEncoder();
	return {
		stream: new WritableStream<Uint8Array | string>({
			write(chunk) {
				chunks.push(typeof chunk === "string" ? enc.encode(chunk) : chunk.slice());
			},
		}),
		text: () => new TextDecoder().decode(chunks.reduce((n, c) => { const x = new Uint8Array(n.length + c.length); x.set(n); x.set(c, n.length); return x; }, new Uint8Array())),
	};
}

function context(args: string[], cwd: string, input = new Uint8Array(), env: Record<string, string> = {}): { ctx: HostCommandContext; stdout: ReturnType<typeof collect>; stderr: ReturnType<typeof collect>; abort(): void } {
	const ac = new AbortController();
	const stdout = collect(), stderr = collect();
	return {
		ctx: {
			name: "node",
			args,
			env,
			cwd,
			pid: 1,
			uid: 0,
			gid: 0,
			isTTY: { stdin: false, stdout: false, stderr: false },
			cols: 0,
			rows: 0,
			stdin: new ReadableStream<Uint8Array>({
				start(c) {
					if (input.length) c.enqueue(input);
					c.close();
				},
			}),
			stdout: stdout.stream,
			stderr: stderr.stream,
			signal: ac.signal,
		},
		stdout,
		stderr,
		abort: () => ac.abort(),
	};
}

test("hostNodeCommand runs host Node in the shared workspace and maps guest paths", async () => {
	const root = await mkdtemp(path.join(tmpdir(), "unkernel-host-node-"));
	try {
		await mkdir(path.join(root, "sub"));
		await writeFile(path.join(root, "sub", "probe.js"), `
			console.log(JSON.stringify({ cwd: process.cwd(), script: process.argv[1], extra: process.argv[2], injected: process.env.INJECTED ?? null, hostSecret: process.env.UNKERNEL_HOST_NODE_SECRET ?? null }));
		`);
		process.env.UNKERNEL_HOST_NODE_SECRET = "host-secret";
		const command = hostNodeCommand({ guestRoot: "/workspace", hostRoot: root });
		const call = context(["/workspace/sub/probe.js", "/workspace/sub"], "/workspace/sub", new Uint8Array(), { INJECTED: "guest-env", NODE_PATH: "/workspace/sub:/elsewhere" });
		const rc = await command(call.ctx);
		assert.equal(rc, 0);
		const got = JSON.parse(call.stdout.text());
		assert.equal(got.cwd, path.join(root, "sub"));
		assert.equal(got.script, path.join(root, "sub", "probe.js"));
		assert.equal(got.extra, path.join(root, "sub"));
		assert.equal(got.injected, "guest-env");
		assert.equal(got.hostSecret, null);
		assert.equal(call.stderr.text(), "");
	} finally {
		delete process.env.UNKERNEL_HOST_NODE_SECRET;
		await rm(root, { recursive: true, force: true });
	}
});

test("hostNodeCommand pipes stdin, stdout and stderr and propagates the exit status", async () => {
	const root = await mkdtemp(path.join(tmpdir(), "unkernel-host-node-"));
	try {
		const command = hostNodeCommand({ guestRoot: "/workspace", hostRoot: root });
		const script = `
			process.stdin.setEncoding("utf8");
			let input = "";
			process.stdin.on("data", (x) => input += x);
			process.stdin.on("end", () => {
				process.stdout.write(input.toUpperCase());
				process.stderr.write("err\\n");
				process.exit(7);
			});
		`;
		const call = context(["-e", script], "/workspace", new TextEncoder().encode("hello"));
		const rc = await command(call.ctx);
		assert.equal(rc, 7);
		assert.equal(call.stdout.text(), "HELLO");
		assert.equal(call.stderr.text(), "err\n");
	} finally {
		await rm(root, { recursive: true, force: true });
	}
});

test("hostNodeCommand refuses work outside its workspace and path escapes", async () => {
	const root = await mkdtemp(path.join(tmpdir(), "unkernel-host-node-"));
	try {
		const command = hostNodeCommand({ guestRoot: "/workspace", hostRoot: root });
		await assert.rejects(async () => command(context([], "/").ctx), /run it under \/workspace/);
		await assert.rejects(async () => command(context(["/workspace/../outside.js"], "/workspace").ctx), /outside \/workspace/);
	} finally {
		await rm(root, { recursive: true, force: true });
	}
});
test("hostNodeCommand kills the host child when the guest process is gone", async () => {
	const root = await mkdtemp(path.join(tmpdir(), "unkernel-host-node-"));
	try {
		const command = hostNodeCommand({ guestRoot: "/workspace", hostRoot: root });
		const call = context(["-e", "setInterval(() => {}, 1000)"], "/workspace");
		const running = Promise.resolve(command(call.ctx));
		await new Promise((resolve) => setTimeout(resolve, 60));
		call.abort();
		assert.deepEqual(await running, { signal: "SIGTERM" });
	} finally {
		await rm(root, { recursive: true, force: true });
	}
});

if (process.platform !== "win32") test("hostNodeCommand stops the host child's process tree on abort", async () => {
	const root = await mkdtemp(path.join(tmpdir(), "unkernel-host-node-"));
	try {
		const command = hostNodeCommand({ guestRoot: "/workspace", hostRoot: root });
		const script = `
			const { spawn } = require("node:child_process");
			const { writeFileSync } = require("node:fs");
			const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
			writeFileSync("grandchild.pid", String(child.pid));
			setInterval(() => {}, 1000);
		`;
		const call = context(["-e", script], "/workspace");
		const running = Promise.resolve(command(call.ctx));
		const pidFile = path.join(root, "grandchild.pid");
		let grandchildPid = 0;
		for (let i = 0; i < 100 && !grandchildPid; i++) {
			try {
				grandchildPid = Number(await readFile(pidFile, "utf8"));
			} catch {
				await new Promise((resolve) => setTimeout(resolve, 10));
			}
		}
		assert.ok(grandchildPid > 0, "grandchild pid file was written");
		call.abort();
		assert.deepEqual(await running, { signal: "SIGTERM" });
		for (let i = 0; i < 100; i++) {
			try {
				process.kill(grandchildPid, 0);
				await new Promise((resolve) => setTimeout(resolve, 10));
			} catch {
				return;
			}
		}
		throw new Error(`grandchild process ${grandchildPid} survived the abort`);
	} finally {
		await rm(root, { recursive: true, force: true });
	}
});
