// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>

import assert from "node:assert/strict";
import test from "node:test";
import { PassThrough } from "node:stream";
import { spawnSync } from "node:child_process";
import { UnkernelMcpServer, serveMcpStdio, type McpKernel } from "../js/node/mcp.ts";
import { unkernelMcpSkill } from "../js/node/mcp-skill.ts";

class FakeKernel implements McpKernel {
	cmdline = "console=hvc0 rdinit=/init";
	memoryMiB = 128;
	memory64 = false;
	exited: Promise<{ code?: number; reason?: string }>;
	execCalls: Array<{ file: string; args: readonly string[] | undefined; opts: Record<string, unknown> | undefined }> = [];
	stops = 0;
	uptimeMs = 123;
	#finish!: (exit: { code?: number; reason?: string }) => void;

	constructor() {
		this.exited = new Promise((resolve) => {
			this.#finish = resolve;
		});
	}

	async exec(file: string, args?: readonly string[], opts?: Record<string, unknown>): Promise<{ stdout: string; stderr: string; exitCode: number | null; signal: number | null }> {
		this.execCalls.push({ file, args, opts });
		const command = String(args?.at(-1) ?? "");
		if (command.includes("sleep-forever")) {
			await new Promise((resolve, reject) => {
				const timer = setTimeout(resolve, 10000);
				(opts?.signal as AbortSignal | undefined)?.addEventListener("abort", () => {
					clearTimeout(timer);
					reject(new Error("aborted"));
				}, { once: true });
			});
		}
		if (command.includes("print-input")) return { stdout: String(opts?.input ?? ""), stderr: "", exitCode: 0, signal: null };
		if (command.includes("big-output")) return { stdout: "x".repeat(600), stderr: "", exitCode: 0, signal: null };
		if (command.includes("fail-seven")) return { stdout: "out", stderr: "bad", exitCode: 7, signal: null };
		return { stdout: "ok", stderr: "", exitCode: 0, signal: null };
	}

	async stop(exit: { code?: number; reason?: string } = {}): Promise<{ code?: number; reason?: string }> {
		this.stops++;
		this.#finish(exit);
		return exit;
	}

	stats(): { uptimeMs: number; cpus: number } {
		return { uptimeMs: this.uptimeMs, cpus: 1 };
	}
}

class Client {
	input = new PassThrough();
	output = new PassThrough();
	#buf = "";
	#lines: string[] = [];
	#waiting: Array<() => void> = [];

	constructor(server: UnkernelMcpServer) {
		serveMcpStdio(this.input, this.output, server);
		this.output.on("data", (chunk) => {
			this.#buf += chunk.toString();
			for (;;) {
				const at = this.#buf.indexOf("\n");
				if (at < 0) break;
				this.#lines.push(this.#buf.slice(0, at));
				this.#buf = this.#buf.slice(at + 1);
			}
			for (const wake of this.#waiting.splice(0)) wake();
		});
	}

	send(msg: unknown): void {
		this.input.write(`${typeof msg === "string" ? msg : JSON.stringify(msg)}\n`);
	}

	async read(): Promise<Record<string, unknown>> {
		const deadline = Date.now() + 2000;
		while (!this.#lines.length) {
			if (Date.now() > deadline) throw new Error("timeout waiting for an MCP response");
			await new Promise<void>((resolve) => {
				this.#waiting.push(resolve);
				setTimeout(resolve, 20);
			});
		}
		return JSON.parse(this.#lines.shift()!) as Record<string, unknown>;
	}

	end(): void {
		this.input.end();
	}
}

function harness({ timeout = 1000 }: { timeout?: number } = {}) {
	const kernels: FakeKernel[] = [];
	const server = new UnkernelMcpServer({
		createKernel: async () => {
			const k = new FakeKernel();
			kernels.push(k);
			return k;
		},
		commandTimeoutMs: timeout,
		maxOutputBytes: 512,
	});
	return { server, kernels, client: new Client(server) };
}

async function call(client: Client, id: number, name: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
	client.send({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
	const res = await client.read();
	assert.equal(res.id, id);
	return (res.result ?? res.error) as Record<string, unknown>;
}

test("the packaged agent skill is self-configuring and boundary-explicit", () => {
	assert.match(unkernelMcpSkill, /^---\nname: unkernel\n/);
	assert.match(unkernelMcpSkill, /description: Run Linux shell commands/);
	assert.match(unkernelMcpSkill, /mcp:\n  unkernel:\n    command: npx/);
	assert.match(unkernelMcpSkill, /args: \["-y", "-p", "unkernel", "unkernel-mcp", "--distro", "alpine"\]/);
	assert.match(unkernelMcpSkill, /unkernel_vm_status/);
	assert.match(unkernelMcpSkill, /unkernel_reset_vm/);
	assert.match(unkernelMcpSkill, /unkernel_run_command/);
	assert.match(unkernelMcpSkill, /exitCode/);
	assert.match(unkernelMcpSkill, /never paste secrets/i);
	assert.match(unkernelMcpSkill, /without a guest network interface or host mounts/);
	assert.match(unkernelMcpSkill, /do not substitute host shell execution/);
});

test("the CLI prints the installable agent skill", () => {
	const result = spawnSync(process.execPath, ["js/mcp-cli.ts", "--print-skill"], { encoding: "utf8" });
	assert.equal(result.status, 0, result.stderr);
	assert.equal(result.stdout, unkernelMcpSkill);
	assert.equal(result.stderr, "");
});

test("initialize negotiates the protocol and lists the unkernel tools", async () => {
	const { client } = harness();
	client.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2999-01-01", capabilities: {}, clientInfo: { name: "test", version: "0" } } });
	const init = await client.read();
	assert.equal((init.result as Record<string, unknown>).protocolVersion, "2025-11-25");
	client.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
	client.send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
	const list = await client.read();
	const tools = ((list.result as Record<string, unknown>).tools as Array<Record<string, unknown>>).map((t) => t.name);
	assert.deepEqual(tools, ["unkernel_start_vm", "unkernel_vm_status", "unkernel_run_command", "unkernel_reset_vm", "unkernel_stop_vm"]);
});


function modernMeta(version = "2026-07-28"): Record<string, unknown> {
	return {
		"io.modelcontextprotocol/protocolVersion": version,
		"io.modelcontextprotocol/clientInfo": { name: "test", version: "0" },
		"io.modelcontextprotocol/clientCapabilities": {},
	};
}

test("modern MCP discovery and tool results carry per-request versions", async () => {
	const { client } = harness();
	client.send({ jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: modernMeta() } });
	const discover = await client.read();
	const found = discover.result as Record<string, unknown>;
	assert.equal(found.resultType, "complete");
	assert.equal((found.supportedVersions as string[])[0], "2026-07-28");
	assert.ok((found.supportedVersions as string[]).includes("2025-11-25"));
	client.send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: { _meta: modernMeta() } });
	const list = await client.read();
	assert.equal((list.result as Record<string, unknown>).resultType, "complete");
	client.send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { _meta: modernMeta(), name: "unkernel_vm_status", arguments: {} } });
	const status = await client.read();
	const result = status.result as Record<string, unknown>;
	assert.equal(result.resultType, "complete");
	assert.equal((result.structuredContent as Record<string, unknown>).running, false);
});

test("unsupported modern protocol versions receive a negotiation error", async () => {
	const { client } = harness();
	client.send({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: modernMeta("2999-01-01") } });
	const res = await client.read();
	const error = res.error as Record<string, unknown>;
	assert.equal(error.code, -32022);
	assert.equal((error.data as Record<string, unknown>).requested, "2999-01-01");
	assert.ok(((error.data as Record<string, unknown>).supported as string[]).includes("2026-07-28"));
});

test("start and status are idempotent and report the running VM", async () => {
	const { client, kernels } = harness();
	const first = await call(client, 1, "unkernel_start_vm");
	assert.equal((first.structuredContent as Record<string, unknown>).running, true);
	const again = await call(client, 2, "unkernel_start_vm");
	assert.equal((again.structuredContent as Record<string, unknown>).justStarted, false);
	assert.equal(kernels.length, 1);
	const status = await call(client, 3, "unkernel_vm_status", { response_format: "json" });
	const data = status.structuredContent as Record<string, unknown>;
	assert.equal(data.running, true);
	assert.equal(data.memoryMiB, 128);
	assert.equal(data.uptimeMs, 123);
});

test("run_command passes shell input, cwd and user and returns output", async () => {
	const { client, kernels } = harness();
	const result = await call(client, 1, "unkernel_run_command", { command: "print-input", input: "hello", cwd: "/tmp", user: "root" });
	const data = result.structuredContent as Record<string, unknown>;
	assert.equal(data.exitCode, 0);
	assert.equal(data.stdout, "hello");
	assert.equal(result.isError, undefined);
	assert.equal(kernels[0]!.execCalls[0]!.file, "sh");
	assert.deepEqual(kernels[0]!.execCalls[0]!.args, ["-c", "print-input"]);
	assert.equal(kernels[0]!.execCalls[0]!.opts?.cwd, "/tmp");
});

test("a non-zero command is data, while validation failures are MCP tool errors", async () => {
	const { client } = harness();
	const failed = await call(client, 1, "unkernel_run_command", { command: "fail-seven" });
	assert.equal((failed.structuredContent as Record<string, unknown>).exitCode, 7);
	assert.equal(failed.isError, undefined);
	const invalid = await call(client, 2, "unkernel_run_command", { command: "true", surprise: true });
	assert.equal(invalid.isError, true);
	assert.match(String((invalid.structuredContent as Record<string, unknown>).error), /unknown argument surprise/);
});


test("large command output is truncated to the server's response cap", async () => {
	const { client } = harness();
	const result = await call(client, 1, "unkernel_run_command", { command: "big-output" });
	const data = result.structuredContent as Record<string, unknown>;
	assert.equal((data.stdout as string).length, 512);
	assert.equal(data.stdoutTruncated, true);
	assert.equal(result.isError, undefined);
});

test("command timeout kills the program and reports a tool error", async () => {
	const { client } = harness({ timeout: 25 });
	const result = await call(client, 1, "unkernel_run_command", { command: "sleep-forever" });
	const data = result.structuredContent as Record<string, unknown>;
	assert.equal(result.isError, true);
	assert.equal(data.timedOut, true);
	assert.equal(data.signal, 9);
});

test("reset replaces the VM and stop is idempotent", async () => {
	const { client, kernels } = harness();
	await call(client, 1, "unkernel_start_vm");
	const reset = await call(client, 2, "unkernel_reset_vm");
	assert.equal((reset.structuredContent as Record<string, unknown>).running, true);
	assert.equal(kernels.length, 2);
	assert.equal(kernels[0]!.stops, 1);
	const stop = await call(client, 3, "unkernel_stop_vm");
	assert.equal((stop.structuredContent as Record<string, unknown>).stopped, true);
	const again = await call(client, 4, "unkernel_stop_vm");
	const data = again.structuredContent as Record<string, unknown>;
	assert.equal(data.stopped, false);
	assert.equal(data.alreadyExited, true);
});

test("stdio rejects malformed JSON-RPC without stopping later requests", async () => {
	const { client } = harness();
	client.send("not json");
	const bad = await client.read();
	assert.equal((bad.error as Record<string, unknown>).code, -32700);
	client.send({ jsonrpc: "2.0", id: 2, method: "ping", params: {} });
	const ping = await client.read();
	assert.deepEqual(ping.result, {});
});

test("ending stdio stops the VM", async () => {
	const { client, kernels } = harness();
	await call(client, 1, "unkernel_start_vm");
	client.end();
	for (let i = 0; i < 50 && !kernels[0]!.stops; i++) await new Promise((r) => setTimeout(r, 10));
	assert.equal(kernels[0]!.stops, 1);
});
