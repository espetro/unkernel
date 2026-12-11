// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// MCP protocol overhead with a zero-cost fake kernel: serializing,
// newline-delimited stdio framing, dispatch and result shaping, not boot
// or guest execution. `node test/mcp-bench.ts [--quick]`.

import { PassThrough } from "node:stream";
import { UnkernelMcpServer, serveMcpStdio } from "../js/node/mcp.ts";

const quick = process.argv.includes("--quick");
const ROUNDS = quick ? 100 : 1000;

const kernel = {
	cmdline: "bench",
	memoryMiB: 128,
	memory64: false,
	exited: new Promise<{ code?: number; reason?: string }>(() => {}),
	async exec() {
		return { stdout: "ok", stderr: "", exitCode: 0, signal: null };
	},
	async snapshot(opts: { commit?: (snapshot: unknown, signal: AbortSignal) => Promise<void> } = {}) {
		const snapshot = {
			version: 1 as const,
			fingerprint: "bench",
			memory64: false,
			memory: new Uint8Array(64 * 1024),
			monotonicMs: 1,
			consoleSize: 0,
			input: new Uint8Array(),
			disks: [],
			devices: {},
		};
		await opts.commit?.(snapshot, new AbortController().signal);
		return snapshot;
	},
	async stop() { return {}; },
	stats() { return { uptimeMs: 1, cpus: 1 }; },
};
const server = new UnkernelMcpServer({ createKernel: async () => kernel });

async function direct(): Promise<number[]> {
	const xs: number[] = [];
	for (let i = 0; i < ROUNDS; i++) {
		const t = performance.now();
		await server.handle("tools/call", { name: "unkernel_run_command", arguments: { command: "true" } });
		xs.push(performance.now() - t);
	}
	return xs;
}

async function stdioRoundTrips(): Promise<number[]> {
	const input = new PassThrough();
	const output = new PassThrough();
	serveMcpStdio(input, output, server);
	let buf = "";
	const lines: string[] = [];
	const waiting: Array<() => void> = [];
	output.on("data", (chunk) => {
		buf += chunk.toString();
		for (;;) {
			const at = buf.indexOf("\n");
			if (at < 0) break;
			lines.push(buf.slice(0, at));
			buf = buf.slice(at + 1);
		}
		for (const wake of waiting.splice(0)) wake();
	});
	const read = async () => {
		while (!lines.length) await new Promise<void>((resolve) => {
			waiting.push(resolve);
			setTimeout(resolve, 1);
		});
		lines.shift();
	};
	const xs: number[] = [];
	for (let i = 0; i < ROUNDS; i++) {
		const t = performance.now();
		input.write(`${JSON.stringify({ jsonrpc: "2.0", id: i, method: "tools/call", params: { name: "unkernel_run_command", arguments: { command: "true" } } })}\n`);
		await read();
		xs.push(performance.now() - t);
	}
	return xs;
}

function stats(xs: number[]): string {
	const sorted = [...xs].sort((a, b) => a - b);
	const med = sorted[Math.floor(sorted.length / 2)]!;
	const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
	return `median ${med.toFixed(3)} ms, mean ${mean.toFixed(3)} ms`;
}

console.log(`${ROUNDS} MCP run_command round trips, zero-cost fake kernel, 2026-12-08`);
console.log(`direct server dispatch: ${stats(await direct())}`);
console.log(`newline-delimited stdio: ${stats(await stdioRoundTrips())}`);
