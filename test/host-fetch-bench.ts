// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Manual benchmark for the explicit host-fetch command: stock emulated guest
// curl versus the same GET executed by host fetch and streamed back as a host
// command. This is a user-visible wall-clock comparison, not a claim that
// transparent curl/TLS semantics are unchanged. First use of Alpine's curl
// shim needs network access.
//
//   node test/host-fetch-bench.ts [--runs N] [--url https://example.com/]
//   UNKERNEL_TEST_KERNEL=path ... another bundle
//   UNKERNEL_TEST_DISTRO=path ... another Alpine image

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { cpus as hostCpus, totalmem } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { hostFetchCommand } from "../js/core/host-fetch.ts";
import { createKernel } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distro = path.resolve(process.env.UNKERNEL_TEST_DISTRO ?? path.join(root, "vendor/build/distro/alpine.erofs"));
if (!existsSync(distro)) throw new Error(`missing Alpine distro image ${distro}; set UNKERNEL_TEST_DISTRO`);
const arg = (name: string): string | undefined => {
	const i = process.argv.indexOf(`--${name}`);
	return i < 0 ? undefined : process.argv[i + 1];
};
const runs = Number(arg("runs") ?? process.env.BENCH_RUNS ?? 7);
if (!Number.isInteger(runs) || runs < 1) throw new Error("--runs must be a positive integer");
const url = arg("url") ?? "https://example.com/";
const hostName = new URL(url).hostname;

interface Row {
	wallMs: number;
	bytes?: number;
}

const median = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!;
const bodyBytes = async (body: ReadableStream<Uint8Array> | null): Promise<number> => {
	if (!body) return 0;
	let total = 0;
	const reader = body.getReader();
	for (;;) {
		const next = await reader.read();
		if (next.done) return total;
		total += next.value.byteLength;
	}
};

const hostCurl = (): Promise<Row> => {
	const started = performance.now();
	return new Promise((resolve, reject) => {
		execFile("curl", ["-o", "/dev/null", "-sS", url], (error) => error ? reject(error) : resolve({ wallMs: performance.now() - started }));
	});
};

const hostFetch = async (): Promise<Row> => {
	const started = performance.now();
	const response = await fetch(url);
	assert.equal(response.ok, true, `HTTP ${response.status}`);
	await bodyBytes(response.body);
	return { wallMs: performance.now() - started };
};

console.log("host-fetch command benchmark (explicit host escape hatch)");
console.log(`date: ${new Date().toISOString().slice(0, 10)}; url ${url}; host cpus ${hostCpus().length}; memory ${(totalmem() / 1024 ** 3).toFixed(1)} GiB; runs ${runs}`);

const vm = await createKernel({
	...(process.env.UNKERNEL_TEST_KERNEL ? { kernel: path.resolve(process.env.UNKERNEL_TEST_KERNEL) } : {}),
	distro,
	net: { kind: "net", backend: { kind: "direct" } },
	commands: { hfetch: hostFetchCommand({ allow: true }) },
	log: () => {},
	onOutput: () => {},
});
const hostCurlRows: Row[] = [];
const hostFetchRows: Row[] = [];
const guestCurlRows: Row[] = [];
const guestHostFetchRows: Row[] = [];
try {
	const installStarted = performance.now();
	const install = await vm.exec("curl", ["--version"], { timeout: 120_000 });
	assert.equal(install.exitCode, 0, install.stderr);
	console.log(`first-use curl install+version: ${(performance.now() - installStarted).toFixed(1)} ms; ${install.stdout.split("\n", 1)[0]}`);

	const guestCurl = async (): Promise<Row> => {
		const started = performance.now();
		const result = await vm.exec("curl", ["-o", "/dev/null", "-sS", url], { timeout: 30_000 });
		const wallMs = performance.now() - started;
		assert.equal(result.exitCode, 0, result.stderr);
		return { wallMs };
	};
	const guestHostFetch = async (): Promise<Row> => {
		const started = performance.now();
		const result = await vm.exec("hfetch", [url], { timeout: 30_000 });
		const wallMs = performance.now() - started;
		assert.equal(result.exitCode, 0, result.stderr);
		assert.ok(result.stdout.length > 0, "host-fetch response body is empty");
		return { wallMs, bytes: result.stdout.length };
	};

	// Warm DNS, TLS, HTTP, host-command and guest process paths before interleaving.
	await hostCurl();
	await hostFetch();
	await guestCurl();
	await guestHostFetch();
	for (let i = 0; i < runs; i++) {
		hostCurlRows.push(await hostCurl());
		guestCurlRows.push(await guestCurl());
		hostFetchRows.push(await hostFetch());
		guestHostFetchRows.push(await guestHostFetch());
	}
} finally {
	await vm.stop({ reason: "host-fetch benchmark" }).catch(() => {});
}

const report = (name: string, values: Row[]) => {
	const med = median(values.map((row) => row.wallMs));
	const bytes = values.every((row) => row.bytes !== undefined) ? `; captured body bytes [${values.map((row) => String(row.bytes)).join(", ")}]` : "";
	console.log(`${name}: median ${med.toFixed(1)} ms; trials [${values.map((row) => row.wallMs.toFixed(1)).join(", ")}]${bytes}`);
	return med;
};
const hc = report("host curl", hostCurlRows);
const hf = report("host fetch drained", hostFetchRows);
const gc = report("guest emulated curl", guestCurlRows);
const gh = report("guest host-fetch command", guestHostFetchRows);
console.log(`ratios: guest curl / guest host-fetch ${(gc / gh).toFixed(1)}x; guest curl / host curl ${(gc / hc).toFixed(1)}x; guest host-fetch / host fetch ${(gh / hf).toFixed(1)}x`);
console.log(`note: hostFetchCommand follows inspectable redirects and requires a 2xx final response; use a URL whose plain curl GET reaches the same final shape (default host ${hostName}). Guest host-fetch stdout is captured by vm.exec rather than redirected to /dev/null, a conservative small-response overhead.`);
