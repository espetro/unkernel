// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Reproducible baseline for upstream #194: how much of guest curl latency is
// process/userland cost versus the network path. The loopback HTTP measurement
// uses a real host server through the gateway (hostLoopback), so it does not
// depend on internet reachability or DNS. `--https URL` adds a public HTTPS
// comparison for the TLS-heavy shape of the original report. This is a manual
// benchmark, not a CI test: first use of Alpine's curl shim needs network access.
//
//   node test/curl-runtime-bench.ts [--runs N] [--https URL]
//   UNKERNEL_TEST_KERNEL=path ... another bundle

import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { existsSync } from "node:fs";
import { cpus as hostCpus, totalmem } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distro = path.resolve(process.env.UNKERNEL_TEST_DISTRO ?? path.join(root, "vendor/build/distro/alpine.erofs"));
if (!existsSync(distro)) throw new Error(`missing Alpine distro image ${distro}; set UNKERNEL_TEST_DISTRO`);
const arg = (name: string): string | undefined => {
	const i = process.argv.indexOf(`--${name}`);
	return i < 0 ? undefined : process.argv[i + 1];
};
const runs = Number(arg("runs") ?? process.env.BENCH_RUNS ?? 5);
if (!Number.isInteger(runs) || runs < 1) throw new Error("--runs must be a positive integer");
const httpsUrl = arg("https");

interface CurlRun {
	wallMs: number;
	dnsMs: number;
	connectMs: number;
	ttfbMs: number;
	totalMs: number;
}

interface SimpleRun {
	wallMs: number;
}

function median(values: number[]): number {
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)]!;
}

function hostCurlVersion(): string {
	return execFileSync("curl", ["--version"], { encoding: "utf8" }).split("\n", 1)[0]!;
}

async function closeServer(server: Server): Promise<void> {
	server.closeAllConnections();
	await new Promise<void>((resolve) => server.close(() => resolve()));
}

async function startServer(): Promise<{ server: Server; port: number }> {
	const server = createServer((_req, res) => {
		res.statusCode = 200;
		res.setHeader("content-type", "text/plain");
		res.end("ok\n");
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	return { server, port: (server.address() as AddressInfo).port };
}

function parseTimes(stdout: string): Omit<CurlRun, "wallMs"> {
	const parts = stdout.trim().split(/\s+/).map(Number);
	assert.equal(parts.length, 4, stdout);
	for (const part of parts) assert.equal(Number.isFinite(part), true, stdout);
	return { dnsMs: parts[0]! * 1000, connectMs: parts[1]! * 1000, ttfbMs: parts[2]! * 1000, totalMs: parts[3]! * 1000 };
}

function curlArgs(url: string): string[] {
	return ["-o", "/dev/null", "-sS", "-w", "%{time_namelookup} %{time_connect} %{time_starttransfer} %{time_total}", url];
}

function hostCurl(url: string): Promise<CurlRun> {
	const started = performance.now();
	return new Promise((resolve, reject) => {
		execFile("curl", curlArgs(url), { encoding: "utf8" }, (error, stdout) => {
			if (error) reject(error);
			else resolve({ wallMs: performance.now() - started, ...parseTimes(stdout) });
		});
	});
}

async function guestCurl(vm: Awaited<ReturnType<typeof createKernel>>, url: string): Promise<CurlRun> {
	const started = performance.now();
	const result = await vm.exec("curl", curlArgs(url));
	const wallMs = performance.now() - started;
	assert.equal(result.exitCode, 0, result.stderr);
	assert.equal(result.stderr, "");
	return { wallMs, ...parseTimes(result.stdout) };
}

function hostExec(file: string, args: string[]): SimpleRun {
	const started = performance.now();
	execFileSync(file, args, { stdio: "ignore" });
	return { wallMs: performance.now() - started };
}

async function guestExec(vm: Awaited<ReturnType<typeof createKernel>>, file: string, args: string[], match?: RegExp): Promise<SimpleRun> {
	const started = performance.now();
	const result = await vm.exec(file, args);
	const wallMs = performance.now() - started;
	assert.equal(result.exitCode, 0, result.stderr);
	if (match) assert.match(result.stdout, match);
	return { wallMs };
}

function reportSimple(name: string, host: SimpleRun[], guest: SimpleRun[]): void {
	const h = median(host.map((run) => run.wallMs));
	const g = median(guest.map((run) => run.wallMs));
	console.log(`${name}: host median ${h.toFixed(1)} ms, guest median ${g.toFixed(1)} ms, guest/host ${(g / h).toFixed(1)}x`);
	console.log(`  wall trials host=[${host.map((run) => run.wallMs.toFixed(1)).join(", ")}] guest=[${guest.map((run) => run.wallMs.toFixed(1)).join(", ")}]`);
}

function reportCurl(name: string, host: CurlRun[], guest: CurlRun[]): void {
	const fields: Array<[keyof Omit<CurlRun, "wallMs">, string]> = [["dnsMs", "DNS"], ["connectMs", "connect"], ["ttfbMs", "TTFB"], ["totalMs", "total"]];
	const wallH = median(host.map((run) => run.wallMs));
	const wallG = median(guest.map((run) => run.wallMs));
	console.log(`${name}: host wall median ${wallH.toFixed(1)} ms, guest wall median ${wallG.toFixed(1)} ms, guest/host ${(wallG / wallH).toFixed(1)}x`);
	for (const [field, label] of fields) {
		const h = median(host.map((run) => run[field]));
		const g = median(guest.map((run) => run[field]));
		console.log(`  curl ${label}: host median ${h.toFixed(1)} ms, guest median ${g.toFixed(1)} ms, guest/host ${h ? (g / h).toFixed(1) : "n/a"}x`);
	}
	console.log(`  TTFB trials host=[${host.map((run) => run.ttfbMs.toFixed(1)).join(", ")}] guest=[${guest.map((run) => run.ttfbMs.toFixed(1)).join(", ")}]`);
	console.log(`  wall trials host=[${host.map((run) => run.wallMs.toFixed(1)).join(", ")}] guest=[${guest.map((run) => run.wallMs.toFixed(1)).join(", ")}]`);
}

console.log("curl runtime baseline (stock emulated guest curl)");
console.log(`date: ${new Date().toISOString().slice(0, 10)}; host curl ${hostCurlVersion()}; host cpus ${hostCpus().length}; memory ${(totalmem() / 1024 ** 3).toFixed(1)} GiB; runs ${runs}`);

const http = await startServer();
const vm = await createKernel({
	...(process.env.UNKERNEL_TEST_KERNEL ? { kernel: path.resolve(process.env.UNKERNEL_TEST_KERNEL) } : {}),
	distro,
	net: { kind: "net", backend: { kind: "direct" }, hostLoopback: true },
	log: () => {},
	onOutput: () => {},
});
try {
	const installStarted = performance.now();
	const install = await vm.exec("curl", ["--version"]);
	const installMs = performance.now() - installStarted;
	assert.equal(install.exitCode, 0, install.stderr);
	assert.match(install.stdout, /^curl \d+\./);
	console.log(`first-use install+version: ${installMs.toFixed(1)} ms; guest ${install.stdout.split("\n", 1)[0]}`);
	console.log("  includes apk package installation when this guest root is fresh; warm trials below run after installation");

	const hostTrue: SimpleRun[] = [];
	const hostVersion: SimpleRun[] = [];
	for (let i = 0; i < runs; i++) {
		hostTrue.push(hostExec("/bin/true", []));
		hostVersion.push(hostExec("curl", ["--version"]));
	}
	const guestTrue: SimpleRun[] = [];
	const guestVersion: SimpleRun[] = [];
	for (let i = 0; i < runs; i++) {
		guestTrue.push(await guestExec(vm, "/bin/true", []));
		guestVersion.push(await guestExec(vm, "curl", ["--version"], /^curl \d+\./));
	}
	reportSimple("process baseline (/bin/true)", hostTrue, guestTrue);
	reportSimple("curl --version startup", hostVersion, guestVersion);

	const hostHttp: CurlRun[] = [];
	const guestHttp: CurlRun[] = [];
	const hostUrl = `http://127.0.0.1:${http.port}/`;
	const guestUrl = `http://10.0.2.2:${http.port}/`;
	for (let i = 0; i < runs; i++) {
		hostHttp.push(await hostCurl(hostUrl));
		guestHttp.push(await guestCurl(vm, guestUrl));
	}
	reportCurl("loopback HTTP GET", hostHttp, guestHttp);

	if (httpsUrl) {
		const hostHttps: CurlRun[] = [];
		const guestHttps: CurlRun[] = [];
		for (let i = 0; i < runs; i++) {
			hostHttps.push(await hostCurl(httpsUrl));
			guestHttps.push(await guestCurl(vm, httpsUrl));
		}
		reportCurl(`public HTTPS GET ${httpsUrl}`, hostHttps, guestHttps);
	} else {
		console.log("public HTTPS comparison skipped; pass --https https://example.com/ to measure the original TLS-heavy shape");
	}
} finally {
	await vm.stop({ reason: "curl runtime benchmark" });
	await closeServer(http.server);
}
