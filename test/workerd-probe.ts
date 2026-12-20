// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Reproducible workerd invocation-lifetime probe. It is intentionally not part
// of the default test suite: workerd and esbuild are external, pinned tools.
//
//   node test/workerd-probe.ts
//   node test/workerd-probe.ts --kernel /path/to/unkernel.wasm --out /tmp/workerd.json
//
// Tool lookup order: --workerd/--esbuild, WORKERD/ESBUILD, node_modules/.bin,
// then `npx --yes` with the pinned versions below.

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFile, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import os from "node:os";
import net from "node:net";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const workerdVersion = "1.20261207.1";
const esbuildVersion = "0.28.2";
const compatibilityDate = "2026-12-20";
const memoryMiB = 45;

interface Options {
	kernel: string;
	out?: string;
	port: number;
	rounds: number;
	workerd?: string;
	esbuild?: string;
	keep: boolean;
}

const args = process.argv.slice(2);
const value = (name: string): string | undefined => {
	const at = args.indexOf(name);
	return at >= 0 ? args[at + 1] : undefined;
};
const opts: Options = {
	kernel: path.resolve(root, value("--kernel") ?? "vendor/build/bundle/unkernel.wasm"),
	...(value("--out") ? { out: path.resolve(value("--out")!) } : {}),
	port: Number(value("--port") ?? 8791),
	rounds: Number(value("--rounds") ?? 3),
	...(value("--workerd") ? { workerd: value("--workerd") } : {}),
	...(value("--esbuild") ? { esbuild: value("--esbuild") } : {}),
	keep: args.includes("--keep"),
};
if (!existsSync(opts.kernel)) throw new Error(`missing kernel bundle ${opts.kernel}; build one or pass --kernel`);
if (!Number.isInteger(opts.port) || opts.port <= 0 || opts.port > 65535) throw new Error("--port must be a TCP port");
if (!Number.isInteger(opts.rounds) || opts.rounds < 1 || opts.rounds > 20) throw new Error("--rounds must be 1..20");

const localBin = (name: string): string | undefined => {
	const candidate = path.join(root, "node_modules", ".bin", name);
	return existsSync(candidate) ? candidate : undefined;
};
const command = (kind: "workerd" | "esbuild"): { cmd: string; prefix: string[]; versionArgs: string[] } => {
	const explicit = kind === "workerd" ? opts.workerd ?? process.env.WORKERD : opts.esbuild ?? process.env.ESBUILD;
	const found = explicit ?? localBin(kind);
	if (found) return { cmd: found, prefix: [], versionArgs: ["--version"] };
	const pinned = kind === "workerd" ? `workerd@${workerdVersion}` : `esbuild@${esbuildVersion}`;
	return { cmd: "npx", prefix: ["--yes", pinned], versionArgs: ["--version"] };
};
const runVersion = (kind: "workerd" | "esbuild"): string => {
	const tool = command(kind);
	const result = spawnSync(tool.cmd, [...tool.prefix, ...tool.versionArgs], { encoding: "utf8" });
	return (result.stdout || result.stderr).trim().split("\n").at(-1) ?? "unknown";
};

const waitMs = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const portOpen = async (port: number): Promise<boolean> => {
	return new Promise((resolve) => {
		const socket = net.connect({ host: "127.0.0.1", port });
		socket.setTimeout(200);
		socket.once("connect", () => {
			socket.end();
			resolve(true);
		});
		socket.once("error", () => resolve(false));
		socket.once("timeout", () => {
			socket.destroy();
			resolve(false);
		});
	});
};

const getJsonBody = async (port: number, route: string, timeoutMs = 20_000): Promise<any> => {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	try {
		const response = await fetch(`http://127.0.0.1:${port}${route}`, { signal: controller.signal });
		return await response.json();
	} finally {
		clearTimeout(timer);
	}
};

const getJson = async (port: number, route: string, timeoutMs = 20_000): Promise<any> => {
	const body = await getJsonBody(port, route, timeoutMs);
	if (body?.ok === false) throw new Error(`${route}: ${JSON.stringify(body)}`);
	return body;
};

const configFor = (port: number) => `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [ (name = "main", worker = (
    modules = [
      (name = "worker.js", esModule = embed "worker.js"),
      (name = "./unkernel.wasm", wasm = embed "unkernel.wasm")
    ],
    compatibilityDate = "${compatibilityDate}"
  ) ) ],
  sockets = [ (name = "http", address = "127.0.0.1:${port}", http = (), service = "main") ]
);
`;

const median = (values: number[]) => {
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor(sorted.length / 2)] ?? 0;
};

const nodeCpuBaseline = async (): Promise<any> => {
	const [{ createKernelOn }, { nodePlatform }] = await Promise.all([
		import("../js/core/create-kernel.ts"),
		import("../js/node/platform.ts"),
	]);
	const decoder = new TextDecoder();
	let output = "";
	const vm = await createKernelOn(nodePlatform(pathToFileURL(opts.kernel)), { memoryMiB, log: () => {} });
	vm.onOutput((bytes) => {
		const text = decoder.decode(bytes);
		output += text;
		if (text.includes("\x1b[6n")) vm.write("\x1b[1;1R");
		if (output.length > 30000) output = output.slice(-30000);
	});
	const waitFor = async (needle: string, timeoutMs: number): Promise<number> => {
		const started = Date.now();
		while (!output.includes(needle)) {
			if (Date.now() - started > timeoutMs) throw new Error(`node baseline timeout waiting for ${needle}: ${output.slice(-300)}`);
			await waitMs(20);
		}
		return Date.now() - started;
	};
	try {
		vm.write("echo cpu-ready-$((40+2))\n");
		const readyMs = await waitFor("cpu-ready-42", 15000);
		vm.write("i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo shellbench-$((40+2))\n");
		const shellLoopMs = await waitFor("shellbench-42", 60000);
		vm.write("dd if=/dev/zero bs=1M count=20 2>/dev/null | sha256sum; echo hashbench-$((40+2))\n");
		const sha25620MiBMs = await waitFor("hashbench-42", 60000);
		const s = vm.stats();
		return { readyMs, shellLoopMs, sha25620MiBMs, exactHash: output.includes("cd52d81e25f372e6fa4db2c0dfceb59862c1969cab17096da352b34950c973cc"), jitEnabled: s.jit?.enabled, jitCompiled: s.jit?.compiled, jitFailed: s.jit?.failed };
	} finally {
		await vm.stop().catch(() => {});
	}
};

const temp = await mkdtemp(path.join(os.tmpdir(), "unkernel-workerd-"));
const children: ChildProcess[] = [];
const terminate = (child: ChildProcess, signal: NodeJS.Signals) => {
	if (!child.pid) return;
	try {
		// npx can exit after putting the real workerd binary in the same process
		// group. Kill the group, not only the wrapper process.
		if (process.platform !== "win32") process.kill(-child.pid, signal);
		else child.kill(signal);
	} catch {
		try { child.kill(signal); } catch {}
	}
};
const stopChildren = () => {
	for (const child of children.splice(0)) terminate(child, "SIGTERM");
};
process.on("exit", stopChildren);
try {
	await copyFile(opts.kernel, path.join(temp, "unkernel.wasm"));
	const esbuildTool = command("esbuild");
	const bundle = spawnSync(esbuildTool.cmd, [
		...esbuildTool.prefix,
		path.join(root, "test", "workerd-worker-entry.ts"),
		"--bundle",
		"--format=esm",
		"--platform=neutral",
		"--external:./unkernel.wasm",
		`--outfile=${path.join(temp, "worker.js")}`,
	], { encoding: "utf8" });
	if (bundle.status !== 0) throw new Error(`esbuild failed\n${bundle.stdout ?? ""}${bundle.stderr ?? ""}`);

	let nextPort = opts.port;
	const serve = async (): Promise<{ port: number; close: () => Promise<void> }> => {
		const port = nextPort++;
		await writeFile(path.join(temp, `config-${port}.capnp`), configFor(port), "utf8");
		const tool = command("workerd");
		const child = spawn(tool.cmd, [...tool.prefix, "serve", path.join(temp, `config-${port}.capnp`)], { cwd: temp, detached: process.platform !== "win32", stdio: ["ignore", "pipe", "pipe"] });
		children.push(child);
		let output = "";
		child.stdout.on("data", (chunk) => { output += chunk; });
		child.stderr.on("data", (chunk) => { output += chunk; });
		for (let attempt = 0; ; attempt++) {
			// A TCP probe only: fetching even `/` would create the worker's shared VM
			// in a readiness invocation and contaminate the lifetime scenario.
			if (await portOpen(port)) break;
			if (child.exitCode !== null) throw new Error(`workerd exited ${child.exitCode}\n${output}`);
			if (attempt >= 50) throw new Error(`workerd did not listen on ${port}\n${output}`);
			await waitMs(100);
		}
		return {
			port,
			close: async () => {
				terminate(child, "SIGTERM");
				if (child.exitCode !== null) {
					await waitMs(100);
					return;
				}
				await new Promise<void>((resolve) => {
					const timer = setTimeout(() => {
						terminate(child, "SIGKILL");
						resolve();
					}, 3000);
					child.once("exit", () => {
						clearTimeout(timer);
						resolve();
					});
				});
			},
		};
	};

	const singleRounds: any[] = [];
	for (let round = 0; round < opts.rounds; round++) {
		const server = await serve();
		try {
			console.error(`single round ${round + 1}: requesting on ${server.port}`);
			const result = await getJson(server.port, `/single?memory=${memoryMiB}`, 20_000);
			console.error(`single round ${round + 1}: ${result.ms} ms`);
			if (!result.tail?.includes("single-42")) throw new Error(`single round ${round + 1} missed exact output`);
			if (result.stats?.jit?.enabled !== false || result.stats?.jit?.compiled !== 0 || result.stats?.jit?.failed !== 0) {
				throw new Error(`single round ${round + 1} did not keep the JIT disabled cleanly: ${JSON.stringify(result.stats?.jit)}`);
			}
			singleRounds.push(result);
		} finally {
			await server.close();
		}
	}

	const probeUntil = async (port: number, expect: boolean, timeoutMs: number): Promise<any> => {
		const started = Date.now();
		let last: any;
		for (;;) {
			last = await getJson(port, "/probe", 5000);
			if (last.booted === expect) {
				last.harnessMs = Date.now() - started;
				return last;
			}
			if (Date.now() - started > timeoutMs) {
				last.harnessMs = Date.now() - started;
				return last;
			}
			await waitMs(100);
		}
	};

	const snapshotServer = await serve();
	let snapshotRestore: any;
	try {
		console.error(`snapshot: requesting on ${snapshotServer.port}`);
		snapshotRestore = await getJson(snapshotServer.port, `/snapshot?memory=${memoryMiB}`, 20_000);
		console.error(`snapshot: snapshot ${snapshotRestore.snapshotMs} ms, restore command ${snapshotRestore.restoredCommandMs} ms`);
		if (snapshotRestore.exactState !== true) throw new Error(`snapshot/restore missed exact file state: ${JSON.stringify(snapshotRestore)}`);
		if (!(snapshotRestore.snapshotMs > 0) || !(snapshotRestore.restoredCommandMs > 0) || !(snapshotRestore.snapshotEncodedBytes > 0)) {
			throw new Error(`snapshot/restore missed positive measurements: ${JSON.stringify(snapshotRestore)}`);
		}
		if (snapshotRestore.stats?.jit?.enabled !== false || snapshotRestore.stats?.jit?.compiled !== 0 || snapshotRestore.stats?.jit?.failed !== 0) {
			throw new Error(`snapshot/restore did not keep the JIT disabled cleanly: ${JSON.stringify(snapshotRestore.stats?.jit)}`);
		}
	} finally {
		await snapshotServer.close();
	}

	const compileServer = await serve();
	let compileProbe: any;
	try {
		console.error(`compile-probe: requesting on ${compileServer.port}`);
		compileProbe = await getJson(compileServer.port, "/compile-probe", 5000);
		console.error(`compile-probe: sync=${compileProbe.syncOk} async=${compileProbe.asyncOk}`);
		if (compileProbe.syncOk !== false || compileProbe.asyncOk !== false) {
			throw new Error(`pinned workerd unexpectedly allowed wasm codegen: ${JSON.stringify(compileProbe)}`);
		}
		if (!String(compileProbe.syncError ?? "").includes("disallowed by embedder") || !String(compileProbe.asyncError ?? "").includes("disallowed by embedder")) {
			throw new Error(`compile probe missed explicit embedder refusals: ${JSON.stringify(compileProbe)}`);
		}
	} finally {
		await compileServer.close();
	}

	console.error(`cpu-probe: measuring ${opts.rounds} interleaved Node/JIT and workerd round(s)`);
	const cpuServer = await serve();
	const cpuPairs: any[] = [];
	try {
		for (let round = 1; round <= opts.rounds; round++) {
			const node = await nodeCpuBaseline();
			if (!(node.shellLoopMs > 0) || !(node.sha25620MiBMs > 0) || node.exactHash !== true) throw new Error(`Node cpu baseline round ${round} missed positive measurements or exact hash: ${JSON.stringify(node)}`);
			if (node.jitEnabled !== true || !(node.jitCompiled > 0) || node.jitFailed !== 0) {
				throw new Error(`Node cpu baseline round ${round} did not exercise the JIT cleanly: ${JSON.stringify(node)}`);
			}
			const workerd = await getJson(cpuServer.port, `/cpu?memory=${memoryMiB}`, 120_000);
			if (!(workerd.shellLoopMs > 0) || !(workerd.sha25620MiBMs > 0) || workerd.exactHash !== true) throw new Error(`cpu probe round ${round} missed positive measurements or exact hash: ${JSON.stringify(workerd)}`);
			if (workerd.stats?.jit?.enabled !== false || workerd.stats?.jit?.compiled !== 0 || workerd.stats?.jit?.failed !== 0) {
				throw new Error(`cpu probe round ${round} did not keep the JIT disabled cleanly: ${JSON.stringify(workerd.stats?.jit)}`);
			}
			cpuPairs.push({
				round,
				nodeJitBaseline: node,
				workerd: {
					readyMs: workerd.readyMs,
					shellLoopMs: workerd.shellLoopMs,
					sha25620MiBMs: workerd.sha25620MiBMs,
					exactHash: workerd.exactHash,
					jitEnabled: workerd.stats?.jit?.enabled,
					jitCompiled: workerd.stats?.jit?.compiled,
					jitFailed: workerd.stats?.jit?.failed,
				},
				shellLoopVsNodeJitRatio: workerd.shellLoopMs / node.shellLoopMs,
				sha25620MiBVsNodeJitRatio: workerd.sha25620MiBMs / node.sha25620MiBMs,
			});
			console.error(`cpu-probe round ${round}: shell ${workerd.shellLoopMs}/${node.shellLoopMs} ms, sha256 ${workerd.sha25620MiBMs}/${node.sha25620MiBMs} ms (workerd/Node)`);
		}
	} finally {
		await cpuServer.close();
	}
	const cpuProbe = {
		readyMs: median(cpuPairs.map((pair) => pair.workerd.readyMs)),
		shellLoopMs: median(cpuPairs.map((pair) => pair.workerd.shellLoopMs)),
		sha25620MiBMs: median(cpuPairs.map((pair) => pair.workerd.sha25620MiBMs)),
		exactHash: cpuPairs.every((pair) => pair.workerd.exactHash === true),
		stats: { jit: { enabled: false, compiled: 0, failed: 0 } },
		rounds: cpuPairs.length,
		pairs: cpuPairs,
	};
	const cpuNodeBaseline = {
		readyMs: median(cpuPairs.map((pair) => pair.nodeJitBaseline.readyMs)),
		shellLoopMs: median(cpuPairs.map((pair) => pair.nodeJitBaseline.shellLoopMs)),
		sha25620MiBMs: median(cpuPairs.map((pair) => pair.nodeJitBaseline.sha25620MiBMs)),
		exactHash: cpuPairs.every((pair) => pair.nodeJitBaseline.exactHash === true),
		jitEnabled: cpuPairs.every((pair) => pair.nodeJitBaseline.jitEnabled === true),
		jitCompiled: median(cpuPairs.map((pair) => pair.nodeJitBaseline.jitCompiled)),
		jitFailed: Math.max(...cpuPairs.map((pair) => pair.nodeJitBaseline.jitFailed)),
	};
	const cpuRatios = {
		shellLoopVsNodeJitRatio: median(cpuPairs.map((pair) => pair.shellLoopVsNodeJitRatio)),
		sha25620MiBVsNodeJitRatio: median(cpuPairs.map((pair) => pair.sha25620MiBVsNodeJitRatio)),
	};

	const memoryProbe: Record<string, any> = {};
	let lowestBootMiB: number | undefined;
	for (let memory = 32; memory <= 46; memory++) {
		const server = await serve();
		try {
			console.error(`memory floor ${memory}: single-boot probe on ${server.port}`);
			const body = await getJsonBody(server.port, `/single?memory=${memory}`, 10_000);
			if (body.ok === true) {
				memoryProbe[String(memory)] = { ok: true, bootMs: body.ms, commandMs: body.commandMs };
				lowestBootMiB ??= memory;
				if (body.stats?.jit?.enabled !== false || body.stats?.jit?.compiled !== 0 || body.stats?.jit?.failed !== 0) {
					throw new Error(`${memory} MiB boot probe did not keep the JIT disabled cleanly: ${JSON.stringify(body.stats?.jit)}`);
				}
				console.error(`memory floor ${memory}: booted in ${body.ms} ms`);
			} else {
				memoryProbe[String(memory)] = { ok: false, error: body.error };
				console.error(`memory floor ${memory}: refused (${String(body.error).slice(0, 120)})`);
			}
		} finally {
			await server.close();
		}
	}
	if (lowestBootMiB === undefined) throw new Error("no memory-floor candidate booted");
	const lowestSnapshotMiB = lowestBootMiB;
	for (const memory of [...new Set([lowestSnapshotMiB, 48, 64, 128])]) {
		const server = await serve();
		try {
			console.error(`memory ${memory}: snapshot probe on ${server.port}`);
			const result = await getJson(server.port, `/snapshot?memory=${memory}`, 20_000);
			memoryProbe[String(memory)] = {
				...memoryProbe[String(memory)],
				ok: true,
				snapshotMs: result.snapshotMs,
				restoreCreateMs: result.restoreCreateMs,
				restoredCommandMs: result.restoredCommandMs,
				encodedBytes: result.snapshotEncodedBytes,
				exactState: result.exactState,
			};
			if (result.exactState !== true || !(result.snapshotMs > 0) || !(result.restoredCommandMs > 0) || !(result.snapshotEncodedBytes > 0)) {
				throw new Error(`${memory} MiB snapshot probe missed exact state or positive measurements: ${JSON.stringify(result)}`);
			}
			if (result.stats?.jit?.enabled !== false || result.stats?.jit?.compiled !== 0 || result.stats?.jit?.failed !== 0) {
				throw new Error(`${memory} MiB snapshot probe did not keep the JIT disabled cleanly: ${JSON.stringify(result.stats?.jit)}`);
			}
			console.error(`memory ${memory}: snapshot ${result.snapshotMs} ms, restore command ${result.restoredCommandMs} ms`);
		} finally {
			await server.close();
		}
	}
	const memoryFloor = { lowestBootMiB, lowestSnapshotMiB };

	const stateScaling: any[] = [];
	for (const stateMiB of [0, 1, 4, 8]) {
		const server = await serve();
		try {
			console.error(`state ${stateMiB} MiB: snapshot scaling probe on ${server.port}`);
			const result = await getJson(server.port, `/state-snapshot?memory=${memoryMiB}&stateMiB=${stateMiB}`, 60_000);
			if (result.exactState !== true || !(result.snapshotMs > 0) || !(result.compressionMs >= 0) || !(result.restoreCreateMs > 0) || !(result.encodedBytes > 0) || !(result.compressedBytes > 0)) {
				throw new Error(`${stateMiB} MiB state probe missed exact state or positive measurements: ${JSON.stringify(result)}`);
			}
			if (result.stats?.jit?.enabled !== false || result.stats?.jit?.compiled !== 0 || result.stats?.jit?.failed !== 0) {
				throw new Error(`${stateMiB} MiB state probe did not keep the JIT disabled cleanly: ${JSON.stringify(result.stats?.jit)}`);
			}
			stateScaling.push({
				stateBytes: result.stateBytes,
				readyMs: result.readyMs,
				snapshotMs: result.snapshotMs,
				compressionMs: result.compressionMs,
				decompressionMs: result.decompressionMs,
				restoreCreateMs: result.restoreCreateMs,
				restoredCommandMs: result.restoredCommandMs,
				encodedBytes: result.encodedBytes,
				compressedBytes: result.compressedBytes,
				exactState: result.exactState,
			});
			console.error(`state ${stateMiB} MiB: encoded ${result.encodedBytes}, compressed ${result.compressedBytes}, snapshot ${result.snapshotMs} ms, deflate ${result.compressionMs} ms`);
		} finally {
			await server.close();
		}
	}

	const crossSnapshotServer = await serve();
	let crossSnapshotSave: any;
	let crossSnapshotRestore: any;
	try {
		console.error(`cross-snapshot: saving on ${crossSnapshotServer.port}`);
		crossSnapshotSave = await getJson(crossSnapshotServer.port, `/snapshot-save?memory=${memoryMiB}`, 20_000);
		console.error(`cross-snapshot: snapshot ${crossSnapshotSave.snapshotMs} ms, deflate ${crossSnapshotSave.compressionMs} ms to ${crossSnapshotSave.snapshotCompressedBytes}/${crossSnapshotSave.snapshotEncodedBytes} bytes; restoring in a later invocation`);
		crossSnapshotRestore = await getJson(crossSnapshotServer.port, `/snapshot-restore?memory=${memoryMiB}`, 20_000);
		console.error(`cross-snapshot: restore command ${crossSnapshotRestore.restoredCommandMs} ms`);
		if (crossSnapshotRestore.exactState !== true) throw new Error(`cross-invocation snapshot/restore missed exact file state: ${JSON.stringify(crossSnapshotRestore)}`);
		if (!(crossSnapshotSave.snapshotMs > 0) || !(crossSnapshotSave.compressionMs >= 0) || !(crossSnapshotRestore.decompressionMs >= 0) || !(crossSnapshotRestore.restoredCommandMs > 0) || !(crossSnapshotSave.snapshotEncodedBytes > 0) || !(crossSnapshotSave.snapshotCompressedBytes > 0) || crossSnapshotSave.snapshotCompressedBytes >= crossSnapshotSave.snapshotEncodedBytes) {
			throw new Error(`cross-invocation snapshot/restore missed positive measurements: ${JSON.stringify({ save: crossSnapshotSave, restore: crossSnapshotRestore })}`);
		}
		if (crossSnapshotRestore.stats?.jit?.enabled !== false || crossSnapshotRestore.stats?.jit?.compiled !== 0 || crossSnapshotRestore.stats?.jit?.failed !== 0) {
			throw new Error(`cross-invocation snapshot/restore did not keep the JIT disabled cleanly: ${JSON.stringify(crossSnapshotRestore.stats?.jit)}`);
		}
	} finally {
		await crossSnapshotServer.close();
	}

	const nowaitServer = await serve();
	let nowait: any;
	try {
		console.error(`nowait: requesting on ${nowaitServer.port}`);
		await getJson(nowaitServer.port, `/boot-nowait?memory=${memoryMiB}`, 5000);
		console.error("nowait: probing");
		nowait = await probeUntil(nowaitServer.port, true, 2000);
		console.error(`nowait: booted=${nowait.booted} after ${nowait.harnessMs} ms`);
		if (nowait.booted !== false) throw new Error(`the no-wait guest advanced after its first invocation ended: ${JSON.stringify(nowait)}`);
	} finally {
		await nowaitServer.close();
	}

	const waitServer = await serve();
	let waituntil: any;
	let finiteWarmRun: any;
	try {
		console.error(`waituntil: requesting on ${waitServer.port}`);
		await getJson(waitServer.port, `/boot-waituntil?memory=${memoryMiB}`, 5000);
		// Give the waitUntil invocation room to finish CPU work before the later
		// probe invocation. Probing immediately can serialize behind that work in
		// the same isolate and measures probe contention rather than lifetime.
		await waitMs(500);
		console.error("waituntil: probing");
		waituntil = await probeUntil(waitServer.port, true, 10000);
		console.error(`waituntil: booted=${waituntil.booted} after ${waituntil.harnessMs} ms`);
		if (waituntil.booted !== true) throw new Error(`the waitUntil guest did not advance after its first response: ${JSON.stringify(waituntil)}`);
		// Once the finite boot waitUntil promise has resolved, a later request can
		// write input but does not itself pump the guest. Expect an explicit
		// timeout rather than treating warm continuation as available.
		await waitMs(150);
		console.error("waituntil: finite warm-run refusal");
		finiteWarmRun = await getJsonBody(waitServer.port, "/run?timeout=750", 3000);
		if (finiteWarmRun.ok !== false || !String(finiteWarmRun.error ?? "").includes("timeout waiting for run-42")) {
			throw new Error(`finite waitUntil warm run did not time out as expected: ${JSON.stringify(finiteWarmRun)}`);
		}
	} finally {
		await waitServer.close();
	}

	const keepServer = await serve();
	let keepalive: any;
	let warmRun: any;
	try {
		console.error(`keepalive: requesting on ${keepServer.port}`);
		await getJson(keepServer.port, `/boot-keepalive?memory=${memoryMiB}`, 5000);
		console.error("keepalive: probing");
		keepalive = await probeUntil(keepServer.port, true, 10000);
		console.error(`keepalive: booted=${keepalive.booted} after ${keepalive.harnessMs} ms`);
		if (keepalive.booted !== true) throw new Error(`the keepalive guest did not advance after its first response: ${JSON.stringify(keepalive)}`);
		console.error("keepalive: warm run");
		warmRun = await getJson(keepServer.port, "/run", 5000);
		console.error(`keepalive: warm ${warmRun.commandMs} ms`);
		if (!warmRun.tail?.includes("run-42")) throw new Error("the keepalive guest missed exact warm-run output");
	} finally {
		await keepServer.close();
	}

	const kernelBytes = await readFile(opts.kernel);
	const artifact = {
		schemaVersion: 1,
		generatedAt: new Date().toISOString(),
		validated: true,
		tools: {
			workerd: runVersion("workerd"),
			esbuild: runVersion("esbuild"),
			compatibilityDate,
			platform: `${os.platform()}/${os.arch()}`,
		},
		kernel: {
			path: path.relative(root, opts.kernel) || opts.kernel,
			sha256: createHash("sha256").update(kernelBytes).digest("hex"),
			bytes: kernelBytes.byteLength,
		},
		runtime: { memoryMiB, cpus: 1, guestNetwork: "disabled: no NetBackend passed" },
		measurement: {
			single: {
				rounds: singleRounds.length,
				ms: singleRounds.map((round) => round.ms),
				medianMs: median(singleRounds.map((round) => round.ms)),
				jitEnabled: singleRounds[0]?.stats?.jit?.enabled,
				jitCompiled: singleRounds[0]?.stats?.jit?.compiled,
				jitFailed: singleRounds[0]?.stats?.jit?.failed,
			},
			compileProbe: {
				synchronous: compileProbe.syncOk,
				asynchronous: compileProbe.asyncOk,
				syncError: compileProbe.syncError,
				asyncError: compileProbe.asyncError,
			},
			snapshotRestore: {
				readyMs: snapshotRestore.readyMs,
				snapshotMs: snapshotRestore.snapshotMs,
				restoreCreateMs: snapshotRestore.restoreCreateMs,
				restoredCommandMs: snapshotRestore.restoredCommandMs,
				encodedBytes: snapshotRestore.snapshotEncodedBytes,
				exactState: snapshotRestore.exactState,
				jitEnabled: snapshotRestore.stats?.jit?.enabled,
			},
			cpuProbe: {
				readyMs: cpuProbe.readyMs,
				shellLoopMs: cpuProbe.shellLoopMs,
				sha25620MiBMs: cpuProbe.sha25620MiBMs,
				exactHash: cpuProbe.exactHash,
				jitEnabled: cpuProbe.stats?.jit?.enabled,
				jitCompiled: cpuProbe.stats?.jit?.compiled,
				jitFailed: cpuProbe.stats?.jit?.failed,
				rounds: cpuProbe.rounds,
				pairs: cpuProbe.pairs,
				nodeJitBaseline: cpuNodeBaseline,
				shellLoopVsNodeJitRatio: cpuRatios.shellLoopVsNodeJitRatio,
				sha25620MiBVsNodeJitRatio: cpuRatios.sha25620MiBVsNodeJitRatio,
			},
			memoryProbe,
			memoryFloor,
			stateScaling,
			crossInvocationSnapshotRestore: {
				snapshotMs: crossSnapshotSave.snapshotMs,
				compressionMs: crossSnapshotSave.compressionMs,
				compressedBytes: crossSnapshotSave.snapshotCompressedBytes,
				decompressionMs: crossSnapshotRestore.decompressionMs,
				restoreCreateMs: crossSnapshotRestore.restoreCreateMs,
				restoredCommandMs: crossSnapshotRestore.restoredCommandMs,
				encodedBytes: crossSnapshotSave.snapshotEncodedBytes,
				exactState: crossSnapshotRestore.exactState,
				jitEnabled: crossSnapshotRestore.stats?.jit?.enabled,
			},
			crossInvocationWithoutWait: {
				bootedWithin2000ms: nowait.booted,
				observedMs: nowait.harnessMs,
				jitEnabled: nowait.stats?.jit?.enabled,
			},
			waitUntil: {
				bootedInLaterInvocation: waituntil.booted,
				observedMs: waituntil.harnessMs,
				finiteWarmRunCompleted: finiteWarmRun.ok === true,
				finiteWarmRunTimeoutMs: 750,
				jitEnabled: waituntil.stats?.jit?.enabled,
			},
			keepAlive: {
				bootedInLaterInvocation: keepalive.booted,
				observedMs: keepalive.harnessMs,
				warmRunMs: warmRun.commandMs,
				jitEnabled: warmRun.stats?.jit?.enabled,
			},
		},
		scope: "local workerd invocation-lifetime evidence for one statically embedded base-shell kernel. single means create/write/wait/stop within one HTTP invocation. compileProbe separately tests whether the same small no-op wasm module can compile synchronously and asynchronously in workerd. cpuProbe measures post-boot wall-clock cost for a 20,000-iteration BusyBox shell arithmetic loop and a 20 MiB sha256sum pipeline under the blocked-codegen fallback, then compares them with the same kernel and commands in Node with the JIT enabled in interleaved paired rounds; those microbenchmarks compare CPU fallback cost, not boot time. memoryProbe scans single-boot success/refusal at every whole MiB size from 32 through 46, then snapshots/restores at the lowest bootable size plus 48, 64 and 128 MiB, while the main scenarios use the measured 45 MiB floor. stateScaling writes 0, 1, 4 and 8 MiB of fresh random guest file state before snapshotting so compressed handoff cost can be evaluated against dirty state rather than only the base shell; its restoredCommandMs includes the guest sha256sum verification of that file and is not a pure restore-time measurement. snapshotRestore writes guest file state, encodes/decodes a snapshot, stops the first VM, restores it in a second VM, and validates exact file state within the same HTTP invocation. crossInvocationSnapshotRestore stores only deflate-compressed encoded snapshot bytes in the worker global as a test transport, ends the first invocation, decompresses them and creates a new VM in a second invocation, and validates the same exact file state; the global is not a production persistence guarantee. crossInvocationWithoutWait starts a guest then returns without awaiting or waitUntil; bootedWithin2000ms=false means the later invocation did not progress it. waitUntil keeps only the first invocation alive temporarily; finiteWarmRunCompleted=false means a later command timed out after that finite boot promise resolved. keepAlive finishes boot in its first request, then holds that invocation open locally with periodic tasks and permits a later warm command; Cloudflare production HTTP waitUntil time is limited, so this is not durable warm execution. This is not Cloudflare production deployment evidence, multi-isolate migration, durable warm execution, or JIT performance evidence.",
	};
	const text = `${JSON.stringify(artifact, null, 2)}\n`;
	if (opts.out) {
		await mkdir(path.dirname(opts.out), { recursive: true });
		await writeFile(opts.out, text, "utf8");
	}
	process.stdout.write(text);
} finally {
	stopChildren();
	if (!opts.keep) await rm(temp, { recursive: true, force: true });
	else console.error(`kept ${temp}`);
}
