#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// unkernel's MCP server: one fixed-configuration Linux VM behind newline
// delimited JSON-RPC on stdio. Logs never go to stdout, which is the MCP channel.

import { readFileSync, statSync } from "node:fs";
import * as nodeModule from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

nodeModule.enableCompileCache?.();

const PACKAGE_ROOT = new URL("..", String(import.meta.url));
const bundledKernelUrl = new URL("./unkernel.wasm", import.meta.url);
const pkg = JSON.parse(readFileSync(fileURLToPath(new URL("package.json", PACKAGE_ROOT)), "utf8")) as { version?: string };
const {
	UnkernelMcpServer, createKernelOn, createMcpCheckpointFileStore, distroFetcher, nodeFs, nodePlatform, serveMcpStdio, unkernelMcpSkill,
} = await import("./node/mcp-cli-imports.ts");

function usage(): string {
	return `unkernel-mcp: expose one unkernel VM as MCP tools on stdio

Usage: unkernel-mcp [options]

Options:
  --distro NAME_OR_PATH   Boot a distro image: alpine/debian (downloaded as
                          fetchDistro does) or a local/URL image. Default:
                          the base shell.
  --memory MiB            Kernel memory (default 2048).
  --cpus N                vCPUs (default 1; worker mode is used).
  --inline                Run the kernel on the MCP server thread instead of
                          a worker. Not recommended.
  --net direct            Give the guest direct host TCP/UDP networking.
                          Default: no guest network interface.
  --mount-ro HOST=GUEST   Mount one host directory read-only in the guest.
                          HOST and GUEST must be absolute paths. Repeatable.
  --checkpoint-dir DIR    Enable checkpoint/restore tools using DIR/latest.kwsnap.
                          The file contains full guest memory and may contain
                          secrets; protect the directory accordingly.
  --checkpoint-timeout MS Maximum time to write one checkpoint before the VM
                          continues without publishing it (default 600000).
  --command-timeout MS    Default command timeout (default 120000).
  --max-output BYTES      Maximum returned stdout/stderr bytes each
                          (default 65536).
  --print-skill           Print the installable Agent Skills SKILL.md.
  --help                  Show this help.

MCP tools: unkernel_start_vm, unkernel_run_command, unkernel_vm_status,
unkernel_reset_vm, unkernel_stop_vm. With --checkpoint-dir:
unkernel_checkpoint_vm and unkernel_restore_vm.
`;
}

function integerArg(name: string, value: string | undefined, min: number, max: number): number {
	const n = Number(value);
	if (!Number.isSafeInteger(n) || n < min || n > max) throw new Error(`${name} must be an integer between ${min} and ${max}`);
	return n;
}

async function main(): Promise<void> {
	let distroArg: string | undefined;
	let memoryMiB = 2048;
	let cpus = 1;
	let worker = true;
	let directNet = false;
	const readOnlyMounts: Record<string, { fs: ReturnType<typeof nodeFs>; readOnly: true }> = {};
	let checkpointDir: string | undefined;
	let checkpointCommitTimeoutMs = 600000;
	let commandTimeoutMs = 120000;
	let maxOutputBytes = 65536;
	let printSkill = false;
	for (let i = 2; i < process.argv.length; i++) {
		const a = process.argv[i]!;
		const value = () => process.argv[++i];
		if (a === "--help") {
			process.stdout.write(usage());
			return;
		}
		if (a === "--distro") distroArg = value();
		else if (a === "--memory") memoryMiB = integerArg("--memory", value(), 64, 65536);
		else if (a === "--cpus") cpus = integerArg("--cpus", value(), 1, 16);
		else if (a === "--inline") worker = false;
		else if (a === "--net" && value() === "direct") directNet = true;
		else if (a === "--net") throw new Error('--net must be "direct" (the default is no network)');
		else if (a === "--mount-ro") {
			const spec = value();
			if (!spec) throw new Error("--mount-ro needs HOST=GUEST");
			const at = spec.lastIndexOf("=");
			if (at <= 0 || at === spec.length - 1) throw new Error("--mount-ro must be HOST=GUEST");
			const host = spec.slice(0, at), guest = spec.slice(at + 1);
			if (!path.isAbsolute(host) || !path.isAbsolute(guest)) throw new Error("--mount-ro paths must be absolute");
			if (readOnlyMounts[guest]) throw new Error(`duplicate guest mount path ${guest}`);
			if (!statSync(host, { throwIfNoEntry: false })?.isDirectory()) throw new Error(`${host} is not a directory`);
			readOnlyMounts[guest] = { fs: nodeFs(host), readOnly: true };
		}
		else if (a === "--checkpoint-dir") {
			const dir = value();
			if (!dir) throw new Error("--checkpoint-dir needs a directory");
			checkpointDir = path.resolve(dir);
		}
		else if (a === "--checkpoint-timeout") checkpointCommitTimeoutMs = integerArg("--checkpoint-timeout", value(), 1000, 3600000);
		else if (a === "--command-timeout") commandTimeoutMs = integerArg("--command-timeout", value(), 1000, 3600000);
		else if (a === "--max-output") maxOutputBytes = integerArg("--max-output", value(), 1024, 1048576);
		else if (a === "--print-skill") printSkill = true;
		else throw new Error(`unknown option ${a} (try --help)`);
	}
	if (printSkill) {
		process.stdout.write(unkernelMcpSkill);
		return;
	}
	if (distroArg !== undefined && !distroArg) throw new Error("--distro needs a name or path");
	let distro: string | undefined;
	let namedDistro: string | undefined;
	if (distroArg && /^[a-z][a-z0-9-]*$/i.test(distroArg) && !distroArg.includes("/")) {
		if (!["alpine", "debian"].includes(distroArg)) throw new Error(`unknown distro ${distroArg} (pass an image path for other images)`);
		namedDistro = distroArg;
	} else if (distroArg) {
		distro = /^https?:/i.test(distroArg) ? distroArg : path.resolve(distroArg);
	}
	let distroLoad: Promise<string | undefined> | undefined;
	const loadDistro = () => {
		distroLoad ??= (async () => {
			if (!namedDistro) return distro;
			return distroFetcher(PACKAGE_ROOT)(namedDistro, {
				onProgress: (p) => {
					if (p.stage === "download") process.stderr.write(`\r[mcp] distro ${p.name}: ${((p.loaded ?? 0) / 1048576).toFixed(1)}/${((p.total ?? 0) / 1048576).toFixed(1)} MiB`);
					if (p.stage === "done") process.stderr.write("\n");
				},
			});
		})();
		return distroLoad;
	};
	const platform = nodePlatform(bundledKernelUrl);
	const server = new UnkernelMcpServer({
		version: pkg.version,
		commandTimeoutMs,
		checkpointCommitTimeoutMs,
		maxOutputBytes,
		log: (msg) => process.stderr.write(`${msg}\n`),
		...(checkpointDir ? { checkpointStore: createMcpCheckpointFileStore(checkpointDir) } : {}),
		createKernel: async (restore) => createKernelOn(platform, {
			worker,
			distro: await loadDistro(),
			memoryMiB,
			cpus,
			net: directNet ? { kind: "net", backend: { kind: "direct" } } : undefined,
			...(Object.keys(readOnlyMounts).length ? { mounts: readOnlyMounts } : {}),
			...(restore ? { restore } : {}),
		}),
	});
	const closeStdio = serveMcpStdio(process.stdin, process.stdout, server, (msg) => process.stderr.write(`${msg}\n`));
	let closing = false;
	const shutdown = () => {
		if (closing) return;
		closing = true;
		void server.close().catch((e) => process.stderr.write(`[mcp] shutdown: ${(e as Error).message}\n`)).finally(() => {
			closeStdio();
			process.stdin.pause();
		});
	};
	process.on("SIGINT", shutdown);
	process.on("SIGTERM", shutdown);
	process.stderr.write("[mcp] unkernel MCP server ready on stdio\n");
}

main().catch((e) => {
	process.stderr.write(`unkernel-mcp: ${(e as Error).message}\n`);
	process.exit(1);
});
