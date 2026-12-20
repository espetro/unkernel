// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Machine-readable check router for agent-driven changes. It maps changed
// files to the smallest useful host-side checks and separates checks that
// need the kernel/toolchain/browser matrix instead of pretending they ran.

import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

export interface AgentCheckRule {
	id: string;
	patterns: RegExp[];
	command?: string;
	/** Node test files to run when they exist in the checkout being validated. */
	testFiles?: string[];
	manual?: string;
	reason: string;
}

export interface AgentCheckPlanItem {
	id: string;
	reason: string;
	files: string[];
	command?: string;
	manual?: string;
}

export interface AgentCheckPlan {
	schema: 1;
	files: string[];
	checks: AgentCheckPlanItem[];
	manual: AgentCheckPlanItem[];
	unrouted: string[];
}

const tsLike = (file: string): boolean => /\.(?:[cm]?[tj]s|tsx?|mtsx?|cts?|mjs|cjs)$/.test(file);
const norm = (file: string): string => file.replace(/\\/g, "/").replace(/^\.\//, "");

const RULES: AgentCheckRule[] = [
	{ id: "ci", patterns: [/^\.github\/workflows\//], manual: "inspect the workflow diff and let this PR run it; no local kernel/toolchain validation is assumed", reason: "CI workflow change" },
	{ id: "agent-check", patterns: [/^scripts\/agent-check\.ts$/, /^test\/agent-check\.test\.ts$/], command: "pnpm test:agent-check", reason: "check-router change" },
	{ id: "kernel", patterns: [/^kernel\//, /^guest\//, /^include\//, /^src\//, /^build\.zig$/], manual: "kernel/emulator areas need the toolchain matrix (.agents/testing.md); no kernel bundle is assumed here", reason: "kernel, guest image, emulator or ABI input" },
	{ id: "web", patterns: [/^web\//], command: "pnpm typecheck:web", manual: "browser/page tests are manual unless explicitly requested", reason: "browser page change" },
	{ id: "net", patterns: [/^js\/core\/net/, /^test\/net/, /^test\/wisp/, /^js\/node\/net\.ts$/, /^js\/node\/wisp/], command: "pnpm test:net", reason: "network stack or backend change" },
	{ id: "block", patterns: [/^js\/core\/(?:block|kwsparse|opfs-disk)\.ts$/, /^test\/(?:block|opfs-disk)\.test\.ts$/], command: "pnpm test:block", reason: "block or disk format change" },
	{ id: "tty", patterns: [/^js\/core\/tty\.ts$/, /^test\/tty\.test\.ts$/], command: "pnpm test:tty", reason: "terminal or guest exec protocol change" },
	{ id: "http", patterns: [/^js\/core\/http\.ts$/, /^test\/http\.test\.ts$/], command: "pnpm test:http", reason: "inbound HTTP/connect change" },
	{ id: "ws", patterns: [/^js\/core\/ws\.ts$/, /^test\/ws\.test\.ts$/], command: "pnpm test:ws", reason: "WebSocket bridge change" },
	{ id: "fs", patterns: [/^js\/core\/(?:9p|fs|memfs|mounts)\.ts$/, /^js\/node\/nodefs\.ts$/, /^test\/9p\.test\.ts$/], command: "pnpm test:9p", reason: "host filesystem or 9p change" },
	{ id: "distro-fetch", patterns: [/^js\/node\/distro-fetch\.ts$/, /^guest\/tools\/distros-json\.mjs$/, /^test\/distro-fetch\.test\.ts$/], command: "pnpm test:distro-fetch", reason: "distro downloader or index change" },
	{ id: "simd", patterns: [/^js\/core\/simd\.(?:ts|zig)$/, /^test\/simd\.test\.ts$/], command: "pnpm test:simd", reason: "embedded SIMD helper change" },
	{ id: "gl", patterns: [/^js\/core\/gl/, /^test\/gl-gpu\.test\.ts$/, /^gl\//], command: "pnpm test:gl-gpu", reason: "guest GL host path change" },
	{ id: "vk", patterns: [/^js\/core\/vk/, /^test\/vk\.test\.ts$/, /^vk\//], command: "pnpm test:vk", reason: "guest Vulkan host path change" },
	{ id: "va", patterns: [/^js\/core\/va/, /^test\/va/, /^va\//], command: "pnpm test:va", reason: "guest video acceleration host path change" },
	{ id: "audio", patterns: [/^js\/core\/sound/, /^js\/web\/audio/, /^test\/audio/], command: "pnpm test:audio", reason: "audio host path change" },
	{ id: "display", patterns: [/^js\/core\/display\.ts$/, /^test\/display\.test\.ts$/], command: "pnpm test:display", reason: "display/frame conversion change" },
	{ id: "camera", patterns: [/^js\/core\/camera/, /^js\/web\/camera/, /^test\/camera/], command: "pnpm test:camera", reason: "camera host path change" },
	{ id: "serial", patterns: [/^js\/core\/serial/, /^js\/web\/serial/, /^js\/node\/serial/, /^test\/serial/], command: "pnpm test:serial-host", reason: "serial host path change" },
	{ id: "bluetooth", patterns: [/^js\/core\/bluetooth/, /^js\/web\/bluetooth/, /^test\/bluetooth/], command: "pnpm test:bluetooth-host", reason: "Bluetooth host path change" },
	{ id: "usb", patterns: [/^js\/core\/usb/, /^js\/web\/usb/, /^test\/usb/], command: "pnpm test:usb-host", reason: "USB host path change" },
	{ id: "jit", patterns: [/^js\/core\/jit\.ts$/, /^test\/jit\.test\.ts$/], command: "pnpm test:jit", reason: "kwemu JIT host change" },
	{ id: "kpatch", patterns: [/^js\/core\/(?:kpatch|kremap)\.ts$/, /^test\/kpatch\.test\.ts$/], command: "pnpm test:kpatch", reason: "kernel patch or bundle transformation change" },
	{ id: "snapshot", patterns: [/^js\/core\/(?:snapshot|snapshot-provenance|chunk-store-snapshot)\.ts$/, /^js\/node\/snapshot-/, /^test\/snapshot-/], testFiles: ["test/snapshot-stream.test.ts", "test/snapshot-provenance.test.ts", "test/snapshot-chunks.test.ts"], manual: "run real-kernel suspend/restore validation for semantic or CLI snapshot changes", reason: "snapshot encoding, provenance or checkpoint storage change" },
	{ id: "chunk-store", patterns: [/^js\/core\/(?:chunk-store|sigv4)/, /^js\/node\/chunk-store-/, /^js\/web\/chunk-store-/, /^test\/(?:chunk-store|sigv4|opfs-chunk-store)/], testFiles: ["test/chunk-store.test.ts", "test/sigv4.test.ts", "test/opfs-chunk-store.test.ts"], reason: "content-addressed chunk storage or object signing change" },
	{ id: "overlay-generations", patterns: [/^js\/core\/overlay-generations\.ts$/, /^js\/node\/(?:file-overlay|generation-)/, /^test\/(?:overlay-generations|file-overlay|generation-)/], testFiles: ["test/overlay-generations.test.ts", "test/overlay-generation-random.test.ts", "test/file-overlay-store.test.ts", "test/generation-data-disk.test.ts", "test/generation-locking.test.ts", "test/generation-external-chunks.test.ts", "test/generation-chunk-store-spec.test.ts"], manual: "run real-kernel data-disk persistence validation for catalog format or locking changes", reason: "disk generation catalog or overlay storage change" },
	{ id: "host-jobs", patterns: [/^js\/core\/host-jobs\.ts$/, /^test\/host-jobs/], testFiles: ["test/host-jobs.test.ts"], manual: "run pnpm test:host-jobs-kernel on a kernel-enabled checkout for command-transport changes", reason: "host-job pump or command invocation lifecycle change" },
	{ id: "guest-files", patterns: [/^js\/(?:core|node)\/guest-files\.ts$/, /^test\/guest-files/], testFiles: ["test/guest-files.test.ts"], manual: "run real-kernel large-file transfer validation for transport changes", reason: "guest file transfer change" },
	{ id: "mcp", patterns: [/^js\/(?:mcp-cli|node\/mcp)/, /^test\/mcp/], testFiles: ["test/mcp.test.ts"], reason: "MCP server or protocol change" },
	{ id: "scan", patterns: [/^js\/node\/scan\.ts$/, /^test\/scan/], testFiles: ["test/scan.test.ts"], reason: "workload migration scanner change" },
	{ id: "sandbox", patterns: [/^js\/core\/sandbox\.ts$/, /^test\/sandbox/], testFiles: ["test/sandbox.test.ts"], reason: "sandbox placement or remote fallback SPI change" },
	{ id: "host-node", patterns: [/^js\/node\/host-node\.ts$/, /^test\/host-node/], testFiles: ["test/host-node-command.test.ts"], manual: "run real-kernel host command validation and treat it as a trusted escape hatch, not guest Node.js", reason: "host-accelerated Node command change" },
	{ id: "host-fetch", patterns: [/^js\/core\/host-fetch\.ts$/, /^test\/host-fetch/, /^test\/shim-host-fetch\.test\.ts$/], testFiles: ["test/host-fetch-command.test.ts", "test/shim-host-fetch.test.ts"], manual: "run real-kernel hostFetch/kwshimfetchgz validation and treat host networking/TLS/decompression as an explicit trusted escape hatch, not transparent curl semantics", reason: "host-accelerated fetch or gzip artifact shim change" },
	{ id: "vsock-services", patterns: [/^js\/core\/vsock-services\.ts$/, /^test\/vsock-services\.test\.ts$/], testFiles: ["test/vsock-services.test.ts"], manual: "run real-kernel inline and worker snapshot/restore validation for participating host services", reason: "snapshot-aware host service contract change" },
	{ id: "guest-shims", patterns: [/^guest\/base\/rootfs\/usr\/lib\/kw\/shim/, /^test\/shim-(download-retry|mirror-fallback)\.test\.ts$/], testFiles: ["test/shim-download-retry.test.ts", "test/shim-mirror-fallback.test.ts"], manual: "run real-kernel first-use shim download validation for guest-visible behavior changes", reason: "guest first-use shim change" },
	{ id: "workerd", patterns: [/^test\/workerd-(probe|worker-entry)\.ts$/], manual: "run node test/workerd-probe.ts with the pinned workerd/esbuild tools and a kernel bundle; this external serverless probe is not part of PR smoke", reason: "workerd invocation-lifetime probe change" },
	{ id: "jit-restore-bench", patterns: [/^test\/jit-restore-bench\.ts$/], manual: "run pnpm test:jit-restore-bench with zig and a kernel bundle; use --bench wide for the diverse-function restore-warmup bound and keep decoded-cache versus direct-compile boundaries explicit", reason: "snapshot restore JIT warmup measurement harness change" },
	{ id: "measurement-harness", patterns: [/^test\/(?!jit-restore-bench\.ts$)[\w.-]*-bench\.ts$/], manual: "run this opt-in benchmark only when measuring or changing the path it measures; many benchmarks need kernel, network, zig or toolchain fixtures and are not PR smoke tests", reason: "opt-in measurement harness change" },
	{ id: "cli", patterns: [/^js\/cli\.ts$/, /^js\/node\/cli-imports\.ts$/], manual: "run a real-kernel CLI smoke for behavior, flag or output changes", reason: "CLI behavior change" },
	{ id: "sdk", patterns: [/^js\//, /^test\//, /^scripts\//, /^package\.json$/, /^tsconfig\.json$/, /^build\.config\.ts$/], command: "pnpm typecheck", manual: "run pnpm test:api on a kernel-enabled checkout for API/kernel-integration changes", reason: "TypeScript SDK input" },
];

const docLike = (file: string): boolean => /(^|\/)(README|AGENTS|CONTRIBUTING|LICENSE|THIRD-PARTY)(\.[^/]+)?$/i.test(file) || file.startsWith(".agents/") || file.endsWith(".md");

function matchRule(rule: AgentCheckRule, file: string): boolean {
	return rule.patterns.some((p) => p.test(file));
}

export interface AgentCheckPlanOptions {
	/** File-existence probe, injectable for deterministic tests. Default: paths in this repository checkout. */
	exists?: (file: string) => boolean;
}

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const checkoutExists = (file: string): boolean => existsSync(resolve(repoRoot, file));

const packageJson = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { scripts?: Record<string, string> };

function packageTestFiles(command: string | undefined): string[] {
	const name = command?.match(/^pnpm (test:[\w-]+)$/)?.[1];
	const script = name ? packageJson.scripts?.[name] : undefined;
	return script?.split(/\s+/).filter((token) => token.startsWith("test/") && token.endsWith(".test.ts")) ?? [];
}

function directHostTest(rule: AgentCheckRule, changedFile: string): boolean {
	if (!changedFile.startsWith("test/") || !/\.test\.ts$/.test(changedFile) || rule.id === "sdk") return false;
	return rule.testFiles?.includes(changedFile) === true || packageTestFiles(rule.command).includes(changedFile);
}

function ruleCommand(rule: AgentCheckRule, exists: (file: string) => boolean, changedFile?: string): string | undefined {
	// A declared host-side test validates itself first. Source changes use the
	// area suite, or the subsystem test files present in this checkout. Tests
	// outside those lists may need the kernel/device matrix and are not run here.
	if (changedFile && directHostTest(rule, changedFile) && exists(changedFile)) return `node --test ${changedFile}`;
	if (rule.command) return rule.command;
	const tests = rule.testFiles?.filter(exists) ?? [];
	return tests.length ? `node --test ${tests.join(" ")}` : undefined;
}

/** Map changed files to executable host checks and explicit manual validation gaps. */
export function planAgentChecks(inputFiles: readonly string[], opts: AgentCheckPlanOptions = {}): AgentCheckPlan {
	const exists = opts.exists ?? checkoutExists;
	const files = [...new Set(inputFiles.map(norm).filter(Boolean))].sort();
	const byId = new Map<string, AgentCheckPlanItem & { sort: number }>();
	const unrouted: string[] = [];
	for (const file of files) {
		let matched = false;
		for (const [sort, rule] of RULES.entries()) {
			if (!matchRule(rule, file)) continue;
			const command = ruleCommand(rule, exists, file);
			if (!command && !rule.manual) continue;
			matched = true;
			let item = byId.get(rule.id);
			if (!item) {
				item = { id: rule.id, reason: rule.reason, files: [], ...(command ? { command } : {}), ...(rule.manual ? { manual: rule.manual } : {}), sort };
				byId.set(rule.id, item);
			}
			item.files.push(file);
		}
		if (!matched && !docLike(file) && tsLike(file)) {
			let item = byId.get("sdk");
			if (!item) {
				const rule = RULES.find((r) => r.id === "sdk")!;
				item = { id: rule.id, reason: rule.reason, files: [], command: rule.command, ...(rule.manual ? { manual: rule.manual } : {}), sort: RULES.indexOf(rule) };
				byId.set("sdk", item);
			}
			item.files.push(file);
		} else if (!matched && !docLike(file)) unrouted.push(file);
	}
	const ordered = [...byId.values()].sort((a, b) => a.sort - b.sort).map(({ sort: _sort, ...item }) => item);
	return {
		schema: 1,
		files,
		checks: ordered.filter((x) => x.command !== undefined),
		manual: ordered.filter((x) => x.manual !== undefined),
		unrouted,
	};
}

interface RunResult extends AgentCheckPlan {
	results: { id: string; command: string; ok: boolean; exitCode: number | null; durationMs: number; outputTail: string }[];
	ok: boolean;
	durationMs: number;
}

function runGit(args: string[]): string[] {
	const r = spawnSync("git", args, { encoding: "utf8" });
	if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${(r.stderr || r.stdout).trim()}`);
	return r.stdout.split("\n").map((x) => x.trim()).filter(Boolean);
}

function changedFiles(base: string): string[] {
	return [...new Set([
		...runGit(["diff", "--name-only", `${base}...HEAD`]),
		...runGit(["diff", "--name-only"]),
		...runGit(["diff", "--cached", "--name-only"]),
		...runGit(["ls-files", "--others", "--exclude-standard"]),
	])].sort();
}

function usage(): never {
	throw new Error("usage: node scripts/agent-check.ts [--git [BASE] | files...] [--json] [--run]");
}

function parse(argv: string[]): { files: string[]; json: boolean; run: boolean } {
	let files: string[] = [];
	let json = false;
	let run = false;
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		if (a === "--json") json = true;
		else if (a === "--run") run = true;
		else if (a === "--git") {
			const base = argv[i + 1] && !argv[i + 1]!.startsWith("--") ? argv[++i]! : "origin/main";
			files = [...files, ...changedFiles(base)];
		} else if (a.startsWith("--git=")) files = [...files, ...changedFiles(a.slice(6))];
		else if (a.startsWith("--")) usage();
		else files.push(a);
	}
	return { files: [...new Set(files)].sort(), json, run };
}

function runnableCommand(command: string): string {
	if (!command.startsWith("pnpm ")) return command;
	const probe = spawnSync("pnpm", ["--version"], { stdio: "ignore" });
	if (!probe.error) return command;
	const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { packageManager?: string };
	const spec = pkg.packageManager?.startsWith("pnpm@") ? pkg.packageManager : "pnpm";
	return `npx --yes ${spec} ${command.slice(5)}`;
}

function execute(plan: AgentCheckPlan): RunResult {
	const started = performance.now();
	const results: RunResult["results"] = [];
	for (const check of plan.checks) {
		const command = runnableCommand(check.command!);
		process.stderr.write(`[agent-check] ${command}\n`);
		const one = performance.now();
		const r = spawnSync(command, { shell: true, encoding: "utf8", env: { ...process.env, CI: process.env.CI ?? "1" } });
		const output = `${r.stdout ?? ""}\n${r.stderr ?? ""}`.trim();
		const outputTail = output.split("\n").slice(-24).join("\n");
		const ok = r.status === 0;
		if (!ok) process.stderr.write(`${outputTail}\n`);
		results.push({ id: check.id, command, ok, exitCode: r.status, durationMs: Math.round(performance.now() - one), outputTail });
		if (!ok) break;
	}
	return { ...plan, results, ok: results.every((r) => r.ok), durationMs: Math.round(performance.now() - started) };
}

const main = pathToFileURL(resolve(process.argv[1] ?? "")).href === import.meta.url;
if (main) {
	try {
		const opts = parse(process.argv.slice(2));
		if (!opts.files.length) usage();
		const plan = planAgentChecks(opts.files);
		if (opts.run) {
			const result = execute(plan);
			process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
			process.exitCode = result.ok ? 0 : 1;
		} else if (opts.json) {
			process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
		} else {
			for (const check of plan.checks) process.stdout.write(`${check.command}\t${check.id}: ${check.reason}\n`);
			for (const manual of plan.manual) process.stdout.write(`manual\t${manual.id}: ${manual.manual}\n`);
			for (const unrouted of plan.unrouted) process.stdout.write(`unrouted\t${unrouted}\n`);
		}
	} catch (e) {
		process.stderr.write(`agent-check: ${(e as Error).message}\n`);
		process.exitCode = 2;
	}
}
