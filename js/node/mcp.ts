// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A small dual-era stdio MCP server for one unkernel VM (the legacy
// initialize handshake and the modern per-request versioning scheme). This
// is the protocol and lifecycle implementation, with the kernel factory
// injected so tests can run without a kernel; js/mcp-cli.ts wires it to Node.

import type { Readable, Writable } from "node:stream";
import type { KernelSnapshot, SnapshotOptions } from "../core/snapshot.ts";
import type { ExecOptions, ExecResult } from "../core/tty.ts";

export interface McpKernel {
	readonly cmdline: string;
	readonly memoryMiB: number;
	readonly memory64: boolean;
	readonly exited: Promise<{ code?: number; reason?: string }>;
	exec(file: string, args?: readonly string[], opts?: ExecOptions): Promise<ExecResult<string | Uint8Array>>;
	snapshot(opts?: SnapshotOptions): Promise<KernelSnapshot>;
	stop(res?: { code?: number; reason?: string }): Promise<unknown>;
	stats(): { uptimeMs: number; cpus: number };
}

export type McpKernelFactory = (restore?: KernelSnapshot) => Promise<McpKernel>;

export interface McpCheckpointSave {
	bytes: number;
}

export interface McpCheckpointStore {
	save(snapshot: KernelSnapshot, signal: AbortSignal): Promise<McpCheckpointSave>;
	load(): Promise<KernelSnapshot | undefined>;
}

export interface McpServerOptions {
	createKernel: McpKernelFactory;
	checkpointStore?: McpCheckpointStore;
	checkpointCommitTimeoutMs?: number;
	version?: string;
	commandTimeoutMs?: number;
	maxOutputBytes?: number;
	log?: (msg: string) => void;
}

interface JsonObject { [key: string]: unknown }

interface VmRecord {
	vm: McpKernel;
	startedAt: number;
	exit?: { code?: number; reason?: string };
}

const MODERN_PROTOCOL_VERSION = "2026-07-28";
const LEGACY_PROTOCOL_VERSION = "2025-11-25";
const LEGACY_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] as const;
const SUPPORTED_PROTOCOL_VERSIONS = [MODERN_PROTOCOL_VERSION, ...LEGACY_PROTOCOL_VERSIONS] as const;
const LEGACY_PROTOCOL_VERSION_SET = new Set<string>(LEGACY_PROTOCOL_VERSIONS);
const META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion";
const META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";
const SERVER_NAME = "unkernel-mcp-server";
const INSTRUCTIONS = "These tools control one Linux VM. Commands run inside the guest, not on the host. Use unkernel_vm_status before assuming state persists; unkernel_reset_vm and unkernel_stop_vm destroy the current guest state. The server owner, not the MCP client, chooses the distro, memory, CPU count and network access.";
const CHECKPOINT_INSTRUCTIONS = " Checkpointing is enabled: unkernel_checkpoint_vm stores full guest memory through the owner-configured store and stops the VM; call unkernel_restore_vm before further stateful work. Connections do not survive restore, and the checkpoint may contain secrets from guest memory.";
const DEFAULT_COMMAND_TIMEOUT_MS = 120000;
const DEFAULT_CHECKPOINT_COMMIT_TIMEOUT_MS = 600000;
const DEFAULT_MAX_OUTPUT_BYTES = 65536;
const MAX_COMMAND_BYTES = 128 * 1024;
const MAX_INPUT_BYTES = 1024 * 1024;
const EXEC_BUFFER_BYTES = 64 * 1024 * 1024;

function isObject(x: unknown): x is JsonObject {
	return !!x && typeof x === "object" && !Array.isArray(x);
}

function textBytes(s: string): number {
	return new TextEncoder().encode(s).length;
}

function truncateText(s: string, maxBytes: number): { text: string; truncated: boolean; bytes: number } {
	const bytes = new TextEncoder().encode(s);
	if (bytes.length <= maxBytes) return { text: s, truncated: false, bytes: bytes.length };
	let end = maxBytes;
	while (end > 0 && (bytes[end]! & 0xc0) === 0x80) end--;
	return { text: new TextDecoder().decode(bytes.subarray(0, end)), truncated: true, bytes: bytes.length };
}

function asString(x: unknown, name: string, { maxBytes, allowEmpty = false }: { maxBytes: number; allowEmpty?: boolean }): string {
	if (typeof x !== "string" || (!allowEmpty && !x) || textBytes(x) > maxBytes)
		throw new Error(`${name} must be a ${allowEmpty ? "" : "non-empty "}string of at most ${maxBytes} bytes`);
	return x;
}

function optionalString(x: unknown, name: string, maxBytes: number): string | undefined {
	if (x === undefined) return undefined;
	return asString(x, name, { maxBytes, allowEmpty: true });
}

function optionalInteger(x: unknown, name: string, min: number, max: number): number | undefined {
	if (x === undefined) return undefined;
	if (typeof x !== "number" || !Number.isSafeInteger(x) || x < min || x > max)
		throw new Error(`${name} must be an integer between ${min} and ${max}`);
	return x;
}

function checkKeys(args: JsonObject, allowed: readonly string[]): void {
	for (const k of Object.keys(args)) if (!allowed.includes(k)) throw new Error(`unknown argument ${k}`);
}

function responseFormat(args: JsonObject): "markdown" | "json" {
	const f = args.response_format;
	if (f === undefined) return "markdown";
	if (f !== "markdown" && f !== "json") throw new Error('response_format must be "markdown" or "json"');
	return f;
}

function toolResult(data: JsonObject, markdown: string, format: "markdown" | "json", isError = false): JsonObject {
	return {
		content: [{ type: "text", text: format === "json" ? JSON.stringify(data, null, 2) : markdown }],
		structuredContent: data,
		...(isError ? { isError: true } : {}),
	};
}

function errorResult(message: string, data: JsonObject = {}, format: "markdown" | "json" = "markdown"): JsonObject {
	return toolResult({ error: message, ...data }, `Error: ${message}`, format, true);
}

const STATUS_OUTPUT_SCHEMA: JsonObject = {
	type: "object",
	properties: {
		running: { type: "boolean" },
		justStarted: { type: "boolean" },
		startCount: { type: "integer" },
		commandCount: { type: "integer" },
		memoryMiB: { type: "integer" },
		memory64: { type: "boolean" },
		cpus: { type: "integer" },
		uptimeMs: { type: "number" },
		startedAt: { type: "string" },
		cmdline: { type: "string" },
		exit: { type: "object" },
		lastError: { type: "string" },
		checkpointConfigured: { type: "boolean" },
	},
	required: ["running", "justStarted", "startCount", "commandCount"],
};

const RUN_OUTPUT_SCHEMA: JsonObject = {
	type: "object",
	properties: {
		exitCode: { type: ["integer", "null"] },
		signal: { type: ["integer", "null"] },
		timedOut: { type: "boolean" },
		timeoutMs: { type: "integer" },
		stdout: { type: "string" },
		stderr: { type: "string" },
		stdoutTruncated: { type: "boolean" },
		stderrTruncated: { type: "boolean" },
		durationMs: { type: "integer" },
	},
	required: ["exitCode", "signal", "timedOut", "stdout", "stderr", "stdoutTruncated", "stderrTruncated", "durationMs"],
};

const STOP_OUTPUT_SCHEMA: JsonObject = {
	type: "object",
	properties: {
		running: { type: "boolean" },
		stopped: { type: "boolean" },
		alreadyExited: { type: "boolean" },
		message: { type: "string" },
		exit: { type: "object" },
	},
	required: ["running", "stopped", "alreadyExited"],
};

const CHECKPOINT_OUTPUT_SCHEMA: JsonObject = {
	type: "object",
	properties: {
		checkpointed: { type: "boolean" },
		stopped: { type: "boolean" },
		bytes: { type: "integer" },
		memoryBytes: { type: "integer" },
		freeBytes: { type: "integer" },
		savedAt: { type: "string" },
		message: { type: "string" },
	},
	required: ["checkpointed", "stopped", "bytes", "memoryBytes", "savedAt"],
};

const RESTORE_OUTPUT_SCHEMA: JsonObject = {
	type: "object",
	properties: {
		restored: { type: "boolean" },
		running: { type: "boolean" },
		justStarted: { type: "boolean" },
		startCount: { type: "integer" },
		commandCount: { type: "integer" },
		memoryMiB: { type: "integer" },
		memory64: { type: "boolean" },
		cpus: { type: "integer" },
		uptimeMs: { type: "number" },
		startedAt: { type: "string" },
		cmdline: { type: "string" },
		exit: { type: "object" },
		lastError: { type: "string" },
	},
	required: ["restored", "running", "justStarted", "startCount", "commandCount"],
};

const FORMAT_SCHEMA: JsonObject = {
	type: "string",
	enum: ["markdown", "json"],
	description: 'Response format. Default "markdown".',
};

const TOOLS: JsonObject[] = [
	{
		name: "unkernel_start_vm",
		description: "Start the configured unkernel VM if it is not already running. The server owner fixes the kernel, distro, memory, CPU and network configuration; clients cannot widen those capabilities.",
		inputSchema: {
			type: "object",
			properties: { response_format: FORMAT_SCHEMA },
			additionalProperties: false,
		},
		outputSchema: STATUS_OUTPUT_SCHEMA,
		annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
	},
	{
		name: "unkernel_vm_status",
		description: "Report whether the unkernel VM is running, its boot configuration summary, uptime and CPU count.",
		inputSchema: {
			type: "object",
			properties: { response_format: FORMAT_SCHEMA },
			additionalProperties: false,
		},
		outputSchema: STATUS_OUTPUT_SCHEMA,
		annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
	},
	{
		name: "unkernel_run_command",
		description: "Run a shell command in the unkernel VM over pipes and return stdout, stderr and the exit status. The VM starts first if needed. Commands can modify the VM's filesystem; host exposure is fixed by the server owner.",
		inputSchema: {
			type: "object",
			properties: {
				command: { type: "string", description: "Shell command passed to /bin/sh -c inside the guest." },
				input: { type: "string", description: "UTF-8 stdin for the command, at most 1 MiB. Default EOF at once." },
				cwd: { type: "string", description: "Working directory inside the guest." },
				user: { type: ["string", "number"], description: "Guest user name or numeric uid. Default: the image default user." },
				timeout_ms: { type: "integer", minimum: 1, maximum: 3600000, description: "Command timeout in milliseconds. The process is killed when it expires." },
				max_output_bytes: { type: "integer", minimum: 256, maximum: 1048576, description: "Maximum bytes returned per output stream, after server-side truncation." },
				response_format: FORMAT_SCHEMA,
			},
			required: ["command"],
			additionalProperties: false,
		},
		outputSchema: RUN_OUTPUT_SCHEMA,
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
	},
	{
		name: "unkernel_reset_vm",
		description: "Stop the current VM and boot a fresh one from the server's fixed configuration. All guest filesystem and process state that is not deliberately persistent is lost.",
		inputSchema: {
			type: "object",
			properties: { response_format: FORMAT_SCHEMA },
			additionalProperties: false,
		},
		outputSchema: STATUS_OUTPUT_SCHEMA,
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
	},
	{
		name: "unkernel_stop_vm",
		description: "Stop the unkernel VM now. This does not perform a clean guest shutdown.",
		inputSchema: {
			type: "object",
			properties: { response_format: FORMAT_SCHEMA },
			additionalProperties: false,
		},
		outputSchema: STOP_OUTPUT_SCHEMA,
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
	},
];

const CHECKPOINT_TOOLS: JsonObject[] = [
	{
		name: "unkernel_checkpoint_vm",
		description: "Store a full guest-memory checkpoint through the server owner's checkpoint store, then stop the VM. Active commands are refused. The checkpoint contains guest memory and may contain secrets; network and non-detachable execution connections do not survive restore.",
		inputSchema: {
			type: "object",
			properties: { response_format: FORMAT_SCHEMA },
			additionalProperties: false,
		},
		outputSchema: CHECKPOINT_OUTPUT_SCHEMA,
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
	},
	{
		name: "unkernel_restore_vm",
		description: "Replace the current VM with the stored checkpoint. Any live guest state not in that checkpoint is lost. Network connections and non-detachable execution connections do not survive the restore.",
		inputSchema: {
			type: "object",
			properties: { response_format: FORMAT_SCHEMA },
			additionalProperties: false,
		},
		outputSchema: RESTORE_OUTPUT_SCHEMA,
		annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
	},
];

class VmManager {
	#record: VmRecord | null = null;
	#starting: Promise<VmRecord> | null = null;
	#startCount = 0;
	#commandCount = 0;
	#activeCommands = 0;
	#lastError: string | null = null;
	#lifecycle: Promise<void> = Promise.resolve();
	#opts: McpServerOptions;

	constructor(opts: McpServerOptions) {
		this.#opts = opts;
	}

	async #exclusive<T>(fn: () => Promise<T>): Promise<T> {
		const previous = this.#lifecycle;
		let release!: () => void;
		this.#lifecycle = new Promise<void>((resolve) => {
			release = resolve;
		});
		await previous;
		try {
			return await fn();
		} finally {
			release();
		}
	}

	async #start(restore?: KernelSnapshot): Promise<VmRecord> {
		if (this.#record && !this.#record.exit) {
			if (restore) throw new Error("cannot restore over the running VM; stop it first");
			return this.#record;
		}
		if (this.#starting) return this.#starting;
		this.#starting = (async () => {
			try {
				const vm = await this.#opts.createKernel(restore);
				const rec: VmRecord = { vm, startedAt: Date.now() };
				this.#record = rec;
				this.#startCount++;
				vm.exited.then((exit) => {
					if (this.#record === rec) rec.exit = exit;
				}, (e) => {
					if (this.#record === rec) rec.exit = { code: 255, reason: (e as Error).message };
				});
				return rec;
			} catch (e) {
				this.#lastError = (e as Error).message;
				throw e;
			} finally {
				this.#starting = null;
			}
		})();
		return this.#starting;
	}

	async start(): Promise<JsonObject> {
		return this.#exclusive(async () => {
			const starts = this.#startCount;
			const rec = await this.#start();
			return this.statusData(rec, this.#startCount > starts);
		});
	}

	async reset(): Promise<JsonObject> {
		return this.#exclusive(async () => {
			await this.#stopRunningInner();
			const rec = await this.#start();
			return this.statusData(rec, true);
		});
	}

	async stopRunning(): Promise<JsonObject> {
		return this.#exclusive(() => this.#stopRunningInner());
	}

	async #stopRunningInner(): Promise<JsonObject> {
		if (this.#starting) {
			try {
				await this.#starting;
			} catch { /* status below reports the boot failure */ }
		}
		const rec = this.#record;
		if (!rec) return { running: false, stopped: false, alreadyExited: false, message: "the VM is not running" };
		const alreadyExited = !!rec.exit;
		if (!rec.exit) {
			try {
				await rec.vm.stop({ code: 0, reason: "stopped through unkernel_stop_vm" });
				rec.exit = { code: 0, reason: "stopped through unkernel_stop_vm" };
			} catch (e) {
				this.#lastError = (e as Error).message;
				throw e;
			}
		}
		return { running: false, stopped: !alreadyExited, alreadyExited, exit: rec.exit };
	}

	async checkpoint(store: McpCheckpointStore): Promise<JsonObject> {
		return this.#exclusive(async () => {
			const rec = this.#record;
			if (!rec || rec.exit) throw new Error("cannot checkpoint: the VM is not running");
			if (this.#activeCommands) throw new Error(`cannot checkpoint while ${this.#activeCommands} command${this.#activeCommands === 1 ? " is" : "s are"} active; retry after they finish`);
			let saved: McpCheckpointSave | undefined;
			const snapshot = await rec.vm.snapshot({
				commit: async (snap, signal) => {
					saved = await store.save(snap, signal);
				},
				commitTimeoutMs: this.#opts.checkpointCommitTimeoutMs ?? DEFAULT_CHECKPOINT_COMMIT_TIMEOUT_MS,
			});
			if (!saved) throw new Error("checkpoint store did not save the snapshot");
			rec.exit ??= { code: 0, reason: "checkpointed through unkernel_checkpoint_vm" };
			return {
				checkpointed: true,
				stopped: true,
				bytes: saved.bytes,
				memoryBytes: snapshot.memory.byteLength,
				freeBytes: snapshot.freeBytes ?? 0,
				savedAt: new Date().toISOString(),
				message: "checkpoint stored; the VM is stopped. Restore it explicitly before running more stateful work.",
			};
		});
	}

	async restore(store: McpCheckpointStore): Promise<JsonObject> {
		return this.#exclusive(async () => {
			if (this.#activeCommands) throw new Error(`cannot restore while ${this.#activeCommands} command${this.#activeCommands === 1 ? " is" : "s are"} active; retry after they finish`);
			const snapshot = await store.load();
			if (!snapshot) throw new Error("no checkpoint is available in the server owner's checkpoint store");
			await this.#stopRunningInner();
			const rec = await this.#start(snapshot);
			return { restored: true, ...this.statusData(rec, true) };
		});
	}

	statusData(rec = this.#record, justStarted = false): JsonObject {
		const running = !!rec && !rec.exit;
		return {
			running,
			justStarted: running && justStarted,
			startCount: this.#startCount,
			commandCount: this.#commandCount,
			...(rec ? {
				memoryMiB: rec.vm.memoryMiB,
				memory64: rec.vm.memory64,
				cpus: running ? rec.vm.stats().cpus : undefined,
				uptimeMs: running ? rec.vm.stats().uptimeMs : undefined,
				startedAt: new Date(rec.startedAt).toISOString(),
				cmdline: rec.vm.cmdline,
				exit: rec.exit,
			} : {}),
			lastError: this.#lastError ?? undefined,
		};
	}

	async run(args: JsonObject, defaults: Required<Pick<McpServerOptions, "commandTimeoutMs" | "maxOutputBytes">>): Promise<JsonObject> {
		const command = asString(args.command, "command", { maxBytes: MAX_COMMAND_BYTES });
		const input = optionalString(args.input, "input", MAX_INPUT_BYTES);
		const cwd = args.cwd === undefined ? undefined : asString(args.cwd, "cwd", { maxBytes: 4096 });
		const user = typeof args.user === "number" ? optionalInteger(args.user, "user", 0, 4294967294) : optionalString(args.user, "user", 256);
		const timeoutMs = optionalInteger(args.timeout_ms, "timeout_ms", 1, 3600000) ?? defaults.commandTimeoutMs;
		const maxOutputBytes = Math.min(optionalInteger(args.max_output_bytes, "max_output_bytes", 256, 1048576) ?? defaults.maxOutputBytes, defaults.maxOutputBytes);
		const rec = await this.#exclusive(async () => {
			this.#activeCommands++;
			try {
				return await this.#start();
			} catch (error) {
				this.#activeCommands--;
				throw error;
			}
		});
		this.#commandCount++;
		const ctrl = new AbortController();
		const timer = setTimeout(() => ctrl.abort(), timeoutMs);
		const started = performance.now();
		try {
			const r = await rec.vm.exec("sh", ["-c", command], {
				input,
				cwd,
				user,
				maxBuffer: EXEC_BUFFER_BYTES,
				signal: ctrl.signal,
			});
			const stdoutText = typeof r.stdout === "string" ? r.stdout : new TextDecoder().decode(r.stdout);
			const stderrText = typeof r.stderr === "string" ? r.stderr : new TextDecoder().decode(r.stderr);
			const stdout = truncateText(stdoutText, maxOutputBytes);
			const stderr = truncateText(stderrText, maxOutputBytes);
			return {
				exitCode: r.exitCode,
				signal: r.signal,
				timedOut: false,
				stdout: stdout.text,
				stderr: stderr.text,
				stdoutTruncated: stdout.truncated,
				stderrTruncated: stderr.truncated,
				durationMs: Math.round(performance.now() - started),
			};
		} catch (e) {
			if (ctrl.signal.aborted) return { exitCode: null, signal: 9, timedOut: true, timeoutMs, stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false, durationMs: Math.round(performance.now() - started) };
			throw e;
		} finally {
			clearTimeout(timer);
			this.#activeCommands--;
		}
	}
}

function markdownStatus(d: JsonObject): string {
	if (!d.running) return `VM is not running.${d.lastError ? ` Last error: ${d.lastError}` : ""}`;
	return [
		"VM is running.",
		`- memory: ${d.memoryMiB} MiB (${d.memory64 ? "wasm64" : "wasm32"})`,
		`- cpus: ${d.cpus ?? "unknown"}`,
		`- uptime: ${d.uptimeMs ?? 0} ms`,
		`- cmdline: \`${d.cmdline}\``,
	].join("\n");
}

function markdownRun(d: JsonObject): string {
	if (d.timedOut) return `Command timed out after ${d.timeoutMs} ms and was killed.`;
	return [
		`Exit: ${d.exitCode ?? `signal ${d.signal}`}`,
		"",
		"stdout:",
		"```",
		String(d.stdout ?? ""),
		"```",
		"stderr:",
		"```",
		String(d.stderr ?? ""),
		"```",
		...(d.stdoutTruncated || d.stderrTruncated ? ["Output was truncated."] : []),
	].join("\n");
}

function modernVersion(params: unknown): string | undefined {
	if (!isObject(params) || !isObject(params._meta)) return undefined;
	const v = params._meta[META_PROTOCOL_VERSION];
	return typeof v === "string" ? v : undefined;
}

export class UnkernelMcpServer {
	#manager: VmManager;
	#version: string;
	#defaults: Required<Pick<McpServerOptions, "commandTimeoutMs" | "maxOutputBytes">>;
	#log: (msg: string) => void;
	#checkpointStore: McpCheckpointStore | undefined;
	#tools: JsonObject[];
	#instructions: string;

	constructor(opts: McpServerOptions) {
		this.#manager = new VmManager(opts);
		this.#checkpointStore = opts.checkpointStore;
		this.#tools = opts.checkpointStore ? [...TOOLS, ...CHECKPOINT_TOOLS] : TOOLS;
		this.#instructions = opts.checkpointStore ? INSTRUCTIONS + CHECKPOINT_INSTRUCTIONS : INSTRUCTIONS;
		this.#version = opts.version ?? "0.0.0";
		this.#defaults = {
			commandTimeoutMs: opts.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS,
			maxOutputBytes: opts.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
		};
		this.#log = opts.log ?? (() => {});
	}

	/** Stop the VM, for process shutdown or the end of the MCP client's stdio. */
	async close(): Promise<void> {
		await this.#manager.stopRunning();
	}

	async handle(method: string, params: unknown): Promise<unknown> {
		const modern = modernVersion(params);
		if (modern && !(SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(modern)) {
			throw Object.assign(new Error("unsupported protocol version"), {
				code: -32022,
				data: { supported: SUPPORTED_PROTOCOL_VERSIONS, requested: modern },
			});
		}
		if (method === "server/discover") {
			return {
				resultType: "complete",
				supportedVersions: SUPPORTED_PROTOCOL_VERSIONS,
				capabilities: { tools: { listChanged: false } },
				_meta: { [META_SERVER_INFO]: { name: SERVER_NAME, version: this.#version } },
				instructions: this.#instructions,
				ttlMs: 3600000,
				cacheScope: "public",
			};
		}
		if (method === "initialize" && !modern) {
			const p = isObject(params) ? params : {};
			const requested = typeof p.protocolVersion === "string" ? p.protocolVersion : LEGACY_PROTOCOL_VERSION;
			return {
				protocolVersion: LEGACY_PROTOCOL_VERSION_SET.has(requested) ? requested : LEGACY_PROTOCOL_VERSION,
				capabilities: { tools: { listChanged: false } },
				serverInfo: { name: SERVER_NAME, version: this.#version },
				instructions: this.#instructions,
			};
		}
		const complete = (result: object): JsonObject => modern
			? { resultType: "complete", ...(result as JsonObject), _meta: { [META_SERVER_INFO]: { name: SERVER_NAME, version: this.#version } } }
			: result as JsonObject;
		if (method === "ping") return complete({});
		if (method === "tools/list") return complete({ tools: this.#tools });
		if (method === "resources/list") return complete({ resources: [] });
		if (method === "prompts/list") return complete({ prompts: [] });
		if (method !== "tools/call") throw Object.assign(new Error(`method not found: ${method}`), { code: -32601 });
		if (!isObject(params)) throw Object.assign(new Error("tools/call params must be an object"), { code: -32602 });
		const name = params.name;
		if (typeof name !== "string") throw Object.assign(new Error("tools/call params.name must be a string"), { code: -32602 });
		const args = isObject(params.arguments) ? params.arguments : {};
		try {
			return complete(await this.#call(name, args));
		} catch (e) {
			this.#log(`[mcp] ${name}: ${(e as Error).stack ?? (e as Error).message}`);
			return complete(errorResult((e as Error).message));
		}
	}

	async #call(name: string, args: JsonObject): Promise<JsonObject> {
		const format = responseFormat(args);
		if (name === "unkernel_start_vm") {
			checkKeys(args, ["response_format"]);
			const d = await this.#manager.start();
			return toolResult(d, markdownStatus(d), format);
		}
		if (name === "unkernel_vm_status") {
			checkKeys(args, ["response_format"]);
			const d = { ...this.#manager.statusData(), checkpointConfigured: !!this.#checkpointStore };
			return toolResult(d, markdownStatus(d), format);
		}
		if (name === "unkernel_run_command") {
			checkKeys(args, ["command", "input", "cwd", "user", "timeout_ms", "max_output_bytes", "response_format"]);
			const d = await this.#manager.run(args, this.#defaults);
			return toolResult(d, markdownRun(d), format, !!d.timedOut);
		}
		if (name === "unkernel_reset_vm") {
			checkKeys(args, ["response_format"]);
			const d = await this.#manager.reset();
			return toolResult(d, `VM reset. ${markdownStatus(d)}`, format);
		}
		if (name === "unkernel_stop_vm") {
			checkKeys(args, ["response_format"]);
			const d = await this.#manager.stopRunning();
			return toolResult(d, d.stopped ? "VM stopped." : d.alreadyExited ? "VM had already exited." : "VM was not running.", format);
		}
		if (name === "unkernel_checkpoint_vm") {
			checkKeys(args, ["response_format"]);
			if (!this.#checkpointStore) throw new Error("checkpoints are not configured by the server owner");
			const d = await this.#manager.checkpoint(this.#checkpointStore);
			return toolResult(d, `Checkpoint stored (${d.bytes} bytes of ${d.memoryBytes} memory bytes). The VM is stopped.`, format);
		}
		if (name === "unkernel_restore_vm") {
			checkKeys(args, ["response_format"]);
			if (!this.#checkpointStore) throw new Error("checkpoints are not configured by the server owner");
			const d = await this.#manager.restore(this.#checkpointStore);
			return toolResult(d, `Checkpoint restored. ${markdownStatus(d)}`, format);
		}
		return errorResult(`unknown tool ${name}; use tools/list for the available unkernel tools`);
	}
}

function jsonError(id: unknown, code: number, message: string, data?: unknown): JsonObject {
	return { jsonrpc: "2.0", id: id ?? null, error: { code, message, ...(data === undefined ? {} : { data }) } };
}

/** Serve newline-delimited JSON-RPC over a stdio pair. Returns a close function. */
export function serveMcpStdio(input: Readable, output: Writable, server: UnkernelMcpServer, log: (msg: string) => void = () => {}): () => void {
	let rest = "";
	const write = (msg: JsonObject) => output.write(`${JSON.stringify(msg)}\n`);
	const handleLine = (line: string) => {
		if (!line.trim()) return;
		let msg: unknown;
		try {
			msg = JSON.parse(line);
		} catch {
			write(jsonError(null, -32700, "parse error: MCP stdio messages must be newline-delimited JSON"));
			return;
		}
		if (Array.isArray(msg) || !isObject(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
			write(jsonError(isObject(msg) ? msg.id : null, -32600, "invalid JSON-RPC request"));
			return;
		}
		const id = msg.id;
		const notification = id === undefined;
		void server.handle(msg.method, msg.params).then((result) => {
			if (!notification) write({ jsonrpc: "2.0", id, result });
		}, (e) => {
			if (!notification) write(jsonError(id, typeof (e as { code?: unknown }).code === "number" ? (e as { code: number }).code : -32603, (e as Error).message, (e as { data?: unknown }).data));
		});
	};
	const onData = (chunk: Buffer | string) => {
		rest += chunk.toString();
		for (;;) {
			const at = rest.indexOf("\n");
			if (at < 0) return;
			const line = rest.slice(0, at).replace(/\r$/, "");
			rest = rest.slice(at + 1);
			handleLine(line);
		}
	};
	const onError = (e: Error) => log(`[mcp] stdio input: ${e.message}`);
	const onEnd = () => {
		void server.close().catch((e) => log(`[mcp] shutdown: ${(e as Error).message}`));
	};
	input.on("data", onData);
	input.on("error", onError);
	input.on("end", onEnd);
	return () => {
		input.off("data", onData);
		input.off("error", onError);
		input.off("end", onEnd);
	};
}
