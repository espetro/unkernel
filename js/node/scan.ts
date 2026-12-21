// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Static workload migration scanner. It intentionally reports evidence and
// routing risk, never a promise that a workload will run: architecture and
// dependency facts are observable statically; syscall, network and runtime
// behavior are not.

import { createReadStream } from "node:fs";
import { open, readdir, stat } from "node:fs/promises";
import path from "node:path";
import { createGunzip } from "node:zlib";

export const SCAN_SCHEMA_VERSION = 1 as const;

export type ScanSeverity = "info" | "warning" | "blocker";
export type ScanFit = "recommended" | "feasible" | "fallback" | "blocked";
export type ScanRoute = "unkernel" | "host-wasi" | "bolo" | "scriptc" | "pyscriptc" | "remote-native";

export interface ScanDiagnostic {
	code: string;
	severity: ScanSeverity;
	area: "architecture" | "binary" | "node" | "python" | "container" | "input";
	message: string;
	hint?: string;
	path?: string;
	relatedPackages?: string[];
}

export interface ScanRouteAssessment {
	route: ScanRoute;
	fit: ScanFit;
	reasons: string[];
}

export interface ScanContainerEvidence {
	sourceFormat: "docker-archive" | "oci-archive";
	os?: string;
	architecture?: string;
	entrypointCount: number;
	cmdCount: number;
	workingDir: boolean;
	envKeys: string[];
	exposedPorts: string[];
	references: string[];
}

export interface ScanReport {
	schemaVersion: typeof SCAN_SCHEMA_VERSION;
	generatedAt: string;
	input: { path: string; kind: string; forms: string[] };
	target: { format?: string; os?: string; architecture?: string; runtime?: string };
	container?: ScanContainerEvidence;
	diagnostics: ScanDiagnostic[];
	routes: ScanRouteAssessment[];
	stats: { filesScanned: number; bytesScanned: number; scanMs: number; truncated: boolean };
}

export interface ScanOptions {
	maxFiles?: number;
	maxBytes?: number;
	now?: Date;
}

interface Facts {
	forms: Set<string>;
	target: ScanReport["target"];
	diagnostics: ScanDiagnostic[];
	filesScanned: number;
	bytesScanned: number;
	truncated: boolean;
	nodePackage?: {
		typeScript: boolean;
		nativeDependencies: string[];
		lockfileNativeDependencies: string[];
		lockfileNativeUnreachedDependencies: string[];
		lifecycleScripts: string[];
		nodeBuiltinImports: string[];
		scriptcEvidence: boolean;
		missingDeclaredEntrypoint?: string;
		compileTimeJsSpecifiers: number;
	};
	pythonProject?: {
		typedEvidence: boolean;
		workloadEvidence: boolean;
		fastapi: boolean;
		pydantic: boolean;
		pydanticVersion: "v1" | "v2" | "unknown";
		fastapiFeatures: string[];
		pydanticFeatures: string[];
		fastapiStaticRoutes: boolean;
		pydanticStaticModels: boolean;
		nativeDependencies: string[];
		lockfileNativeUnreachedDependencies: string[];
	};
	elf?: { machine: string; executableType: number; dynamic: boolean };
	wasm?: {
		component: boolean;
		coreVersion: boolean;
		preview1: boolean;
		preview0: boolean;
		threadSpawn: boolean;
		startExport: boolean;
		threadStartExport: boolean;
		memoryImport: boolean;
		memoryShared: boolean;
		memory64: boolean;
		ownMemory64: boolean;
		parseError: boolean;
		unsupportedImports: string[];
	};
	container?: ScanContainerEvidence;
}

const ROUTE_ORDER: ScanRoute[] = ["unkernel", "host-wasi", "bolo", "scriptc", "pyscriptc", "remote-native"];
const NATIVE_NODE_DEPS = new Set(["sharp", "sqlite3", "better-sqlite3", "bcrypt", "canvas", "node-gyp", "node-gyp-build", "node-sass", "grpc", "sqlite", "lmdb", "level", "re2"]);
const NATIVE_NODE_PLATFORM_PACKAGE = /^@(?:img|esbuild|rollup|oxc-transform|swc|biomejs|parcel|resvg|lmdb|node-rs|napi-rs|tailwindcss|lightningcss|rolldown|rspack)\/.*(?:linux|darwin|win32|android|freebsd|openbsd|openharmony)(?:[-_.]|$)/;

function isNativeNodePackage(name: string, nativeNames: ReadonlySet<string> = NATIVE_NODE_DEPS): boolean {
	return nativeNames.has(name) || name.includes("node-gyp") || NATIVE_NODE_PLATFORM_PACKAGE.test(name);
}

function nativeNodePlatformFamily(name: string): string | undefined {
	if (!NATIVE_NODE_PLATFORM_PACKAGE.test(name)) return undefined;
	const slash = name.indexOf("/");
	if (slash < 0) return undefined;
	const scope = name.slice(0, slash);
	const leaf = name.slice(slash + 1);
	const marker = /(?:^|[-_.])(?:linux|darwin|win32|android|freebsd|openbsd|openharmony)(?:[-_.]|$)/.exec(leaf);
	if (!marker) return undefined;
	const prefix = leaf.slice(0, marker.index).replace(/[-_.]+$/, "");
	return `${scope}/${prefix ? `${prefix}-` : ""}*`;
}

function formatNativeNodeEvidence(names: readonly string[]): string {
	const exact: string[] = [];
	const families = new Map<string, number>();
	for (const name of names) {
		const family = nativeNodePlatformFamily(name);
		if (family) families.set(family, (families.get(family) ?? 0) + 1);
		else exact.push(name);
	}
	const parts = [...exact].sort();
	for (const [family, count] of [...families].sort()) parts.push(`${family} (${count} platform variant${count === 1 ? "" : "s"})`);
	return parts.join(", ");
}
const NATIVE_PYTHON_DEPS = new Set(["numpy", "scipy", "pandas", "cryptography", "psycopg", "psycopg2", "psycopg2-binary", "pillow", "lxml", "uvloop", "orjson", "pydantic-core", "pyarrow", "torch", "tensorflow"]);
const FASTAPI_REVIEW_FEATURES: Array<[string, RegExp]> = [
	["dependency injection", /\b(?:Depends|Security)\s*\(/],
	["background tasks", /\bBackgroundTasks\b/],
	["websockets", /\bWebSocket\b/],
	["uploads or forms", /\b(?:UploadFile|Form)\s*(?:\(|,|\])/],
	["middleware", /\.middleware\s*\(|\bMiddleware\b/],
	["router composition", /\binclude_router\s*\(/],
	["custom exception handlers", /\.exception_handler\s*\(|@\w+\.exception_handler\b/],
	["custom route classes", /\bAPIRoute\b/],
];
const PYDANTIC_REVIEW_FEATURES: Array<[string, RegExp]> = [
	["dynamic model construction", /\b(?:create_model|TypeAdapter)\s*\(/],
	["custom validators", /\b(?:field_validator|model_validator|validator|root_validator)\s*\(/],
	["computed fields", /\bcomputed_field\b/],
	["model configuration", /\b(?:model_config|ConfigDict)\b/],
	["generic models", /\b(?:GenericModel|BaseModel\s*\[)/],
];
const FASTAPI_IMPORT_LINE_RE = /^\s*(?:from\s+fastapi|import\s+fastapi)\b/;
const PYDANTIC_IMPORT_LINE_RE = /^\s*(?:from\s+pydantic|import\s+pydantic)\b/;
const PYTHON_NETWORK_IMPORT_LINE_RE = /^\s*(?:from\s+(?:socket|urllib|httpx|aiohttp|requests|uvicorn|fastapi|starlette)|import\s+(?:socket|urllib|httpx|aiohttp|requests|uvicorn|fastapi|starlette))\b/;
const PYTHON_TYPED_LINE_RE = /^\s*(?:async\s+)?def\s+\w+\([^)]*(?::|\)\s*->)|^\s*\w+\s*:\s*[A-Za-z_][\w.[\], |]*(?:\s*=|$)/;

const MACHINE_NAMES: Record<number, string> = {
	3: "i386",
	40: "arm",
	62: "x86_64",
	183: "aarch64",
	243: "riscv64",
};

function diag(facts: Facts, code: string, severity: ScanSeverity, area: ScanDiagnostic["area"], message: string, hint?: string, file?: string, relatedPackages?: readonly string[]): void {
	const d: ScanDiagnostic = { code, severity, area, message };
	if (hint) d.hint = hint;
	if (file) d.path = file;
	if (relatedPackages?.length) d.relatedPackages = [...relatedPackages];
	facts.diagnostics.push(d);
}

async function readLimited(file: string, facts: Facts, max: number): Promise<Buffer | null> {
	const remaining = max - facts.bytesScanned;
	if (remaining <= 0) {
		facts.truncated = true;
		return null;
	}
	const handle = await open(file, "r");
	try {
		const size = (await handle.stat()).size;
		if (size <= remaining) {
			const data = await handle.readFile();
			facts.bytesScanned += data.byteLength;
			return data;
		}
		const data = Buffer.alloc(remaining + 1);
		const { bytesRead } = await handle.read(data, 0, data.byteLength, 0);
		const used = Math.min(bytesRead, remaining);
		facts.bytesScanned += used;
		facts.truncated = true;
		return data.subarray(0, used);
	} finally {
		await handle.close();
	}
}

function parseElf(data: Buffer): Facts["elf"] | null {
	if (data.byteLength < 64 || data.readUInt32BE(0) !== 0x7f454c46) return null;
	const cls = data[4], endian = data[5];
	if (endian !== 1) return null;
	const u16 = (off: number) => data.readUInt16LE(off);
	const machine = u16(18);
	let dynamic = false;
	if (cls === 2 && data.byteLength >= 64) {
		const phoff = Number(data.readBigUInt64LE(32));
		const entsize = u16(54), count = u16(56);
		for (let i = 0; i < count && phoff + (i + 1) * entsize <= data.byteLength; i++) {
			if (data.readUInt32LE(phoff + i * entsize) === 3) dynamic = true;
		}
	}
	return { machine: MACHINE_NAMES[machine] ?? `machine-${machine}`, executableType: u16(16), dynamic };
}

function scanElf(data: Buffer, facts: Facts): void {
	const elf = parseElf(data);
	if (!elf) return;
	facts.forms.add("elf");
	facts.elf = elf;
	facts.target.format = "ELF";
	facts.target.os = "linux";
	facts.target.architecture = elf.machine;
	if (elf.machine === "aarch64") {
		diag(facts, "UKSCAN002", "info", "architecture", "aarch64 Linux executable matches unkernel's native guest user space");
	} else if (elf.machine === "x86_64") {
		diag(facts, "UKSCAN001", "warning", "architecture", "x86-64 executable does not match unkernel's native aarch64 user space", "prefer remote-native execution for sustained CPU or exact x86 behavior; x86 emulation compatibility in unkernel is a fallback");
	} else {
		diag(facts, "UKSCAN001", "blocker", "architecture", `unsupported Linux executable architecture: ${elf.machine}`);
	}
	if (elf.dynamic) diag(facts, "UKSCAN003", "warning", "binary", "dynamic executable needs its runtime libraries present in the guest root filesystem");
}

interface WasmImport {
	module: string;
	name: string;
	kind: number;
	memoryShared?: boolean;
	memory64?: boolean;
}

interface WasmExport {
	name: string;
	kind: number;
}

interface WasmScan {
	component: boolean;
	coreVersion: boolean;
	imports: WasmImport[];
	exports: WasmExport[];
	ownMemory64: boolean;
	parseError: boolean;
}

function leb(data: Buffer, pos: number, end: number): [number, number] | null {
	let value = 0, shift = 0;
	for (let i = 0; i < 5 && pos < end; i++) {
		const byte = data[pos++]!;
		value += (byte & 0x7f) * 2 ** shift;
		if (!(byte & 0x80)) return [value, pos];
		shift += 7;
	}
	return null;
}

function wasmName(data: Buffer, pos: number, end: number): [string, number] | null {
	const len = leb(data, pos, end);
	if (!len) return null;
	const [n, start] = len;
	if (start + n > end) return null;
	return [data.subarray(start, start + n).toString("utf8"), start + n];
}

function readValType(data: Buffer, pos: number, end: number): number | null {
	if (pos >= end) return null;
	const type = data[pos++]!;
	if (type === 0x63 || type === 0x64) {
		const heap = leb(data, pos, end);
		if (!heap) return null;
		return heap[1];
	}
	return pos;
}

function readLimits(data: Buffer, pos: number, end: number): { next: number; flags: number } | null {
	const flags = leb(data, pos, end);
	if (!flags) return null;
	pos = flags[1];
	const min = leb(data, pos, end);
	if (!min) return null;
	pos = min[1];
	if (flags[0] & 1) {
		const max = leb(data, pos, end);
		if (!max) return null;
		pos = max[1];
	}
	return { next: pos, flags: flags[0] };
}

function parseWasm(data: Buffer): WasmScan | null {
	if (data.byteLength < 8 || data.readUInt32LE(0) !== 0x6d736100) return null;
	const version = data.readUInt32LE(4);
	const scan: WasmScan = { component: version === 0x1000d, coreVersion: version === 1, imports: [], exports: [], ownMemory64: false, parseError: false };
	if (!scan.coreVersion) return scan;
	let pos = 8;
	while (pos + 2 <= data.byteLength) {
		const id = data[pos++]!;
		const size = leb(data, pos, data.byteLength);
		if (!size) {
			scan.parseError = true;
			break;
		}
		pos = size[1];
		const end = pos + size[0];
		if (end > data.byteLength) {
			scan.parseError = true;
			break;
		}
		if (id === 2) {
			const count = leb(data, pos, end);
			if (!count) {
				scan.parseError = true;
			} else {
				pos = count[1];
				for (let i = 0; i < count[0]; i++) {
					const module = wasmName(data, pos, end);
					if (!module) { scan.parseError = true; break; }
					pos = module[1];
					const name = wasmName(data, pos, end);
					if (!name || name[1] >= end) { scan.parseError = true; break; }
					pos = name[1];
					const kind = data[pos++]!;
					scan.imports.push({ module: module[0], name: name[0], kind });
					if (kind === 0) {
						const type = leb(data, pos, end);
						if (!type) { scan.parseError = true; break; }
						pos = type[1];
					} else if (kind === 1) {
						const typeEnd = readValType(data, pos, end);
						if (typeEnd === null) { scan.parseError = true; break; }
						pos = typeEnd;
						const next = readLimits(data, pos, end);
						if (next === null) { scan.parseError = true; break; }
						pos = next.next;
					} else if (kind === 2) {
						const next = readLimits(data, pos, end);
						if (next === null) { scan.parseError = true; break; }
						scan.imports[scan.imports.length - 1]!.memoryShared = (next.flags & 2) !== 0;
						scan.imports[scan.imports.length - 1]!.memory64 = (next.flags & 4) !== 0;
						pos = next.next;
					} else if (kind === 3) {
						const typeEnd = readValType(data, pos, end);
						if (typeEnd === null || typeEnd >= end) { scan.parseError = true; break; }
						pos = typeEnd + 1;
					} else if (kind === 4) {
						if (pos >= end) { scan.parseError = true; break; }
						pos++;
						const type = leb(data, pos, end);
						if (!type) { scan.parseError = true; break; }
						pos = type[1];
					} else {
						scan.parseError = true;
						break;
					}
				}
			}
		} else if (id === 5) {
			const count = leb(data, pos, end);
			if (!count) {
				scan.parseError = true;
			} else if (count[0] > 0) {
				const first = readLimits(data, count[1], end);
				if (!first) scan.parseError = true;
				else scan.ownMemory64 = (first.flags & 4) !== 0;
			}
		} else if (id === 7) {
			const count = leb(data, pos, end);
			if (!count) {
				scan.parseError = true;
			} else {
				pos = count[1];
				for (let i = 0; i < count[0]; i++) {
					const name = wasmName(data, pos, end);
					if (!name || name[1] >= end) { scan.parseError = true; break; }
					pos = name[1];
					scan.exports.push({ name: name[0], kind: data[pos++]! });
					const index = leb(data, pos, end);
					if (!index) { scan.parseError = true; break; }
					pos = index[1];
				}
			}
		}
		pos = end;
	}
	return scan;
}

function scanWasm(data: Buffer, facts: Facts): void {
	const parsed = parseWasm(data);
	if (!parsed) return;
	facts.forms.add("wasm");
	const preview1 = parsed.imports.some((x) => x.module === "wasi_snapshot_preview1");
	const preview0 = parsed.imports.some((x) => x.module === "wasi_unstable");
	const threadSpawn = parsed.imports.some((x) => x.module === "wasi" && x.name === "thread-spawn");
	const memory = parsed.imports.find((x) => x.module === "env" && x.name === "memory" && x.kind === 2);
	const unsupportedImports = parsed.imports
		.filter((x) => !["wasi_snapshot_preview1", "wasi_unstable"].includes(x.module) && !(x.module === "wasi" && x.name === "thread-spawn") && !(x.module === "env" && x.name === "memory" && x.kind === 2))
		.map((x) => `${x.module}.${x.name}`);
	facts.wasm = {
		component: parsed.component,
		coreVersion: parsed.coreVersion,
		preview1,
		preview0,
		threadSpawn,
		startExport: parsed.exports.some((x) => x.name === "_start" && x.kind === 0),
		threadStartExport: parsed.exports.some((x) => x.name === "wasi_thread_start" && x.kind === 0),
		memoryImport: Boolean(memory),
		memoryShared: memory?.memoryShared === true,
		memory64: memory?.memory64 === true,
		ownMemory64: parsed.ownMemory64,
		parseError: parsed.parseError,
		unsupportedImports: [...new Set(unsupportedImports)],
	};
	facts.target.format = "wasm";
	if (parsed.component) {
		facts.target.runtime = "component";
		diag(facts, "UKSCAN007", "warning", "binary", "wasm component/WASI 0.2+ input is outside unkernel's current preview0/preview1 host-WASI seam", "use unkernel's compatibility lane or validate a component-runtime adapter separately");
		return;
	}
	if (!parsed.coreVersion) {
		diag(facts, "UKSCAN006", "warning", "binary", "wasm binary has an unrecognized core version/layer", "inspect the artifact before choosing host-WASI execution");
		return;
	}
	if (preview1) {
		facts.target.runtime = preview0 ? "wasi-preview0+1" : "wasi-preview1";
		diag(facts, "UKSCAN005", "info", "binary", "WASI preview1 module can use unkernel's host-side WASI acceleration seam");
	} else if (preview0) {
		facts.target.runtime = "wasi-preview0";
		diag(facts, "UKSCAN005", "info", "binary", "WASI preview0 module can use unkernel's host-side WASI acceleration seam through its preview0 compatibility path");
	} else {
		diag(facts, "UKSCAN006", "warning", "binary", "core wasm module does not import WASI preview0/preview1", facts.wasm.startExport ? "host-side execution may still run a pure or low-import _start module; validate exact behavior" : "inspect imports before choosing host-WASI execution");
	}
	if (threadSpawn) {
		diag(facts, "UKSCAN008", "info", "binary", "wasi-threads import is supported only where the host shared-memory channel is available; the message/JSPI fallback refuses it");
		if (!facts.wasm.memoryImport || !facts.wasm.memoryShared) diag(facts, "UKSCAN011", "warning", "binary", "wasi-threads module lacks a shared env.memory import", "host-WASI execution refuses this module before startup");
		if (!facts.wasm.threadStartExport) diag(facts, "UKSCAN012", "warning", "binary", "wasi-threads module lacks a wasi_thread_start function export", "host-WASI execution refuses this module before startup");
	}
	if (!facts.wasm.startExport) diag(facts, "UKSCAN014", "warning", "binary", "core wasm module has no _start function export", "unkernel's host-WASI path executes WASI commands, not arbitrary library modules");
	if (facts.wasm.memory64 || facts.wasm.ownMemory64) diag(facts, "UKSCAN013", "warning", "binary", "wasm64 memory is outside the wasm32 preview1 host-WASI seam", "host-WASI execution refuses this module before startup");
	if (facts.wasm.unsupportedImports.length) diag(facts, "UKSCAN009", "warning", "binary", `imports outside unkernel's host-WASI seam: ${facts.wasm.unsupportedImports.slice(0, 5).join(", ")}`, "validate instantiation before routing; unsupported imports block the host-WASI fast path");
	if (parsed.parseError) diag(facts, "UKSCAN010", "warning", "binary", "wasm import/export structure could not be parsed completely", "treat the static routing result as uncertain");
}

interface WalkResult {
	files: string[];
	truncated: boolean;
}

const ROOT_SCAN_METADATA_FILE = /^(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|yarn\.lock|bun\.lock|\.yarnrc\.yml|pyproject\.toml|uv\.lock|poetry\.lock|pdm\.lock|requirements.*\.(?:txt|in)|Dockerfile|Containerfile|tsconfig\.json|scriptc\.config\.ts)$/;

async function walk(root: string, maxFiles: number): Promise<WalkResult> {
	const files: string[] = [];
	const rootMetadata = new Set<string>();
	let truncated = false;
	let rootHasUnscannedEntries = false;
	for (const entry of await readdir(root, { withFileTypes: true })) {
		if (!entry.isFile() || !ROOT_SCAN_METADATA_FILE.test(entry.name)) {
			if (entry.name !== "node_modules" && entry.name !== ".git" && entry.name !== "dist" && entry.name !== "__pycache__") rootHasUnscannedEntries = true;
			continue;
		}
		const full = path.join(root, entry.name);
		rootMetadata.add(full);
		if (files.length < maxFiles) files.push(full);
		else truncated = true;
	}
	if (files.length >= maxFiles && rootHasUnscannedEntries) truncated = true;
	async function visit(dir: string, depth: number): Promise<void> {
		if (files.length >= maxFiles || depth > 8) {
			truncated = truncated || depth > 8;
			return;
		}
		const entries = await readdir(dir, { withFileTypes: true });
		for (const entry of entries) {
			if (files.length >= maxFiles) {
				truncated = true;
				return;
			}
			if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist" || entry.name === "__pycache__") continue;
			const full = path.join(dir, entry.name);
			if (entry.isDirectory()) await visit(full, depth + 1);
			else if (entry.isFile() && !rootMetadata.has(full)) files.push(full);
		}
	}
	await visit(root, 0);
	return { files, truncated };
}

function depsOf(pkg: Record<string, unknown>): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const key of ["dependencies", "devDependencies", "optionalDependencies"]) {
		const deps = pkg[key];
		if (deps && typeof deps === "object" && !Array.isArray(deps)) Object.assign(out, deps);
	}
	return out;
}

function escapeRegExp(input: string): string {
	return input.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function lockfileHasPackage(text: string, name: string): boolean {
	// Lockfiles use several incompatible YAML/JSON/TOML dialects. This exact-token
	// scan is intentionally evidence-only: it avoids treating `sharp-cli` as
	// `sharp`, without pretending to be a complete lockfile parser. A scoped
	// package suffix or workspace path is not the unscoped package either:
	// `@cutils/sqlite` and `link:../sqlite` must not become evidence for the
	// separate npm package `sqlite`. Slash-qualified matches count only through
	// node_modules package paths; unslashed lockfile keys still count.
	const pattern = new RegExp(`(^|[^A-Za-z0-9_.-])${escapeRegExp(name)}(?=$|[^A-Za-z0-9_.-])`, "g");
	for (;;) {
		const match = pattern.exec(text);
		if (!match) return false;
		const nameStart = match.index + match[0].length - name.length;
		if (text[nameStart + name.length] === "/") continue; // a scope prefix such as @grpc/grpc-js is not the unscoped grpc package
		if (text[nameStart - 1] === "/") {
			const lineStart = text.lastIndexOf("\n", nameStart) + 1;
			const beforeOnLine = text.slice(lineStart, nameStart);
			if (!beforeOnLine.includes("node_modules/")) continue;
			if (/(?:^|[^A-Za-z0-9_.-])@[A-Za-z0-9_.-]+$/.test(text.slice(0, nameStart - 1))) continue;
		}
		return true;
	}
}

async function lockfileNativeDependencies(root: string, files: string[], facts: Facts, maxBytes: number, lockfiles: readonly string[], nativeNames: ReadonlySet<string>): Promise<string[]> {
	const found = new Set<string>();
	for (const lockfile of lockfiles) {
		const file = path.join(root, lockfile);
		if (!files.includes(file)) continue;
		const data = await readLimited(file, facts, maxBytes);
		if (!data) continue;
		const text = data.toString("utf8");
		for (const name of nativeNames) if (lockfileHasPackage(text, name)) found.add(name);
	}
	return [...found].sort();
}

interface LockfileReachabilityEvidence {
	manager: "npm" | "pnpm" | "yarn" | "bun";
	present: string[];
	reachable: string[];
	unreached: string[];
}

function recordValue(value: unknown): Record<string, unknown> {
	return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function dependencyNames(entry: Record<string, unknown>, includeDev: boolean): string[] {
	const out = new Set<string>();
	for (const key of includeDev ? ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"] : ["dependencies", "optionalDependencies", "peerDependencies"]) {
		for (const name of Object.keys(recordValue(entry[key]))) out.add(name);
	}
	return [...out];
}

function packageNameFromLockKey(key: string): string | undefined {
	const at = key.lastIndexOf("node_modules/");
	if (at < 0) return undefined;
	const name = key.slice(at + "node_modules/".length);
	return name && !name.includes("/node_modules/") ? name : undefined;
}

function canonicalNpmLockPackage(packages: Record<string, unknown>, key: string): string {
	const entry = recordValue(packages[key]);
	if (entry.link !== true || typeof entry.resolved !== "string") return key;
	const target = entry.resolved.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/$/, "");
	return packages[target] ? target : key;
}

/** Approximate Node's upward node_modules resolution inside an npm v2/v3 package-lock packages map. */
function resolveNpmLockPackage(packages: Record<string, unknown>, fromKey: string, name: string): string | undefined {
	let dir = fromKey;
	for (;;) {
		const candidate = `${dir ? `${dir}/` : ""}node_modules/${name}`;
		if (packages[candidate]) return canonicalNpmLockPackage(packages, candidate);
		if (!dir) return undefined;
		const nested = dir.lastIndexOf("/node_modules/");
		if (nested >= 0) dir = dir.slice(0, nested);
		else if (dir.startsWith("node_modules/")) dir = "";
		else {
			const slash = dir.lastIndexOf("/");
			dir = slash >= 0 ? dir.slice(0, slash) : "";
		}
	}
}

/**
 * Runtime-reachability evidence from npm package-lock v2/v3. This is still
 * static lockfile evidence rather than npm's full arborist algorithm: peer
 * edges are included conservatively, root and workspace devDependencies are not
 * runtime roots, and missing edges are ignored. A parse failure returns undefined so
 * the caller keeps its conservative exact-token fallback.
 */
function npmLockNativeEvidence(text: string, nativeNames: ReadonlySet<string>): LockfileReachabilityEvidence | undefined {
	let lock: Record<string, unknown>;
	try {
		lock = JSON.parse(text) as Record<string, unknown>;
	} catch {
		return undefined;
	}
	const packages = recordValue(lock.packages);
	if (!packages[""] || !Object.keys(packages).some((key) => key.includes("node_modules/"))) return undefined;
	const keyNames = new Map<string, string>();
	const linkTargets = new Map<string, string>();
	for (const key of Object.keys(packages)) {
		const name = packageNameFromLockKey(key);
		if (!name) continue;
		keyNames.set(key, name);
		const entry = recordValue(packages[key]);
		if (entry.link === true && typeof entry.resolved === "string") {
			const target = entry.resolved.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/$/, "");
			if (packages[target]) linkTargets.set(key, target);
		}
	}
	for (const [link, target] of linkTargets) {
		const name = keyNames.get(link);
		if (name && !keyNames.has(target)) keyNames.set(target, name);
	}
	const present = new Set<string>();
	for (const name of keyNames.values()) if (isNativeNodePackage(name, nativeNames)) present.add(name);
	const runtimeRoots: Array<{ key: string; dep: string }> = [];
	const addRuntimeDeps = (fromKey: string, entry: Record<string, unknown>): void => {
		for (const dep of [...new Set([...Object.keys(recordValue(entry.dependencies)), ...Object.keys(recordValue(entry.optionalDependencies))])]) runtimeRoots.push({ key: fromKey, dep });
	};
	addRuntimeDeps("", recordValue(packages[""]));
	for (const key of Object.keys(packages)) {
		if (!key || key.includes("node_modules/") || key.startsWith("../") || path.posix.isAbsolute(key)) continue;
		addRuntimeDeps(key, recordValue(packages[key]));
	}
	const queue: string[] = [];
	for (const root of runtimeRoots) {
		const key = resolveNpmLockPackage(packages, root.key, root.dep);
		if (key) queue.push(key);
	}
	const reachableNames = new Set<string>();
	const seen = new Set<string>();
	while (queue.length) {
		const key = queue.shift()!;
		if (seen.has(key)) continue;
		seen.add(key);
		const name = keyNames.get(key);
		if (name) reachableNames.add(name);
		for (const dep of dependencyNames(recordValue(packages[key]), false)) {
			const depKey = resolveNpmLockPackage(packages, key, dep);
			if (depKey && !seen.has(depKey)) queue.push(depKey);
		}
	}
	const reachable = [...present].filter((name) => reachableNames.has(name)).sort();
	const unreached = [...present].filter((name) => !reachableNames.has(name)).sort();
	return { manager: "npm", present: [...present].sort(), reachable, unreached };
}

async function npmLockfileNativeEvidence(root: string, files: string[], facts: Facts, maxBytes: number): Promise<LockfileReachabilityEvidence | undefined> {
	for (const lockfile of ["package-lock.json", "npm-shrinkwrap.json"]) {
		const file = path.join(root, lockfile);
		if (!files.includes(file)) continue;
		const data = await readLimited(file, facts, maxBytes);
		if (!data) continue;
		return npmLockNativeEvidence(data.toString("utf8"), NATIVE_NODE_DEPS);
	}
	return undefined;
}


interface PnpmDependency {
	name: string;
	version: string;
}

function yamlKey(input: string): string {
	let text = input.trim();
	if (text.endsWith(":")) text = text.slice(0, -1).trim();
	if ((text.startsWith("'") && text.endsWith("'")) || (text.startsWith('"') && text.endsWith('"'))) text = text.slice(1, -1);
	return text.replace(/''/g, "'");
}

function yamlMappingKey(trimmed: string): string | undefined {
	let text = trimmed;
	if (text.endsWith("{}")) text = text.slice(0, -2).trim();
	return text.endsWith(":") ? yamlKey(text) : undefined;
}

function yamlScalar(input: string): string {
	let text = input.trim().replace(/\s+#.*$/, "");
	if ((text.startsWith("'") && text.endsWith("'")) || (text.startsWith('"') && text.endsWith('"'))) text = text.slice(1, -1);
	return text.replace(/''/g, "'");
}

function stripPnpmVariant(version: string): string {
	return version.replace(/\([^)]*\)/g, "");
}

function splitPnpmSnapshotKey(key: string): { name: string; version: string } | undefined {
	const base = stripPnpmVariant(key);
	const at = base.lastIndexOf("@");
	if (at <= 0) return undefined;
	return { name: base.slice(0, at), version: base.slice(at + 1) };
}

/**
 * A deliberately small pnpm v9-lock reader for scanner evidence. It is not a
 * YAML evaluator or pnpm resolver: it understands the machine-generated
 * importer/snapshot dependency shape, treats every workspace importer's non-dev
 * dependencies as runtime roots because the scan input is the repository workload,
 * follows workspace importer links by package-graph shape rather than version
 * resolution, and returns undefined when the shape is not precise enough for
 * reachability evidence.
 */
function pnpmLockNativeEvidence(text: string, nativeNames: ReadonlySet<string>): LockfileReachabilityEvidence | undefined {
	const lines = text.split(/\r?\n/);
	const importerDeps = new Map<string, PnpmDependency[]>();
	const snapshotDeps = new Map<string, PnpmDependency[]>();
	const snapshotNames = new Map<string, string>();
	let section = "";
	let importerKey = "";
	let importerGroup = "";
	let importerName = "";
	let snapshotKey = "";
	let snapshotGroup = "";
	let precisionFailure = false;
	for (const raw of lines) {
		if (!raw.trim() || raw.trimStart().startsWith("#")) continue;
		const indent = raw.match(/^ */)?.[0].length ?? 0;
		const trimmed = raw.trim();
		if (indent === 0) {
			section = trimmed === "importers:" ? "importers" : trimmed === "snapshots:" ? "snapshots" : "";
			importerKey = importerGroup = importerName = snapshotKey = snapshotGroup = "";
			continue;
		}
		if (section === "importers") {
			if (indent === 2) {
				const key = yamlMappingKey(trimmed);
				if (key === undefined) continue;
				importerKey = key.replace(/^\.\//, "").replace(/\/$/, "") || ".";
				if (!importerDeps.has(importerKey)) importerDeps.set(importerKey, []);
				importerGroup = importerName = "";
				continue;
			}
			if (!importerKey) continue;
			if (indent === 4 && trimmed.endsWith(":")) {
				importerGroup = yamlKey(trimmed);
				importerName = "";
				continue;
			}
			if (!["dependencies", "optionalDependencies"].includes(importerGroup)) continue;
			if (indent === 6 && trimmed.endsWith(":")) {
				importerName = yamlKey(trimmed);
				continue;
			}
			if (indent === 8 && importerName && trimmed.startsWith("version:")) {
				importerDeps.get(importerKey)!.push({ name: importerName, version: yamlScalar(trimmed.slice("version:".length)) });
				importerName = "";
			}
		} else if (section === "snapshots") {
			if (indent === 2) {
				const key = yamlMappingKey(trimmed);
				if (key === undefined) continue;
				snapshotKey = key;
				snapshotGroup = "";
				const split = splitPnpmSnapshotKey(snapshotKey);
				if (split) {
					snapshotNames.set(snapshotKey, split.name);
					snapshotDeps.set(snapshotKey, []);
				}
				continue;
			}
			if (!snapshotKey || !snapshotDeps.has(snapshotKey)) continue;
			if (indent === 4 && trimmed.endsWith(":")) {
				snapshotGroup = yamlKey(trimmed);
				continue;
			}
			if (indent === 6 && ["dependencies", "optionalDependencies", "peerDependencies"].includes(snapshotGroup)) {
				const colon = trimmed.indexOf(":");
				if (colon < 0) continue;
				const name = yamlKey(trimmed.slice(0, colon));
				const version = yamlScalar(trimmed.slice(colon + 1));
				snapshotDeps.get(snapshotKey)!.push({ name, version });
			}
		}
	}
	const runtimeDeps: Array<{ dep: PnpmDependency; importer: string }> = [];
	for (const [importer, deps] of importerDeps) for (const dep of deps) runtimeDeps.push({ dep, importer });
	if ((!runtimeDeps.length && !importerDeps.size) || !snapshotDeps.size) return undefined;
	const present = new Set<string>();
	for (const name of snapshotNames.values()) if (isNativeNodePackage(name, nativeNames)) present.add(name);
	const resolve = (dep: PnpmDependency, fromKey: string): string | undefined => {
		if (!dep.version) {
			precisionFailure = true;
			return undefined;
		}
		if (/^(?:link|file|workspace):/.test(dep.version)) return undefined;
		const versions = [dep.version, stripPnpmVariant(dep.version)];
		for (const version of versions) {
			const exact = `${dep.name}@${version}`;
			if (snapshotDeps.has(exact)) return exact;
		}
		// Peer/patch variants can make the exact key depend on the requester. Use
		// the base name/version only when it is unambiguous; otherwise keep this a
		// precision failure and let the caller fall back to conservative evidence.
		const baseVersion = stripPnpmVariant(dep.version);
		const matches = [...snapshotDeps.keys()].filter((key) => {
			const split = splitPnpmSnapshotKey(key);
			return split?.name === dep.name && split.version === baseVersion;
		});
		if (matches.length === 1) return matches[0];
		if (!matches.length && dep.name === splitPnpmSnapshotKey(fromKey)?.name) return undefined;
		if (!matches.length) precisionFailure = true;
		else if (matches.length > 1) precisionFailure = true;
		return undefined;
	};
	interface QueueItem {
		kind: "snapshot" | "importer";
		key: string;
		name: string;
	}
	const queue: QueueItem[] = [];
	const importerTarget = (fromImporter: string, version: string): string | undefined => {
		if (!version.startsWith("link:")) return undefined;
		const raw = version.slice("link:".length);
		if (!raw || raw.startsWith("/")) return undefined;
		const base = fromImporter === "." ? "" : fromImporter;
		const target = path.posix.normalize(path.posix.join(base, raw));
		return target === "." || target.startsWith("../") || target === ".." ? undefined : target;
	};
	const enqueueDep = (dep: PnpmDependency, fromKey: string, fromImporter: string): void => {
		if (/^(?:link|file|workspace):/.test(dep.version)) {
			const target = importerTarget(fromImporter, dep.version);
			if (target && importerDeps.has(target)) queue.push({ kind: "importer", key: target, name: dep.name });
			else precisionFailure = true;
			return;
		}
		const key = resolve(dep, fromKey);
		if (key) queue.push({ kind: "snapshot", key, name: dep.name });
	};
	for (const { dep, importer } of runtimeDeps) enqueueDep(dep, "", importer);
	if (precisionFailure) return undefined;
	const reachableNames = new Set<string>();
	const seenSnapshots = new Set<string>();
	const seenImporters = new Set<string>();
	while (queue.length) {
		const item = queue.shift()!;
		reachableNames.add(item.name);
		if (item.kind === "importer") {
			if (seenImporters.has(item.key)) continue;
			seenImporters.add(item.key);
			for (const dep of importerDeps.get(item.key) ?? []) enqueueDep(dep, "", item.key);
			continue;
		}
		if (seenSnapshots.has(item.key)) continue;
		seenSnapshots.add(item.key);
		const name = snapshotNames.get(item.key);
		if (name) reachableNames.add(name);
		for (const dep of snapshotDeps.get(item.key) ?? []) enqueueDep(dep, item.key, "");
	}
	if (precisionFailure) return undefined;
	const reachable = [...present].filter((name) => reachableNames.has(name)).sort();
	const unreached = [...present].filter((name) => !reachableNames.has(name)).sort();
	return { manager: "pnpm", present: [...present].sort(), reachable, unreached };
}

async function pnpmLockfileNativeEvidence(root: string, files: string[], facts: Facts, maxBytes: number): Promise<LockfileReachabilityEvidence | undefined> {
	const file = path.join(root, "pnpm-lock.yaml");
	if (!files.includes(file)) return undefined;
	const data = await readLimited(file, facts, maxBytes);
	if (!data) return undefined;
	return pnpmLockNativeEvidence(data.toString("utf8"), NATIVE_NODE_DEPS);
}

function splitYarnEntryHeader(header: string): string[] {
	const out: string[] = [];
	let current = "";
	let quote = "";
	for (let i = 0; i < header.length; i++) {
		const ch = header[i]!;
		if ((ch === "'" || ch === '"') && header[i - 1] !== "\\") quote = quote === ch ? "" : quote || ch;
		if (ch === "," && !quote) {
			if (current.trim()) out.push(current.trim());
			current = "";
		} else current += ch;
	}
	if (current.trim()) out.push(current.trim());
	return out;
}

function yarnDescriptorName(input: string): string | undefined {
	let text = input.trim();
	if ((text.startsWith("'") && text.endsWith("'")) || (text.startsWith('"') && text.endsWith('"'))) text = text.slice(1, -1);
	if (/^(?:link|file|workspace|patch|portal):/.test(text)) return undefined;
	if (text.startsWith("npm:")) return undefined; // aliases need resolver semantics
	const berryProtocol = text.indexOf("@npm:");
	if (berryProtocol >= 0 && text.slice(berryProtocol + 5).includes("@")) return undefined; // npm aliases need resolver semantics
	if (text.startsWith("@")) {
		const slash = text.indexOf("/");
		if (slash < 0) return undefined;
		const at = text.indexOf("@", slash);
		return at > slash ? text.slice(0, at) : text;
	}
	const at = text.indexOf("@");
	return at > 0 ? text.slice(0, at) : undefined;
}

interface YarnLockEntry {
	names: string[];
	dependencies: string[];
	workspace: boolean;
}

/**
 * Small Yarn lock reader for scanner evidence. It handles Yarn v1's machine
 * generated lock shape and the common Berry YAML shape well enough to map
 * package names and dependency edges. It is not a Yarn resolver: versions are
 * intentionally collapsed conservatively, so multiple installed variants all
 * count as possible edges. Link/workspace/file/patch/portal versions do not
 * need resolver semantics because only package names are traversed; missing
 * entries still fall back, while npm aliases are precision failures because
 * their edge key can name a different package. Berry workspace entries are
 * runtime roots because the scanned repository workload is the workspace input.
 * Yarn v1 workspace roots come from matched package manifests because the
 * v1 lockfile has no workspace nodes.
 */
function yarnLockNativeEvidence(text: string, nativeNames: ReadonlySet<string>, rootDependencies: readonly string[]): LockfileReachabilityEvidence | undefined {
	const lines = text.split(/\r?\n/);
	const entries: YarnLockEntry[] = [];
	let current: YarnLockEntry | undefined;
	let dependencyGroup = false;
	let precisionFailure = false;
	for (const raw of lines) {
		if (!raw.trim() || raw.trimStart().startsWith("#")) continue;
		const indent = raw.match(/^ */)?.[0].length ?? 0;
		const trimmed = raw.trim();
		if (indent === 0) {
			if (!trimmed.endsWith(":")) {
				current = undefined;
				dependencyGroup = false;
				continue;
			}
			const rawHeader = trimmed.slice(0, -1).trim();
			if (yamlKey(trimmed) === "__metadata") {
				current = undefined;
				dependencyGroup = false;
				continue;
			}
			const names: string[] = [];
			const descriptors = splitYarnEntryHeader(rawHeader);
			const workspace = descriptors.some((descriptor) => descriptor.includes("@workspace:"));
			for (const descriptor of descriptors) {
				const name = yarnDescriptorName(descriptor);
				if (!name) precisionFailure = true;
				else if (!names.includes(name)) names.push(name);
			}
			current = { names, dependencies: [], workspace };
			entries.push(current);
			dependencyGroup = false;
			continue;
		}
		if (!current) continue;
		if (indent === 2) {
			dependencyGroup = trimmed === "dependencies:" || trimmed === "optionalDependencies:" || trimmed === "peerDependencies:";
			continue;
		}
		if (!dependencyGroup || indent < 4) continue;
		let nameText = "";
		const colon = trimmed.indexOf(":");
		if (colon > 0) {
			nameText = trimmed.slice(0, colon);
			const value = yamlScalar(trimmed.slice(colon + 1));
			if (value.startsWith("npm:") && value.slice(4).includes("@")) precisionFailure = true; // npm aliases need resolver semantics
		} else {
			nameText = trimmed.split(/\s+/, 1)[0] ?? "";
		}
		const name = yarnDescriptorName(nameText) ?? yamlKey(nameText);
		if (!name || /^(?:link|file|workspace|patch|portal):/.test(nameText)) precisionFailure = true;
		else if (!current.dependencies.includes(name)) current.dependencies.push(name);
	}
	const byName = new Map<string, YarnLockEntry[]>();
	const present = new Set<string>();
	for (const entry of entries) {
		for (const name of entry.names) {
			const list = byName.get(name) ?? [];
			list.push(entry);
			byName.set(name, list);
			if (isNativeNodePackage(name, nativeNames)) present.add(name);
		}
	}
	if (!entries.length || !byName.size) return undefined;
	const workspaceRoots = entries.flatMap((entry) => entry.workspace ? entry.names : []);
	const queue = [...new Set([...rootDependencies, ...workspaceRoots])];
	const reachableNames = new Set<string>();
	const seenEntries = new Set<YarnLockEntry>();
	while (queue.length) {
		const name = queue.shift()!;
		const matches = byName.get(name);
		if (!matches?.length) {
			precisionFailure = true;
			continue;
		}
		if (reachableNames.has(name)) continue;
		reachableNames.add(name);
		for (const entry of matches) {
			if (seenEntries.has(entry)) continue;
			seenEntries.add(entry);
			for (const dep of entry.dependencies) if (!reachableNames.has(dep)) queue.push(dep);
		}
	}
	if (precisionFailure) return undefined;
	const reachable = [...present].filter((name) => reachableNames.has(name)).sort();
	const unreached = [...present].filter((name) => !reachableNames.has(name)).sort();
	return { manager: "yarn", present: [...present].sort(), reachable, unreached };
}

function yarnWorkspacePatterns(pkg: Record<string, unknown>): string[] {
	const workspaces = pkg.workspaces;
	let raw: unknown[] = [];
	if (Array.isArray(workspaces)) raw = workspaces;
	else if (Array.isArray(recordValue(workspaces).packages)) raw = recordValue(workspaces).packages as unknown[];
	return raw.filter((pattern): pattern is string => typeof pattern === "string").map((pattern) => pattern.replace(/^\.\//, "").replace(/\/$/, "")).filter(Boolean);
}

function yarnWorkspacePatternRegex(pattern: string): RegExp {
	let source = "";
	for (let i = 0; i < pattern.length; i++) {
		if (pattern.slice(i, i + 2) === "**") {
			source += ".*";
			i++;
		} else if (pattern[i] === "*") source += "[^/]*";
		else source += escapeRegExp(pattern[i]!);
	}
	return new RegExp(`^${source}$`);
}

interface YarnWorkspacePackage {
	name?: string;
	dependencies: string[];
}

interface YarnWorkspaceRuntimeEvidence {
	roots: string[];
	packageNames: Set<string>;
}

function emptyYarnWorkspaceRuntimeEvidence(): YarnWorkspaceRuntimeEvidence {
	return { roots: [], packageNames: new Set() };
}

/**
 * Runtime roots from Yarn v1 workspace package manifests. Yarn v1 lockfiles do
 * not contain workspace nodes, so the scanner reads the package.json files
 * matched by the root workspaces patterns. The inter-workspace graph is by
 * package name only: version/range resolution is deliberately collapsed, while
 * negated patterns, scan truncation, unreadable files, or invalid workspace
 * manifests make the structured evidence imprecise so the caller keeps
 * conservative fallback evidence.
 */
async function yarnV1WorkspaceRuntimeEvidence(root: string, files: string[], facts: Facts, maxBytes: number, pkg: Record<string, unknown>): Promise<YarnWorkspaceRuntimeEvidence | undefined> {
	const patterns = yarnWorkspacePatterns(pkg);
	if (!patterns.length) return emptyYarnWorkspaceRuntimeEvidence();
	if (facts.truncated || patterns.some((pattern) => pattern.startsWith("!"))) return undefined;
	const matchers = patterns.map(yarnWorkspacePatternRegex);
	const packages: YarnWorkspacePackage[] = [];
	for (const file of files) {
		if (path.basename(file) !== "package.json" || file === path.join(root, "package.json")) continue;
		const relativeDir = path.relative(root, path.dirname(file)).split(path.sep).join("/");
		if (!relativeDir || relativeDir.startsWith("../") || !matchers.some((matcher) => matcher.test(relativeDir))) continue;
		const data = await readLimited(file, facts, maxBytes);
		if (!data) return undefined;
		let manifest: Record<string, unknown>;
		try {
			manifest = JSON.parse(data.toString("utf8")) as Record<string, unknown>;
		} catch {
			return undefined;
		}
		packages.push({
			...(typeof manifest.name === "string" ? { name: manifest.name } : {}),
			dependencies: [...new Set([...Object.keys(recordValue(manifest.dependencies)), ...Object.keys(recordValue(manifest.optionalDependencies))])],
		});
	}
	if (!packages.length) return emptyYarnWorkspaceRuntimeEvidence();
	const byName = new Map<string, YarnWorkspacePackage>();
	for (const workspacePackage of packages) if (workspacePackage.name) byName.set(workspacePackage.name, workspacePackage);
	const external = new Set<string>();
	const visiting = new Set<YarnWorkspacePackage>();
	const visited = new Set<YarnWorkspacePackage>();
	const visitPackage = (workspacePackage: YarnWorkspacePackage): void => {
		if (visited.has(workspacePackage) || visiting.has(workspacePackage)) return;
		visiting.add(workspacePackage);
		for (const dep of workspacePackage.dependencies) {
			const linked = byName.get(dep);
			if (linked) visitPackage(linked);
			else external.add(dep);
		}
		visiting.delete(workspacePackage);
		visited.add(workspacePackage);
	};
	for (const workspacePackage of packages) visitPackage(workspacePackage);
	const packageNames = new Set<string>();
	for (const workspacePackage of packages) if (workspacePackage.name) packageNames.add(workspacePackage.name);
	return { roots: [...external], packageNames };
}

async function yarnLockfileNativeEvidence(root: string, files: string[], facts: Facts, maxBytes: number, rootDependencies: readonly string[], pkg: Record<string, unknown>): Promise<LockfileReachabilityEvidence | undefined> {
	const file = path.join(root, "yarn.lock");
	if (!files.includes(file)) return undefined;
	const data = await readLimited(file, facts, maxBytes);
	if (!data) return undefined;
	const text = data.toString("utf8");
	const berryWorkspaceEntries = text.includes("@workspace:");
	const workspaceEvidence = berryWorkspaceEntries ? emptyYarnWorkspaceRuntimeEvidence() : await yarnV1WorkspaceRuntimeEvidence(root, files, facts, maxBytes, pkg);
	if (workspaceEvidence === undefined && !berryWorkspaceEntries) return undefined;
	const externalRootDependencies = rootDependencies.filter((dep) => !workspaceEvidence?.packageNames.has(dep));
	return yarnLockNativeEvidence(text, NATIVE_NODE_DEPS, [...new Set([...externalRootDependencies, ...(workspaceEvidence?.roots ?? [])])]);
}

function stripJsonc(text: string): string {
	const outParts: string[] = [];
	let quote = "";
	let escaped = false;
	for (let i = 0; i < text.length; i++) {
		const ch = text[i]!;
		const next = text[i + 1];
		if (quote) {
			outParts.push(ch);
			if (escaped) escaped = false;
			else if (ch === "\\") escaped = true;
			else if (ch === quote) quote = "";
			continue;
		}
		if (ch === '"' || ch === "'") {
			quote = ch;
			outParts.push(ch);
			continue;
		}
		if (ch === "/" && next === "/") {
			while (i < text.length && text[i] !== "\n") i++;
			outParts.push("\n");
			continue;
		}
		if (ch === "/" && next === "*") {
			i += 2;
			while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
			i++;
			continue;
		}
		outParts.push(ch);
	}
	const out = outParts.join("");
	const compactParts: string[] = [];
	quote = "";
	escaped = false;
	for (let i = 0; i < out.length; i++) {
		const ch = out[i]!;
		if (quote) {
			compactParts.push(ch);
			if (escaped) escaped = false;
			else if (ch === "\\") escaped = true;
			else if (ch === quote) quote = "";
			continue;
		}
		if (ch === '"' || ch === "'") {
			quote = ch;
			compactParts.push(ch);
			continue;
		}
		if (ch === ",") {
			let lookahead = i + 1;
			while (/\s/.test(out[lookahead] ?? "")) lookahead++;
			if (out[lookahead] === "}" || out[lookahead] === "]") continue;
		}
		compactParts.push(ch);
	}
	return compactParts.join("");
}

function bunKeyPackageName(key: string): string | undefined {
	if (key.startsWith("@")) {
		const slash = key.indexOf("/");
		return slash > 0 && !key.slice(slash + 1).includes("/") ? key : undefined;
	}
	return key.includes("/") ? undefined : key;
}

function splitBunPackageSpec(spec: string): { name: string; version: string } | undefined {
	const at = spec.lastIndexOf("@");
	if (at <= 0) return undefined;
	return { name: spec.slice(0, at), version: spec.slice(at + 1) };
}

function bunDependencyEntries(meta: Record<string, unknown>): Array<{ name: string; required: boolean }> {
	const out = new Map<string, boolean>();
	for (const name of Object.keys(recordValue(meta.dependencies))) out.set(name, true);
	for (const key of ["optionalDependencies", "peerDependencies"]) {
		for (const name of Object.keys(recordValue(meta[key]))) if (!out.has(name)) out.set(name, false);
	}
	return [...out.entries()].map(([name, required]) => ({ name, required }));
}

/**
 * Small Bun v1 JSONC lock reader for scanner evidence. Like the Yarn reader,
 * versions are deliberately collapsed conservatively: nested variants all count
 * as possible dependency edges rather than reimplementing Bun's resolver. Runtime
 * dependency roots include each workspace's non-dev dependencies because the scan
 * input is the repository workload rather than only the private root package.
 * Top-level alias keys map to their resolved package entry without implementing
 * general alias resolver semantics. Missing required edges make the evidence
 * imprecise and return undefined so
 * the caller keeps exact-token fallback.
 */
function bunLockNativeEvidence(text: string, nativeNames: ReadonlySet<string>, rootDependencies: readonly string[]): LockfileReachabilityEvidence | undefined {
	let lock: Record<string, unknown>;
	try {
		lock = JSON.parse(stripJsonc(text)) as Record<string, unknown>;
	} catch {
		return undefined;
	}
	const workspaces = recordValue(lock.workspaces);
	const workspaceDependencies: string[] = [];
	for (const workspace of Object.values(workspaces)) workspaceDependencies.push(...dependencyNames(recordValue(workspace), false));
	const effectiveRootDependencies = [...new Set([...rootDependencies, ...workspaceDependencies])];
	if (!effectiveRootDependencies.length && !Object.keys(workspaces).length) return undefined;
	const packages = recordValue(lock.packages);
	const byName = new Map<string, Array<{ resolvedName: string; dependencies: Array<{ name: string; required: boolean }> }>>();
	const present = new Set<string>();
	for (const [key, value] of Object.entries(packages)) {
		if (!Array.isArray(value) || typeof value[0] !== "string") continue;
		const split = splitBunPackageSpec(value[0]);
		if (!split) continue;
		const meta = recordValue(value[2]);
		const entry = { resolvedName: split.name, dependencies: bunDependencyEntries(meta) };
		for (const name of new Set([split.name, bunKeyPackageName(key)].filter((name): name is string => Boolean(name)))) {
			const entries = byName.get(name) ?? [];
			entries.push(entry);
			byName.set(name, entries);
		}
		if (isNativeNodePackage(split.name, nativeNames)) present.add(split.name);
	}
	if (!byName.size) return undefined;
	let precisionFailure = false;
	const queue = [...effectiveRootDependencies];
	const reachableNames = new Set<string>();
	while (queue.length) {
		const name = queue.shift()!;
		if (reachableNames.has(name)) continue;
		const variants = byName.get(name);
		if (!variants?.length) {
			precisionFailure = true;
			continue;
		}
		reachableNames.add(name);
		for (const variant of variants) {
			reachableNames.add(variant.resolvedName);
			for (const dep of variant.dependencies) {
				if (byName.has(dep.name)) {
					if (!reachableNames.has(dep.name)) queue.push(dep.name);
				} else if (dep.required) precisionFailure = true;
			}
		}
	}
	if (precisionFailure) return undefined;
	const reachable = [...present].filter((name) => reachableNames.has(name)).sort();
	const unreached = [...present].filter((name) => !reachableNames.has(name)).sort();
	return { manager: "bun", present: [...present].sort(), reachable, unreached };
}

async function bunLockfileNativeEvidence(root: string, files: string[], facts: Facts, maxBytes: number, rootDependencies: readonly string[]): Promise<LockfileReachabilityEvidence | undefined> {
	const file = path.join(root, "bun.lock");
	if (!files.includes(file)) return undefined;
	const data = await readLimited(file, facts, maxBytes);
	if (!data) return undefined;
	return bunLockNativeEvidence(data.toString("utf8"), NATIVE_NODE_DEPS, rootDependencies);
}

async function scanNodePackage(root: string, files: string[], facts: Facts, maxBytes: number): Promise<void> {
	const pkgPath = path.join(root, "package.json");
	if (!files.includes(pkgPath)) return;
	facts.forms.add("node-package");
	facts.nodePackage = { typeScript: false, nativeDependencies: [], lockfileNativeDependencies: [], lockfileNativeUnreachedDependencies: [], lifecycleScripts: [], nodeBuiltinImports: [], scriptcEvidence: false, compileTimeJsSpecifiers: 0 };
	const data = await readLimited(pkgPath, facts, maxBytes);
	if (!data) return;
	let pkg: Record<string, unknown>;
	try {
		pkg = JSON.parse(data.toString("utf8")) as Record<string, unknown>;
	} catch {
		diag(facts, "UKSCAN401", "blocker", "input", "package.json is not valid JSON", undefined, pkgPath);
		return;
	}
	facts.target.runtime = "node";
	const runtimeDeps = depsOf({ dependencies: pkg.dependencies, optionalDependencies: pkg.optionalDependencies });
	const allDeps = depsOf(pkg);
	const nativeDependencies = Object.keys(runtimeDeps).filter((name) => isNativeNodePackage(name));
	const buildNativeDependencies = Object.keys(allDeps).filter((name) => !Object.prototype.hasOwnProperty.call(runtimeDeps, name) && (isNativeNodePackage(name)));
	const structuredEvidence = await npmLockfileNativeEvidence(root, files, facts, maxBytes) ?? await pnpmLockfileNativeEvidence(root, files, facts, maxBytes) ?? await yarnLockfileNativeEvidence(root, files, facts, maxBytes, [...Object.keys(recordValue(pkg.dependencies)), ...Object.keys(recordValue(pkg.optionalDependencies))], pkg) ?? await bunLockfileNativeEvidence(root, files, facts, maxBytes, [...Object.keys(recordValue(pkg.dependencies)), ...Object.keys(recordValue(pkg.optionalDependencies))]);
	const lockfileNative = structuredEvidence ? structuredEvidence.reachable : await lockfileNativeDependencies(root, files, facts, maxBytes,
		["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"], NATIVE_NODE_DEPS);
	const transitiveNativeDependencies = lockfileNative.filter((name) => !Object.prototype.hasOwnProperty.call(allDeps, name));
	const unreachedNativeDependencies = (structuredEvidence?.unreached ?? []).filter((name) => !Object.prototype.hasOwnProperty.call(allDeps, name));
	const scripts = pkg.scripts && typeof pkg.scripts === "object" && !Array.isArray(pkg.scripts) ? pkg.scripts as Record<string, unknown> : {};
	const lifecycleScripts = ["preinstall", "install", "postinstall", "prepare"].filter((name) => typeof scripts[name] === "string");
	const tsFiles = files.filter((f) => f.endsWith(".ts") || f.endsWith(".tsx"));
	const jsFiles = files.filter((f) => /\.[cm]?jsx?$/.test(f));
	const nodeImports = new Set<string>();
	const importRe = /(?:from\s*|import\s*\(?\s*|require\s*\(\s*)["'](node:[^"']+)["']/g;
	const compileTimeJsRe = /(?:from\s*|import\s*\(?\s*|export\s+[^"']*from\s*)["'](\.{1,2}\/[^"']+)\.js["']/g;
	const fileSet = new Set(files);
	let compileTimeJsSpecifiers = 0;
	for (const file of [...tsFiles, ...jsFiles]) {
		if (path.basename(file).endsWith(".d.ts")) continue;
		const src = await readLimited(file, facts, maxBytes);
		if (!src) break;
		const text = src.toString("utf8");
		for (const match of text.matchAll(importRe)) nodeImports.add(match[1]!);
		for (const match of text.matchAll(compileTimeJsRe)) {
			const resolvedJs = path.resolve(path.dirname(file), `${match[1]}.js`);
			const resolvedTs = path.resolve(path.dirname(file), `${match[1]}.ts`);
			if (!fileSet.has(resolvedJs) && fileSet.has(resolvedTs)) compileTimeJsSpecifiers++;
		}
	}
	const scriptcEvidence = Boolean(allDeps.scriptc || files.includes(path.join(root, "scriptc.config.ts")) || Object.values(scripts).some((v) => typeof v === "string" && v.includes("scriptc")));
	const typeScript = tsFiles.length > 0 || files.includes(path.join(root, "tsconfig.json"));
	let missingDeclaredEntrypoint: string | undefined;
	if (typeScript && typeof pkg.main === "string" && pkg.main.startsWith("./")) {
		const declared = path.resolve(root, pkg.main);
		const sourceFallback = ["src/index.ts", "src/main.ts", "source/index.ts", "source/main.ts"].some((candidate) => fileSet.has(path.join(root, candidate)));
		if (!fileSet.has(declared) && sourceFallback) missingDeclaredEntrypoint = pkg.main;
	}
	facts.nodePackage = { typeScript, nativeDependencies, lockfileNativeDependencies: transitiveNativeDependencies, lockfileNativeUnreachedDependencies: unreachedNativeDependencies, lifecycleScripts, nodeBuiltinImports: [...nodeImports].sort(), scriptcEvidence, missingDeclaredEntrypoint, compileTimeJsSpecifiers };
	diag(facts, "UKSCAN101", "info", "node", "Node/JavaScript package detected", undefined, pkgPath);
	if (nativeDependencies.length) diag(facts, "UKSCAN102", "warning", "node", `native or prebuilt runtime dependency risk: ${nativeDependencies.join(", ")}`, "Bolo/browser execution needs a wasm or pure-JS replacement; unkernel needs aarch64 Linux builds");
	if (buildNativeDependencies.length) diag(facts, "UKSCAN106", "info", "node", `native build-time dependency evidence: ${buildNativeDependencies.join(", ")}`, "this is not a runtime compatibility blocker by itself, but install/build policy must audit it");
	if (transitiveNativeDependencies.length) {
		const hint = structuredEvidence ? `the ${structuredEvidence.manager} lock dependency-edge approximation marks this as reachable from runtime dependencies; verify native builds or replacements before choosing a browser/compiled lane` : "lockfile text is scanned conservatively without full package-manager semantics; verify whether the package is reachable from runtime dependencies";
		diag(facts, "UKSCAN109", "warning", "node", `lockfile transitive native dependency evidence: ${formatNativeNodeEvidence(transitiveNativeDependencies)}`, hint, undefined, transitiveNativeDependencies);
	}
	if (unreachedNativeDependencies.length) diag(facts, "UKSCAN112", "info", "node", `lockfile native packages not reachable from runtime dependencies: ${formatNativeNodeEvidence(unreachedNativeDependencies)}`, "structured lockfile evidence keeps this as audit/build-policy evidence rather than demoting runtime fit by itself", undefined, unreachedNativeDependencies);
	if (lifecycleScripts.length) diag(facts, "UKSCAN103", "warning", "node", `install lifecycle scripts present: ${lifecycleScripts.join(", ")}`, "audit scripts before sandboxing; they often hide native downloads or host assumptions");
	if (facts.nodePackage.typeScript) diag(facts, "UKSCAN104", "info", "node", "TypeScript source is present, so scriptc compilation can be evaluated");
	if (missingDeclaredEntrypoint) diag(facts, "UKSCAN110", "warning", "node", `declared package entrypoint is missing while TypeScript source is present: ${missingDeclaredEntrypoint}`, "prebuild the package or treat direct source execution as an explicit migration adaptation, not as unmodified application evidence");
	if (compileTimeJsSpecifiers) diag(facts, "UKSCAN111", "warning", "node", `compile-time relative .js specifiers in TypeScript source: ${compileTimeJsSpecifiers}`, "direct Node type-stripping cannot resolve these source files; compiler output or an explicit specifier migration is required");
	if (nodeImports.size) diag(facts, "UKSCAN105", "warning", "node", `Node builtin imports observed: ${[...nodeImports].slice(0, 8).join(", ")}${nodeImports.size > 8 ? ", …" : ""}`, "scriptc coverage depends on each builtin subset; Bolo is usually the lower-risk browser-Node route");
	const networkImports = [...nodeImports].filter((name) => ["node:net", "node:http", "node:https", "node:http2", "node:tls", "node:dgram", "node:dns"].includes(name));
	if (networkImports.length) diag(facts, "UKSCAN107", "warning", "node", `network API evidence: ${networkImports.join(", ")}`, "inbound listeners, raw sockets and exact TLS behavior need explicit adapter validation; unsupported cases route to unkernel networking or remote-native");
	if (nodeImports.has("node:child_process")) diag(facts, "UKSCAN108", "warning", "node", "child_process evidence observed", "host process spawning must be capability-mediated; compile/browser runtimes generally cannot reproduce it transparently");
}

interface PythonRequirement {
	name: string;
	spec: string;
}

function parsePythonRequirement(input: string): PythonRequirement | undefined {
	const line = input.trim().replace(/\s+#.*$/, "");
	if (!line || line.startsWith("#") || line.startsWith("-")) return undefined;
	const match = /^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^\]]+\])?\s*([^;]*)/.exec(line);
	if (!match) return undefined;
	return { name: match[1]!.toLowerCase(), spec: (match[2] ?? "").trim() };
}

function requirementIncludeTarget(input: string): string | undefined {
	const line = input.trim().replace(/\s+#.*$/, "");
	const match = /^(?:-r|--requirement)(?:\s+|=)(.+)$/.exec(line);
	if (!match) return undefined;
	const target = match[1]!.trim().replace(/^["']|["']$/g, "");
	return target || undefined;
}

/**
 * Read pip-style requirement includes with a small depth/root bound. Seeds are
 * classified by filename before graph traversal: requirements reachable from a
 * runtime seed remain runtime evidence even when the included filename itself
 * is base/prod-style, while includes reachable only from dev/test seeds stay
 * non-runtime audit evidence. This is deliberately not full pip semantics.
 */
async function requirementsFileEvidence(seedFiles: string[], root: string, facts: Facts, maxBytes: number): Promise<PythonRequirement[]> {
	const out: PythonRequirement[] = [];
	const seen = new Set<string>();
	const readGraph = async (file: string, depth: number): Promise<void> => {
		if (depth > 4) return;
		const resolved = path.resolve(file);
		if (seen.has(resolved)) return;
		seen.add(resolved);
		const relative = path.relative(root, resolved);
		if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) return;
		const data = await readLimited(resolved, facts, maxBytes);
		if (!data) return;
		for (const raw of data.toString("utf8").split(/\r?\n/)) {
			const include = requirementIncludeTarget(raw);
			if (include) {
				await readGraph(path.resolve(path.dirname(resolved), include), depth + 1);
				continue;
			}
			const requirement = parsePythonRequirement(raw);
			if (requirement) out.push(requirement);
		}
	};
	for (const file of seedFiles) await readGraph(file, 0);
	return out;
}

function pyprojectRequirements(text: string): PythonRequirement[] {
	const out: PythonRequirement[] = [];
	for (const block of text.matchAll(/(?:^|\n)\s*dependencies\s*=\s*\[([\s\S]*?)\]/gm)) {
		for (const quoted of block[1]!.matchAll(/["']([^"']+)["']/g)) {
			const requirement = parsePythonRequirement(quoted[1]!);
			if (requirement) out.push(requirement);
		}
	}
	return out;
}

/** Conservative version evidence only: unknown stays unknown; conflicting constraints do not become a v2 claim. */
function pydanticVersionEvidence(requirements: PythonRequirement[], deps: Set<string>): "v1" | "v2" | "unknown" {
	if (deps.has("pydantic-core")) return "v2";
	const spec = requirements.find((req) => req.name === "pydantic")?.spec.replace(/\s+/g, "") ?? "";
	if (!spec) return "unknown";
	if (/(?:^|,)(?:<|<=)2(?:\.|,|$)/.test(spec) || /^(?:==|~=|===)1(?:\.|,|$)/.test(spec)) return "v1";
	if (/^(?:==|~=|===|>=?)2(?:\.|,|$)/.test(spec) && !/(?:<|<=)2(?:\.|,|$)/.test(spec)) return "v2";
	return "unknown";
}


interface PythonLockEvidence {
	manager: "uv" | "poetry" | "pdm";
	present: string[];
	reachable: string[];
	unreached: string[];
}

function pythonPackageName(name: string): string {
	return name.toLowerCase().replace(/[-_.]+/g, "-");
}

function tomlStringValue(line: string, key: string): string | undefined {
	const match = new RegExp(`^\\s*${key}\\s*=\\s*["']([^"']+)["']`).exec(line);
	return match?.[1];
}

/**
 * Small uv.lock reader for scanner evidence. It understands uv's stable TOML
 * package/dependency shape, chooses editable or virtual workspace roots as
 * runtime roots, ignores dev/optional extra roots, and traverses unconditional
 * package dependency names conservatively. It is not a Python resolver:
 * multiple versions, markers and extras remain conservative over-approximations,
 * while missing root/package structure falls back to exact-token evidence.
 */
function uvLockNativeEvidence(text: string, nativeNames: ReadonlySet<string>): PythonLockEvidence | undefined {
	const packages = new Map<string, string[]>();
	const roots = new Set<string>();
	let currentName: string | undefined;
	let currentRoot = false;
	let currentDeps: string[] = [];
	let inDependencies = false;
	let inMetadataSection = false;
	const flush = () => {
		if (!currentName) return;
		const name = pythonPackageName(currentName);
		packages.set(name, currentDeps);
		if (currentRoot) roots.add(name);
	};
	for (const raw of text.split(/\r?\n/)) {
		const line = raw.trim();
		if (line === "[[package]]") {
			flush();
			currentName = undefined;
			currentRoot = false;
			currentDeps = [];
			inDependencies = false;
			inMetadataSection = false;
			continue;
		}
		if (!currentName) {
			const name = tomlStringValue(raw, "name");
			if (name) currentName = name;
			continue;
		}
		if (/^\[package\./.test(line)) {
			inDependencies = false;
			inMetadataSection = true;
			continue;
		}
		if (inDependencies) {
			if (line.startsWith("]")) {
				inDependencies = false;
				continue;
			}
			const match = /\{\s*name\s*=\s*["']([^"']+)["']/.exec(line);
			if (match) currentDeps.push(pythonPackageName(match[1]!));
			continue;
		}
		if (!inMetadataSection) {
			if (/^source\s*=/.test(line) && /\{\s*(?:editable|virtual)\s*=\s*["']\.\/?["']/.test(line)) currentRoot = true;
			if (/^dependencies\s*=\s*\[/.test(line)) {
				inDependencies = true;
				const inline = line.slice(line.indexOf("["));
				for (const match of inline.matchAll(/\{\s*name\s*=\s*["']([^"']+)["']/g)) currentDeps.push(pythonPackageName(match[1]!));
				if (line.includes("]")) inDependencies = false;
			}
		}
	}
	flush();
	if (!roots.size || !packages.size) return undefined;
	const normalizedNative = new Set([...nativeNames].map(pythonPackageName));
	const present = new Set([...packages.keys()].filter((name) => normalizedNative.has(name)));
	const reachableNames = new Set<string>();
	const queue = [...roots];
	while (queue.length) {
		const name = queue.shift()!;
		if (reachableNames.has(name)) continue;
		reachableNames.add(name);
		for (const dep of packages.get(name) ?? []) if (!reachableNames.has(dep)) queue.push(dep);
	}
	const reachable = [...present].filter((name) => reachableNames.has(name)).sort();
	const unreached = [...present].filter((name) => !reachableNames.has(name)).sort();
	return { manager: "uv", present: [...present].sort(), reachable, unreached };
}

async function uvLockfileNativeEvidence(root: string, files: string[], facts: Facts, maxBytes: number): Promise<PythonLockEvidence | undefined> {
	const file = path.join(root, "uv.lock");
	if (!files.includes(file)) return undefined;
	const data = await readLimited(file, facts, maxBytes);
	if (!data) return undefined;
	return uvLockNativeEvidence(data.toString("utf8"), NATIVE_PYTHON_DEPS);
}


interface PoetryRuntimeDependencyEvidence {
	deps: Set<string>;
	sawRuntimeSection: boolean;
}

function poetryPyprojectRuntimeDependencies(text: string): PoetryRuntimeDependencyEvidence {
	const deps = new Set<string>();
	let section = "";
	let sawRuntimeSection = false;
	let collectingProjectDependencies = false;
	for (const raw of text.split(/\r?\n/)) {
		const line = raw.trim();
		if (!line || line.startsWith("#")) continue;
		const header = /^\[([^\]]+)\]/.exec(line)?.[1]?.trim().toLowerCase();
		if (header) {
			section = header;
			collectingProjectDependencies = false;
			if (section === "tool.poetry.dependencies") sawRuntimeSection = true;
			continue;
		}
		if (collectingProjectDependencies) {
			for (const quoted of line.matchAll(/["']([^"']+)["']/g)) {
				const requirement = parsePythonRequirement(quoted[1]!);
				if (requirement) deps.add(requirement.name);
			}
			if (line.includes("]")) collectingProjectDependencies = false;
			continue;
		}
		if (section === "project" && /^dependencies\s*=\s*\[/.test(line)) {
			sawRuntimeSection = true;
			for (const quoted of line.matchAll(/["']([^"']+)["']/g)) {
				const requirement = parsePythonRequirement(quoted[1]!);
				if (requirement) deps.add(requirement.name);
			}
			collectingProjectDependencies = !line.includes("]");
			continue;
		}
		if (section !== "tool.poetry.dependencies") continue;
		const key = /^["']?([A-Za-z0-9_.-]+)["']?\s*=/.exec(line)?.[1];
		if (key && pythonPackageName(key) !== "python") deps.add(pythonPackageName(key));
	}
	return { deps, sawRuntimeSection };
}

/**
 * Small poetry.lock reader for scanner evidence. Poetry locks do not record
 * the workspace root, so runtime roots come from pyproject's PEP 621 or
 * Poetry dependency table while dependency edges come from locked packages.
 * Groups, markers, extras and multiple versions remain conservative
 * approximations rather than full Poetry resolver semantics.
 */
function poetryLockNativeEvidence(lockText: string, pyprojectText: string, nativeNames: ReadonlySet<string>): PythonLockEvidence | undefined {
	const runtime = poetryPyprojectRuntimeDependencies(pyprojectText);
	if (!runtime.sawRuntimeSection) return undefined;
	const packages = new Map<string, string[]>();
	let currentName: string | undefined;
	let currentDeps: string[] = [];
	let inPackage = false;
	let inDependencies = false;
	const flush = () => {
		if (!currentName) return;
		const name = pythonPackageName(currentName);
		const prior = packages.get(name) ?? [];
		packages.set(name, [...new Set([...prior, ...currentDeps])]);
	};
	for (const raw of lockText.split(/\r?\n/)) {
		const line = raw.trim();
		if (line === "[[package]]") {
			flush();
			currentName = undefined;
			currentDeps = [];
			inPackage = true;
			inDependencies = false;
			continue;
		}
		if (!inPackage) continue;
		if (line.startsWith("[")) {
			inDependencies = line === "[package.dependencies]";
			continue;
		}
		if (!currentName) {
			const name = tomlStringValue(raw, "name");
			if (name) currentName = name;
			continue;
		}
		if (!inDependencies) continue;
		const key = /^["']?([A-Za-z0-9_.-]+)["']?\s*=/.exec(line)?.[1];
		if (key && pythonPackageName(key) !== "python") currentDeps.push(pythonPackageName(key));
	}
	flush();
	if (!packages.size) return undefined;
	const normalizedNative = new Set([...nativeNames].map(pythonPackageName));
	const present = new Set([...packages.keys()].filter((name) => normalizedNative.has(name)));
	const normalizedRoots = [...runtime.deps].map(pythonPackageName).filter((name) => packages.has(name));
	if (runtime.deps.size && !normalizedRoots.length) return undefined;
	const reachableNames = new Set<string>();
	const queue = [...normalizedRoots];
	while (queue.length) {
		const name = queue.shift()!;
		if (reachableNames.has(name)) continue;
		reachableNames.add(name);
		for (const dep of packages.get(name) ?? []) if (!reachableNames.has(dep)) queue.push(dep);
	}
	const reachable = [...present].filter((name) => reachableNames.has(name)).sort();
	const unreached = [...present].filter((name) => !reachableNames.has(name)).sort();
	return { manager: "poetry", present: [...present].sort(), reachable, unreached };
}

/**
 * Small pdm.lock reader for scanner evidence. PDM records the dependency
 * groups every locked package belongs to; unlike uv/Poetry we therefore do
 * not need to approximate the runtime closure from the project root. Packages
 * in the default group are runtime-reachable, while dev/test/optional-group
 * packages remain audit-only. If group metadata is absent the shape is too
 * imprecise and the caller falls back to exact-token evidence.
 */
function pdmLockNativeEvidence(lockText: string, nativeNames: ReadonlySet<string>): PythonLockEvidence | undefined {
	const packages = new Map<string, Set<string>>();
	let currentName: string | undefined;
	let currentGroups: Set<string> | undefined;
	let inPackage = false;
	let inGroups = false;
	let sawGroups = false;
	let missingGroups = false;
	const flush = () => {
		if (!currentName) return;
		if (!currentGroups) missingGroups = true;
		else {
			const name = pythonPackageName(currentName);
			packages.set(name, new Set([...packages.get(name) ?? [], ...currentGroups]));
		}
	};
	for (const raw of lockText.split(/\r?\n/)) {
		const line = raw.trim();
		if (line === "[[package]]") {
			flush();
			currentName = undefined;
			currentGroups = undefined;
			inPackage = true;
			inGroups = false;
			continue;
		}
		if (!inPackage) continue;
		if (!currentName) {
			const name = tomlStringValue(raw, "name");
			if (name) currentName = name;
			continue;
		}
		if (inGroups) {
			for (const match of line.matchAll(/["']([^"']+)["']/g)) currentGroups?.add(match[1]!);
			if (line.includes("]")) inGroups = false;
			continue;
		}
		if (/^groups\s*=\s*\[/.test(line)) {
			sawGroups = true;
			currentGroups = new Set();
			for (const match of line.matchAll(/["']([^"']+)["']/g)) currentGroups.add(match[1]!);
			if (!line.includes("]")) inGroups = true;
			continue;
		}
		if (line.startsWith("files") || line.startsWith("dependencies") || line.startsWith("[")) inGroups = false;
	}
	flush();
	if (!sawGroups || missingGroups || !packages.size || [...packages.values()].some((groups) => !groups.size)) return undefined;
	const normalizedNative = new Set([...nativeNames].map(pythonPackageName));
	const present = [...packages.keys()].filter((name) => normalizedNative.has(name)).sort();
	const reachable = present.filter((name) => packages.get(name)?.has("default")).sort();
	const unreached = present.filter((name) => !packages.get(name)?.has("default")).sort();
	return { manager: "pdm", present, reachable, unreached };
}

async function pdmLockfileNativeEvidence(root: string, files: string[], facts: Facts, maxBytes: number): Promise<PythonLockEvidence | undefined> {
	const file = path.join(root, "pdm.lock");
	if (!files.includes(file)) return undefined;
	const data = await readLimited(file, facts, maxBytes);
	if (!data) return undefined;
	return pdmLockNativeEvidence(data.toString("utf8"), NATIVE_PYTHON_DEPS);
}

async function poetryLockfileNativeEvidence(root: string, files: string[], facts: Facts, maxBytes: number): Promise<PythonLockEvidence | undefined> {
	const lock = path.join(root, "poetry.lock");
	const pyproject = path.join(root, "pyproject.toml");
	if (!files.includes(lock) || !files.includes(pyproject)) return undefined;
	const lockData = await readLimited(lock, facts, maxBytes);
	const pyprojectData = await readLimited(pyproject, facts, maxBytes);
	if (!lockData || !pyprojectData) return undefined;
	return poetryLockNativeEvidence(lockData.toString("utf8"), pyprojectData.toString("utf8"), NATIVE_PYTHON_DEPS);
}

function nonRuntimeRequirementsFile(file: string): boolean {
	return /^requirements[-_](?:dev|test|tests|docs?|ci|lint|typecheck|bench|benchmark)(?:[-_.][^-_.]*)*\.(?:txt|in)$/i.test(path.basename(file));
}

async function scanPythonProject(root: string, files: string[], facts: Facts, maxBytes: number): Promise<void> {
	const pyproject = path.join(root, "pyproject.toml");
	const pythonMetadata = files.some((file) => file === pyproject || /^requirements.*\.(?:txt|in)$/.test(path.basename(file)) || ["uv.lock", "poetry.lock", "pdm.lock"].includes(path.basename(file)));
	const pyFiles = files.filter((f) => f.endsWith(".py"));
	if (!pythonMetadata && !pyFiles.length) return;
	const rootPyFiles = pyFiles.filter((file) => path.dirname(file) === root).length;
	const workloadEvidence = pythonMetadata || rootPyFiles > 0;
	facts.forms.add(workloadEvidence ? "python-project" : "python-source");
	if (workloadEvidence) facts.target.runtime ||= "python";
	const requirementFiles = files.filter((file) => /^requirements.*\.(?:txt|in)$/.test(path.basename(file)));
	const runtimeRequirementFiles = requirementFiles.filter((file) => !nonRuntimeRequirementsFile(file));
	const nonRuntimeRequirementFiles = requirementFiles.filter((file) => nonRuntimeRequirementsFile(file));
	const requirementsParsed: PythonRequirement[] = await requirementsFileEvidence(runtimeRequirementFiles, root, facts, maxBytes);
	const nonRuntimeRequirementsParsed: PythonRequirement[] = await requirementsFileEvidence(nonRuntimeRequirementFiles, root, facts, maxBytes);
	const pyprojectText = files.includes(pyproject) ? (await readLimited(pyproject, facts, maxBytes))?.toString("utf8") ?? "" : "";
	requirementsParsed.push(...pyprojectRequirements(pyprojectText));
	const deps = new Set(requirementsParsed.map((req) => req.name));
	const uvEvidence = await uvLockfileNativeEvidence(root, files, facts, maxBytes);
	const pythonLockEvidence = uvEvidence ?? await poetryLockfileNativeEvidence(root, files, facts, maxBytes) ?? await pdmLockfileNativeEvidence(root, files, facts, maxBytes);
	const lockfileNative = pythonLockEvidence ? pythonLockEvidence.reachable : await lockfileNativeDependencies(root, files, facts, maxBytes, ["uv.lock", "poetry.lock", "pdm.lock"], NATIVE_PYTHON_DEPS);
	for (const name of lockfileNative) deps.add(name);
	let annotatedLines = 0;
	let importsFastapi = false, importsPydantic = false, networkEvidence = false;
	let fastapiStaticRoutes = false, pydanticStaticModels = false;
	const fastapiFeatures = new Set<string>();
	const pydanticFeatures = new Set<string>();
	for (const file of pyFiles) {
		const srcBuf = await readLimited(file, facts, maxBytes);
		if (!srcBuf) break;
		const src = srcBuf.toString("utf8");
		let importsFastapiHere = false;
		let importsPydanticHere = false;
		const scanFastapiImport = !importsFastapi || src.includes("fastapi");
		const scanPydanticImport = !importsPydantic || src.includes("pydantic");
		for (const line of src.split(/\r?\n/)) {
			if (scanFastapiImport && !importsFastapiHere && FASTAPI_IMPORT_LINE_RE.test(line)) importsFastapiHere = true;
			if (scanPydanticImport && !importsPydanticHere && PYDANTIC_IMPORT_LINE_RE.test(line)) importsPydanticHere = true;
			if (!networkEvidence && PYTHON_NETWORK_IMPORT_LINE_RE.test(line)) networkEvidence = true;
			if (!annotatedLines && PYTHON_TYPED_LINE_RE.test(line)) annotatedLines++;
		}
		if (importsFastapiHere) importsFastapi = true;
		if (importsPydanticHere) importsPydantic = true;
		if (!fastapiStaticRoutes && /@\w+\.(?:get|post|put|delete|patch|options|head|trace)\s*\(/.test(src) && /(?:async\s+)?def\s+\w+\([^)]*\)\s*->/.test(src)) fastapiStaticRoutes = true;
		if (!pydanticStaticModels && /class\s+\w+\s*\(\s*BaseModel\s*\)/.test(src) && /^\s*\w+\s*:\s*[A-Za-z_][\w.[\], |]*(?:\s*=|$)/m.test(src)) pydanticStaticModels = true;
		if (importsFastapiHere) {
			for (const [feature, pattern] of FASTAPI_REVIEW_FEATURES) if (pattern.test(src)) fastapiFeatures.add(feature);
		}
		if (importsPydanticHere) {
			for (const [feature, pattern] of PYDANTIC_REVIEW_FEATURES) if (pattern.test(src)) pydanticFeatures.add(feature);
		}
	}
	networkEvidence ||= ["requests", "httpx", "aiohttp", "uvicorn", "fastapi", "starlette"].some((name) => deps.has(name));
	const fastapi = deps.has("fastapi") || importsFastapi;
	const pydantic = deps.has("pydantic") || deps.has("pydantic-core") || importsPydantic;
	const pydanticVersion = pydantic ? pydanticVersionEvidence(requirementsParsed, deps) : "unknown";
	const directNativeDependencies = [...new Set(requirementsParsed.map((req) => req.name).filter((name) => NATIVE_PYTHON_DEPS.has(name)))].sort();
	const nonRuntimeNativeDependencies = [...new Set(nonRuntimeRequirementsParsed.map((req) => req.name).filter((name) => NATIVE_PYTHON_DEPS.has(name) && !directNativeDependencies.includes(name)))].sort();
	const transitiveNativeDependencies = lockfileNative.filter((name) => !directNativeDependencies.includes(name));
	const unreachedNativeDependencies = (pythonLockEvidence?.unreached ?? []).filter((name) => !directNativeDependencies.includes(name) && !transitiveNativeDependencies.includes(name) && !nonRuntimeNativeDependencies.includes(name));
	const nativeDependencies = [...new Set([...directNativeDependencies, ...transitiveNativeDependencies])].sort();
	const fastapiFeatureList = [...fastapiFeatures].sort();
	const pydanticFeatureList = [...pydanticFeatures].sort();
	facts.pythonProject = { typedEvidence: annotatedLines > 0, workloadEvidence, fastapi, pydantic, pydanticVersion, fastapiFeatures: fastapiFeatureList, pydanticFeatures: pydanticFeatureList, fastapiStaticRoutes, pydanticStaticModels, nativeDependencies, lockfileNativeUnreachedDependencies: unreachedNativeDependencies };
	diag(facts, "UKSCAN201", "info", "python", `Python source evidence detected: ${pyFiles.length} file${pyFiles.length === 1 ? "" : "s"}, ${workloadEvidence ? "with project metadata or a root entrypoint" : "without project metadata or a root entrypoint"}`);
	if (facts.pythonProject.typedEvidence) diag(facts, "UKSCAN203", "info", "python", "type-annotation evidence found; pyscriptc migration can be evaluated on a narrowed typed core");
	if (fastapi || pydantic) {
		const versionHint = pydanticVersion === "v2" ? "pydantic v2 uses native pydantic-core" : pydanticVersion === "v1" ? "even pydantic v1 remains dynamic Python" : "resolve the exact versions first; pydantic v2 uses native pydantic-core";
		diag(facts, "UKSCAN202", "warning", "python", "FastAPI/Pydantic usage detected", `${versionHint}, so do not expect wholesale pyscriptc native compilation. Prefer a narrow pyscriptc core plus generated routing/validation, or run unmodified CPython under unkernel/remote-native`);
	}
	if (fastapiStaticRoutes || pydanticStaticModels) {
		const staticEvidence: string[] = [];
		if (fastapiStaticRoutes) staticEvidence.push("typed route declarations");
		if (pydanticStaticModels) staticEvidence.push("typed BaseModel-shaped models");
		diag(facts, "UKSCAN209", "info", "python", `static FastAPI/Pydantic migration syntax evidence detected: ${staticEvidence.join(" and ")}`, "this is input evidence for a future generated router/validator migration path, not evidence that the framework itself compiles natively");
	}
	if (fastapiFeatureList.length) diag(facts, "UKSCAN210", "warning", "python", `FastAPI runtime feature evidence: ${fastapiFeatureList.join(", ")}`, "these features need explicit migration review or adapters; a source generator should cover simple typed route declarations before framework runtime machinery");
	if (pydanticFeatureList.length) diag(facts, "UKSCAN211", "warning", "python", `Pydantic validation feature evidence: ${pydanticFeatureList.join(", ")}`, "these features need explicit migration review; generated validators should start with constrained dataclass-shaped models rather than promising full Pydantic semantics");
	if (pydanticVersion === "v2") diag(facts, "UKSCAN206", "warning", "python", "Pydantic v2/native-core dependency evidence detected", "direct compiler migration must isolate or replace the validation layer; unkernel aarch64 Linux or remote-native preserves the existing dependency chain");
	else if (pydanticVersion === "v1") diag(facts, "UKSCAN207", "info", "python", "Pydantic v1 constraint evidence detected", "v1 avoids pydantic-core but remains dynamic Python; evaluate a narrow typed pyscriptc core rather than assuming framework compilation");
	if (directNativeDependencies.length) diag(facts, "UKSCAN204", "warning", "python", `native or compiled Python dependency risk: ${directNativeDependencies.join(", ")}`, "these usually block direct compiler migration; unkernel needs aarch64 Linux wheels and remote-native is the low-risk heavy-compute route");
	if (nonRuntimeNativeDependencies.length) diag(facts, "UKSCAN213", "info", "python", `non-runtime requirements native dependency evidence: ${nonRuntimeNativeDependencies.join(", ")}`, "requirements-dev/test/docs/ci-style filenames are treated as audit/build-policy evidence rather than runtime dependency evidence; this filename classification is bounded, not full package-manager semantics");
	if (transitiveNativeDependencies.length) diag(facts, "UKSCAN208", "warning", "python", `lockfile transitive native dependency evidence: ${transitiveNativeDependencies.join(", ")}`, pythonLockEvidence ? `the ${pythonLockEvidence.manager} lock ${pythonLockEvidence.manager === "pdm" ? "group reachability" : "dependency-edge"} approximation marks this as reachable from runtime dependencies; verify native builds or replacements before choosing a compiler/browser lane` : "lockfile text is scanned conservatively without full package-manager semantics; verify whether the package is reachable from runtime dependencies");
	if (unreachedNativeDependencies.length) diag(facts, "UKSCAN212", "info", "python", `${pythonLockEvidence?.manager ?? "python"} lock native packages not reachable from runtime dependencies: ${unreachedNativeDependencies.join(", ")}`, "structured lockfile evidence keeps this as audit/build-policy evidence rather than demoting runtime fit by itself");
	if (networkEvidence) diag(facts, "UKSCAN205", "warning", "python", "Python network client/server evidence observed", "inbound listeners, raw sockets and exact TLS behavior need explicit adapter validation; unsupported cases route to unkernel networking or remote-native");
}

async function scanContainerfile(files: string[], facts: Facts, maxBytes: number): Promise<void> {
	const file = files.find((f) => path.basename(f) === "Dockerfile" || path.basename(f) === "Containerfile");
	if (!file) return;
	facts.forms.add("containerfile");
	const data = await readLimited(file, facts, maxBytes);
	if (!data) return;
	facts.target.format ||= "containerfile";
	const text = data.toString("utf8");
	const from = /^\s*FROM\s+([^\s]+)/im.exec(text)?.[1] ?? "";
	const platformValue = from.startsWith("--platform=") ? from.slice("--platform=".length) : undefined;
	const platform = platformValue?.startsWith("linux/") ? platformValue.slice("linux/".length) : platformValue;
	if (platform === "arm64" || platform === "aarch64") {
		facts.target.architecture ||= "aarch64";
		facts.target.os ||= "linux";
		diag(facts, "UKSCAN301", "info", "container", "containerfile explicitly targets linux/arm64", undefined, file);
	} else if (platform === "amd64" || platform === "x86_64") {
		facts.target.architecture ||= "x86_64";
		facts.target.os ||= "linux";
		diag(facts, "UKSCAN301", "warning", "container", "containerfile explicitly targets linux/amd64", "prefer remote-native execution unless the image can be rebuilt for arm64", file);
	} else {
		diag(facts, "UKSCAN302", "warning", "container", "containerfile does not declare a target architecture", "scan a built image or add an explicit platform", file);
	}
}

interface ArchiveMetadata {
	entries: Map<string, Buffer>;
	bytesRead: number;
	filesSeen: number;
	truncated: boolean;
}

class TarMetadataReader {
	private pending = Buffer.alloc(0);
	private mode: "header" | "data" | "pad" = "header";
	private entry: { name: string; type: string; size: number; remaining: number; parts: Buffer[]; collect: boolean } | undefined;
	private padRemaining = 0;
	private metadataBytes = 0;
	readonly entries = new Map<string, Buffer>();
	bytesRead = 0;
	filesSeen = 0;
	truncated = false;
	ended = false;

	write(chunk: Buffer): void {
		this.bytesRead += chunk.byteLength;
		this.pending = Buffer.concat([this.pending, chunk]);
		let used = 0;
		for (;;) {
			if (this.mode === "header") {
				if (this.pending.byteLength - used < 512) break;
				const header = this.pending.subarray(used, used + 512);
				used += 512;
				if (header.every((b) => b === 0)) {
					this.ended = true;
					this.pending = this.pending.subarray(used);
					return;
				}
				const sizeText = header.subarray(124, 136).toString("ascii").replace(/\0.*$/, "").trim();
				const size = Number.parseInt(sizeText || "0", 8);
				if (!Number.isFinite(size) || size < 0) {
					this.truncated = true;
					this.ended = true;
					this.pending = this.pending.subarray(used);
					return;
				}
				let name = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
				const prefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
				if (prefix) name = `${prefix}/${name}`;
				const type = String.fromCharCode(header[156] ?? 48);
				const file = type === "0" || type === "\0";
				if (file) this.filesSeen++;
				const collect = file && size <= 1024 * 1024 && this.metadataBytes + size <= 8 * 1024 * 1024 && this.metadataName(name);
				this.entry = { name, type, size, remaining: size, parts: [], collect };
				this.mode = size ? "data" : "pad";
				this.padRemaining = size ? (512 - size % 512) % 512 : 0;
				if (!size) this.finishEntry();
			} else if (this.mode === "data") {
				const entry = this.entry!;
				const take = Math.min(entry.remaining, this.pending.byteLength - used);
				if (!take) break;
				if (entry.collect) entry.parts.push(Buffer.from(this.pending.subarray(used, used + take)));
				entry.remaining -= take;
				used += take;
				if (entry.remaining) break;
				this.mode = "pad";
			} else {
				const take = Math.min(this.padRemaining, this.pending.byteLength - used);
				if (!take && this.padRemaining) break;
				this.padRemaining -= take;
				used += take;
				if (this.padRemaining) break;
				this.finishEntry();
				this.mode = "header";
			}
		}
		this.pending = this.pending.subarray(used);
	}

	finish(): void {
		if (!this.ended && (this.pending.byteLength || this.mode !== "header")) this.truncated = true;
	}

	private finishEntry(): void {
		const entry = this.entry;
		if (!entry) return;
		if (entry.collect) {
			const data = Buffer.concat(entry.parts);
			this.entries.set(entry.name, data);
			this.metadataBytes += data.byteLength;
		}
		this.entry = undefined;
	}

	private metadataName(name: string): boolean {
		return name === "manifest.json" || name === "index.json" || name === "oci-layout" || name.endsWith(".json") || name.startsWith("blobs/sha256/");
	}
}

async function readPrefix(file: string, bytes: number): Promise<Buffer> {
	const handle = await open(file, "r");
	try {
		const data = Buffer.alloc(bytes);
		const { bytesRead } = await handle.read(data, 0, bytes, 0);
		return data.subarray(0, bytesRead);
	} finally {
		await handle.close();
	}
}

function archiveCandidate(file: string, prefix: Buffer): boolean {
	const lower = file.toLowerCase();
	if (lower.endsWith(".tar") || lower.endsWith(".tar.gz") || lower.endsWith(".tgz") || lower.endsWith(".oci")) return true;
	if (prefix.byteLength > 2 && prefix[0] === 0x1f && prefix[1] === 0x8b) return true;
	return prefix.byteLength > 262 && prefix.subarray(257, 262).toString("ascii") === "ustar";
}

async function readArchiveMetadata(file: string, gzip: boolean): Promise<ArchiveMetadata> {
	const reader = new TarMetadataReader();
	const source = createReadStream(file, { highWaterMark: 1024 * 1024 });
	const stream = gzip ? source.pipe(createGunzip()) : source;
	try {
		for await (const chunk of stream) reader.write(chunk as Buffer);
		reader.finish();
	} catch {
		reader.truncated = true;
	} finally {
		source.destroy();
	}
	return { entries: reader.entries, bytesRead: reader.bytesRead, filesSeen: reader.filesSeen, truncated: reader.truncated };
}

function architectureOf(arch: string | undefined): string | undefined {
	if (arch === "arm64" || arch === "aarch64") return "aarch64";
	if (arch === "amd64" || arch === "x86_64") return "x86_64";
	return arch;
}

function stringList(value: unknown): string[] {
	if (Array.isArray(value)) return value.filter((entry): entry is string => typeof entry === "string" && entry.length > 0);
	return typeof value === "string" && value.length > 0 ? [value] : [];
}

function listPreview(values: string[], count = 5): string {
	const shown = values.slice(0, count).join(", ");
	return values.length > count ? `${shown}, +${values.length - count} more` : shown;
}

function environmentKeys(value: unknown): string[] {
	const keys = new Set<string>();
	for (const entry of stringList(value)) {
		const key = entry.split("=", 1)[0]?.trim();
		if (key) keys.add(key);
	}
	return [...keys].sort();
}

function exposedPortList(value: unknown): string[] {
	if (!value || typeof value !== "object" || Array.isArray(value)) return [];
	return Object.keys(value).filter((entry) => /^\d+(?:-\d+)?\/(?:tcp|udp|sctp)$/i.test(entry)).sort();
}

async function scanImageArchive(file: string, gzip: boolean, facts: Facts): Promise<boolean> {
	const archive = await readArchiveMetadata(file, gzip);
	facts.bytesScanned += archive.bytesRead;
	facts.truncated ||= archive.truncated;
	if (!archive.filesSeen) return false;
	const byName = archive.entries;
	const dockerManifest = byName.get("manifest.json");
	const index = byName.get("index.json");
	if (!dockerManifest && !index) return false;
	facts.forms.add("container-archive");
	facts.target.format = "container-archive";
	diag(facts, "UKSCAN303", "info", "container", "container layers are not inspected; this scan routes on image metadata and project evidence only", undefined, file);
	let configText: string | undefined;
	let sourceFormat: ScanContainerEvidence["sourceFormat"] | undefined;
	const imageReferences: string[] = [];
	if (dockerManifest) {
		try {
			const manifests = JSON.parse(dockerManifest.toString("utf8")) as Array<{ Config?: string; RepoTags?: unknown }>;
			const configName = manifests[0]?.Config;
			if (configName) {
				configText = byName.get(configName)?.toString("utf8");
				if (configText) sourceFormat = "docker-archive";
			}
			for (const manifest of manifests) imageReferences.push(...stringList(manifest.RepoTags));
		} catch {
			diag(facts, "UKSCAN401", "warning", "input", "docker archive manifest.json is malformed", undefined, file);
		}
	}
	if (!configText && index) {
		try {
			const ociIndex = JSON.parse(index.toString("utf8")) as { manifests?: Array<{ digest?: string; annotations?: Record<string, unknown> }> };
			const descriptor = ociIndex.manifests?.[0];
			const digest = descriptor?.digest;
			const manifestBlob = digest?.startsWith("sha256:") ? byName.get(`blobs/sha256/${digest.slice(7)}`) : undefined;
			const manifest = manifestBlob ? JSON.parse(manifestBlob.toString("utf8")) as { config?: { digest?: string } } : undefined;
			const configDigest = manifest?.config?.digest;
			const configBlob = configDigest?.startsWith("sha256:") ? byName.get(`blobs/sha256/${configDigest.slice(7)}`) : undefined;
			configText = configBlob?.toString("utf8");
			if (configText) sourceFormat = "oci-archive";
			const reference = descriptor?.annotations?.["org.opencontainers.image.ref.name"];
			if (typeof reference === "string" && reference) imageReferences.push(reference);
			else if (digest) imageReferences.push(digest);
		} catch {
			diag(facts, "UKSCAN401", "warning", "input", "OCI archive metadata is malformed", undefined, file);
		}
	}
	if (!configText) {
		diag(facts, "UKSCAN302", "warning", "container", "container archive metadata was not found or exceeded the scanner metadata cap", "scan a Docker/OCI archive with image config metadata; layer contents are not needed for architecture routing", file);
		return true;
	}
	try {
		const config = JSON.parse(configText) as {
			architecture?: string;
			os?: string;
			config?: { Env?: unknown; Entrypoint?: unknown; Cmd?: unknown; WorkingDir?: unknown; ExposedPorts?: unknown };
		};
		facts.target.os = config.os ?? "linux";
		facts.target.architecture = architectureOf(config.architecture);
		if (facts.target.architecture === "aarch64") diag(facts, "UKSCAN301", "info", "container", "container image targets linux/arm64", undefined, file);
		else if (facts.target.architecture === "x86_64") diag(facts, "UKSCAN301", "warning", "container", "container image targets linux/amd64", "prefer remote-native execution unless the image can be rebuilt for arm64", file);
		else diag(facts, "UKSCAN302", "warning", "container", `container image architecture is ${facts.target.architecture ?? "unknown"}`, "multi-architecture or missing metadata needs image-level inspection", file);

		const imageConfig = config.config ?? {};
		const entrypoint = stringList(imageConfig.Entrypoint);
		const cmd = stringList(imageConfig.Cmd);
		const commandEvidence = [
			...(entrypoint.length ? [`entrypoint ${entrypoint.length} item(s)`] : []),
			...(cmd.length ? [`cmd ${cmd.length} item(s)`] : []),
			...(typeof imageConfig.WorkingDir === "string" && imageConfig.WorkingDir ? ["working directory set"] : []),
		];
		if (commandEvidence.length) diag(facts, "UKSCAN304", "info", "container", `container image command evidence: ${commandEvidence.join("; ")}`, "command arguments are counted rather than copied because they can carry secrets", file);
		else diag(facts, "UKSCAN304", "warning", "container", "container image config declares no entrypoint or cmd", "execution needs an explicit command or a wrapper that supplies one", file);

		const envKeys = environmentKeys(imageConfig.Env);
		if (envKeys.length) diag(facts, "UKSCAN305", "info", "container", `container image declares ${envKeys.length} environment variable(s): ${listPreview(envKeys)}`, "values are not retained by the scanner; secret-bearing variables still need runtime injection policy", file);

		const exposedPorts = exposedPortList(imageConfig.ExposedPorts);
		if (exposedPorts.length) diag(facts, "UKSCAN306", "info", "container", `container image exposes ${exposedPorts.length} port(s): ${listPreview(exposedPorts)}`, "published-port behavior and UDP support still need runtime validation", file);

		const references = [...new Set(imageReferences)];
		facts.container = {
			sourceFormat: sourceFormat ?? "docker-archive",
			os: facts.target.os,
			architecture: facts.target.architecture,
			entrypointCount: entrypoint.length,
			cmdCount: cmd.length,
			workingDir: typeof imageConfig.WorkingDir === "string" && imageConfig.WorkingDir.length > 0,
			envKeys,
			exposedPorts,
			references,
		};
		if (references.length) diag(facts, "UKSCAN307", "info", "container", `container archive carries ${references.length} image reference/digest value(s): ${listPreview(references, 3)}`, "an archive reference is metadata, not proof that the same image is pullable or already trusted", file);
		return true;
	} catch {
		diag(facts, "UKSCAN401", "warning", "input", "container image config is malformed", undefined, file);
		return false;
	}
}

function buildRoutes(facts: Facts): ScanRouteAssessment[] {
	const byRoute = new Map<ScanRoute, { fit: ScanFit; reasons: string[] }>();
	const put = (route: ScanRoute, fit: ScanFit, reason: string) => {
		const rank: ScanFit[] = ["blocked", "fallback", "feasible", "recommended"];
		const current = byRoute.get(route) ?? { fit, reasons: [] };
		if (rank.indexOf(fit) > rank.indexOf(current.fit) || !byRoute.has(route)) current.fit = fit;
		if (!current.reasons.includes(reason)) current.reasons.push(reason);
		byRoute.set(route, current);
	};
	const arch = facts.target.architecture;
	const linuxish = facts.target.os === undefined || facts.target.os === "linux";
	if (facts.elf?.machine === "aarch64" || facts.container?.architecture === "aarch64" || (facts.forms.has("containerfile") && arch === "aarch64")) put("unkernel", "recommended", "native aarch64 Linux user-space compatibility");
	else if (arch === "x86_64") {
		put("remote-native", "recommended", "x86-64 avoids a second ISA translation layer");
		put("unkernel", "fallback", "x86 compatibility exists only as an emulation fallback and needs workload-specific validation");
	} else if (arch && arch !== "aarch64") put("remote-native", "recommended", `architecture ${arch} is not unkernel's aarch64 user space`);
	if (facts.elf?.dynamic) put("unkernel", facts.elf.machine === "aarch64" ? "recommended" : "fallback", "dynamic binaries need matching guest runtime libraries");
	if (facts.wasm?.component) {
		put("host-wasi", "blocked", "wasm components/WASI 0.2+ are outside the current preview0/preview1 host-WASI seam");
	} else if (facts.wasm?.coreVersion && (!facts.wasm.startExport || facts.wasm.memory64 || facts.wasm.ownMemory64 || (facts.wasm.threadSpawn && (!facts.wasm.memoryShared || !facts.wasm.threadStartExport)))) {
		const blockers = [
			...(facts.wasm.startExport ? [] : ["no _start function export"]),
			...(facts.wasm.memory64 || facts.wasm.ownMemory64 ? ["wasm64 memory"] : []),
			...(facts.wasm.threadSpawn && !facts.wasm.memoryShared ? ["wasi-threads without shared env.memory"] : []),
			...(facts.wasm.threadSpawn && !facts.wasm.threadStartExport ? ["wasi-threads without wasi_thread_start"] : []),
		];
		put("host-wasi", "blocked", `host instantiation rejects ${blockers.join("; ")}`);
	} else if (facts.wasm?.unsupportedImports.length) {
		put("host-wasi", "blocked", `host instantiation rejects unsupported imports: ${facts.wasm.unsupportedImports.slice(0, 3).join(", ")}`);
	} else if (facts.wasm?.preview1 || facts.wasm?.preview0) {
		put("host-wasi", facts.wasm.parseError ? "fallback" : "recommended", "WASI module can bypass guest CPU emulation for file/stdin/stdout-centric work");
	} else if (facts.wasm?.coreVersion && facts.wasm.startExport) {
		put("host-wasi", facts.wasm.parseError ? "fallback" : "feasible", "_start-exporting core wasm may run host-side, but the absence of WASI imports leaves compatibility evidence narrow");
	}
	if (facts.forms.has("node-package")) {
		const node = facts.nodePackage!;
		const nativeRisk = node.nativeDependencies.length > 0 || node.lockfileNativeDependencies.length > 0;
		const lifecycleRisk = node.lifecycleScripts.length > 0;
		const unbuiltTypeScriptRisk = Boolean(node.missingDeclaredEntrypoint) || node.compileTimeJsSpecifiers > 0;
		const boloRiskReasons = [
			...(nativeRisk || lifecycleRisk ? ["native dependencies or install scripts need browser-safe replacements"] : []),
			...(unbuiltTypeScriptRisk ? ["unbuilt TypeScript entrypoint/specifiers need compiler or module-specifier migration evidence"] : []),
		];
		put("bolo", boloRiskReasons.length ? "fallback" : "feasible", boloRiskReasons.length ? boloRiskReasons.join("; ") : "Node/JS browser runtime is the closest semantic fit, subject to API coverage validation");
		let scriptcFit: ScanFit = "fallback";
		let scriptcReason = "JavaScript can be evaluated after TypeScript migration or direct subset coverage";
		if (node.scriptcEvidence) {
			scriptcFit = "recommended";
			scriptcReason = "scriptc evidence is already present in the package";
		} else if (node.typeScript) {
			scriptcFit = "feasible";
			scriptcReason = "TypeScript source exists; subset and Node builtin coverage decide compile fit";
		}
		put("scriptc", scriptcFit, scriptcReason);
		put("unkernel", "feasible", "unmodified Node under aarch64 Linux is compatible but pays emulated-CPU cost");
		put("remote-native", nativeRisk ? "recommended" : "fallback", nativeRisk ? "native dependencies are lowest-risk on a native Linux host" : "remote native remains the heavy/unsupported-workload fallback");
	}
	if (facts.forms.has("python-project") || facts.forms.has("python-source")) {
		const py = facts.pythonProject!;
		const nativeRisk = py.nativeDependencies.length > 0 || py.pydanticVersion === "v2";
		let pyscriptcFit: ScanFit = "fallback";
		let pyscriptcReason = "insufficient typed subset evidence";
		if (py.fastapi || py.pydantic) {
			const pydanticBoundary = py.pydanticVersion === "v2" ? "native pydantic-core" : "dynamic framework/model machinery";
			const migrationEvidence = py.fastapiStaticRoutes || py.pydanticStaticModels ? "; static route/model syntax is migration-codegen evidence" : "";
			pyscriptcReason = `FastAPI/Pydantic imply ${pydanticBoundary}; compile a narrow typed core rather than the framework wholesale${migrationEvidence}`;
		} else if (nativeRisk) {
			pyscriptcReason = "native compiled dependencies block direct compilation";
		} else if (py.typedEvidence && py.workloadEvidence) {
			pyscriptcFit = "feasible";
			pyscriptcReason = "typed Python evidence exists";
		} else if (py.typedEvidence) {
			pyscriptcReason = "typed Python evidence has no project metadata or root entrypoint; scan the Python service directory directly before treating it as runtime workload evidence";
		}
		put("pyscriptc", pyscriptcFit, pyscriptcReason);
		put("unkernel", "feasible", "unmodified aarch64 Linux CPython preserves framework behavior but pays emulated-CPU cost");
		put("remote-native", nativeRisk || py.fastapi ? "recommended" : "fallback", nativeRisk || py.fastapi ? "native Python dependency chain is lowest-risk on a native host" : "remote native remains the heavy/unsupported-workload fallback");
	}
	if (linuxish && facts.forms.has("containerfile") && !arch) put("unkernel", "feasible", "Linux container workload may fit after architecture-specific image inspection");
	if (!byRoute.has("unkernel")) put("unkernel", facts.forms.size ? "fallback" : "blocked", facts.forms.size ? "no decisive static evidence; run workload-level validation" : "input was not recognized");
	if (!byRoute.has("host-wasi")) put("host-wasi", facts.wasm?.coreVersion ? "fallback" : "blocked", facts.wasm ? "WASI imports/start evidence were not recognized statically" : "no WASI module or compilable workload evidence");
	if (!byRoute.has("bolo")) put("bolo", facts.forms.has("node-package") ? "fallback" : "blocked", facts.forms.has("node-package") ? "needs dependency and browser compatibility validation" : "not a Node/JavaScript package");
	if (!byRoute.has("scriptc")) put("scriptc", facts.forms.has("node-package") ? "feasible" : "blocked", facts.forms.has("node-package") ? "subset coverage must be measured" : "no TypeScript/JavaScript source evidence");
	if (!byRoute.has("pyscriptc")) {
		const pythonEvidence = facts.forms.has("python-project") || facts.forms.has("python-source");
		put("pyscriptc", pythonEvidence ? "fallback" : "blocked", pythonEvidence ? "typed subset evidence is weak or absent" : "not a Python project");
	}
	if (!byRoute.has("remote-native")) put("remote-native", "fallback", "always available for heavy, unsupported or high-isolation workloads");
	return ROUTE_ORDER.map((route) => ({ route, ...byRoute.get(route)! }));
}

/** Statically scan a binary, image archive, containerfile or project directory. */
export async function scanWorkload(inputPath: string, opts: ScanOptions = {}): Promise<ScanReport> {
	const started = performance.now();
	const maxFiles = opts.maxFiles ?? 2000;
	const maxBytes = opts.maxBytes ?? 16 * 1024 * 1024;
	const facts: Facts = { forms: new Set(), target: {}, diagnostics: [], filesScanned: 0, bytesScanned: 0, truncated: false };
	const st = await stat(inputPath);
	if (st.isFile()) {
		facts.filesScanned = 1;
		const prefix = await readPrefix(inputPath, 512);
		const gzip = prefix.byteLength > 2 && prefix[0] === 0x1f && prefix[1] === 0x8b;
		if (archiveCandidate(inputPath, prefix)) {
			await scanImageArchive(inputPath, gzip, facts);
		} else if (path.basename(inputPath) === "Dockerfile" || path.basename(inputPath) === "Containerfile") {
			facts.forms.add("containerfile");
			await scanContainerfile([inputPath], facts, maxBytes);
		} else {
			const data = await readLimited(inputPath, facts, maxBytes);
			if (data) {
				scanElf(data, facts);
				if (!facts.forms.has("elf")) scanWasm(data, facts);
			}
		}
	} else if (st.isDirectory()) {
		const result = await walk(inputPath, maxFiles);
		facts.filesScanned = result.files.length;
		facts.truncated ||= result.truncated;
		await scanNodePackage(inputPath, result.files, facts, maxBytes);
		await scanPythonProject(inputPath, result.files, facts, maxBytes);
		await scanContainerfile(result.files, facts, maxBytes);
		if (!facts.forms.size) facts.forms.add("directory");
	}
	if (!facts.forms.size || (facts.forms.size === 1 && facts.forms.has("directory"))) {
		facts.forms.add("unknown");
		diag(facts, "UKSCAN401", "warning", "input", "input was not recognized as an ELF, WASI module, container artifact, Node package or Python project", "scan the workload's binary, image archive, Dockerfile, package root or project root");
	}
	if (facts.truncated) diag(facts, "UKSCAN402", "warning", "input", "scan reached configured file, byte, depth or archive bounds; evidence is partial", "scan a narrower package root or explicitly raise scan bounds; do not treat missing evidence as absence");
	const diagnostics = facts.diagnostics.sort((a, b) => a.code.localeCompare(b.code) || a.message.localeCompare(b.message));
	const routes = buildRoutes(facts);
	return {
		schemaVersion: SCAN_SCHEMA_VERSION,
		generatedAt: (opts.now ?? new Date()).toISOString(),
		input: { path: inputPath, kind: [...facts.forms][0] ?? "unknown", forms: [...facts.forms].sort() },
		target: facts.target,
		...(facts.container ? { container: facts.container } : {}),
		diagnostics,
		routes,
		stats: { filesScanned: facts.filesScanned, bytesScanned: facts.bytesScanned, scanMs: Math.round((performance.now() - started) * 1000) / 1000, truncated: facts.truncated },
	};
}

export function scanReportMarkdown(report: ScanReport): string {
	const lines = [
		`# unkernel migration scan`,
		``,
		`- input: \`${report.input.path}\` (${report.input.forms.join(", ")})`,
		`- target: format ${report.target.format ?? "unknown"}, os ${report.target.os ?? "unknown"}, architecture ${report.target.architecture ?? "unknown"}, runtime ${report.target.runtime ?? "unknown"}`,
		`- scan: ${report.stats.filesScanned} files, ${report.stats.bytesScanned} bytes, ${report.stats.scanMs} ms${report.stats.truncated ? " (truncated)" : ""}`,
		``,
		`## Routes`,
		``,
		`| route | fit | reasons |`,
		`|---|---|---|`,
	];
	for (const route of report.routes) lines.push(`| ${route.route} | ${route.fit} | ${route.reasons.join("; ")} |`);
	lines.push("", "## Diagnostics", "");
	if (!report.diagnostics.length) lines.push("No diagnostics.");
	for (const d of report.diagnostics) lines.push(`- **${d.severity} ${d.code}** (${d.area}) ${d.message}${d.hint ? ` — ${d.hint}` : ""}`);
	return `${lines.join("\n")}\n`;
}
