// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A small sandbox service-provider interface and explicit local/remote
// placement router. The router is deliberately conservative: remote execution
// never happens silently, provider capabilities are the boundary, and audit
// events carry sizes/status rather than command text, input, environment or
// file contents.

export const SANDBOX_SCHEMA_VERSION = 1 as const;

export const SANDBOX_CAPABILITY = {
	Exec: "exec",
	ReadFile: "file.read",
	WriteFile: "file.write",
	Snapshot: "snapshot",
	NetworkEgress: "network.egress",
	NetworkInbound: "network.inbound",
	PersistentFiles: "files.persistent",
	LinuxAarch64: "linux.aarch64",
	LinuxX86_64: "linux.x86_64",
	Wasi: "wasi",
	Gpu: "gpu",
} as const;

export type SandboxPlacementMode = "auto" | "local" | "remote";
export type SandboxOperation = "exec" | "file.read" | "file.write" | "snapshot" | "close";

export interface SandboxExecRequest {
	file: string;
	args?: readonly string[];
	cwd?: string;
	env?: Record<string, string>;
	user?: string | number;
	input?: string | Uint8Array;
	maxOutputBytes?: number;
	signal?: AbortSignal;
}

export interface SandboxExecResult {
	backend: string;
	exitCode: number | null;
	signal: number | null;
	stdout: string;
	stderr: string;
	durationMs: number;
}

export interface SandboxSnapshotReference {
	schemaVersion: typeof SANDBOX_SCHEMA_VERSION;
	backend: string;
	sandboxId: string;
	createdAt: string;
	/** Provider-local opaque reference. It is not portable across providers. */
	reference: string;
	bytes?: number;
}

export interface SandboxInstance {
	readonly id: string;
	capabilities(): readonly string[];
	exec(request: SandboxExecRequest): Promise<Omit<SandboxExecResult, "backend" | "durationMs">>;
	readFile(path: string): Promise<Uint8Array>;
	writeFile(path: string, data: Uint8Array | string): Promise<void>;
	snapshot(): Promise<Omit<SandboxSnapshotReference, "schemaVersion" | "backend" | "sandboxId" | "createdAt">>;
	close(): Promise<void>;
}

export interface SandboxStartRequest {
	/** Exact provider backend name. This is always explicit and never falls back. */
	backend?: string;
	/** Default auto: first matching local provider, then a matching remote one only with allowRemoteFallback. */
	placement?: SandboxPlacementMode;
	requiredCapabilities?: readonly string[];
	architecture?: "aarch64" | "x86_64";
	/** Required for an automatic remote fallback. Explicit placement "remote" or backend is already user intent. */
	allowRemoteFallback?: boolean;
	/** Scanner diagnostic codes or other stable evidence that motivated placement. */
	evidence?: readonly string[];
	/** Short operator-supplied reason. Do not put secrets, commands or workload contents here. */
	reason?: string;
}

export interface SandboxPlacement {
	backend: string;
	remote: boolean;
	reason: string;
	evidence: readonly string[];
	requiredCapabilities: readonly string[];
}

export interface SandboxAuditEvent {
	type: "placement" | "placement_failed" | "operation" | "close";
	at: string;
	backend: string;
	remote: boolean;
	sandboxId?: string;
	operation?: SandboxOperation;
	status?: "ok" | "error" | "unsupported";
	code?: string;
	durationMs?: number;
	exitCode?: number | null;
	inputBytes?: number;
	outputBytes?: number;
	reason?: string;
	evidence?: readonly string[];
	message?: string;
}

export interface SandboxProvider {
	readonly name: string;
	readonly remote: boolean;
	capabilities(): readonly string[];
	start(request: SandboxStartRequest): Promise<SandboxInstance>;
}

export class SandboxUnsupportedError extends Error {
	readonly code = "SANDBOX_UNSUPPORTED";
	readonly backend: string;
	readonly capability: string;
	constructor(backend: string, capability: string) {
		super(`sandbox backend ${backend} does not support ${capability}`);
		this.name = "SandboxUnsupportedError";
		this.backend = backend;
		this.capability = capability;
	}
}

export class SandboxClosedError extends Error {
	readonly code = "SANDBOX_CLOSED";
	readonly backend: string;
	constructor(backend: string) {
		super(`sandbox backend ${backend} is closed`);
		this.name = "SandboxClosedError";
		this.backend = backend;
	}
}

export class SandboxPlacementError extends Error {
	readonly code = "SANDBOX_PLACEMENT_FAILED";
	readonly attempts: Array<Record<string, unknown>>;
	constructor(message: string, attempts: Array<Record<string, unknown>>) {
		super(message);
		this.name = "SandboxPlacementError";
		this.attempts = attempts;
	}
}

function capabilityList(values: readonly string[] | undefined): string[] {
	const out: string[] = [];
	for (const cap of values ?? []) {
		if (!/^[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(cap)) throw new TypeError(`invalid sandbox capability ${JSON.stringify(cap)}`);
		if (!out.includes(cap)) out.push(cap);
	}
	return out;
}

const textEncoder = new TextEncoder();

function bytesOf(data: string | Uint8Array | undefined): number {
	if (data === undefined) return 0;
	if (typeof data === "string") return textEncoder.encode(data).byteLength;
	return data.byteLength;
}

function eventError(error: unknown): { code: string; message: string } {
	if (error instanceof Error) {
		const code = "code" in error && typeof error.code === "string" ? error.code : error.name;
		return { code, message: error.message };
	}
	return { code: "Error", message: String(error) };
}

export class RoutedSandboxInstance implements SandboxInstance {
	#closed = false;
	private readonly inner: SandboxInstance;
	readonly placement: SandboxPlacement;
	private readonly emitEvent: (event: SandboxAuditEvent) => void;
	constructor(inner: SandboxInstance, placement: SandboxPlacement, emitEvent: (event: SandboxAuditEvent) => void) {
		this.inner = inner;
		this.placement = placement;
		this.emitEvent = emitEvent;
	}

	get id(): string {
		return this.inner.id;
	}

	capabilities(): readonly string[] {
		return this.inner.capabilities();
	}

	async exec(request: SandboxExecRequest): Promise<SandboxExecResult> {
		this.#checkOperation("exec");
		const started = performance.now();
		try {
			const result = await this.inner.exec(request);
			this.#emitOperation("exec", "ok", started, {
				exitCode: result.exitCode,
				inputBytes: bytesOf(request.input),
				outputBytes: bytesOf(result.stdout) + bytesOf(result.stderr),
			});
			return { ...result, backend: this.placement.backend, durationMs: performance.now() - started };
		} catch (error) {
			this.#emitError("exec", started, error);
			throw error;
		}
	}

	async readFile(path: string): Promise<Uint8Array> {
		this.#checkOperation("file.read");
		const started = performance.now();
		try {
			const result = await this.inner.readFile(path);
			this.#emitOperation("file.read", "ok", started, { outputBytes: result.byteLength });
			return result;
		} catch (error) {
			this.#emitError("file.read", started, error);
			throw error;
		}
	}

	async writeFile(path: string, data: Uint8Array | string): Promise<void> {
		this.#checkOperation("file.write");
		const started = performance.now();
		try {
			await this.inner.writeFile(path, data);
			this.#emitOperation("file.write", "ok", started, { inputBytes: bytesOf(data) });
		} catch (error) {
			this.#emitError("file.write", started, error);
			throw error;
		}
	}

	async snapshot(): Promise<SandboxSnapshotReference> {
		this.#checkOperation("snapshot");
		const started = performance.now();
		try {
			const result = await this.inner.snapshot();
			this.#emitOperation("snapshot", "ok", started, { outputBytes: result.bytes });
			return { ...result, schemaVersion: SANDBOX_SCHEMA_VERSION, backend: this.placement.backend, sandboxId: this.id, createdAt: new Date().toISOString() };
		} catch (error) {
			this.#emitError("snapshot", started, error);
			throw error;
		}
	}

	async close(): Promise<void> {
		if (this.#closed) return;
		this.#closed = true;
		const started = performance.now();
		try {
			await this.inner.close();
			this.#emitClose("ok", started);
		} catch (error) {
			const detail = eventError(error);
			this.#emitClose("error", started, { code: detail.code, message: detail.message });
			throw error;
		}
	}

	#checkOperation(capability: SandboxOperation): void {
		if (this.#closed) {
			const error = new SandboxClosedError(this.placement.backend);
			this.#emitOperation(capability, "error", performance.now(), { code: error.code, message: error.message });
			throw error;
		}
		if (!this.capabilities().includes(capability)) {
			const error = new SandboxUnsupportedError(this.placement.backend, capability);
			this.#emitOperation(capability, "unsupported", performance.now(), { code: error.code, message: error.message });
			throw error;
		}
	}

	#baseEvent(): Pick<SandboxAuditEvent, "at" | "backend" | "remote" | "sandboxId"> {
		return { at: new Date().toISOString(), backend: this.placement.backend, remote: this.placement.remote, sandboxId: this.id };
	}

	#emitOperation(operation: SandboxOperation, status: "ok" | "error" | "unsupported", started: number, fields: Partial<SandboxAuditEvent> = {}): void {
		this.emitEvent({ type: "operation", ...this.#baseEvent(), operation, status, durationMs: performance.now() - started, ...fields });
	}

	#emitError(operation: SandboxOperation, started: number, error: unknown): void {
		const detail = eventError(error);
		this.#emitOperation(operation, "error", started, { code: detail.code, message: detail.message });
	}

	#emitClose(status: "ok" | "error", started: number, fields: Partial<SandboxAuditEvent> = {}): void {
		this.emitEvent({ type: "close", ...this.#baseEvent(), status, durationMs: performance.now() - started, ...fields });
	}
}


function placementReason(remoteAutomatic: boolean, backend: string | undefined, placement: SandboxPlacementMode): string {
	if (remoteAutomatic) return "automatic remote fallback";
	if (backend) return "explicit backend";
	return `${placement} placement`;
}

/** Explicit local/remote placement over a preference-ordered provider list. */
export class SandboxRouter {
	#providers: SandboxProvider[];
	#onEvent: ((event: SandboxAuditEvent) => void) | undefined;
	constructor(opts: { providers: readonly SandboxProvider[]; onEvent?: (event: SandboxAuditEvent) => void }) {
		if (!opts.providers.length) throw new TypeError("SandboxRouter needs at least one provider");
		const names = new Set<string>();
		for (const provider of opts.providers) {
			if (!provider.name) throw new TypeError("sandbox provider name must not be empty");
			if (names.has(provider.name)) throw new TypeError(`duplicate sandbox provider ${provider.name}`);
			names.add(provider.name);
			capabilityList(provider.capabilities());
		}
		this.#providers = [...opts.providers];
		this.#onEvent = opts.onEvent;
	}

	async start(request: SandboxStartRequest = {}): Promise<RoutedSandboxInstance> {
		const required = capabilityList(request.requiredCapabilities);
		if (request.architecture) required.push(`linux.${request.architecture}`);
		const placement = request.placement ?? "auto";
		const attempts: Array<Record<string, unknown>> = [];
		const candidates = this.#providers.filter((provider) => {
			if (request.backend) return provider.name === request.backend;
			if (placement === "local") return !provider.remote;
			if (placement === "remote") return provider.remote;
			return true;
		});
		const ordered = placement !== "auto" || request.backend ? candidates : [...candidates.filter((p) => !p.remote), ...candidates.filter((p) => p.remote)];
		for (const provider of ordered) {
			const missing = required.filter((cap) => !provider.capabilities().includes(cap));
			if (missing.length) {
				attempts.push({ backend: provider.name, remote: provider.remote, missingCapabilities: missing });
				continue;
			}
			const remoteAutomatic = provider.remote && placement === "auto" && !request.backend;
			if (remoteAutomatic && !request.allowRemoteFallback) {
				attempts.push({ backend: provider.name, remote: true, skipped: "remote fallback requires allowRemoteFallback" });
				continue;
			}
			try {
				const inner = await provider.start(request);
				const missingInstance = required.filter((cap) => !inner.capabilities().includes(cap));
				if (missingInstance.length) {
					try {
						await inner.close();
					} catch {
						// The provider is already invalid; do not hide the contract error behind close.
					}
					throw new Error(`sandbox provider ${provider.name} returned an instance missing ${missingInstance.join(", ")}`);
				}
				const instancePlacement: SandboxPlacement = {
					backend: provider.name,
					remote: provider.remote,
					reason: request.reason ?? placementReason(remoteAutomatic, request.backend, placement),
					evidence: [...request.evidence ?? []],
					requiredCapabilities: Object.freeze([...required]),
				};
				const routed = new RoutedSandboxInstance(inner, instancePlacement, (event) => this.#emit(event));
				this.#emit({ type: "placement", at: new Date().toISOString(), backend: provider.name, remote: provider.remote, sandboxId: inner.id, reason: instancePlacement.reason, evidence: instancePlacement.evidence, status: "ok" });
				return routed;
			} catch (error) {
				const detail = eventError(error);
				attempts.push({ backend: provider.name, remote: provider.remote, error: detail.code, message: detail.message });
			}
		}
		const error = new SandboxPlacementError(`no sandbox provider can satisfy placement ${request.backend ?? placement}`, attempts);
		this.#emit({ type: "placement_failed", at: new Date().toISOString(), backend: request.backend ?? "auto", remote: placement === "remote", status: "error", code: error.code, message: error.message, evidence: [...request.evidence ?? []] });
		throw error;
	}

	#emit(event: SandboxAuditEvent): void {
		try {
			this.#onEvent?.(event);
		} catch {
			// Audit observation must not change sandbox behavior. The event stream is
			// caller-owned; a failing observer is not a sandbox failure.
		}
	}
}

/** The small kernel surface the local unkernel provider needs. */
export interface UnkernelSandboxKernel {
	exec(file: string, args?: readonly string[], opts?: {
		cwd?: string;
		env?: Record<string, string>;
		user?: string | number;
		input?: string | Uint8Array;
		maxBuffer?: number;
		signal?: AbortSignal;
	}): Promise<{ exitCode: number | null; signal: number | null; stdout: string; stderr: string }>;
	stop(result?: { code?: number; reason?: string }): Promise<unknown>;
}

class UnkernelSandbox implements SandboxInstance {
	static #next = 0;
	readonly id = `unkernel-local-${++UnkernelSandbox.#next}`;
	#closed = false;
	private readonly kernel: UnkernelSandboxKernel;
	private readonly caps: readonly string[];
	constructor(kernel: UnkernelSandboxKernel, caps: readonly string[]) {
		this.kernel = kernel;
		this.caps = caps;
	}

	capabilities(): readonly string[] {
		return this.caps;
	}

	async exec(request: SandboxExecRequest): Promise<Omit<SandboxExecResult, "backend" | "durationMs">> {
		if (this.#closed) throw new SandboxClosedError("unkernel-local");
		const result = await this.kernel.exec(request.file, request.args, {
			...(request.cwd !== undefined ? { cwd: request.cwd } : {}),
			...(request.env !== undefined ? { env: request.env } : {}),
			...(request.user !== undefined ? { user: request.user } : {}),
			...(request.input !== undefined ? { input: request.input } : {}),
			...(request.maxOutputBytes !== undefined ? { maxBuffer: request.maxOutputBytes } : {}),
			...(request.signal !== undefined ? { signal: request.signal } : {}),
		});
		return { exitCode: result.exitCode, signal: result.signal, stdout: result.stdout, stderr: result.stderr };
	}

	async readFile(): Promise<Uint8Array> {
		throw new SandboxUnsupportedError("unkernel-local", "file.read");
	}

	async writeFile(): Promise<void> {
		throw new SandboxUnsupportedError("unkernel-local", "file.write");
	}

	async snapshot(): Promise<Omit<SandboxSnapshotReference, "schemaVersion" | "backend" | "sandboxId" | "createdAt">> {
		throw new SandboxUnsupportedError("unkernel-local", "snapshot");
	}

	async close(): Promise<void> {
		if (this.#closed) return;
		this.#closed = true;
		await this.kernel.stop({ code: 0, reason: "sandbox closed" });
	}
}

/** Local provider over an already configured unkernel kernel factory. It cannot widen the kernel's owner-fixed devices or network. */
export class UnkernelSandboxProvider implements SandboxProvider {
	readonly name: string;
	readonly remote = false;
	#startKernel: () => Promise<UnkernelSandboxKernel> | UnkernelSandboxKernel;
	#capabilities: readonly string[];
	constructor(opts: { startKernel: () => Promise<UnkernelSandboxKernel> | UnkernelSandboxKernel; name?: string; capabilities?: readonly string[] }) {
		this.name = opts.name ?? "unkernel-local";
		this.#startKernel = opts.startKernel;
		this.#capabilities = Object.freeze(capabilityList(opts.capabilities ?? [SANDBOX_CAPABILITY.Exec, SANDBOX_CAPABILITY.LinuxAarch64]));
	}

	capabilities(): readonly string[] {
		return this.#capabilities;
	}

	async start(): Promise<SandboxInstance> {
		return new UnkernelSandbox(await this.#startKernel(), this.#capabilities);
	}
}

/** A callback/manual provider for contract tests and application-owned adapters. */
export class ManualSandboxProvider implements SandboxProvider {
	readonly name: string;
	readonly remote: boolean;
	#capabilities: readonly string[];
	#start: () => Promise<SandboxInstance> | SandboxInstance;
	constructor(opts: { name: string; remote?: boolean; capabilities: readonly string[]; start: () => Promise<SandboxInstance> | SandboxInstance }) {
		this.name = opts.name;
		this.remote = opts.remote ?? false;
		this.#capabilities = Object.freeze(capabilityList(opts.capabilities));
		this.#start = opts.start;
	}

	capabilities(): readonly string[] {
		return this.#capabilities;
	}

	async start(): Promise<SandboxInstance> {
		return this.#start();
	}
}

/** A minimal mutable instance useful in provider contract tests. */
export class MemorySandboxInstance implements SandboxInstance {
	#closed = false;
	readonly files = new Map<string, Uint8Array>();
	readonly execs: SandboxExecRequest[] = [];
	readonly id: string;
	private readonly caps: readonly string[];
	private readonly execResult?: Partial<Omit<SandboxExecResult, "backend" | "durationMs">>;
	constructor(id: string, caps: readonly string[], execResult?: Partial<Omit<SandboxExecResult, "backend" | "durationMs">>) {
		this.id = id;
		this.caps = caps;
		this.execResult = execResult;
	}

	capabilities(): readonly string[] {
		return this.caps;
	}

	async exec(request: SandboxExecRequest): Promise<Omit<SandboxExecResult, "backend" | "durationMs">> {
		if (this.#closed) throw new SandboxClosedError(this.id);
		this.execs.push({ ...request, args: [...request.args ?? []] });
		return {
			exitCode: this.execResult?.exitCode ?? 0,
			signal: this.execResult?.signal ?? null,
			stdout: this.execResult?.stdout ?? "",
			stderr: this.execResult?.stderr ?? "",
		};
	}

	async readFile(path: string): Promise<Uint8Array> {
		if (this.#closed) throw new SandboxClosedError(this.id);
		const data = this.files.get(path);
		if (!data) throw new Error(`no such file: ${path}`);
		return data.slice();
	}

	async writeFile(path: string, data: Uint8Array | string): Promise<void> {
		if (this.#closed) throw new SandboxClosedError(this.id);
		this.files.set(path, typeof data === "string" ? textEncoder.encode(data) : data.slice());
	}

	async snapshot(): Promise<Omit<SandboxSnapshotReference, "schemaVersion" | "backend" | "sandboxId" | "createdAt">> {
		if (this.#closed) throw new SandboxClosedError(this.id);
		return { reference: `memory:${this.id}`, bytes: [...this.files.values()].reduce((n, data) => n + data.byteLength, 0) };
	}

	async close(): Promise<void> {
		this.#closed = true;
	}
}
