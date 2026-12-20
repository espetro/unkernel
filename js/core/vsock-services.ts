// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Snapshot-aware host services on vsock. A service is not checkpointed:
// the contract is for services whose own state is externally durable (or
// serializable to JSON) and whose quiet wire session can be kept. The
// service decides when it is quiet; arbitrary host-side wasm instances,
// processes, sockets and opaque caches remain outside machine snapshots.

import { saveVsockConnection, VsockHost, type Vsock, type VsockConnection, type VsockConnSnapshot } from "./vsock.ts";
import type { MaybePromise } from "./block.ts";

/** One service as a machine snapshot keeps it. `state` must survive JSON encoding. */
export interface VsockServiceSnapshot {
	name: string;
	version: number;
	state?: unknown;
}

/** The surface a snapshot-aware host service gets. */
export interface VsockSnapshotServiceContext {
	/** The machine's host-side vsock end. */
	readonly vsock: Vsock;
	/**
	 * Save a quiet connection, or why it cannot be saved now. Call this
	 * while the service's save() runs and keep the result in its state; the
	 * table uses it to learn which kernel connection to keep.
	 */
	saveConnection(conn: VsockConnection): VsockConnSnapshot | string;
	/** A restore, before the kernel runs: take over a saved connection. */
	adoptConnection(conn: VsockConnSnapshot): VsockConnection;
}

/**
 * A host service that participates in machine snapshots. start() is called
 * once with no state at boot, or with the service's saved state before a
 * restore runs the kernel. snapshotPause() runs before the kernel parks and
 * must stop host-initiated writes and external side effects; existing work
 * may finish, and busy() reports it. busy() and save() then run together at
 * the snapshot point and must be synchronous; save() must return
 * JSON-compatible state. snapshotResume() runs when the attempt ends.
 */
export interface VsockSnapshotService {
	readonly name: string;
	readonly version: number;
	start(ctx: VsockSnapshotServiceContext, state?: unknown): MaybePromise<void>;
	/** Why the service cannot be saved now, or undefined/"" when quiet. */
	busy(): string | undefined;
	/** JSON-compatible service state, including connections saved through ctx.saveConnection(). */
	save(): unknown;
	/**
	 * Stop host-initiated writes and external side effects before a snapshot
	 * is asked. Existing work may finish; busy() reports it until it has.
	 * Needed because the kernel may wait at its consistent point while a
	 * commit is stored. Purely request-driven services can use an empty hook.
	 */
	snapshotPause?(): void;
	/** Resume after the snapshot attempt ends, whether it succeeded or not. */
	snapshotResume?(): void;
	close?(): void;
}

function jsonClone(value: unknown, service: string, path = "state", seen = new Set<object>()): unknown {
	if (value === null || typeof value === "string" || typeof value === "boolean") return value;
	if (typeof value === "number") {
		if (!Number.isFinite(value)) throw new Error(`vsock service ${service}: ${path} is not finite JSON`);
		return value;
	}
	if (Array.isArray(value)) {
		if (seen.has(value)) throw new Error(`vsock service ${service}: ${path} is cyclic`);
		seen.add(value);
		const out = value.map((item, i) => jsonClone(item, service, `${path}[${i}]`, seen));
		seen.delete(value);
		return out;
	}
	if (typeof value === "object") {
		const proto = Object.getPrototypeOf(value);
		if (proto !== Object.prototype && proto !== null) throw new Error(`vsock service ${service}: ${path} is not a plain JSON object`);
		if (seen.has(value)) throw new Error(`vsock service ${service}: ${path} is cyclic`);
		seen.add(value);
		const out: Record<string, unknown> = {};
		for (const [key, item] of Object.entries(value as Record<string, unknown>)) out[key] = jsonClone(item, service, `${path}.${key}`, seen);
		seen.delete(value);
		return out;
	}
	throw new Error(`vsock service ${service}: ${path} is not JSON-compatible`);
}

class ServiceContext implements VsockSnapshotServiceContext {
	readonly vsock: Vsock;
	#host: VsockHost;
	#adopted: Set<string>;
	#saving: Set<string> | undefined;

	constructor(vsock: Vsock, adopted: Set<string>) {
		this.vsock = vsock;
		if (!(vsock instanceof VsockHost)) throw new Error("snapshot-aware host services need this instance's vsock host");
		this.#host = vsock;
		this.#adopted = adopted;
	}

	saveConnection(conn: VsockConnection): VsockConnSnapshot | string {
		const saved = saveVsockConnection(conn, this.#host);
		if (typeof saved !== "string") this.#saving?.add(`${saved.remotePort}:${saved.localPort}`);
		return saved;
	}

	adoptConnection(saved: VsockConnSnapshot): VsockConnection {
		const conn = this.#host.adopt(saved);
		this.#adopted.add(`${saved.remotePort}:${saved.localPort}`);
		return conn;
	}

	saveKeys<T>(fn: () => T): { value: T; keys: Set<string> } {
		const keys = new Set<string>();
		const previous = this.#saving;
		this.#saving = keys;
		try {
			return { value: fn(), keys };
		} finally {
			this.#saving = previous;
		}
	}
}

/** The snapshot-aware services of one machine. */
export class VsockServiceTable {
	#vsock: Vsock;
	#services: VsockSnapshotService[];
	#byName = new Map<string, VsockSnapshotService>();
	#contexts = new Map<string, ServiceContext>();
	#started = false;
	#pauseDepth = 0;

	constructor(vsock: Vsock | undefined, services: readonly VsockSnapshotService[] = []) {
		this.#vsock = vsock as Vsock;
		this.#services = [...services];
		for (const s of this.#services) {
			if (!s || typeof s !== "object") throw new TypeError("vsockServices entries must be service objects");
			if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(s.name)) throw new Error(`vsock service ${String(s.name)}: the name must be 1-63 letters, digits, dots, underscores or dashes`);
			if (!Number.isInteger(s.version) || s.version < 0) throw new Error(`vsock service ${s.name}: the version must be a nonnegative integer`);
			if (typeof s.start !== "function" || typeof s.busy !== "function" || typeof s.save !== "function")
				throw new TypeError(`vsock service ${s.name}: start(), busy() and save() are required`);
			if (this.#byName.has(s.name)) throw new Error(`vsock service ${s.name}: duplicate service name`);
			this.#byName.set(s.name, s);
		}
		if (this.#services.length && !vsock) throw new Error("createKernel({ vsockServices }) needs the vsock device; it was turned off (vsock: false)");
	}

	get count(): number {
		return this.#services.length;
	}

	#context(service: VsockSnapshotService, adopted: Set<string>): ServiceContext {
		let ctx = this.#contexts.get(service.name);
		if (!ctx) this.#contexts.set(service.name, ctx = new ServiceContext(this.#vsock, adopted));
		return ctx;
	}

	/** Start every service fresh (a normal boot). */
	async start(): Promise<void> {
		if (!this.#services.length || this.#started) return;
		const adopted = new Set<string>();
		for (const service of this.#services) {
			try {
				await service.start(this.#context(service, adopted));
			} catch (e) {
				throw new Error(`vsock service ${service.name}: ${(e as Error)?.message ?? e}`, { cause: e });
			}
		}
		this.#started = true;
	}

	/**
	 * Restore saved services before the kernel runs. Saved services missing
	 * here reject; services not in the snapshot start fresh. Returns the
	 * kernel connections to keep (`guestPort:hostPort`).
	 */
	async restore(saved: readonly VsockServiceSnapshot[] | undefined): Promise<Set<string>> {
		const keep = new Set<string>();
		if (!this.#services.length) {
			if (saved?.length) throw new Error(saved.length === 1 ? `host service ${saved[0]!.name} is missing` : `host services are missing (${saved.map((s) => s.name).join(", ")})`);
			return keep;
		}
		if (this.#started) throw new Error("vsock services are already started");
		if (saved !== undefined && !Array.isArray(saved)) throw new Error("host services in the snapshot are malformed");
		const seen = new Set<string>();
		for (const entry of saved ?? []) {
			if (!entry || typeof entry !== "object" || typeof entry.name !== "string" || !Number.isInteger(entry.version) || entry.version < 0)
				throw new Error("host services in the snapshot are malformed");
			const service = this.#byName.get(entry.name);
			if (!service) throw new Error(`host service ${entry.name} is missing`);
			if (service.version !== entry.version) throw new Error(`host service ${entry.name} is version ${service.version}, the snapshot has ${entry.version}`);
			seen.add(entry.name);
			try {
				await service.start(this.#context(service, keep), entry.state);
			} catch (e) {
				throw new Error(`vsock service ${entry.name}: ${(e as Error)?.message ?? e}`, { cause: e });
			}
		}
		for (const service of this.#services) if (!seen.has(service.name)) {
			try {
				await service.start(this.#context(service, keep));
			} catch (e) {
				throw new Error(`vsock service ${service.name}: ${(e as Error)?.message ?? e}`, { cause: e });
			}
		}
		this.#started = true;
		return keep;
	}

	/** Pause host-initiated service work before a snapshot attempt. Nested attempts share one pause. */
	snapshotPause(): void {
		if (!this.#services.length) return;
		if (this.#pauseDepth++ > 0) return;
		let paused = 0;
		try {
			for (const service of this.#services) {
				try {
					service.snapshotPause?.();
				} catch (e) {
					throw new Error(`vsock service ${service.name} snapshotPause: ${(e as Error)?.message ?? e}`, { cause: e });
				}
				paused++;
			}
		} catch (e) {
			for (const service of this.#services.slice(0, paused).reverse()) {
				try { service.snapshotResume?.(); } catch {}
			}
			this.#pauseDepth = 0;
			throw e;
		}
	}

	/** Resume after a snapshot attempt. */
	snapshotResume(): void {
		if (!this.#services.length || !this.#pauseDepth) return;
		if (--this.#pauseDepth > 0) return;
		for (const service of [...this.#services].reverse()) {
			try { service.snapshotResume?.(); } catch {}
		}
	}

	/** At the snapshot point: why a service cannot be saved now, or "". */
	busy(): string {
		if (!this.#started) return "";
		for (const service of this.#services) {
			let why: string | undefined;
			try {
				why = service.busy();
			} catch (e) {
				why = (e as Error)?.message ?? String(e);
			}
			if (why) return `host service ${service.name}: ${why}`;
		}
		return "";
	}

	/** At the snapshot point: the services and the connections their state saves. */
	save(): { services: VsockServiceSnapshot[]; keep: Set<string> } | undefined {
		if (!this.#started) return undefined;
		const services: VsockServiceSnapshot[] = [];
		const keep = new Set<string>();
		for (const service of this.#services) {
			const ctx = this.#contexts.get(service.name);
			if (!ctx) throw new Error(`vsock service ${service.name} is not started`);
			let saved: ReturnType<ServiceContext["saveKeys"]>;
			try {
				saved = ctx.saveKeys(() => service.save());
			} catch (e) {
				throw new Error(`vsock service ${service.name}: ${(e as Error)?.message ?? e}`, { cause: e });
			}
			for (const key of saved.keys) {
				if (keep.has(key)) throw new Error(`vsock connection ${key} is saved by more than one service`);
				keep.add(key);
			}
			// Snapshots encode as JSON. Validate and clone here so unsupported
			// state fails at the snapshot point rather than silently changing shape later.
			const state = saved.value === undefined ? undefined : jsonClone(saved.value, service.name);
			services.push({ name: service.name, version: service.version, ...(state === undefined ? {} : { state }) });
		}
		return { services, keep };
	}

	shutdown(): void {
		for (const service of this.#services) {
			try { service.close?.(); } catch {}
		}
		this.#started = false;
	}
}
