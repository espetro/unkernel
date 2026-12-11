// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Advisory single-writer lock for a file overlay generation catalog. The
// atomic lock directory gives mutual exclusion between cooperating processes;
// owner metadata plus a heartbeat lets a later process reclaim the lock after
// a crash, a killed worker or a power loss. Every catalog mutation checks the
// lock token again before writing, so losing a race to a reclaimer fails
// closed instead of silently continuing as a second writer.

import { randomUUID } from "node:crypto";
import { readFileSync, rmSync } from "node:fs";
import { mkdir, readFile, rename, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { threadId } from "node:worker_threads";
import { writeFileSyncing } from "./file-sync.ts";

const LOCK_DIR = ".lock";
const OWNER = "owner.json";
const SCHEMA_VERSION = 1;
const HEARTBEAT_MS = 5_000;
const DEFAULT_STALE_MS = 30_000;
const POLL_MS = 25;

interface OwnerMeta {
	schemaVersion: typeof SCHEMA_VERSION;
	token: string;
	pid: number;
	threadId: number;
	createdAt: string;
	heartbeatAt: string;
	bootId?: string;
	processStart?: string;
}

export interface FileOverlayGenerationCatalogLock {
	/** Catalog root directory this lock belongs to. */
	readonly rootDir: string;
	/** Unique ownership token checked before protected writes. */
	readonly token: string;
	/** Throw when this lock has been released, reclaimed or replaced. */
	assertOwner(): Promise<void>;
	/** Release ownership. Releasing twice is a no-op. */
	release(): Promise<void>;
}

export class FileOverlayGenerationLockError extends Error {
	readonly code = "ELOCKED";

	constructor(message: string) {
		super(message);
		this.name = "FileOverlayGenerationLockError";
	}
}

function invalid(message: string): Error {
	return new Error(`invalid file overlay generation lock: ${message}`);
}

function lockDir(rootDir: string): string {
	return join(rootDir, LOCK_DIR);
}

function ownerPath(rootDir: string): string {
	return join(lockDir(rootDir), OWNER);
}

function isEnoent(error: unknown): boolean {
	return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";
}

function isEexist(error: unknown): boolean {
	return typeof error === "object" && error !== null && "code" in error && error.code === "EEXIST";
}

function parseOwner(input: unknown): OwnerMeta {
	if (!input || typeof input !== "object") throw invalid("owner metadata is not an object");
	const meta = input as Record<string, unknown>;
	for (const key of Object.keys(meta)) if (!["schemaVersion", "token", "pid", "threadId", "createdAt", "heartbeatAt", "bootId", "processStart"].includes(key)) throw invalid(`unknown owner metadata field ${key}`);
	if (meta.schemaVersion !== SCHEMA_VERSION) throw invalid(`unsupported schemaVersion ${String(meta.schemaVersion)}`);
	if (typeof meta.token !== "string" || !meta.token) throw invalid("owner token is invalid");
	if (!Number.isSafeInteger(meta.pid) || (meta.pid as number) <= 0 || !Number.isSafeInteger(meta.threadId) || (meta.threadId as number) < 0) throw invalid("owner pid or threadId is invalid");
	if (typeof meta.createdAt !== "string" || typeof meta.heartbeatAt !== "string") throw invalid("owner timestamps are invalid");
	if (meta.bootId !== undefined && typeof meta.bootId !== "string") throw invalid("owner bootId is invalid");
	if (meta.processStart !== undefined && typeof meta.processStart !== "string") throw invalid("owner processStart is invalid");
	return meta as unknown as OwnerMeta;
}

async function readOwner(rootDir: string): Promise<OwnerMeta | undefined> {
	try {
		return parseOwner(JSON.parse(await readFile(ownerPath(rootDir), "utf8")));
	} catch (error) {
		if (isEnoent(error)) return undefined;
		throw error;
	}
}

async function writeOwner(rootDir: string, meta: OwnerMeta): Promise<void> {
	const dir = lockDir(rootDir);
	const tmp = join(dir, `.${randomUUID()}.tmp`);
	try {
		// Lock metadata is not data: a power loss may lose or resurrect a lock,
		// and staleness recovery handles either shape. Do not pay data-durability
		// fsyncs for a coordination file.
		await writeFileSyncing(tmp, `${JSON.stringify(meta)}\n`, false);
		await rename(tmp, join(dir, OWNER));
	} finally {
		await rm(tmp, { force: true });
	}
}

interface LinuxIdentity {
	bootId: string;
	processStart: string;
	state: string;
}

async function linuxIdentity(pid: number): Promise<LinuxIdentity | undefined> {
	try {
		const [boot, proc] = await Promise.all([
			readFile("/proc/sys/kernel/random/boot_id", "utf8"),
			readFile(`/proc/${pid}/stat`, "utf8"),
		]);
		const close = proc.lastIndexOf(")");
		if (close < 0) return undefined;
		const fields = proc.slice(close + 2).trim().split(/\s+/);
		// After the parenthesized command, field 0 is state (proc field 3);
		// field 19 is starttime (proc field 22), in clock ticks since boot.
		if (fields.length <= 19 || !/^\d+$/.test(fields[19]!)) return undefined;
		return { bootId: boot.trim(), processStart: fields[19]!, state: fields[0]! };
	} catch {
		return undefined;
	}
}

function processExists(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		if (typeof error === "object" && error !== null && "code" in error && error.code === "ESRCH") return false;
		// EPERM still means the process exists. Other errors are conservative.
		return true;
	}
}

async function ownerProcessAlive(meta: OwnerMeta): Promise<boolean> {
	if (!processExists(meta.pid)) return false;
	if (meta.bootId === undefined || meta.processStart === undefined) return true;
	const now = await linuxIdentity(meta.pid);
	if (!now) return true; // /proc unavailable or unreadable: do not guess stale.
	if (now.bootId !== meta.bootId || now.processStart !== meta.processStart) return false;
	return now.state !== "Z" && now.state !== "X";
}

async function ownerFresh(meta: OwnerMeta | undefined, staleMs: number): Promise<boolean> {
	if (!meta) return false;
	if (!(await ownerProcessAlive(meta))) return false;
	const heartbeat = Date.parse(meta.heartbeatAt);
	if (!Number.isFinite(heartbeat)) return false;
	return Date.now() - heartbeat <= staleMs;
}

async function reclaim(rootDir: string): Promise<boolean> {
	const claim = join(rootDir, `.lock-reclaim-${randomUUID()}`);
	try {
		await rename(lockDir(rootDir), claim);
	} catch (error) {
		if (isEnoent(error)) return true;
		throw error;
	}
	await rm(claim, { recursive: true, force: true });
	return true;
}

function lockedMessage(meta: OwnerMeta | undefined): string {
	if (!meta) return "its owner metadata has not appeared";
	return `held by pid ${meta.pid}${meta.threadId ? ` worker ${meta.threadId}` : ""}, heartbeat ${meta.heartbeatAt}`;
}

interface RegisteredLock {
	rootDir: string;
	token: string;
}

const registered = new Set<RegisteredLock>();
let exitHook = false;

function releaseSync(rootDir: string, token: string): void {
	try {
		const meta = parseOwner(JSON.parse(readFileSync(ownerPath(rootDir), "utf8")));
		if (meta.token === token) rmSync(lockDir(rootDir), { recursive: true, force: true });
	} catch {}
}

function registerForExit(rootDir: string, token: string): RegisteredLock {
	if (!exitHook) {
		exitHook = true;
		process.on("exit", () => {
			for (const lock of registered) releaseSync(lock.rootDir, lock.token);
		});
	}
	const lock = { rootDir, token };
	registered.add(lock);
	return lock;
}

class CatalogLock implements FileOverlayGenerationCatalogLock {
	readonly rootDir: string;
	readonly token: string;
	#meta: OwnerMeta;
	#ino: number;
	#dev: number;
	#released = false;
	#lost: Error | undefined;
	#heartbeat: NodeJS.Timeout;
	#writing: Promise<void> = Promise.resolve();
	#exitRegistration: RegisteredLock;

	constructor(rootDir: string, meta: OwnerMeta, dev: number, ino: number) {
		this.rootDir = rootDir;
		this.token = meta.token;
		this.#meta = meta;
		this.#dev = dev;
		this.#ino = ino;
		this.#exitRegistration = registerForExit(rootDir, meta.token);
		this.#heartbeat = setInterval(() => this.#queueBeat(), HEARTBEAT_MS);
		this.#heartbeat.unref();
	}

	#queueBeat(): void {
		this.#writing = this.#writing.catch(() => {}).then(async () => {
			if (this.#released) return;
			try {
				const st = await stat(lockDir(this.rootDir));
				if (st.dev !== this.#dev || st.ino !== this.#ino) throw new FileOverlayGenerationLockError(`catalog lock ${this.rootDir} was replaced`);
				this.#meta = { ...this.#meta, heartbeatAt: new Date().toISOString() };
				await writeOwner(this.rootDir, this.#meta);
			} catch (error) {
				this.#lost = error instanceof Error ? error : new Error(String(error));
			}
		});
	}

	async assertOwner(): Promise<void> {
		if (this.#released) throw new FileOverlayGenerationLockError(`catalog lock ${this.rootDir} is released`);
		await this.#writing.catch(() => {});
		if (this.#lost) throw new FileOverlayGenerationLockError(`catalog lock ${this.rootDir} was lost: ${this.#lost.message}`);
		let st;
		try {
			st = await stat(lockDir(this.rootDir));
		} catch (error) {
			if (isEnoent(error)) throw new FileOverlayGenerationLockError(`catalog lock ${this.rootDir} was removed`);
			throw error;
		}
		if (st.dev !== this.#dev || st.ino !== this.#ino) throw new FileOverlayGenerationLockError(`catalog lock ${this.rootDir} was replaced`);
		const owner = await readOwner(this.rootDir);
		if (!owner || owner.token !== this.token) throw new FileOverlayGenerationLockError(`catalog lock ${this.rootDir} is owned by another writer`);
	}

	async release(): Promise<void> {
		if (this.#released) return;
		this.#released = true;
		clearInterval(this.#heartbeat);
		await this.#writing.catch(() => {});
		registered.delete(this.#exitRegistration);
		try {
			const owner = await readOwner(this.rootDir);
			if (!owner || owner.token !== this.token) return;
			await rm(lockDir(this.rootDir), { recursive: true, force: true });
		} catch (error) {
			if (!isEnoent(error)) throw error;
		}
	}
}

export interface LockFileOverlayGenerationCatalogOptions {
	/** Wait this long for a live lock to be released, default 0 (fail fast). */
	timeoutMs?: number;
	/** A live owner's heartbeat this old may be reclaimed, default 30 seconds. */
	staleMs?: number;
}

/**
 * Take the catalog's single-writer lock. The lock is advisory like flock(2):
 * callers using these APIs are serialized, while a writer bypassing them is
 * not. A process crash is reclaimed immediately when the platform can prove
 * the owner process is gone; otherwise the heartbeat becomes stale first.
 * Normal process exit removes the lock synchronously as a fallback. The owner
 * check is host-local: do not treat this as a network filesystem or
 * cross-container lock.
 */
export async function lockFileOverlayGenerationCatalog(rootDir: string, { timeoutMs = 0, staleMs = DEFAULT_STALE_MS }: LockFileOverlayGenerationCatalogOptions = {}): Promise<FileOverlayGenerationCatalogLock> {
	if (!Number.isFinite(timeoutMs) || timeoutMs < 0) throw invalid("timeoutMs is invalid");
	if (!Number.isFinite(staleMs) || staleMs < 1) throw invalid("staleMs is invalid");
	await mkdir(rootDir, { recursive: true });
	const deadline = Date.now() + timeoutMs;
	for (;;) {
		let lastOwner: OwnerMeta | undefined;
		try {
			await mkdir(lockDir(rootDir));
			const identity = await linuxIdentity(process.pid);
			const meta: OwnerMeta = {
				schemaVersion: SCHEMA_VERSION,
				token: randomUUID(),
				pid: process.pid,
				threadId,
				createdAt: new Date().toISOString(),
				heartbeatAt: new Date().toISOString(),
				...(identity ? { bootId: identity.bootId, processStart: identity.processStart } : {}),
			};
			try {
				await writeOwner(rootDir, meta);
				const st = await stat(lockDir(rootDir));
				return new CatalogLock(rootDir, meta, st.dev, st.ino);
			} catch (error) {
				await rm(lockDir(rootDir), { recursive: true, force: true });
				throw error;
			}
		} catch (error) {
			if (!isEexist(error)) throw error;
		}

		let live = false;
		try {
			lastOwner = await readOwner(rootDir);
			if (lastOwner) live = await ownerFresh(lastOwner, staleMs);
		} catch {
			// Corrupt owner metadata is not live evidence; it still needs the stale grace below.
			live = false;
		}
		if (!lastOwner) {
			const st = await stat(lockDir(rootDir)).catch(() => undefined);
			if (!st) continue;
			live = Date.now() - st.mtimeMs <= Math.max(1_000, staleMs);
		}
		if (!live && await reclaim(rootDir)) continue;
		if (Date.now() >= deadline) throw new FileOverlayGenerationLockError(`file overlay generation catalog ${rootDir} is locked: ${lockedMessage(lastOwner)}`);
		await new Promise((resolve) => setTimeout(resolve, POLL_MS));
	}
}
