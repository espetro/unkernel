// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Mutual exclusion for a CLI chunk-snapshot directory. The lock is a small
// atomically created file: writers and garbage collection cannot overlap,
// while a dead owner's lock is removed only when its recorded pid
// is gone on the same host. A corrupt or ambiguous lock fails closed and
// needs manual removal after the caller verifies that no writer is active.

import { randomUUID } from "node:crypto";
import { link, mkdir, open, readFile, rm, type FileHandle } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import { syncDirectory } from "./file-sync.ts";

export const CLI_SNAPSHOT_LOCK_FILE = "lock";

export class CliSnapshotLockError extends Error {
	override name = "CliSnapshotLockError";
}

export interface CliSnapshotLock {
	readonly path: string;
	release(): Promise<void>;
}

function pidAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === "EPERM";
	}
}

function lockMessage(value: unknown): string {
	if (!value || typeof value !== "object" || Array.isArray(value)) return "an unreadable owner record";
	const record = value as Record<string, unknown>;
	if (typeof record.operation !== "string" || typeof record.pid !== "number") return "an unreadable owner record";
	return `${record.operation} pid ${record.pid} since ${String(record.createdAt ?? "an unknown time")}`;
}

async function syncLockDirectory(dir: string): Promise<void> {
	try {
		await syncDirectory(dir);
	} catch {
		// The lock still orders live processes when directory durability is unavailable.
	}
}

async function readLockOwner(path: string): Promise<Record<string, unknown> | undefined> {
	try {
		const parsed: unknown = JSON.parse(await readFile(path, "utf8"));
		return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : undefined;
	} catch {
		return undefined;
	}
}

/** Acquire the directory lock, or reject without changing any snapshot content. */
export async function acquireCliSnapshotLock(dir: string, operation: "write" | "gc", options: { force?: boolean } = {}): Promise<CliSnapshotLock> {
	await mkdir(dir, { recursive: true });
	const path = join(dir, CLI_SNAPSHOT_LOCK_FILE);
	const owner = {
		schemaVersion: 1,
		operation,
		pid: process.pid,
		host: hostname(),
		id: randomUUID(),
		createdAt: new Date().toISOString(),
	};
	for (let attempt = 0; attempt < 3; attempt++) {
		const tmp = join(dir, `.lock-${owner.id}.tmp`);
		let handle: FileHandle;
		try {
			handle = await open(tmp, "wx");
			try {
				await handle.writeFile(`${JSON.stringify(owner)}\n`);
				await handle.sync();
			} finally {
				await handle.close();
			}
			await link(tmp, path);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
			const existing = await readLockOwner(path);
			const stale = existing?.schemaVersion === 1 && existing.host === hostname() && typeof existing.pid === "number" && existing.pid !== process.pid && !pidAlive(existing.pid);
			if (!stale && !options.force) {
				throw new CliSnapshotLockError(`${dir}: snapshot chunk store is locked by ${lockMessage(existing)}; remove ${path} only after verifying that no writer or garbage collection is active`);
			}
			await rm(path, { force: true });
			await syncLockDirectory(dir);
			continue;
		} finally {
			await rm(tmp, { force: true });
		}
		await syncLockDirectory(dir);
		let released = false;
		return {
			path,
			release: async () => {
				if (released) return;
				released = true;
				if ((await readLockOwner(path))?.id === owner.id) await rm(path, { force: true });
				await syncLockDirectory(dir);
			},
		};
	}
	throw new CliSnapshotLockError(`${dir}: could not acquire the snapshot chunk-store lock`);
}
