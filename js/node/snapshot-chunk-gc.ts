// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Garbage collection for the CLI's content-addressed snapshot directories.
// Reachability is intentionally small and auditable: the immutable manifests
// named by latest and by explicit --keep keys, plus the memory, input and
// forked-disk overlay objects those manifests name. Everything else is collectable only while the store
// lock is held, so a concurrent writer cannot publish objects after the scan.

import { readdir, readFile, rm, rmdir, stat } from "node:fs/promises";
import { join } from "node:path";
import type { Dirent } from "node:fs";
import { ChunkStore, validChunkKey } from "../core/chunk-store.ts";
import { validateSnapshotChunkManifest } from "../core/chunk-store-snapshot.ts";
import { FileChunkStoreBackend } from "./chunk-store-file.ts";
import { acquireCliSnapshotLock } from "./snapshot-chunk-lock.ts";

const HEX2 = /^[0-9a-f]{2}$/;
const HEX62 = /^[0-9a-f]{62}$/;
const LATEST_TMP = /^(?:latest\..+|\.lock-.+)\.tmp$/;
const CHUNK_TMP = /^\..+\.tmp$/;

interface StoreEntry {
	key: string;
	path: string;
	bytes: number;
	fanout: string;
}

interface ScanResult {
	entries: StoreEntry[];
	tempFiles: Array<{ path: string; bytes: number; fanout?: string }>;
	unknownEntries: number;
}

export interface CliSnapshotChunkGcOptions {
	/** Extra immutable manifest keys to keep in addition to latest. */
	keep?: string[];
	/** Scan and report without deleting. */
	dryRun?: boolean;
	/** Override an existing lock. Dangerous unless the caller has verified that its owner is gone. */
	forceLock?: boolean;
}

export interface CliSnapshotChunkGcResult {
	schemaVersion: 1;
	dir: string;
	dryRun: boolean;
	lockForced: boolean;
	roots: string[];
	chunksBefore: number;
	bytesBefore: number;
	chunksKept: number;
	bytesKept: number;
	unreachableChunks: number;
	unreachableBytes: number;
	chunksDeleted: number;
	bytesDeleted: number;
	tempFiles: number;
	tempBytes: number;
	tempFilesDeleted: number;
	tempBytesDeleted: number;
	directoriesRemoved: number;
	unknownEntries: number;
	durationMs: number;
}

async function scanStore(dir: string): Promise<ScanResult> {
	const entries: StoreEntry[] = [];
	const tempFiles: ScanResult["tempFiles"] = [];
	let unknownEntries = 0;
	let top: Dirent[];
	try {
		top = await readdir(dir, { withFileTypes: true });
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") throw new Error(`${dir}: no such snapshot chunk store`);
		throw error;
	}
	for (const outer of top) {
		if (outer.isFile() && outer.name === "latest") continue;
		if (outer.isFile() && outer.name === "lock") continue;
		if (outer.isFile() && LATEST_TMP.test(outer.name)) {
			tempFiles.push({ path: join(dir, outer.name), bytes: (await stat(join(dir, outer.name))).size });
			continue;
		}
		if (!outer.isDirectory() || !HEX2.test(outer.name)) {
			unknownEntries++;
			continue;
		}
		const fanout = join(dir, outer.name);
		for (const inner of await readdir(fanout, { withFileTypes: true })) {
			const path = join(fanout, inner.name);
			if (inner.isFile() && HEX62.test(inner.name)) {
				entries.push({ key: `sha256:${outer.name}${inner.name}`, path, bytes: (await stat(path)).size, fanout });
			} else if (inner.isFile() && CHUNK_TMP.test(inner.name)) {
				tempFiles.push({ path, bytes: (await stat(path)).size, fanout });
			} else {
				unknownEntries++;
			}
		}
	}
	return { entries, tempFiles, unknownEntries };
}

async function readLatestKey(dir: string): Promise<string | undefined> {
	let text: string;
	try {
		text = await readFile(join(dir, "latest"), "utf8");
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
		throw error;
	}
	const key = text.trim();
	if (!validChunkKey(key)) throw new Error(`${dir}: latest does not contain one valid sha256 chunk-manifest key`);
	return key;
}

async function reachableKeys(store: ChunkStore, roots: string[]): Promise<Set<string>> {
	const reachable = new Set<string>();
	for (const root of roots) {
		if (!validChunkKey(root)) throw new Error(`invalid snapshot chunk-manifest key ${JSON.stringify(root)}`);
		reachable.add(root);
		const encoded = await store.get(root);
		if (!encoded) throw new Error(`snapshot chunk store is missing root manifest ${root}`);
		let parsed: unknown;
		try {
			parsed = JSON.parse(new TextDecoder().decode(encoded));
		} catch {
			throw new Error(`snapshot chunk root ${root} is not JSON`);
		}
		const manifest = validateSnapshotChunkManifest(parsed);
		if (manifest.inputKey) reachable.add(manifest.inputKey);
		for (const chunk of manifest.chunks) reachable.add(chunk.key);
		for (const disk of manifest.disks) if (disk.overlayKey) reachable.add(disk.overlayKey);
	}
	return reachable;
}

/**
 * Collect objects unreachable from latest and the explicit keep keys. The
 * caller can inspect `unknownEntries`; unknown files are never removed.
 */
export async function collectCliSnapshotChunkGarbage(dir: string, options: CliSnapshotChunkGcOptions = {}): Promise<CliSnapshotChunkGcResult> {
	const started = performance.now();
	try {
		if (!(await stat(dir)).isDirectory()) throw new Error(`${dir}: not a directory`);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") throw new Error(`${dir}: no such snapshot chunk store`);
		throw error;
	}
	const lock = await acquireCliSnapshotLock(dir, "gc", { force: options.forceLock });
	try {
		const scan = await scanStore(dir);
		const roots: string[] = [];
		const latest = await readLatestKey(dir);
		if (latest) roots.push(latest);
		for (const key of options.keep ?? []) {
			if (!validChunkKey(key)) throw new Error(`invalid --keep snapshot chunk-manifest key ${JSON.stringify(key)}`);
			if (!roots.includes(key)) roots.push(key);
		}
		if (!roots.length) throw new Error(`${dir}: no latest snapshot and no --keep manifest key; refusing to collect every object`);
		const store = new ChunkStore(new FileChunkStoreBackend(dir, "cli-snapshot-chunks", { sync: true }));
		const reachable = await reachableKeys(store, roots);
		let chunksBefore = 0, bytesBefore = 0, chunksKept = 0, bytesKept = 0;
		const garbage: StoreEntry[] = [];
		for (const entry of scan.entries) {
			chunksBefore++;
			bytesBefore += entry.bytes;
			if (reachable.has(entry.key)) {
				chunksKept++;
				bytesKept += entry.bytes;
			} else {
				garbage.push(entry);
			}
		}
		const unreachableBytes = garbage.reduce((sum, entry) => sum + entry.bytes, 0);
		const tempBytes = scan.tempFiles.reduce((sum, entry) => sum + entry.bytes, 0);
		let chunksDeleted = 0, bytesDeleted = 0, tempFilesDeleted = 0, tempBytesDeleted = 0, directoriesRemoved = 0;
		if (!options.dryRun) {
			const fanouts = new Set<string>();
			for (const entry of garbage) {
				await rm(entry.path, { force: true });
				fanouts.add(entry.fanout);
				chunksDeleted++;
				bytesDeleted += entry.bytes;
			}
			for (const file of scan.tempFiles) {
				await rm(file.path, { force: true });
				if (file.fanout) fanouts.add(file.fanout);
				tempFilesDeleted++;
				tempBytesDeleted += file.bytes;
			}
			for (const fanout of fanouts) {
				try {
					if (!(await readdir(fanout)).length) {
						await rmdir(fanout);
						directoriesRemoved++;
					}
				} catch (error) {
					if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
				}
			}
		}
		return {
			schemaVersion: 1,
			dir,
			dryRun: !!options.dryRun,
			lockForced: !!options.forceLock,
			roots,
			chunksBefore,
			bytesBefore,
			chunksKept,
			bytesKept,
			unreachableChunks: garbage.length,
			unreachableBytes,
			chunksDeleted,
			bytesDeleted,
			tempFiles: scan.tempFiles.length,
			tempBytes,
			tempFilesDeleted,
			tempBytesDeleted,
			directoriesRemoved,
			unknownEntries: scan.unknownEntries,
			durationMs: Math.round((performance.now() - started) * 1000) / 1000,
		};
	} finally {
		await lock.release();
	}
}
