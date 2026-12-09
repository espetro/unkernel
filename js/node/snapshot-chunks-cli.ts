// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// CLI-facing helpers for content-addressed snapshot checkpoints. latest is
// the only mutable file in the chunk-store directory and is replaced only
// after the complete manifest it names is durable. Writes hold the store
// lock so garbage collection cannot scan between chunk writes and that
// commit.

import { randomUUID } from "node:crypto";
import { renameSync, rmSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { ChunkStore } from "../core/chunk-store.ts";
import { readSnapshotChunks, writeSnapshotChunks, type SnapshotChunkCompression, type SnapshotChunkWriteResult } from "../core/chunk-store-snapshot.ts";
import type { KernelSnapshot } from "../core/snapshot.ts";
import { FileChunkStoreBackend } from "./chunk-store-file.ts";
import { syncDirectory, writeFileSyncing } from "./file-sync.ts";
import { acquireCliSnapshotLock } from "./snapshot-chunk-lock.ts";

function cliSnapshotStore(dir: string): ChunkStore {
	return new ChunkStore(new FileChunkStoreBackend(dir, "cli-snapshot-chunks", { sync: true }));
}

export interface CliSnapshotChunkWriteOptions {
	signal?: AbortSignal;
	compression?: SnapshotChunkCompression;
}

export async function writeCliSnapshotChunks(dir: string, snapshot: KernelSnapshot, options: CliSnapshotChunkWriteOptions = {}): Promise<SnapshotChunkWriteResult> {
	const lock = await acquireCliSnapshotLock(dir, "write");
	try {
		const result = await writeSnapshotChunks(cliSnapshotStore(dir), snapshot, { compression: options.compression });
		const signal = options.signal;
		// The caller may have given up while chunks were written. Those chunks are
		// harmless orphans until latest commits the snapshot as visible state.
		signal?.throwIfAborted();
		const latest = join(dir, "latest");
		const tmp = `${latest}.${randomUUID()}.tmp`;
		try {
			await writeFileSyncing(tmp, `${result.key}\n`, true);
			signal?.throwIfAborted();
			renameSync(tmp, latest);
			await syncDirectory(dir);
		} catch (error) {
			rmSync(tmp, { force: true });
			throw error;
		}
		return result;
	} finally {
		await lock.release();
	}
}

export async function readCliSnapshotChunks(dir: string, key?: string): Promise<KernelSnapshot> {
	const wanted = key ?? (await readFile(join(dir, "latest"), "utf8")).trim();
	if (!wanted) throw new Error("the latest snapshot key is empty");
	return readSnapshotChunks(cliSnapshotStore(dir), wanted);
}
