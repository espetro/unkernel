// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-backed ChunkStoreBackend for Node. Writes go to a temporary file in
// the destination directory and are renamed atomically, so a reader never
// sees a partial chunk. Keys remain in sha256:<hex> form and are split into
// one fanout directory by their first digest byte pair.

import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, readdir, rename, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { assertChunkKey, type ChunkStoreBackend, type ChunkStoreUsage } from "../core/chunk-store.ts";

function notFound(error: unknown): boolean {
	return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";
}

async function writeFileSyncing(path: string, data: Uint8Array, sync: boolean): Promise<void> {
	const handle = await open(path, "w");
	try {
		await handle.write(data);
		if (sync) await handle.sync();
	} finally {
		await handle.close();
	}
}

async function syncDirectory(dir: string): Promise<void> {
	const handle = await open(dir, "r");
	try {
		await handle.sync();
	} finally {
		await handle.close();
	}
}

export class FileChunkStoreBackend implements ChunkStoreBackend {
	readonly name: string;
	readonly dir: string;
	readonly sync: boolean;
	constructor(dir: string, name = "file-chunks", opts: { sync?: boolean } = {}) {
		this.dir = dir;
		this.name = name;
		this.sync = opts.sync ?? false;
	}

	#path(key: string): string {
		assertChunkKey(key);
		const hex = key.slice("sha256:".length);
		return join(this.dir, hex.slice(0, 2), hex.slice(2));
	}

	async has(key: string): Promise<boolean> {
		try {
			return (await stat(this.#path(key))).isFile();
		} catch (error) {
			if (notFound(error)) return false;
			throw error;
		}
	}

	async get(key: string): Promise<Uint8Array | undefined> {
		try {
			const data = await readFile(this.#path(key));
			const out = new Uint8Array(data.byteLength);
			out.set(data);
			return out;
		} catch (error) {
			if (notFound(error)) return undefined;
			throw error;
		}
	}

	async put(key: string, data: Uint8Array): Promise<void> {
		const path = this.#path(key);
		if (await this.has(key)) return;
		const dir = join(this.dir, key.slice("sha256:".length, "sha256:".length + 2));
		await mkdir(dir, { recursive: true });
		const tmp = join(dir, `.${randomUUID()}.tmp`);
		try {
			await writeFileSyncing(tmp, data, this.sync);
			try {
				await rename(tmp, path);
			} catch (error) {
				// Another writer may have committed the same content first. POSIX
				// rename replaces it atomically; some platforms reject instead.
				if (!(await this.has(key))) throw error;
			}
			if (this.sync) {
				await syncDirectory(dir);
				await syncDirectory(this.dir);
			}
		} finally {
			await rm(tmp, { force: true });
		}
	}

	async delete(key: string): Promise<void> {
		await rm(this.#path(key), { force: true });
	}

	async usage(): Promise<ChunkStoreUsage> {
		let fanout;
		try {
			fanout = await readdir(this.dir, { withFileTypes: true });
		} catch (error) {
			if (notFound(error)) return { chunks: 0, bytes: 0 };
			throw error;
		}
		let chunks = 0, bytes = 0;
		for (const entry of fanout) {
			if (!entry.isDirectory()) continue;
			for (const file of await readdir(join(this.dir, entry.name))) {
				if (file.endsWith(".tmp")) continue;
				chunks++;
				bytes += (await stat(join(this.dir, entry.name, file))).size;
			}
		}
		return { chunks, bytes };
	}
}
