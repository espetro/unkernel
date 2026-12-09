// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// OPFS-backed ChunkStoreBackend. Every chunk file carries a small length
// header and is written through FileSystemWritableFileStream, whose contents
// become visible only at close; a file left absent, empty or torn by a crash
// is treated as missing and is rewritten by a later put. Reads still verify
// the content digest in the universal ChunkStore wrapper.

import { assertChunkKey, type ChunkStoreBackend, type ChunkStoreUsage } from "../core/chunk-store.ts";
import { OpfsUnavailableError, opfsRoot, type OpfsDirHandle, type OpfsFileHandle } from "./opfs.ts";

const CHUNK_ROOT = "kwchunks";
const HEADER_BYTES = 16;
const MAGIC = [0x4b, 0x57, 0x43, 0x48, 1, 0, 0, 0] as const; // KWCH, version 1

const notFound = (e: unknown) => (e as Error)?.name === "NotFoundError";

function chunkHeader(data: Uint8Array): Uint8Array {
	const header = new Uint8Array(HEADER_BYTES);
	header.set(MAGIC, 0);
	new DataView(header.buffer).setBigUint64(8, BigInt(data.byteLength), true);
	return header;
}

async function validChunkLength(file: File): Promise<number | undefined> {
	if (file.size < HEADER_BYTES) return undefined;
	const header = new Uint8Array(await file.slice(0, HEADER_BYTES).arrayBuffer());
	for (let i = 0; i < MAGIC.length; i++) if (header[i] !== MAGIC[i]) return undefined;
	const bytes = Number(new DataView(header.buffer).getBigUint64(8, true));
	if (!Number.isSafeInteger(bytes) || bytes < 0 || file.size !== HEADER_BYTES + bytes) return undefined;
	return bytes;
}

/** Content-addressed chunks in OPFS, laid out as kwchunks/<id>/<two digest hex>/<remaining digest hex>. */
export class OpfsChunkStoreBackend implements ChunkStoreBackend {
	readonly name: string;
	readonly id: string;
	readonly #parent: OpfsDirHandle | undefined;
	#basep: Promise<OpfsDirHandle | undefined> | undefined;

	/**
	 * `id` is one safe OPFS directory segment. With `dir`, that handle is the
	 * parent of `<id>` (used by tests and embedders); otherwise the parent is
	 * OPFS `kwchunks`.
	 */
	constructor(id = "default", { dir, name }: { dir?: OpfsDirHandle; name?: string } = {}) {
		if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)) throw new TypeError("OPFS chunk-store id must be 1..128 safe filename characters");
		this.id = id;
		this.name = name ?? `opfs-chunks-${id}`;
		this.#parent = dir;
	}

	async #directory(parent: OpfsDirHandle, name: string, create: boolean): Promise<OpfsDirHandle | undefined> {
		try {
			return await parent.getDirectoryHandle(name, { create });
		} catch (error) {
			if (!create && notFound(error)) return undefined;
			throw error;
		}
	}

	async #base(create: boolean): Promise<OpfsDirHandle | undefined> {
		if (this.#basep) return this.#basep;
		const promise = (async () => {
			let parent = this.#parent;
			if (!parent) {
				const root = await opfsRoot();
				parent = await this.#directory(root, CHUNK_ROOT, create);
				if (!parent) return undefined;
			}
			return this.#directory(parent, this.id, create);
		})();
		if (create) this.#basep = promise;
		return promise;
	}

	async #file(key: string, create: boolean): Promise<OpfsFileHandle | undefined> {
		assertChunkKey(key);
		const hex = key.slice("sha256:".length);
		const base = await this.#base(create);
		if (!base) return undefined;
		const dir = await this.#directory(base, hex.slice(0, 2), create);
		if (!dir) return undefined;
		try {
			return dir.getFileHandle(hex.slice(2), { create });
		} catch (error) {
			if (!create && notFound(error)) return undefined;
			throw error;
		}
	}

	async has(key: string): Promise<boolean> {
		const found = await this.#file(key, false);
		if (!found) return false;
		return (await validChunkLength(await found.getFile())) !== undefined;
	}

	async get(key: string): Promise<Uint8Array | undefined> {
		const found = await this.#file(key, false);
		if (!found) return undefined;
		const file = await found.getFile();
		const bytes = await validChunkLength(file);
		if (bytes === undefined) return undefined;
		return new Uint8Array(await file.slice(HEADER_BYTES, HEADER_BYTES + bytes).arrayBuffer());
	}

	async put(key: string, data: Uint8Array): Promise<void> {
		const found = await this.#file(key, true);
		if (!found) throw new OpfsUnavailableError("OPFS chunk-store directory cannot be created");
		if (typeof found.createWritable !== "function") throw new OpfsUnavailableError("this browser has no FileSystemWritableFileStream for OPFS files");
		const writable = await found.createWritable();
		try {
			await writable.write(chunkHeader(data));
			await writable.write(data);
			await writable.close();
		} catch (error) {
			await writable.abort?.().catch(() => {});
			throw error;
		}
	}

	async delete(key: string): Promise<void> {
		const hex = assertChunkKey(key).slice("sha256:".length);
		const base = await this.#base(false);
		if (!base) return;
		const dir = await this.#directory(base, hex.slice(0, 2), false);
		if (!dir) return;
		try {
			await dir.removeEntry(hex.slice(2));
		} catch (error) {
			if (!notFound(error)) throw error;
		}
	}

	async usage(): Promise<ChunkStoreUsage> {
		const base = await this.#base(false);
		if (!base) return { chunks: 0, bytes: 0 };
		let chunks = 0, bytes = 0;
		for await (const fanout of base.keys()) {
			if (!/^[0-9a-f]{2}$/.test(fanout)) continue;
			const dir = await this.#directory(base, fanout, false);
			if (!dir) continue;
			for await (const name of dir.keys()) {
				if (!/^[0-9a-f]{62}$/.test(name)) continue;
				let file: File;
				try {
					file = await (await dir.getFileHandle(name)).getFile();
				} catch (error) {
					if (notFound(error)) continue;
					throw error;
				}
				const length = await validChunkLength(file);
				if (length === undefined) continue;
				chunks++;
				bytes += length;
			}
		}
		return { chunks, bytes };
	}
}
