// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A small content-addressed chunk-store port for large runtime artifacts
// (snapshot parts, disk generations and distribution artifacts).
// The store is deliberately narrow: keys are SHA-256 digests, reads verify
// bytes before returning them, and chunked manifests are strict trusted-input
// data rather than executable metadata. Backend adapters live behind the same
// conformance surface so memory, file, HTTP object and later OPFS stores
// behave the same.

export const CHUNK_STORE_SCHEMA_VERSION = 1 as const;
export const DEFAULT_CHUNK_SIZE = 1024 * 1024;

const KEY_RE = /^sha256:[0-9a-f]{64}$/;

export type MaybeChunkPromise<T> = T | Promise<T>;

/**
 * Raw storage for content-addressed bytes. Keys are validated before they
 * reach it. Implementations must copy put() input they retain and must return
 * get() bytes that the caller can retain or mutate without changing storage.
 */
export interface ChunkStoreUsage {
	chunks: number;
	/** Logical stored chunk contents; backend metadata/framing overhead is not included. */
	bytes: number;
}

/** One stored object visible to a backend that can enumerate its own chunk namespace. */
export interface ChunkStoreEntry {
	key: string;
	bytes: number;
}

export interface ChunkStoreBackend {
	readonly name?: string;
	has(key: string): MaybeChunkPromise<boolean>;
	get(key: string): MaybeChunkPromise<Uint8Array | undefined>;
	put(key: string, data: Uint8Array): MaybeChunkPromise<void>;
	delete?(key: string): MaybeChunkPromise<void>;
	/**
	 * Enumerate committed chunk objects with their byte sizes, when the backend
	 * has a namespace listing operation. Listing is optional because the small
	 * HTTP object subset used by presigned URLs has no portable list operation.
	 */
	list?(): MaybeChunkPromise<Iterable<ChunkStoreEntry> | AsyncIterable<ChunkStoreEntry>>;
	usage?(): MaybeChunkPromise<ChunkStoreUsage>;
	close?(): MaybeChunkPromise<void>;
}

export class ChunkStoreKeyError extends Error {
	readonly code = "CHUNK_STORE_KEY";
	readonly key: string;
	constructor(key: string) {
		super(`invalid chunk key ${JSON.stringify(key)}`);
		this.name = "ChunkStoreKeyError";
		this.key = key;
	}
}

export class ChunkStoreMissingError extends Error {
	readonly code = "CHUNK_STORE_MISSING";
	readonly key: string;
	constructor(key: string) {
		super(`chunk ${key} is missing`);
		this.name = "ChunkStoreMissingError";
		this.key = key;
	}
}

export class ChunkStoreIntegrityError extends Error {
	readonly code = "CHUNK_STORE_INTEGRITY";
	constructor(message: string) {
		super(message);
		this.name = "ChunkStoreIntegrityError";
	}
}

export class ChunkManifestError extends Error {
	readonly code = "CHUNK_MANIFEST_INVALID";
	constructor(message: string) {
		super(message);
		this.name = "ChunkManifestError";
	}
}

export interface ChunkManifestChunk {
	key: string;
	bytes: number;
}

export interface ChunkManifest {
	schemaVersion: typeof CHUNK_STORE_SCHEMA_VERSION;
	chunkSize: number;
	bytes: number;
	chunks: ChunkManifestChunk[];
}

export interface ChunkWriteStats {
	bytesLogical: number;
	chunks: number;
	chunksReused: number;
	chunksWritten: number;
	bytesWritten: number;
	hashMs: number;
	writeMs: number;
}

export interface ChunkedWriteResult {
	manifest: ChunkManifest;
	stats: ChunkWriteStats;
}

export function validChunkKey(key: string): boolean {
	return KEY_RE.test(key);
}

export function assertChunkKey(key: string): string {
	if (!KEY_RE.test(key)) throw new ChunkStoreKeyError(key);
	return key;
}

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

async function sha256Key(data: Uint8Array): Promise<string> {
	const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data as Uint8Array<ArrayBuffer>));
	let hex = "";
	for (const byte of digest) hex += HEX[byte]!;
	return `sha256:${hex}`;
}

/** Content-addressed storage over a backend. Every read verifies the digest before bytes are returned. */
export class ChunkStore {
	readonly backend: ChunkStoreBackend;
	constructor(backend: ChunkStoreBackend) {
		this.backend = backend;
	}

	get name(): string {
		return this.backend.name ?? "chunk-store";
	}

	async has(key: string): Promise<boolean> {
		return !!(await this.backend.has(assertChunkKey(key)));
	}

	async put(data: Uint8Array): Promise<{ key: string; reused: boolean }> {
		const key = await sha256Key(data);
		if (await this.backend.has(key)) return { key, reused: true };
		await this.backend.put(key, data);
		return { key, reused: false };
	}

	async get(key: string): Promise<Uint8Array> {
		assertChunkKey(key);
		const data = await this.backend.get(key);
		if (data === undefined) throw new ChunkStoreMissingError(key);
		const actual = await sha256Key(data);
		if (actual !== key) throw new ChunkStoreIntegrityError(`chunk ${key} verifies as ${actual}`);
		return data;
	}

	async delete(key: string): Promise<void> {
		if (!this.backend.delete) throw new Error(`chunk store ${this.name} does not support delete`);
		await this.backend.delete(assertChunkKey(key));
	}

	/** Validate and yield backend entries. Listing does not fetch or digest-verify object contents. */
	async *list(): AsyncGenerator<ChunkStoreEntry> {
		if (!this.backend.list) throw new Error(`chunk store ${this.name} does not support listing`);
		for await (const entry of await this.backend.list()) {
			assertChunkKey(entry.key);
			if (!Number.isSafeInteger(entry.bytes) || entry.bytes < 0) throw new TypeError(`chunk store ${this.name} listed invalid byte size for ${entry.key}`);
			yield { key: entry.key, bytes: entry.bytes };
		}
	}

	async close(): Promise<void> {
		await this.backend.close?.();
	}
}

/** In-memory backend for tests, ephemeral artifacts and conformance fixtures. It copies bytes both ways. */
export class MemoryChunkStoreBackend implements ChunkStoreBackend {
	readonly name: string;
	readonly chunks = new Map<string, Uint8Array>();
	constructor(name = "memory-chunks") {
		this.name = name;
	}

	get bytes(): number {
		let n = 0;
		for (const data of this.chunks.values()) n += data.byteLength;
		return n;
	}

	has(key: string): boolean {
		return this.chunks.has(key);
	}

	get(key: string): Uint8Array | undefined {
		return this.chunks.get(key)?.slice();
	}

	put(key: string, data: Uint8Array): void {
		if (!this.chunks.has(key)) this.chunks.set(key, data.slice());
	}

	delete(key: string): void {
		this.chunks.delete(key);
	}

	list(): ChunkStoreEntry[] {
		return [...this.chunks.entries()].map(([key, data]) => ({ key, bytes: data.byteLength }));
	}

	usage(): ChunkStoreUsage {
		return { chunks: this.chunks.size, bytes: this.bytes };
	}
}

function failManifest(message: string): never {
	throw new ChunkManifestError(message);
}

/** Strictly validate untrusted manifest data. The return value is a fresh copy. */
export function validateChunkManifest(value: unknown): ChunkManifest {
	if (!value || typeof value !== "object") failManifest("manifest is not an object");
	const input = value as Record<string, unknown>;
	for (const key of Object.keys(input)) if (!["schemaVersion", "chunkSize", "bytes", "chunks"].includes(key)) failManifest(`unknown manifest field ${JSON.stringify(key)}`);
	if (input.schemaVersion !== CHUNK_STORE_SCHEMA_VERSION) failManifest(`unsupported schemaVersion ${String(input.schemaVersion)}`);
	if (!Number.isSafeInteger(input.chunkSize) || (input.chunkSize as number) < 1 || (input.chunkSize as number) > 64 * 1024 * 1024) failManifest("chunkSize is outside 1..64 MiB");
	if (!Number.isSafeInteger(input.bytes) || (input.bytes as number) < 0) failManifest("bytes is not a non-negative safe integer");
	if (!Array.isArray(input.chunks)) failManifest("chunks is not an array");
	const chunkSize = input.chunkSize as number;
	const bytes = input.bytes as number;
	const expectedChunks = Math.ceil(bytes / chunkSize);
	if (input.chunks.length !== expectedChunks) failManifest(`chunk count ${input.chunks.length}, expected ${expectedChunks}`);
	let total = 0;
	const chunks: ChunkManifestChunk[] = [];
	for (let i = 0; i < input.chunks.length; i++) {
		const raw = input.chunks[i] as unknown;
		if (!raw || typeof raw !== "object") failManifest(`chunk ${i} is not an object`);
		const rec = raw as Record<string, unknown>;
		for (const key of Object.keys(rec)) if (!["key", "bytes"].includes(key)) failManifest(`chunk ${i} has unknown field ${JSON.stringify(key)}`);
		if (typeof rec.key !== "string" || !validChunkKey(rec.key)) failManifest(`chunk ${i} has an invalid key`);
		if (!Number.isSafeInteger(rec.bytes) || (rec.bytes as number) < 1 || (rec.bytes as number) > chunkSize) failManifest(`chunk ${i} has invalid bytes`);
		const want = i + 1 < input.chunks.length ? chunkSize : bytes - i * chunkSize;
		if (rec.bytes !== want) failManifest(`chunk ${i} is ${String(rec.bytes)} bytes, expected ${want}`);
		total += rec.bytes as number;
		chunks.push({ key: rec.key, bytes: rec.bytes as number });
	}
	if (total !== bytes) failManifest(`chunks add to ${total}, expected ${bytes}`);
	return { schemaVersion: CHUNK_STORE_SCHEMA_VERSION, chunkSize, bytes, chunks };
}

class ByteQueue {
	parts: Uint8Array[] = [];
	head = 0;
	bytes = 0;

	push(part: Uint8Array): void {
		if (!part.byteLength) return;
		this.parts.push(part);
		this.bytes += part.byteLength;
	}

	take(n: number): Uint8Array {
		if (n > this.bytes) throw new Error("internal: chunk queue underrun");
		const out = new Uint8Array(n);
		let at = 0;
		while (at < n) {
			const part = this.parts[this.head]!;
			const use = Math.min(part.byteLength, n - at);
			out.set(part.subarray(0, use), at);
			at += use;
			this.bytes -= use;
			if (use === part.byteLength) this.head++;
			else this.parts[this.head] = part.subarray(use);
		}
		if (this.head > 32) {
			this.parts = this.parts.slice(this.head);
			this.head = 0;
		}
		return out;
	}
}

/**
 * Write byte parts as fixed-size content-addressed chunks. Empty input is a
 * valid empty manifest. A chunk already present is reused rather than
 * rewritten; bytesWritten is therefore the newly stored bytes in this call.
 */
export async function writeChunkedParts(
	store: ChunkStore,
	parts: Iterable<Uint8Array> | AsyncIterable<Uint8Array>,
	{ chunkSize = DEFAULT_CHUNK_SIZE }: { chunkSize?: number } = {},
): Promise<ChunkedWriteResult> {
	if (!Number.isSafeInteger(chunkSize) || chunkSize < 1 || chunkSize > 64 * 1024 * 1024) throw new RangeError("chunkSize must be 1..64 MiB");
	const stats: ChunkWriteStats = { bytesLogical: 0, chunks: 0, chunksReused: 0, chunksWritten: 0, bytesWritten: 0, hashMs: 0, writeMs: 0 };
	const chunks: ChunkManifestChunk[] = [];
	const queue = new ByteQueue();
	const writeChunk = async (chunk: Uint8Array) => {
		const hashStarted = performance.now();
		const key = await sha256Key(chunk);
		stats.hashMs += performance.now() - hashStarted;
		const writeStarted = performance.now();
		const reused = await store.backend.has(key);
		if (!reused) await store.backend.put(key, chunk);
		stats.writeMs += performance.now() - writeStarted;
		stats.chunks++;
		if (reused) stats.chunksReused++;
		else {
			stats.chunksWritten++;
			stats.bytesWritten += chunk.byteLength;
		}
		chunks.push({ key, bytes: chunk.byteLength });
	};
	for await (const part of parts as AsyncIterable<Uint8Array>) {
		if (!(part instanceof Uint8Array)) throw new TypeError("chunk parts must be Uint8Array");
		stats.bytesLogical += part.byteLength;
		queue.push(part);
		while (queue.bytes >= chunkSize) await writeChunk(queue.take(chunkSize));
	}
	if (queue.bytes) await writeChunk(queue.take(queue.bytes));
	return { manifest: { schemaVersion: CHUNK_STORE_SCHEMA_VERSION, chunkSize, bytes: stats.bytesLogical, chunks }, stats };
}

/** Read a manifest as byte chunks, verifying every chunk digest and exact byte count. */
export async function* readChunkedParts(store: ChunkStore, input: unknown): AsyncGenerator<Uint8Array> {
	const manifest = validateChunkManifest(input);
	for (const chunk of manifest.chunks) {
		const data = await store.get(chunk.key);
		if (data.byteLength !== chunk.bytes) throw new ChunkStoreIntegrityError(`chunk ${chunk.key} is ${data.byteLength} bytes, expected ${chunk.bytes}`);
		yield data;
	}
}

/** Read a whole chunked object. Use readChunkedParts for large artifacts; this is for tests and small manifests. */
export async function readChunked(store: ChunkStore, input: unknown): Promise<Uint8Array> {
	const parts: Uint8Array[] = [];
	let bytes = 0;
	for await (const part of readChunkedParts(store, input)) {
		parts.push(part);
		bytes += part.byteLength;
	}
	const out = new Uint8Array(bytes);
	let at = 0;
	for (const part of parts) {
		out.set(part, at);
		at += part.byteLength;
	}
	return out;
}
