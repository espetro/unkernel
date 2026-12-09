// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Transactional file-backed OverlayStore for Node. Block bytes live in the
// content-addressed file chunk store; every save is one small JSON batch file
// written to a temporary name and atomically hard-linked. Readers replay an
// optional checkpoint plus later whole batch files in sequence order, so a
// multi-block save is never half-visible.
// Orphaned chunks can be left by a crash before its batch commit and need a
// later garbage collector. With sync enabled (the default) file contents and
// directory entries are fsynced before a save reports success. The store is
// single-writer per directory.

import { randomUUID } from "node:crypto";
import { link, mkdir, readFile, readdir, rename, rm, stat } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { OverlayStore, StoreIndex } from "../core/block.ts";
import { ChunkStore, DEFAULT_CHUNK_SIZE, validChunkKey, type ChunkStoreBackend } from "../core/chunk-store.ts";
import { FileChunkStoreBackend } from "./chunk-store-file.ts";
import { syncDirectory, writeFileSyncing } from "./file-sync.ts";

const SCHEMA_VERSION = 1;
const BLOCK_BYTES = 4096;
const BATCH_RE = /^(\d{12})\.json$/;

/** @internal Record representation exported for catalog garbage collection. */
export type FileOverlayRecordEntry = { kind: "chunk"; key: string; offset: number; bytes: number } | { kind: "zero" };
type RecordEntry = FileOverlayRecordEntry;

interface FileOverlayMeta {
	schemaVersion: typeof SCHEMA_VERSION;
	identity: string;
	uid: string;
	createdAt: string;
}

function notFound(error: unknown): boolean {
	return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";
}

function invalid(message: string): Error {
	return new Error(`invalid file overlay store: ${message}`);
}

function validBlock(block: unknown): block is number {
	return typeof block === "number" && Number.isSafeInteger(block) && block >= 0;
}

function parseMeta(input: unknown): FileOverlayMeta {
	if (!input || typeof input !== "object") throw invalid("meta is not an object");
	const meta = input as Record<string, unknown>;
	for (const key of Object.keys(meta)) if (!["schemaVersion", "identity", "uid", "createdAt"].includes(key)) throw invalid(`unknown meta field ${key}`);
	if (meta.schemaVersion !== SCHEMA_VERSION) throw invalid(`unsupported meta schemaVersion ${String(meta.schemaVersion)}`);
	if (typeof meta.identity !== "string" || typeof meta.uid !== "string" || !meta.uid || typeof meta.createdAt !== "string") throw invalid("meta identity, uid or createdAt is invalid");
	return meta as unknown as FileOverlayMeta;
}

function parseBatch(input: unknown): { writeGen?: number; puts: Array<[number, RecordEntry]>; dels: number[] } {
	if (!input || typeof input !== "object") throw invalid("batch is not an object");
	const batch = input as Record<string, unknown>;
	for (const key of Object.keys(batch)) if (!["schemaVersion", "writeGen", "puts", "dels"].includes(key)) throw invalid(`unknown batch field ${key}`);
	if (batch.schemaVersion !== SCHEMA_VERSION) throw invalid(`unsupported batch schemaVersion ${String(batch.schemaVersion)}`);
	if (batch.writeGen !== undefined && (typeof batch.writeGen !== "number" || !Number.isSafeInteger(batch.writeGen) || batch.writeGen < 0)) throw invalid("batch writeGen is invalid");
	if (!Array.isArray(batch.puts) || !Array.isArray(batch.dels)) throw invalid("batch puts or dels is not an array");
	const seen = new Set<number>();
	const puts: Array<[number, RecordEntry]> = [];
	for (const rawPut of batch.puts) {
		if (!rawPut || typeof rawPut !== "object") throw invalid("batch put is not an object");
		const put = rawPut as Record<string, unknown>;
		for (const key of Object.keys(put)) if (!["block", "key", "offset", "bytes", "zero"].includes(key)) throw invalid(`unknown batch put field ${key}`);
		if (!validBlock(put.block)) throw invalid("batch put block is invalid");
		const block = put.block;
		if (seen.has(block)) throw invalid(`batch repeats block ${block}`);
		seen.add(block);
		if (put.zero === true) {
			if (put.bytes !== 0 || put.key !== undefined) throw invalid(`zero record for block ${block} is invalid`);
			puts.push([block, { kind: "zero" }]);
			continue;
		}
		if (typeof put.key !== "string" || !validChunkKey(put.key)) throw invalid(`chunk key for block ${block} is invalid`);
		if (!Number.isSafeInteger(put.offset) || (put.offset as number) < 0 || (put.offset as number) >= DEFAULT_CHUNK_SIZE) throw invalid(`chunk offset for block ${block} is invalid`);
		if (!Number.isSafeInteger(put.bytes) || (put.bytes as number) < 1 || (put.bytes as number) > BLOCK_BYTES) throw invalid(`chunk bytes for block ${block} are invalid`);
		if ((put.offset as number) + (put.bytes as number) > DEFAULT_CHUNK_SIZE) throw invalid(`chunk span for block ${block} is invalid`);
		puts.push([block, { kind: "chunk", key: put.key, offset: put.offset as number, bytes: put.bytes as number }]);
	}
	const dels: number[] = [];
	for (const block of batch.dels) {
		if (!validBlock(block)) throw invalid("batch delete block is invalid");
		if (seen.has(block)) throw invalid(`batch repeats block ${block}`);
		seen.add(block);
		dels.push(block);
	}
	return { ...(batch.writeGen === undefined ? {} : { writeGen: batch.writeGen }), puts, dels };
}

function parseCheckpoint(input: unknown): { seq: number; writeGen?: number; puts: Array<[number, RecordEntry]> } {
	if (!input || typeof input !== "object") throw invalid("checkpoint is not an object");
	const raw = input as Record<string, unknown>;
	for (const key of Object.keys(raw)) if (!["schemaVersion", "checkpoint", "seq", "writeGen", "puts", "dels"].includes(key)) throw invalid(`unknown checkpoint field ${key}`);
	if (raw.checkpoint !== true) throw invalid("checkpoint marker is not true");
	if (!Number.isSafeInteger(raw.seq) || (raw.seq as number) < 1) throw invalid("checkpoint seq is invalid");
	const { checkpoint: _checkpoint, seq, ...batchInput } = raw;
	const batch = parseBatch(batchInput);
	if (batch.dels.length) throw invalid("checkpoint contains deletes");
	return { seq: seq as number, ...(batch.writeGen === undefined ? {} : { writeGen: batch.writeGen }), puts: batch.puts };
}

async function readCheckpoint(dir: string): Promise<{ seq: number; writeGen?: number; records: Map<number, RecordEntry> } | undefined> {
	let text: string;
	try {
		text = await readFile(join(dir, "batches", "checkpoint.json"), "utf8");
	} catch (error) {
		if (notFound(error)) return undefined;
		throw error;
	}
	const parsed = parseCheckpoint(JSON.parse(text));
	return { seq: parsed.seq, ...(parsed.writeGen === undefined ? {} : { writeGen: parsed.writeGen }), records: new Map(parsed.puts) };
}

function batchPut(block: number, record: RecordEntry): Record<string, unknown> {
	if (record.kind === "zero") return { block, zero: true, bytes: 0 };
	return { block, key: record.key, offset: record.offset, bytes: record.bytes };
}

/** @internal Replay whole batch manifests into final records, applying the same strict sequence rules as open(). */
export async function replayFileOverlayBatches(dir: string): Promise<{ records: Map<number, FileOverlayRecordEntry>; gen: number; seq: number }> {
	const checkpoint = await readCheckpoint(dir);
	const records = new Map<number, FileOverlayRecordEntry>(checkpoint?.records ?? []);
	let gen = checkpoint?.writeGen ?? 0, seq = checkpoint?.seq ?? 0;
	let names: string[];
	try {
		names = await readdir(join(dir, "batches"));
	} catch (error) {
		if (notFound(error)) return { records, gen, seq };
		throw error;
	}
	const batches: Array<[number, string]> = [];
	for (const name of names) {
		const match = BATCH_RE.exec(name);
		if (match && Number(match[1]) > seq) batches.push([Number(match[1]), name]);
	}
	batches.sort((a, b) => a[0] - b[0]);
	let expected = seq + 1;
	for (const [batchSeq, name] of batches) {
		if (batchSeq !== expected) throw invalid(`batch sequence jumps from ${expected - 1} to ${batchSeq}`);
		const parsed = parseBatch(JSON.parse(await readFile(join(dir, "batches", name), "utf8")));
		for (const [block, entry] of parsed.puts) records.set(block, entry);
		for (const block of parsed.dels) records.delete(block);
		if (parsed.writeGen !== undefined) gen = Math.max(gen, parsed.writeGen);
		seq = batchSeq;
		expected = batchSeq + 1;
	}
	return { records, gen, seq };
}

/** @internal Chunk keys needed by the generation store's final visible records. */
export async function scanFileOverlayChunkReferences(dir: string): Promise<Set<string>> {
	const { records } = await replayFileOverlayBatches(dir);
	const keys = new Set<string>();
	for (const record of records.values()) if (record.kind === "chunk") keys.add(record.key);
	return keys;
}

/**
 * @internal Write a complete record set as checkpoint sequence 1 in a new,
 * otherwise empty store directory. This is the atomic materialization primitive
 * used when a generation chain is flattened into a fresh root generation.
 * Existing checkpoints or batches are refused; the caller owns staging and
 * atomic publication of the directory.
 */
export async function writeFileOverlayCheckpointStore(dir: string, records: ReadonlyMap<number, FileOverlayRecordEntry>, opts: { gen?: number } = {}): Promise<number> {
	const batchesDir = join(dir, "batches");
	let names: string[] = [];
	try {
		names = await readdir(batchesDir);
	} catch (error) {
		if (!notFound(error)) throw error;
	}
	if (names.some((name) => name === "checkpoint.json" || BATCH_RE.test(name))) throw invalid("checkpoint store is not empty");
	const puts: Array<Record<string, unknown>> = [];
	for (const [block, record] of [...records.entries()].sort(([a], [b]) => a - b)) {
		if (!validBlock(block)) throw invalid(`checkpoint block ${block} is invalid`);
		if (record.kind === "zero") {
			puts.push(batchPut(block, record));
			continue;
		}
		if (!validChunkKey(record.key)) throw invalid(`checkpoint chunk key for block ${block} is invalid`);
		if (!Number.isSafeInteger(record.offset) || record.offset < 0 || record.offset >= DEFAULT_CHUNK_SIZE) throw invalid(`checkpoint offset for block ${block} is invalid`);
		if (!Number.isSafeInteger(record.bytes) || record.bytes < 1 || record.bytes > BLOCK_BYTES || record.offset + record.bytes > DEFAULT_CHUNK_SIZE) throw invalid(`checkpoint span for block ${block} is invalid`);
		puts.push(batchPut(block, record));
	}
	const checkpoint = {
		schemaVersion: SCHEMA_VERSION,
		checkpoint: true,
		seq: 1,
		...(opts.gen ? { writeGen: opts.gen } : {}),
		puts,
		dels: [],
	};
	const serialized = `${JSON.stringify(checkpoint)}\n`;
	const bytes = new TextEncoder().encode(serialized).byteLength;
	await mkdir(batchesDir, { recursive: true });
	const tmp = join(batchesDir, `.checkpoint-${randomUUID()}.tmp`);
	try {
		await writeFileSyncing(tmp, serialized, true);
		await rename(tmp, join(batchesDir, "checkpoint.json"));
		await syncDirectory(batchesDir);
		await syncDirectory(dir);
	} finally {
		await rm(tmp, { force: true });
	}
	return bytes;
}

export interface FileOverlayCompactionResult {
	seq: number;
	records: number;
	batchesBefore: number;
	batchesAfter: number;
	checkpointBytes: number;
}

function overlayIoConcurrency(value: number | undefined): number {
	const concurrency = value ?? 8;
	if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 32) throw new RangeError("file overlay concurrency must be an integer from 1 to 32");
	return concurrency;
}

async function mapLimited<T, R>(values: T[], concurrency: number, fn: (value: T, index: number) => Promise<R>): Promise<R[]> {
	const out = new Array<R>(values.length);
	let next = 0;
	await Promise.all(Array.from({ length: Math.min(concurrency, values.length) }, async () => {
		for (;;) {
			const at = next++;
			if (at >= values.length) return;
			out[at] = await fn(values[at]!, at);
		}
	}));
	return out;
}

/** File-backed OverlayStore using content-addressed chunks and atomic batch manifests. */
export class FileOverlayStore implements OverlayStore {
	readonly name: string;
	readonly dir: string;
	readonly chunks: ChunkStore;
	/** @internal Catalog-declared chunk backend binding, when the store was opened through a generation catalog. */
	readonly chunkStoreBinding?: string;
	#meta?: FileOverlayMeta;
	#records = new Map<number, RecordEntry>();
	#gen = 0;
	#seq = 0;
	#opened = false;
	#readOnly = false;
	#writes: Promise<void> = Promise.resolve();
	readonly sync: boolean;
	#ioConcurrency: number;

	constructor(dir: string, opts: { name?: string; chunks?: ChunkStore | ChunkStoreBackend; sync?: boolean; concurrency?: number; chunkStoreBinding?: string } = {}) {
		this.dir = dir;
		this.name = opts.name ?? `file-overlay:${dir}`;
		this.sync = opts.sync ?? true;
		this.#ioConcurrency = overlayIoConcurrency(opts.concurrency);
		this.chunks = opts.chunks instanceof ChunkStore ? opts.chunks : new ChunkStore(opts.chunks ?? new FileChunkStoreBackend(join(dir, "chunks"), "file-overlay-chunks", { sync: this.sync }));
		this.chunkStoreBinding = opts.chunkStoreBinding;
	}

	get gen(): number {
		return this.#gen;
	}

	get uid(): string | undefined {
		return this.#meta?.uid;
	}

	get records(): ReadonlyMap<number, RecordEntry> {
		return this.#records;
	}

	#metaPath(): string {
		return join(this.dir, "meta.json");
	}

	#batchesDir(): string {
		return join(this.dir, "batches");
	}

	async #readMeta(): Promise<FileOverlayMeta | undefined> {
		try {
			return parseMeta(JSON.parse(await readFile(this.#metaPath(), "utf8")));
		} catch (error) {
			if (notFound(error)) return undefined;
			throw error;
		}
	}

	async #writeMeta(meta: FileOverlayMeta): Promise<void> {
		await mkdir(this.dir, { recursive: true });
		const tmp = join(this.dir, `.meta-${randomUUID()}.tmp`);
		try {
			await writeFileSyncing(tmp, `${JSON.stringify(meta)}\n`, this.sync);
			await rename(tmp, this.#metaPath());
			if (this.sync) {
				await syncDirectory(this.dir);
				await syncDirectory(dirname(this.dir));
			}
		} finally {
			await rm(tmp, { force: true });
		}
	}

	async #loadBatches(): Promise<void> {
		const replayed = await replayFileOverlayBatches(this.dir);
		this.#records = replayed.records;
		this.#gen = replayed.gen;
		this.#seq = replayed.seq;
	}

	async open(identity: string, { onMismatch = "refuse", write = true }: { onMismatch?: "clear" | "refuse"; write?: boolean } = {}): Promise<StoreIndex> {
		const existing = await this.#readMeta();
		let cleared: string | undefined;
		if (existing && existing.identity !== identity) {
			if (onMismatch !== "clear" || !write) return { keys: new Set(), initialized: false, mismatch: existing.identity, gen: 0, uid: existing.uid };
			cleared = existing.identity;
			await rm(this.dir, { recursive: true, force: true });
			this.#opened = false;
			this.#meta = undefined;
		}
		let meta = await this.#readMeta();
		if (!meta) {
			if (!write) {
				await this.#loadBatches();
				return { keys: new Set(), initialized: false, gen: 0 };
			}
			meta = { schemaVersion: SCHEMA_VERSION, identity, uid: randomUUID(), createdAt: new Date().toISOString() };
			await this.#writeMeta(meta);
		}
		this.#meta = meta;
		this.#readOnly = !write;
		await this.#loadBatches();
		this.#opened = true;
		return { keys: new Set(this.#records.keys()), initialized: false, ...(cleared === undefined ? {} : { cleared }), gen: this.#gen, uid: meta.uid };
	}

	#requireWrite(): void {
		if (!this.#opened) throw new Error("file overlay store is not open");
		if (this.#readOnly) throw new Error("file overlay store is read-only");
	}

	async getBlocks(blocks: number[]): Promise<Map<number, Uint8Array>> {
		const out = new Map<number, Uint8Array>();
		const byKey = new Map<string, Array<[number, Extract<RecordEntry, { kind: "chunk" }>]>>();
		for (const block of new Set(blocks)) {
			const record = this.#records.get(block);
			if (!record) continue;
			if (record.kind === "zero") {
				out.set(block, new Uint8Array(0));
				continue;
			}
			const list = byKey.get(record.key) ?? [];
			list.push([block, record]);
			byKey.set(record.key, list);
		}
		const reads = await mapLimited([...byKey], this.#ioConcurrency, async ([key, spans]) => {
			const data = await this.chunks.get(key);
			return spans.map(([block, record]): [number, Uint8Array] => {
				if (record.offset + record.bytes > data.byteLength) throw new Error(`file overlay block ${block} is outside its ${data.byteLength}-byte chunk`);
				return [block, data.slice(record.offset, record.offset + record.bytes)];
			});
		});
		for (const read of reads) for (const [block, data] of read) out.set(block, data);
		return out;
	}

	async save(puts: Array<[number, Uint8Array]>, dels: number[], meta?: { gen: number }): Promise<void> {
		this.#requireWrite();
		const run = this.#writes.catch(() => {}).then(() => this.#saveNow(puts, dels, meta));
		this.#writes = run;
		return run;
	}

	async #saveNow(puts: Array<[number, Uint8Array]>, dels: number[], meta?: { gen: number }): Promise<void> {
		const seen = new Set<number>();
		const batchPuts: Array<Record<string, unknown>> = [];
		const records: Array<[number, RecordEntry]> = [];
		const nonzero: Array<[number, Uint8Array]> = [];
		for (const [block, data] of puts) {
			if (!validBlock(block)) throw invalid(`put block ${block} is invalid`);
			if (seen.has(block)) throw invalid(`put repeats block ${block}`);
			seen.add(block);
			if (data.byteLength > BLOCK_BYTES) throw invalid(`put block ${block} is ${data.byteLength} bytes, maximum ${BLOCK_BYTES}`);
			if (!data.byteLength) {
				batchPuts.push({ block, zero: true, bytes: 0 });
				records.push([block, { kind: "zero" }]);
				continue;
			}
			nonzero.push([block, data]);
		}
		// Pack one save's 4 KiB blocks into chunk-store objects. The batch
		// manifest is still the atomic commit point, while the larger objects
		// avoid one file write and one file read per block. Packing order stays
		// deterministic; only the content-addressed backend writes overlap.
		const packs: Array<{ packed: Uint8Array; blocks: Array<[number, Uint8Array, number]> }> = [];
		for (let at = 0; at < nonzero.length;) {
			let bytes = 0;
			let end = at;
			while (end < nonzero.length && bytes + nonzero[end]![1].byteLength <= DEFAULT_CHUNK_SIZE) {
				bytes += nonzero[end]![1].byteLength;
				end++;
			}
			const packed = new Uint8Array(bytes);
			const packedBlocks: Array<[number, Uint8Array, number]> = [];
			let offset = 0;
			for (const [block, data] of nonzero.slice(at, end)) {
				packed.set(data, offset);
				packedBlocks.push([block, data, offset]);
				offset += data.byteLength;
			}
			packs.push({ packed, blocks: packedBlocks });
			at = end;
		}
		const keys = await mapLimited(packs, this.#ioConcurrency, async (pack) => (await this.chunks.put(pack.packed)).key);
		for (let i = 0; i < packs.length; i++) {
			const key = keys[i]!;
			for (const [block, data, offset] of packs[i]!.blocks) {
				batchPuts.push({ block, key, offset, bytes: data.byteLength });
				records.push([block, { kind: "chunk", key, offset, bytes: data.byteLength }]);
			}
		}
		const batchDels: number[] = [];
		for (const block of dels) {
			if (!validBlock(block)) throw invalid(`delete block ${block} is invalid`);
			if (seen.has(block)) throw invalid(`save repeats block ${block}`);
			seen.add(block);
			batchDels.push(block);
		}
		const seq = this.#seq + 1;
		const name = `${String(seq).padStart(12, "0")}.json`;
		const path = join(this.#batchesDir(), name);
		if ((await stat(path).catch(() => null))?.isFile()) throw new Error(`file overlay batch ${name} already exists (multiple writers?)`);
		const batch = { schemaVersion: SCHEMA_VERSION, ...(meta ? { writeGen: meta.gen } : {}), puts: batchPuts, dels: batchDels };
		await mkdir(this.#batchesDir(), { recursive: true });
		const tmp = join(this.#batchesDir(), `.${randomUUID()}.tmp`);
		try {
			await writeFileSyncing(tmp, `${JSON.stringify(batch)}\n`, this.sync);
			await link(tmp, path);
			if (this.sync) {
				await syncDirectory(this.#batchesDir());
				await syncDirectory(this.dir);
			}
		} finally {
			await rm(tmp, { force: true });
		}
		for (const [block, entry] of records) this.#records.set(block, entry);
		for (const block of batchDels) this.#records.delete(block);
		if (meta) this.#gen = Math.max(this.#gen, meta.gen);
		this.#seq = seq;
	}

	/**
	 * Fold all visible records through the current sequence into one atomic
	 * checkpoint, then remove obsolete batch files. The checkpoint rename is
	 * the commit point: a crash before it leaves the old batches authoritative,
	 * and a crash after it can only leave extra ignored batch files. Like save(),
	 * this is serialized through the single-writer queue.
	 */
	compact(): Promise<FileOverlayCompactionResult> {
		this.#requireWrite();
		const run = this.#writes.catch(() => {}).then(() => this.#compactNow());
		this.#writes = run.then(() => {});
		return run;
	}

	async #compactNow(): Promise<FileOverlayCompactionResult> {
		let names: string[] = [];
		try {
			names = await readdir(this.#batchesDir());
		} catch (error) {
			if (!notFound(error)) throw error;
		}
		const batches: Array<[number, string]> = [];
		for (const name of names) {
			const match = BATCH_RE.exec(name);
			if (match) batches.push([Number(match[1]), name]);
		}
		const covered = batches.filter(([seq]) => seq <= this.#seq);
		const result = { seq: this.#seq, records: this.#records.size, batchesBefore: covered.length, batchesAfter: batches.length - covered.length, checkpointBytes: 0 };
		if (!this.#seq) return result;
		const puts = [...this.#records.entries()]
			.sort(([a], [b]) => a - b)
			.map(([block, record]) => batchPut(block, record));
		const checkpoint = {
			schemaVersion: SCHEMA_VERSION,
			checkpoint: true,
			seq: this.#seq,
			...(this.#gen ? { writeGen: this.#gen } : {}),
			puts,
			dels: [],
		};
		await mkdir(this.#batchesDir(), { recursive: true });
		const tmp = join(this.#batchesDir(), `.checkpoint-${randomUUID()}.tmp`);
		try {
			await writeFileSyncing(tmp, `${JSON.stringify(checkpoint)}\n`, this.sync);
			await rename(tmp, join(this.#batchesDir(), "checkpoint.json"));
			if (this.sync) {
				await syncDirectory(this.#batchesDir());
				await syncDirectory(this.dir);
			}
		} finally {
			await rm(tmp, { force: true });
		}
		result.checkpointBytes = (await stat(join(this.#batchesDir(), "checkpoint.json"))).size;
		for (const [, name] of covered) await rm(join(this.#batchesDir(), name), { force: true });
		if (covered.length && this.sync) {
			await syncDirectory(this.#batchesDir());
			await syncDirectory(this.dir);
		}
		return result;
	}

	async clear(): Promise<void> {
		this.#requireWrite();
		const run = this.#writes.catch(() => {}).then(async () => {
			await rm(this.dir, { recursive: true, force: true });
			this.#records.clear();
			this.#gen = 0;
			this.#seq = 0;
			const identity = this.#meta!.identity;
			this.#meta = { schemaVersion: SCHEMA_VERSION, identity, uid: randomUUID(), createdAt: new Date().toISOString() };
			await this.#writeMeta(this.#meta);
		});
		this.#writes = run;
		return run;
	}

	usage(): { chunks: number; bytes: number } {
		let bytes = 0;
		for (const record of this.#records.values()) if (record.kind === "chunk") bytes += record.bytes;
		return { chunks: this.#records.size, bytes };
	}
}
