// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-backed overlay generation catalog. Each generation is one directory
// holding a FileOverlayStore plus a small generation.json written atomically.
// Chunk bytes use the catalog-local .chunks store by default; a new catalog
// can instead bind them to a caller-supplied external chunk store in
// catalog.json, so a later open cannot split bytes across stores accidentally.
// Parent metadata is marked sealed before a child is created, so reopening an
// old generation cannot silently rewrite history; fork it instead. Catalog
// mutations are serialized by the advisory single-writer lock in .lock.

import { randomUUID } from "node:crypto";
import { lstat, mkdir, readFile, readdir, rename, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { ChunkStore, type ChunkStoreBackend, type ChunkStoreEntry } from "../core/chunk-store.ts";
import { LayeredOverlayStore, OverlayGenerationError, OVERLAY_GENERATION_SCHEMA_VERSION, validGenerationId, type OverlayGenerationLayer, type OverlayGenerationWriteSerializer } from "../core/overlay-generations.ts";
import { FileChunkStoreBackend, scanFileChunkStoreEntries } from "./chunk-store-file.ts";
import { FileOverlayStore, replayFileOverlayBatches, scanFileOverlayChunkReferences, writeFileOverlayCheckpointStore, type FileOverlayCompactionResult, type FileOverlayRecordEntry } from "./file-overlay-store.ts";
import { lockFileOverlayGenerationCatalog, type FileOverlayGenerationCatalogLock } from "./file-overlay-generation-lock.ts";
import { syncDirectory, writeFileSyncing } from "./file-sync.ts";

export interface FileOverlayGenerationMeta {
	schemaVersion: typeof OVERLAY_GENERATION_SCHEMA_VERSION;
	id: string;
	parent?: string;
	createdAt: string;
	sealed: boolean;
}

function invalid(message: string): Error {
	return new OverlayGenerationError(`invalid file overlay generation: ${message}`);
}

function assertId(id: string): void {
	if (!validGenerationId(id)) throw invalid(`invalid generation id ${JSON.stringify(id)}`);
}

function parseMeta(input: unknown): FileOverlayGenerationMeta {
	if (!input || typeof input !== "object") throw invalid("generation metadata is not an object");
	const meta = input as Record<string, unknown>;
	for (const key of Object.keys(meta)) if (!["schemaVersion", "id", "parent", "createdAt", "sealed"].includes(key)) throw invalid(`unknown generation metadata field ${key}`);
	if (meta.schemaVersion !== OVERLAY_GENERATION_SCHEMA_VERSION) throw invalid(`unsupported schemaVersion ${String(meta.schemaVersion)}`);
	if (typeof meta.id !== "string" || !validGenerationId(meta.id)) throw invalid("generation id is invalid");
	if (meta.parent !== undefined && (typeof meta.parent !== "string" || !validGenerationId(meta.parent))) throw invalid("generation parent is invalid");
	if (typeof meta.createdAt !== "string" || typeof meta.sealed !== "boolean") throw invalid("generation createdAt or sealed is invalid");
	return meta as unknown as FileOverlayGenerationMeta;
}

function generationDir(rootDir: string, id: string): string {
	assertId(id);
	return join(rootDir, id);
}

export interface FileOverlayGenerationLockOptions {
	/** An already held catalog lock. Without one, the mutation is locked for its own duration. */
	lock?: FileOverlayGenerationCatalogLock;
	/** How long an internally acquired lock waits for another writer, default fail-fast. */
	lockTimeoutMs?: number;
}

export interface FileOverlayGenerationChunkStoreOptions {
	/** External content-addressed store for chunk bytes. Overlay metadata and batch manifests remain local files. */
	chunkStore?: ChunkStore | ChunkStoreBackend;
	/** Stable non-secret configuration identifier bound into catalog.json when a new external catalog is created. Required with chunkStore; use the same id exactly when the backend targets equivalent object contents. */
	chunkStoreId?: string;
}

export interface FileOverlayGenerationCatalogOptions extends FileOverlayGenerationLockOptions, FileOverlayGenerationChunkStoreOptions {}

export interface FileOverlayGenerationOpenOptions extends FileOverlayGenerationChunkStoreOptions {
	maxDepth?: number;
	withWrite?: OverlayGenerationWriteSerializer;
}

const CATALOG_SCHEMA_VERSION = 1;
const CATALOG_META = "catalog.json";
type CatalogChunkBinding = { kind: "file" } | { kind: "external"; id: string };
interface FileOverlayGenerationCatalogMeta {
	schemaVersion: typeof CATALOG_SCHEMA_VERSION;
	chunkStore: CatalogChunkBinding;
}

function validChunkStoreId(id: unknown): id is string {
	return typeof id === "string" && id.length > 0 && id.length <= 256 && !/[\0-\x1f\x7f]/.test(id);
}

function parseCatalogMeta(input: unknown): FileOverlayGenerationCatalogMeta {
	if (!input || typeof input !== "object") throw invalid("catalog metadata is not an object");
	const meta = input as Record<string, unknown>;
	for (const key of Object.keys(meta)) if (!["schemaVersion", "chunkStore"].includes(key)) throw invalid(`unknown catalog metadata field ${key}`);
	if (meta.schemaVersion !== CATALOG_SCHEMA_VERSION) throw invalid(`unsupported catalog schemaVersion ${String(meta.schemaVersion)}`);
	if (!meta.chunkStore || typeof meta.chunkStore !== "object") throw invalid("catalog chunkStore is not an object");
	const store = meta.chunkStore as Record<string, unknown>;
	for (const key of Object.keys(store)) if (!["kind", "id"].includes(key)) throw invalid(`unknown catalog chunkStore field ${key}`);
	if (store.kind === "file") {
		if (store.id !== undefined) throw invalid("file catalog chunkStore cannot carry an id");
		return { schemaVersion: CATALOG_SCHEMA_VERSION, chunkStore: { kind: "file" } };
	}
	if (store.kind !== "external" || !validChunkStoreId(store.id)) throw invalid("catalog external chunkStore id is invalid");
	return { schemaVersion: CATALOG_SCHEMA_VERSION, chunkStore: { kind: "external", id: store.id } };
}

function catalogMetaPath(rootDir: string): string {
	return join(rootDir, CATALOG_META);
}

async function readCatalogBinding(rootDir: string): Promise<FileOverlayGenerationCatalogMeta | undefined> {
	try {
		return parseCatalogMeta(JSON.parse(await readFile(catalogMetaPath(rootDir), "utf8")));
	} catch (error) {
		if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") return undefined;
		throw error;
	}
}

async function catalogHasDurableEntries(rootDir: string): Promise<boolean> {
	let entries;
	try {
		entries = await readdir(rootDir, { withFileTypes: true });
	} catch (error) {
		if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") return false;
		throw error;
	}
	return entries.some((entry) => entry.name !== CATALOG_META && entry.name !== ".lock" && !entry.name.startsWith(".lock-reclaim-"));
}

interface ResolvedCatalogChunks {
	chunks: ChunkStore;
	external: boolean;
	binding: string;
}

/**
 * Resolve the catalog's chunk backend fail-closed. An external backend is
 * bound once in catalog.json so a later open cannot silently split chunk
 * bytes between local .chunks files and the remote/object backend. Existing
 * catalogs without catalog.json are legacy file-backed catalogs.
 */
async function resolveCatalogChunks(rootDir: string, opts: FileOverlayGenerationChunkStoreOptions | undefined, { create = false }: { create?: boolean } = {}): Promise<ResolvedCatalogChunks> {
	const storeInput = opts?.chunkStore;
	const suppliedStore = storeInput === undefined ? undefined : storeInput instanceof ChunkStore ? storeInput : new ChunkStore(storeInput);
	const supplied = suppliedStore !== undefined;
	const id = opts?.chunkStoreId;
	if (supplied && id === undefined) throw new OverlayGenerationError("chunkStore and chunkStoreId must be supplied together");
	if (!supplied && id !== undefined) throw new OverlayGenerationError("chunkStore and chunkStoreId must be supplied together");
	if (id !== undefined && !validChunkStoreId(id)) throw new OverlayGenerationError("chunkStoreId must be non-secret text of at most 256 characters");
	const binding = await readCatalogBinding(rootDir);
	if (binding?.chunkStore.kind === "external") {
		const bound = binding.chunkStore.id;
		if (!supplied) throw invalid(`catalog is bound to external chunk store ${JSON.stringify(bound)}; supply chunkStore and chunkStoreId`);
		if (id !== bound) throw invalid(`catalog is bound to external chunk store ${JSON.stringify(bound)}, not ${JSON.stringify(id)}`);
		return { chunks: suppliedStore, external: true, binding: `external:${bound}` };
	}
	if (binding?.chunkStore.kind === "file" && supplied) throw invalid("catalog is bound to the local file chunk store");
	if (binding || !supplied) return { chunks: catalogChunks(rootDir), external: false, binding: "file" };
	if (!create) throw invalid("catalog has no external chunk-store binding");
	if (await catalogHasDurableEntries(rootDir)) throw invalid("cannot bind an external chunk store to a nonempty unbound catalog");
	await writeJsonAtomic(catalogMetaPath(rootDir), { schemaVersion: CATALOG_SCHEMA_VERSION, chunkStore: { kind: "external", id } });
	await syncDirectory(rootDir);
	return { chunks: suppliedStore, external: true, binding: `external:${id}` };
}

function assertCatalogChain(rootDir: string, chain: LayeredOverlayStore, resolved: ResolvedCatalogChunks): void {
	for (const layer of chain.layers) {
		if (!(layer.store instanceof FileOverlayStore)) continue;
		if (layer.store.dir !== generationDir(rootDir, layer.id)) throw new OverlayGenerationError(`overlay generation ${layer.id} does not belong to this catalog`);
		if (layer.store.chunkStoreBinding !== resolved.binding) throw new OverlayGenerationError(`overlay generation ${layer.id} uses another chunk store than this catalog`);
	}
}

async function withCatalogLock<T>(rootDir: string, opts: FileOverlayGenerationLockOptions | undefined, fn: (lock: FileOverlayGenerationCatalogLock) => Promise<T>): Promise<T> {
	if (opts?.lock) {
		await opts.lock.assertOwner();
		return fn(opts.lock);
	}
	const lock = await lockFileOverlayGenerationCatalog(rootDir, { timeoutMs: opts?.lockTimeoutMs ?? 0 });
	try {
		return await fn(lock);
	} finally {
		await lock.release();
	}
}

// Generation ids cannot start with a dot, so .chunks is reserved for the
// chain-wide content-addressed store without colliding with a generation.
function catalogChunks(rootDir: string): ChunkStore {
	return new ChunkStore(new FileChunkStoreBackend(join(rootDir, ".chunks"), "file-overlay-generation-chunks", { sync: true }));
}

function catalogStore(rootDir: string, id: string, resolved: ResolvedCatalogChunks): FileOverlayStore {
	return new FileOverlayStore(generationDir(rootDir, id), { chunks: resolved.chunks, chunkStoreBinding: resolved.binding });
}

function generationMetaPath(rootDir: string, id: string): string {
	return join(generationDir(rootDir, id), "generation.json");
}

async function writeJsonAtomic(path: string, value: unknown): Promise<void> {
	const tmp = join(dirname(path), `.${randomUUID()}.tmp`);
	try {
		await writeFileSyncing(tmp, `${JSON.stringify(value)}\n`, true);
		await rename(tmp, path);
		await syncDirectory(dirname(path));
	} finally {
		await rm(tmp, { force: true });
	}
}

export async function readFileOverlayGeneration(rootDir: string, id: string): Promise<FileOverlayGenerationMeta> {
	try {
		return parseMeta(JSON.parse(await readFile(generationMetaPath(rootDir, id), "utf8")));
	} catch (error) {
		if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") throw invalid(`generation ${id} is missing`);
		throw error;
	}
}

async function writeFileOverlayGeneration(rootDir: string, meta: FileOverlayGenerationMeta): Promise<void> {
	await writeJsonAtomic(generationMetaPath(rootDir, meta.id), meta);
	await syncDirectory(rootDir);
}

/** Create the metadata for a root generation. The overlay store itself is initialized when the chain is opened. */
export async function createFileOverlayGeneration(rootDir: string, id: string, opts: FileOverlayGenerationCatalogOptions = {}): Promise<void> {
	assertId(id);
	await withCatalogLock(rootDir, opts, async (lock) => {
		await mkdir(rootDir, { recursive: true });
		await syncDirectory(dirname(rootDir));
		await resolveCatalogChunks(rootDir, opts, { create: true });
		await mkdir(generationDir(rootDir, id));
		await writeFileOverlayGeneration(rootDir, { schemaVersion: OVERLAY_GENERATION_SCHEMA_VERSION, id, createdAt: new Date().toISOString(), sealed: false });
		await lock.assertOwner();
	});
}

/** Open a generation chain by id, following immutable parent links with cycle/depth protection. */
export async function openFileOverlayGenerationChain(rootDir: string, id: string, { maxDepth = 128, withWrite, ...chunkOpts }: FileOverlayGenerationOpenOptions = {}): Promise<LayeredOverlayStore> {
	const resolved = await resolveCatalogChunks(rootDir, chunkOpts);
	const layers: OverlayGenerationLayer[] = [];
	const seen = new Set<string>();
	let at: string | undefined = id;
	while (at !== undefined) {
		if (layers.length >= maxDepth) throw invalid(`generation chain exceeds ${maxDepth} layers`);
		if (seen.has(at)) throw invalid(`generation chain cycles at ${at}`);
		seen.add(at);
		const meta = await readFileOverlayGeneration(rootDir, at);
		if (meta.id !== at) throw invalid(`generation directory ${at} carries id ${meta.id}`);
		layers.unshift({ id: meta.id, ...(meta.parent === undefined ? {} : { parent: meta.parent }), store: catalogStore(rootDir, meta.id, resolved), sealed: meta.sealed });
		at = meta.parent;
	}
	const serializeWrite: OverlayGenerationWriteSerializer = withWrite ?? ((write) => withCatalogLock(rootDir, undefined, () => write()));
	return new LayeredOverlayStore(layers, { name: `file-overlay-generation:${id}`, withWrite: serializeWrite });
}

/**
 * Fork a file-backed generation. The parent is marked sealed first; if the
 * child write then fails, history remains immutable rather than ambiguous.
 * The returned child starts unsealed.
 */
export async function forkFileOverlayGeneration(rootDir: string, parent: LayeredOverlayStore, id: string, opts: FileOverlayGenerationCatalogOptions = {}): Promise<LayeredOverlayStore> {
	assertId(id);
	return withCatalogLock(rootDir, opts, async (lock) => {
		const resolved = await resolveCatalogChunks(rootDir, opts);
		assertCatalogChain(rootDir, parent, resolved);
		const parentId = parent.generation().id;
		const parentMeta = await readFileOverlayGeneration(rootDir, parentId);
		if (!parentMeta.sealed) await writeFileOverlayGeneration(rootDir, { ...parentMeta, sealed: true });
		await mkdir(generationDir(rootDir, id));
		await writeFileOverlayGeneration(rootDir, { schemaVersion: OVERLAY_GENERATION_SCHEMA_VERSION, id, parent: parentId, createdAt: new Date().toISOString(), sealed: false });
		await lock.assertOwner();
		return parent.fork((childId) => catalogStore(rootDir, childId, resolved), id);
	});
}

/** List every generation metadata record in a catalog, strict about unknown/corrupt entries. */
export async function listFileOverlayGenerations(rootDir: string): Promise<FileOverlayGenerationMeta[]> {
	let entries;
	try {
		entries = await readdir(rootDir, { withFileTypes: true });
	} catch (error) {
		if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") return [];
		throw error;
	}
	await readCatalogBinding(rootDir);
	const generations: FileOverlayGenerationMeta[] = [];
	for (const entry of entries) {
		if (entry.isFile() && entry.name === CATALOG_META) continue;
		if (entry.isDirectory() && entry.name === ".chunks") continue;
		if (entry.isDirectory() && (entry.name === ".lock" || entry.name.startsWith(".lock-reclaim-"))) continue;
		if (!entry.isDirectory() || !validGenerationId(entry.name)) throw invalid(`unknown catalog entry ${entry.name}`);
		const meta = await readFileOverlayGeneration(rootDir, entry.name);
		if (meta.id !== entry.name) throw invalid(`generation directory ${entry.name} carries id ${meta.id}`);
		generations.push(meta);
	}
	return generations;
}

/**
 * Compact the head of an open file-backed generation chain. This folds only
 * the head store's batch metadata; it does not flatten parent layers or
 * change logical generation contents. Compact before fork() to keep sealed
 * generations cheap to reopen.
 */
export async function compactFileOverlayGenerationHead(chain: LayeredOverlayStore, opts: FileOverlayGenerationLockOptions = {}): Promise<FileOverlayCompactionResult> {
	const store = chain.head.store;
	if (!(store instanceof FileOverlayStore)) throw new OverlayGenerationError(`overlay generation ${chain.head.id} is not file-backed`);
	const rootDir = dirname(store.dir);
	return withCatalogLock(rootDir, opts, async (lock) => {
		if (store.dir !== generationDir(rootDir, chain.head.id)) throw new OverlayGenerationError(`overlay generation ${chain.head.id} does not belong to this catalog`);
		const result = await store.compact();
		await lock.assertOwner();
		return result;
	});
}

/**
 * Delete one leaf generation directory. A generation with children is refused
 * because removing it would orphan branch history. This does not rewrite or
 * unseal parents: after deleting a child, continue from the parent by forking
 * a new generation. Callers must close chains using the generation first, and
 * must run garbage collection separately to reclaim unreferenced chunks.
 */
export async function deleteFileOverlayGeneration(rootDir: string, id: string, opts: FileOverlayGenerationLockOptions = {}): Promise<void> {
	assertId(id);
	await withCatalogLock(rootDir, opts, async (lock) => {
		const generations = await listFileOverlayGenerations(rootDir);
		if (!generations.some((meta) => meta.id === id)) throw invalid(`generation ${id} is missing`);
		const children = generations.filter((meta) => meta.parent === id).map((meta) => meta.id).sort();
		if (children.length) throw new OverlayGenerationError(`cannot delete overlay generation ${id}: child generation ${children[0]} depends on it`);
		await rm(generationDir(rootDir, id), { recursive: true, force: true });
		await syncDirectory(rootDir);
		await lock.assertOwner();
	});
}

export interface FileOverlayGenerationGcResult {
	dryRun: boolean;
	generations: number;
	storedChunks: number;
	storedBytes: number;
	referencedChunks: number;
	unreferencedChunks: number;
	unreferencedBytes: number;
	deletedChunks: number;
	deletedBytes: number;
	tempFiles: number;
	tempFilesRemoved: number;
}

/**
 * Reclaim chain-wide chunks not referenced by any generation's final visible
 * records. References are computed by replaying immutable batch manifests, so
 * chunks overwritten within one generation are collectable while chunks still
 * visible in any rewindable generation or sibling branch are retained.
 *
 * GC takes the catalog's writer lock for the scan/delete pass; a caller that
 * already holds it passes it through the options. GC first verifies that every
 * referenced chunk exists and refuses ambiguous/corrupt catalogs before it
 * deletes anything. A catalog bound to an external chunk store needs a
 * list-capable backend and `externalObjectsOwnedByCatalog: true`. That flag is
 * the caller's explicit ownership invariant: every object visible under the
 * backend's configured namespace belongs to this catalog alone. Neither the
 * catalog nor content-addressed keys can prove that; a shared backend/prefix
 * can contain objects live for another catalog, and listing them for deletion
 * would be data loss. Deletion durability is best-effort; a power loss can
 * resurrect garbage, never live data, and a later GC can repeat the pass.
 */
export async function collectFileOverlayGenerationGarbage(rootDir: string, opts: { dryRun?: boolean; externalObjectsOwnedByCatalog?: boolean } & FileOverlayGenerationCatalogOptions = {}): Promise<FileOverlayGenerationGcResult> {
	const dryRun = opts.dryRun ?? false;
	return withCatalogLock(rootDir, opts, async (held) => {
		const resolved = await resolveCatalogChunks(rootDir, opts);
		const chunks = resolved.chunks;
		let entries: ChunkStoreEntry[];
		let tempFiles: string[] = [];
		if (resolved.external) {
			if (opts.externalObjectsOwnedByCatalog !== true) throw new OverlayGenerationError("external chunk-store garbage collection needs externalObjectsOwnedByCatalog: true, and that is safe only when the backend namespace is dedicated to this catalog");
			entries = [];
			for await (const entry of chunks.list()) entries.push(entry);
		} else {
			const scan = await scanFileChunkStoreEntries(join(rootDir, ".chunks"));
			entries = scan.entries;
			tempFiles = scan.tempFiles;
		}
		const generations = await listFileOverlayGenerations(rootDir);
		const referenced = new Set<string>();
		for (const meta of generations) {
			for (const key of await scanFileOverlayChunkReferences(generationDir(rootDir, meta.id))) referenced.add(key);
		}
		const stored = new Map(entries.map((entry) => [entry.key, entry.bytes]));
		for (const key of referenced) if (!stored.has(key)) throw invalid(`a generation references missing chunk ${key}`);
		let unreferencedChunks = 0, unreferencedBytes = 0, deletedChunks = 0, deletedBytes = 0;
		for (const entry of entries) {
			if (referenced.has(entry.key)) continue;
			unreferencedChunks++;
			unreferencedBytes += entry.bytes;
			if (!dryRun) {
				await chunks.delete(entry.key);
				deletedChunks++;
				deletedBytes += entry.bytes;
			}
		}
		let tempFilesRemoved = 0;
		if (!dryRun) {
			for (const path of tempFiles) {
				await rm(path, { force: true });
				tempFilesRemoved++;
			}
		}
		await held.assertOwner();
		return {
			dryRun,
			generations: generations.length,
			storedChunks: entries.length,
			storedBytes: entries.reduce((n, entry) => n + entry.bytes, 0),
			referencedChunks: referenced.size,
			unreferencedChunks,
			unreferencedBytes,
			deletedChunks,
			deletedBytes,
			tempFiles: tempFiles.length,
			tempFilesRemoved,
		};
	});
}

export interface FileOverlayGenerationFlattenResult {
	/** The flattened fresh-root chain. Open it with the caller's disk identity before use. */
	chain: LayeredOverlayStore;
	id: string;
	sourceId: string;
	depthBefore: number;
	records: number;
	zeroRecords: number;
	chunkReferences: number;
	logicalBytes: number;
	checkpointBytes: number;
}

async function pathExists(path: string): Promise<boolean> {
	try {
		await lstat(path);
		return true;
	} catch (error) {
		if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") return false;
		throw error;
	}
}

/**
 * Materialize the visible state of a quiescent file-backed chain into a fresh
 * root generation. This is a checkpoint migration, not history rewriting: the
 * source chain and every rewindable generation in it are left untouched, while
 * the new root shares the same content-addressed chunks by reference. Delete
 * old generations explicitly afterwards only when their rewind points are no
 * longer wanted. The catalog's writer lock serializes flattening with saves,
 * forks, deletion and GC.
 */
async function flattenFileOverlayGenerationChainLocked(rootDir: string, source: LayeredOverlayStore, id: string, chunks: ChunkStore, openOpts: FileOverlayGenerationOpenOptions): Promise<FileOverlayGenerationFlattenResult> {
	assertId(id);
	const generations = await listFileOverlayGenerations(rootDir);
	if (generations.some((meta) => meta.id === id)) throw invalid(`generation ${id} already exists`);
	const catalogById = new Map(generations.map((meta) => [meta.id, meta]));
	const finalRecords = new Map<number, FileOverlayRecordEntry>();
	let gen = 0;
	for (const layer of source.layers) {
		if (!(layer.store instanceof FileOverlayStore)) throw new OverlayGenerationError(`overlay generation ${layer.id} is not file-backed`);
		if (layer.store.dir !== generationDir(rootDir, layer.id)) throw new OverlayGenerationError(`overlay generation ${layer.id} does not belong to this catalog`);
		const meta = catalogById.get(layer.id);
		if (!meta) throw invalid(`generation ${layer.id} is missing`);
		if ((meta.parent ?? undefined) !== layer.parent) throw invalid(`generation ${layer.id} parent metadata changed`);
		const replayed = await replayFileOverlayBatches(layer.store.dir);
		for (const [block, record] of replayed.records) finalRecords.set(block, record);
		gen = Math.max(gen, replayed.gen);
	}
	const keys = new Set<string>();
	let logicalBytes = 0, zeroRecords = 0;
	for (const record of finalRecords.values()) {
		if (record.kind === "zero") {
			zeroRecords++;
			continue;
		}
		keys.add(record.key);
		logicalBytes += record.bytes;
	}
	for (const key of keys) if (!(await chunks.has(key))) throw invalid(`flattened generation references missing chunk ${key}`);

	const parentDir = dirname(rootDir);
	const stage = join(parentDir, `.flatten-${randomUUID()}`);
	const target = generationDir(rootDir, id);
	let published = false;
	let checkpointBytes = 0;
	try {
		await mkdir(stage);
		checkpointBytes = await writeFileOverlayCheckpointStore(stage, finalRecords, { gen });
		await writeJsonAtomic(join(stage, "generation.json"), { schemaVersion: OVERLAY_GENERATION_SCHEMA_VERSION, id, createdAt: new Date().toISOString(), sealed: false });
		if (await pathExists(target)) throw invalid(`generation ${id} already exists`);
		await rename(stage, target);
		published = true;
		await syncDirectory(rootDir);
		await syncDirectory(parentDir);
	} finally {
		if (!published) await rm(stage, { recursive: true, force: true });
	}
	return {
		chain: await openFileOverlayGenerationChain(rootDir, id, openOpts),
		id,
		sourceId: source.head.id,
		depthBefore: source.layers.length,
		records: finalRecords.size,
		zeroRecords,
		chunkReferences: keys.size,
		logicalBytes,
		checkpointBytes,
	};
}

export async function flattenFileOverlayGenerationChain(rootDir: string, source: LayeredOverlayStore, id: string, opts: FileOverlayGenerationCatalogOptions = {}): Promise<FileOverlayGenerationFlattenResult> {
	return withCatalogLock(rootDir, opts, async (lock) => {
		const resolved = await resolveCatalogChunks(rootDir, opts);
		assertCatalogChain(rootDir, source, resolved);
		const result = await flattenFileOverlayGenerationChainLocked(rootDir, source, id, resolved.chunks, opts);
		await lock.assertOwner();
		return result;
	});
}

/** Rewind by branching from an immutable historical generation; history itself is never rewritten. */
export async function rewindFileOverlayGeneration(rootDir: string, sourceId: string, id: string, opts: FileOverlayGenerationCatalogOptions = {}): Promise<LayeredOverlayStore> {
	return withCatalogLock(rootDir, opts, async (lock) => {
		const source = await openFileOverlayGenerationChain(rootDir, sourceId, opts);
		return forkFileOverlayGeneration(rootDir, source, id, { ...opts, lock });
	});
}
