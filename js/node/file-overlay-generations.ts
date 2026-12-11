// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File-backed overlay generation catalog. Each generation is one directory
// holding a FileOverlayStore plus a small generation.json written atomically.
// Parent metadata is marked sealed before a child is created, so reopening an
// old generation cannot silently rewrite history; fork it instead. Catalog
// writes are single-writer per root directory.

import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { ChunkStore } from "../core/chunk-store.ts";
import { LayeredOverlayStore, OverlayGenerationError, OVERLAY_GENERATION_SCHEMA_VERSION, validGenerationId, type OverlayGenerationLayer } from "../core/overlay-generations.ts";
import { FileChunkStoreBackend } from "./chunk-store-file.ts";
import { FileOverlayStore } from "./file-overlay-store.ts";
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

// Generation ids cannot start with a dot, so .chunks is reserved for the
// chain-wide content-addressed store without colliding with a generation.
function catalogChunks(rootDir: string): ChunkStore {
	return new ChunkStore(new FileChunkStoreBackend(join(rootDir, ".chunks"), "file-overlay-generation-chunks", { sync: true }));
}

function catalogStore(rootDir: string, id: string, chunks: ChunkStore): FileOverlayStore {
	return new FileOverlayStore(generationDir(rootDir, id), { chunks });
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
export async function createFileOverlayGeneration(rootDir: string, id: string): Promise<void> {
	assertId(id);
	await mkdir(rootDir, { recursive: true });
	await syncDirectory(dirname(rootDir));
	await mkdir(generationDir(rootDir, id));
	await writeFileOverlayGeneration(rootDir, { schemaVersion: OVERLAY_GENERATION_SCHEMA_VERSION, id, createdAt: new Date().toISOString(), sealed: false });
}

/** Open a generation chain by id, following immutable parent links with cycle/depth protection. */
export async function openFileOverlayGenerationChain(rootDir: string, id: string, { maxDepth = 128 }: { maxDepth?: number } = {}): Promise<LayeredOverlayStore> {
	const chunks = catalogChunks(rootDir);
	const layers: OverlayGenerationLayer[] = [];
	const seen = new Set<string>();
	let at: string | undefined = id;
	while (at !== undefined) {
		if (layers.length >= maxDepth) throw invalid(`generation chain exceeds ${maxDepth} layers`);
		if (seen.has(at)) throw invalid(`generation chain cycles at ${at}`);
		seen.add(at);
		const meta = await readFileOverlayGeneration(rootDir, at);
		if (meta.id !== at) throw invalid(`generation directory ${at} carries id ${meta.id}`);
		layers.unshift({ id: meta.id, ...(meta.parent === undefined ? {} : { parent: meta.parent }), store: catalogStore(rootDir, meta.id, chunks), sealed: meta.sealed });
		at = meta.parent;
	}
	return new LayeredOverlayStore(layers, { name: `file-overlay-generation:${id}` });
}

/**
 * Fork a file-backed generation. The parent is marked sealed first; if the
 * child write then fails, history remains immutable rather than ambiguous.
 * The returned child starts unsealed.
 */
export async function forkFileOverlayGeneration(rootDir: string, parent: LayeredOverlayStore, id: string): Promise<LayeredOverlayStore> {
	assertId(id);
	const parentId = parent.generation().id;
	const parentMeta = await readFileOverlayGeneration(rootDir, parentId);
	if (!parentMeta.sealed) await writeFileOverlayGeneration(rootDir, { ...parentMeta, sealed: true });
	await mkdir(generationDir(rootDir, id));
	await writeFileOverlayGeneration(rootDir, { schemaVersion: OVERLAY_GENERATION_SCHEMA_VERSION, id, parent: parentId, createdAt: new Date().toISOString(), sealed: false });
	return parent.fork((childId) => catalogStore(rootDir, childId, catalogChunks(rootDir)), id);
}

/** Rewind by branching from an immutable historical generation; history itself is never rewritten. */
export async function rewindFileOverlayGeneration(rootDir: string, sourceId: string, id: string): Promise<LayeredOverlayStore> {
	const source = await openFileOverlayGenerationChain(rootDir, sourceId);
	return forkFileOverlayGeneration(rootDir, source, id);
}
