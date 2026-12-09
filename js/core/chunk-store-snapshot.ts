// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Semantic machine-snapshot storage in a content-addressed chunk store.
// Unlike the streaming snapshot byte format, this layout stores every
// nonzero 64 KiB memory chunk by its own digest, so repeated checkpoints of
// one machine reuse unchanged memory. The small JSON manifest is itself
// content-addressed; its key is the only value a caller has to keep.

import { ChunkManifestError, ChunkStore, assertChunkKey, validChunkKey } from "./chunk-store.ts";
import { isZeroBytes } from "./zero-scan.ts";
import { markSnapshotMemoryUsedChunks, newSnapshotMemory, snapshotMemoryUsedChunks, type DeviceSnapshots, type KernelSnapshot } from "./snapshot.ts";
import { decodeOverlay, encodeOverlay, type DiskSnapshotState } from "./block.ts";
import type { TtySessionSnapshot } from "./tty.ts";

export const SNAPSHOT_CHUNKS_SCHEMA_VERSION = 1 as const;
export const SNAPSHOT_MEMORY_CHUNK_BYTES = 65536;

export interface SnapshotChunkManifestChunk {
	index: number;
	key: string;
}

/** JSON form of a disk snapshot state. A forked overlay is content-addressed rather than embedded. */
export type SnapshotChunkManifestDisk = Omit<DiskSnapshotState, "overlay"> & {
	overlayKey?: string;
	overlayBytes?: number;
};

export interface SnapshotChunkManifest {
	schemaVersion: typeof SNAPSHOT_CHUNKS_SCHEMA_VERSION;
	snapshotVersion: 1;
	fingerprint: string;
	cpus: number;
	memory64: boolean;
	memoryBytes: number;
	freeBytes: number;
	monotonicMs: number;
	consoleSize: number;
	inputBytes: number;
	inputKey?: string;
	chunks: SnapshotChunkManifestChunk[];
	disks: SnapshotChunkManifestDisk[];
	devices: DeviceSnapshots;
	ttys?: TtySessionSnapshot[];
}

export interface SnapshotChunkWriteStats {
	memoryBytes: number;
	memoryChunks: number;
	zeroChunks: number;
	reusedMemoryChunks: number;
	writtenMemoryChunks: number;
	writtenMemoryBytes: number;
	overlayObjects: number;
	overlayBytes: number;
	reusedOverlayObjects: number;
	writtenOverlayObjects: number;
	writtenOverlayBytes: number;
	/** Time spent scanning memory chunks for zero content. */
	scanMs: number;
	/** Time spent in the store for memory chunks, console input and the manifest. */
	writeMs: number;
	totalMs: number;
}

export interface SnapshotChunkIoOptions {
	/** Maximum concurrent chunk reads/writes, 1-32. Default 8. */
	concurrency?: number;
}

function ioConcurrency(options: SnapshotChunkIoOptions | undefined): number {
	const concurrency = options?.concurrency ?? 8;
	if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 32) throw new RangeError("snapshot chunk concurrency must be an integer from 1 to 32");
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

export interface SnapshotChunkWriteResult {
	/** Content-addressed key of the manifest. Keep this value to restore the snapshot. */
	key: string;
	manifest: SnapshotChunkManifest;
	stats: SnapshotChunkWriteStats;
}

/** WebCrypto digest input cannot be a view of shared memory, while real snapshot memory often is. */
function unsharedBytes(bytes: Uint8Array): Uint8Array {
	return bytes.buffer instanceof SharedArrayBuffer ? bytes.slice() : bytes;
}

function bad(message: string): never {
	throw new ChunkManifestError(`snapshot chunk manifest: ${message}`);
}

function object(value: unknown): value is Record<string, unknown> {
	return !!value && typeof value === "object" && !Array.isArray(value);
}

function finiteNumber(value: unknown, min: number, field: string): number {
	if (typeof value !== "number" || !Number.isFinite(value) || value < min) bad(`${field} is not a finite number at least ${min}`);
	return value;
}

function integer(value: unknown, min: number, field: string): number {
	if (!Number.isSafeInteger(value) || (value as number) < min) bad(`${field} is not a safe integer at least ${min}`);
	return value as number;
}

const MANIFEST_FIELDS = new Set(["schemaVersion", "snapshotVersion", "fingerprint", "cpus", "memory64", "memoryBytes", "freeBytes", "monotonicMs", "consoleSize", "inputBytes", "inputKey", "chunks", "disks", "devices", "ttys"]);
const CHUNK_FIELDS = new Set(["index", "key"]);
const DISK_FIELDS = new Set(["name", "identity", "gen", "stamp", "overlayKey", "overlayBytes"]);

/** Strictly validate untrusted snapshot-manifest data. Device/disk payload shapes remain the snapshot format's shallow JSON data. */
export function validateSnapshotChunkManifest(value: unknown): SnapshotChunkManifest {
	if (!object(value)) bad("not an object");
	for (const key of Object.keys(value)) if (!MANIFEST_FIELDS.has(key)) bad(`unknown field ${JSON.stringify(key)}`);
	if (value.schemaVersion !== SNAPSHOT_CHUNKS_SCHEMA_VERSION) bad(`unsupported schemaVersion ${String(value.schemaVersion)}`);
	if (value.snapshotVersion !== 1) bad(`unsupported snapshotVersion ${String(value.snapshotVersion)}`);
	if (typeof value.fingerprint !== "string" || !value.fingerprint) bad("fingerprint is not a non-empty string");
	const cpus = integer(value.cpus, 1, "cpus");
	if (value.memory64 !== true && value.memory64 !== false) bad("memory64 is not boolean");
	const memoryBytes = integer(value.memoryBytes, SNAPSHOT_MEMORY_CHUNK_BYTES, "memoryBytes");
	if (memoryBytes % SNAPSHOT_MEMORY_CHUNK_BYTES) bad(`memoryBytes is not a multiple of ${SNAPSHOT_MEMORY_CHUNK_BYTES}`);
	const freeBytes = integer(value.freeBytes, 0, "freeBytes");
	if (freeBytes > memoryBytes) bad("freeBytes exceeds memoryBytes");
	const monotonicMs = finiteNumber(value.monotonicMs, 0, "monotonicMs");
	const consoleSize = integer(value.consoleSize, 0, "consoleSize");
	const inputBytes = integer(value.inputBytes, 0, "inputBytes");
	let inputKey: string | undefined;
	if (inputBytes === 0) {
		if (value.inputKey !== undefined) bad("inputKey is present for empty input");
	} else {
		if (typeof value.inputKey !== "string" || !validChunkKey(value.inputKey)) bad("inputKey is not a valid chunk key");
		inputKey = value.inputKey;
	}
	if (!Array.isArray(value.chunks)) bad("chunks is not an array");
	const memoryChunks = memoryBytes / SNAPSHOT_MEMORY_CHUNK_BYTES;
	const chunks: SnapshotChunkManifestChunk[] = [];
	let previous = -1;
	for (let i = 0; i < value.chunks.length; i++) {
		const raw = value.chunks[i] as unknown;
		if (!object(raw)) bad(`chunk ${i} is not an object`);
		for (const key of Object.keys(raw)) if (!CHUNK_FIELDS.has(key)) bad(`chunk ${i} has unknown field ${JSON.stringify(key)}`);
		const index = integer(raw.index, 0, `chunk ${i} index`);
		if (index >= memoryChunks) bad(`chunk ${i} index ${index} is outside ${memoryChunks} memory chunks`);
		if (index <= previous) bad("chunk indexes are not strictly ascending");
		if (typeof raw.key !== "string" || !validChunkKey(raw.key)) bad(`chunk ${i} has an invalid key`);
		chunks.push({ index, key: raw.key });
		previous = index;
	}
	if (!Array.isArray(value.disks)) bad("disks is not an array");
	const disks: SnapshotChunkManifestDisk[] = [];
	for (let i = 0; i < value.disks.length; i++) {
		const raw = value.disks[i] as unknown;
		if (!object(raw)) bad(`disk ${i} is not an object`);
		for (const key of Object.keys(raw)) if (!DISK_FIELDS.has(key)) bad(`disk ${i} has unknown field ${JSON.stringify(key)}`);
		if (typeof raw.name !== "string") bad(`disk ${i} name is not a string`);
		if (typeof raw.identity !== "string" || !raw.identity) bad(`disk ${i} identity is not a non-empty string`);
		const gen = integer(raw.gen, 0, `disk ${i} gen`);
		if (raw.stamp !== undefined && typeof raw.stamp !== "string") bad(`disk ${i} stamp is not a string`);
		let overlayKey: string | undefined;
		let overlayBytes: number | undefined;
		if (raw.overlayKey !== undefined) {
			if (typeof raw.overlayKey !== "string" || !validChunkKey(raw.overlayKey)) bad(`disk ${i} has an invalid overlayKey`);
			overlayKey = raw.overlayKey;
			overlayBytes = integer(raw.overlayBytes, 4, `disk ${i} overlayBytes`);
		} else if (raw.overlayBytes !== undefined) bad(`disk ${i} overlayBytes is present without overlayKey`);
		disks.push({
			name: raw.name,
			identity: raw.identity,
			gen,
			...(raw.stamp === undefined ? {} : { stamp: raw.stamp }),
			...(overlayKey === undefined ? {} : { overlayKey, overlayBytes: overlayBytes! }),
		});
	}
	if (!object(value.devices)) bad("devices is not an object");
	let ttys: TtySessionSnapshot[] | undefined;
	if (value.ttys !== undefined) {
		if (!Array.isArray(value.ttys)) bad("ttys is not an array");
		for (let i = 0; i < value.ttys.length; i++) if (!object(value.ttys[i]) || typeof (value.ttys[i] as Record<string, unknown>).id !== "string") bad(`tty ${i} is malformed`);
		ttys = value.ttys as TtySessionSnapshot[];
	}
	return {
		schemaVersion: SNAPSHOT_CHUNKS_SCHEMA_VERSION,
		snapshotVersion: 1,
		fingerprint: value.fingerprint,
		cpus,
		memory64: value.memory64,
		memoryBytes,
		freeBytes,
		monotonicMs,
		consoleSize,
		inputBytes,
		...(inputKey === undefined ? {} : { inputKey }),
		chunks,
		disks,
		devices: value.devices as DeviceSnapshots,
		...(ttys?.length ? { ttys } : {}),
	};
}

/**
 * Store a machine snapshot semantically: one object per nonzero 64 KiB
 * memory chunk, one encoded object per forked disk overlay, one for console
 * input when present, and one JSON manifest. Unchanged chunks/objects of
 * repeated checkpoints deduplicate by content address.
 */
export async function writeSnapshotChunks(store: ChunkStore, snapshot: KernelSnapshot, options: SnapshotChunkIoOptions = {}): Promise<SnapshotChunkWriteResult> {
	if (snapshot.version !== 1) throw new Error(`unsupported snapshot version ${String(snapshot.version)}`);
	const concurrency = ioConcurrency(options);
	const totalStarted = performance.now();
	const memory = snapshot.memory;
	if (memory.byteLength % SNAPSHOT_MEMORY_CHUNK_BYTES) throw new Error(`snapshot memory must be whole ${SNAPSHOT_MEMORY_CHUNK_BYTES}-byte chunks`);
	const known = snapshotMemoryUsedChunks(memory);
	const memoryChunkCount = memory.byteLength / SNAPSHOT_MEMORY_CHUNK_BYTES;
	const scanStarted = performance.now();
	const nonzero: number[] = [];
	for (let index = 0; index < memoryChunkCount; index++) {
		if ((!known || known[index]) && !isZeroBytes(memory, index * SNAPSHOT_MEMORY_CHUNK_BYTES, SNAPSHOT_MEMORY_CHUNK_BYTES)) nonzero.push(index);
	}
	const scanMs = performance.now() - scanStarted;
	const writeStarted = performance.now();
	const writes = await mapLimited(nonzero, concurrency, async (index) => {
		const bytes = memory.subarray(index * SNAPSHOT_MEMORY_CHUNK_BYTES, (index + 1) * SNAPSHOT_MEMORY_CHUNK_BYTES);
		const put = await store.put(unsharedBytes(bytes));
		return { index, key: put.key, reused: put.reused, bytes: bytes.byteLength };
	});
	const chunks: SnapshotChunkManifestChunk[] = [];
	let reusedMemoryChunks = 0, writtenMemoryChunks = 0, writtenMemoryBytes = 0;
	for (const put of writes) {
		if (put.reused) reusedMemoryChunks++;
		else {
			writtenMemoryChunks++;
			writtenMemoryBytes += put.bytes;
		}
		chunks.push({ index: put.index, key: put.key });
	}
	let inputKey: string | undefined;
	if (snapshot.input.byteLength) inputKey = (await store.put(unsharedBytes(snapshot.input))).key;
	let overlayObjects = 0, overlayBytes = 0, reusedOverlayObjects = 0, writtenOverlayObjects = 0, writtenOverlayBytes = 0;
	const overlayWrites = await mapLimited(snapshot.disks, concurrency, async (disk) => {
		const { overlay, ...state } = disk;
		if (overlay === undefined) return { state };
		const encodedOverlay = encodeOverlay(overlay);
		const put = await store.put(encodedOverlay);
		return { state, encodedBytes: encodedOverlay.byteLength, key: put.key, reused: put.reused };
	});
	const disks: SnapshotChunkManifestDisk[] = [];
	for (const write of overlayWrites) {
		const encodedBytes = write.encodedBytes;
		if (write.key === undefined || encodedBytes === undefined) {
			disks.push(write.state);
			continue;
		}
		overlayObjects++;
		overlayBytes += encodedBytes;
		if (write.reused) reusedOverlayObjects++;
		else {
			writtenOverlayObjects++;
			writtenOverlayBytes += encodedBytes;
		}
		disks.push({ ...write.state, overlayKey: write.key, overlayBytes: encodedBytes });
	}
	const manifest: SnapshotChunkManifest = {
		schemaVersion: SNAPSHOT_CHUNKS_SCHEMA_VERSION,
		snapshotVersion: 1,
		fingerprint: snapshot.fingerprint,
		cpus: snapshot.cpus ?? 1,
		memory64: snapshot.memory64,
		memoryBytes: memory.byteLength,
		freeBytes: snapshot.freeBytes ?? 0,
		monotonicMs: snapshot.monotonicMs,
		consoleSize: snapshot.consoleSize,
		inputBytes: snapshot.input.byteLength,
		...(inputKey === undefined ? {} : { inputKey }),
		chunks,
		disks,
		devices: snapshot.devices,
		...(snapshot.ttys?.length ? { ttys: snapshot.ttys } : {}),
	};
	const encoded = new TextEncoder().encode(JSON.stringify(manifest));
	const key = (await store.put(encoded)).key;
	const writeMs = performance.now() - writeStarted;
	return {
		key,
		manifest,
		stats: {
			memoryBytes: memory.byteLength,
			memoryChunks: nonzero.length,
			zeroChunks: memoryChunkCount - nonzero.length,
			reusedMemoryChunks,
			writtenMemoryChunks,
			writtenMemoryBytes,
			overlayObjects,
			overlayBytes,
			reusedOverlayObjects,
			writtenOverlayObjects,
			writtenOverlayBytes,
			scanMs,
			writeMs,
			totalMs: performance.now() - totalStarted,
		},
	};
}

/** Read a snapshot stored by writeSnapshotChunks(). Every object, including the manifest, is digest-verified by ChunkStore.get(). */
export async function readSnapshotChunks(store: ChunkStore, key: string, options: SnapshotChunkIoOptions = {}): Promise<KernelSnapshot> {
	assertChunkKey(key);
	const concurrency = ioConcurrency(options);
	const encoded = await store.get(key);
	let parsed: unknown;
	try {
		parsed = JSON.parse(new TextDecoder().decode(encoded));
	} catch {
		bad("manifest JSON does not parse");
	}
	const manifest = validateSnapshotChunkManifest(parsed);
	let input: Uint8Array = new Uint8Array();
	if (manifest.inputBytes) {
		input = await store.get(manifest.inputKey!);
		if (input.byteLength !== manifest.inputBytes) bad(`input is ${input.byteLength} bytes, expected ${manifest.inputBytes}`);
	}
	const memory = newSnapshotMemory(manifest.memoryBytes);
	const used = new Uint8Array(Math.ceil(manifest.memoryBytes / SNAPSHOT_MEMORY_CHUNK_BYTES));
	await mapLimited(manifest.chunks, concurrency, async (chunk) => {
		const bytes = await store.get(chunk.key);
		if (bytes.byteLength !== SNAPSHOT_MEMORY_CHUNK_BYTES) bad(`chunk ${chunk.index} is ${bytes.byteLength} bytes, expected ${SNAPSHOT_MEMORY_CHUNK_BYTES}`);
		memory.set(bytes, chunk.index * SNAPSHOT_MEMORY_CHUNK_BYTES);
		used[chunk.index] = 1;
	});
	markSnapshotMemoryUsedChunks(memory, used);
	const disks = await mapLimited(manifest.disks, concurrency, async (disk): Promise<DiskSnapshotState> => {
		const { overlayKey, overlayBytes, ...state } = disk;
		if (overlayKey === undefined) return state;
		const encodedOverlay = await store.get(overlayKey);
		if (encodedOverlay.byteLength !== overlayBytes) bad(`disk ${state.name} overlay is ${encodedOverlay.byteLength} bytes, expected ${overlayBytes}`);
		let overlay: Map<number, Uint8Array>;
		try {
			overlay = decodeOverlay(encodedOverlay);
		} catch (error) {
			bad(`disk ${state.name} overlay is invalid: ${(error as Error).message}`);
		}
		return { ...state, overlay };
	});
	return {
		version: 1,
		fingerprint: manifest.fingerprint,
		cpus: manifest.cpus,
		memory64: manifest.memory64,
		memory,
		freeBytes: manifest.freeBytes,
		monotonicMs: manifest.monotonicMs,
		consoleSize: manifest.consoleSize,
		input,
		disks,
		devices: manifest.devices,
		...(manifest.ttys?.length ? { ttys: manifest.ttys } : {}),
	};
}
