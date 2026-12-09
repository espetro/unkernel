// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Immutable copy-on-write overlay generations. A generation chain is a small
// sequence of OverlayStore layers: writes go only to the unsealed head,
// reads resolve from newest to oldest, and fork() seals the head before
// returning a child chain. Deletions become empty shadow records in the
// head, which is exactly CowDisk's zero-block representation; this keeps
// immutable parents readable without tombstone-side metadata or copying
// shared blocks.

import type { OverlayStore, StoreIndex } from "./block.ts";

export const OVERLAY_GENERATION_SCHEMA_VERSION = 1 as const;

const GENERATION_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;

export class OverlayGenerationError extends Error {
	readonly code = "OVERLAY_GENERATION";
	constructor(message: string) {
		super(message);
		this.name = "OverlayGenerationError";
	}
}

export class OverlayGenerationSealedError extends Error {
	readonly code = "OVERLAY_GENERATION_SEALED";
	readonly generation: string;
	constructor(generation: string) {
		super(`overlay generation ${generation} is sealed`);
		this.name = "OverlayGenerationSealedError";
		this.generation = generation;
	}
}

export interface OverlayGenerationLayer {
	id: string;
	parent?: string;
	store: OverlayStore;
	sealed: boolean;
	/** Keys visible in this layer, maintained by LayeredOverlayStore. */
	keys?: Set<number>;
}

export interface OverlayGenerationInfo {
	schemaVersion: typeof OVERLAY_GENERATION_SCHEMA_VERSION;
	id: string;
	parent?: string;
	depth: number;
	sealed: boolean;
	blocks: number;
}

export interface OverlayGenerationUsage {
	chunks: number;
	bytes: number;
	measured: boolean;
	layers: Array<{ id: string; chunks: number; bytes: number; measured: boolean }>;
}

/** Serialize or authorize one generation write; the write is the callback's whole body. */
export type OverlayGenerationWriteSerializer = <T>(write: () => Promise<T>) => Promise<T>;

export function validGenerationId(id: string): boolean {
	return GENERATION_ID_RE.test(id);
}

function assertGenerationId(id: string): string {
	if (!validGenerationId(id)) throw new OverlayGenerationError(`invalid overlay generation id ${JSON.stringify(id)}`);
	return id;
}

function layerUsage(store: OverlayStore): Promise<{ chunks: number; bytes: number } | undefined> {
	const usage = (store as OverlayStore & { usage?: () => Promise<{ chunks: number; bytes: number }> | { chunks: number; bytes: number } }).usage;
	return usage ? Promise.resolve(usage.call(store)) : Promise.resolve(undefined);
}

/**
 * An OverlayStore made of immutable parent layers plus one mutable head.
 * It is still single-writer, like the stores it wraps. Sealing is enforced
 * against writes through this wrapper; callers must not write directly to
 * a layer store they have handed to a generation chain.
 */
export class LayeredOverlayStore implements OverlayStore {
	readonly name?: string;
	readonly layers: OverlayGenerationLayer[];
	#index: StoreIndex | undefined;
	#withWrite?: OverlayGenerationWriteSerializer;

	constructor(layers: readonly OverlayGenerationLayer[], opts: { name?: string; withWrite?: OverlayGenerationWriteSerializer } = {}) {
		if (!layers.length) throw new OverlayGenerationError("an overlay generation needs at least one layer");
		const ids = new Set<string>();
		for (let i = 0; i < layers.length; i++) {
			const layer = layers[i]!;
			assertGenerationId(layer.id);
			if (ids.has(layer.id)) throw new OverlayGenerationError(`duplicate overlay generation id ${layer.id}`);
			ids.add(layer.id);
			if (layer.parent !== undefined) assertGenerationId(layer.parent);
			if (i === 0 && layer.parent !== undefined) throw new OverlayGenerationError(`overlay generation root ${layer.id} has parent ${layer.parent}`);
			if (i > 0 && layer.parent !== layers[i - 1]!.id) throw new OverlayGenerationError(`overlay generation layer ${layer.id} does not parent to ${layers[i - 1]!.id}`);
		}
		this.layers = layers.map((layer) => ({ ...layer, keys: layer.keys ? new Set(layer.keys) : undefined }));
		this.name = opts.name ?? `overlay-generation:${this.head.id}`;
		this.#withWrite = opts.withWrite;
	}

	get head(): OverlayGenerationLayer {
		return this.layers.at(-1)!;
	}

	get sealed(): boolean {
		return this.head.sealed;
	}

	get ephemeral(): boolean {
		return this.layers.some((layer) => layer.store.ephemeral);
	}

	async open(identity: string, opts: { onMismatch?: "clear" | "refuse"; write?: boolean } = {}): Promise<StoreIndex> {
		if (this.#index) return { ...this.#index, keys: new Set(this.#index.keys) };
		// CowDisk's compatibility default is onMismatch:"clear". That is safe
		// for one overlay but catastrophic for immutable generations shared by
		// forks, so a mismatched chain always refuses; reset by creating a new
		// generation root, never by rewriting history in place.
		opts = { ...opts, onMismatch: "refuse" };
		const keys = new Set<number>();
		let initialized = true;
		let gen: number | undefined;
		const uids: string[] = [];
		for (let i = 0; i < this.layers.length; i++) {
			const layer = this.layers[i]!;
			const isHead = i + 1 === this.layers.length;
			const index = await layer.store.open(identity, { ...opts, write: isHead ? opts.write : false });
			if (index.mismatch !== undefined || index.cleared !== undefined) return { keys: new Set(), initialized: false, mismatch: index.mismatch, cleared: index.cleared };
			layer.keys = new Set(index.keys);
			for (const block of index.keys) keys.add(block);
			initialized &&= index.initialized;
			if (index.gen !== undefined) gen = Math.max(gen ?? 0, index.gen);
			uids.push(`${layer.id}:${index.uid ?? "-"}`);
		}
		this.#index = { keys, initialized, gen, uid: uids.join("/") };
		return { ...this.#index, keys: new Set(keys) };
	}

	async getBlocks(blocks: number[]): Promise<Map<number, Uint8Array>> {
		const unresolved = new Set(blocks);
		const out = new Map<number, Uint8Array>();
		for (let i = this.layers.length - 1; i >= 0 && unresolved.size; i--) {
			const layer = this.layers[i]!;
			const want = [...unresolved].filter((block) => layer.keys?.has(block));
			if (!want.length) continue;
			const got = await layer.store.getBlocks(want);
			for (const block of want) {
				const data = got.get(block);
				if (data === undefined) throw new OverlayGenerationError(`block ${block} is missing from overlay generation layer ${layer.id}`);
				out.set(block, data);
				unresolved.delete(block);
			}
		}
		return out;
	}

	async save(puts: Array<[number, Uint8Array]>, dels: number[], meta?: { gen: number }): Promise<void> {
		const write = async () => {
			const head = this.head;
			if (head.sealed) throw new OverlayGenerationSealedError(head.id);
			// On a zero base CowDisk deletes zeroed blocks. In a generation chain
			// deletion must shadow a positive parent record, so persist it as the
			// empty record CowDisk already uses for a zero block.
			const shadows: Array<[number, Uint8Array]> = dels.map((block) => [block, new Uint8Array(0)]);
			await head.store.save([...puts, ...shadows], [], meta);
			if (!head.keys) head.keys = new Set();
			for (const [block] of puts) head.keys.add(block);
			for (const block of dels) head.keys.add(block);
			if (this.#index) {
				for (const [block] of puts) this.#index.keys.add(block);
				for (const block of dels) this.#index.keys.add(block);
				if (meta) this.#index.gen = meta.gen;
			}
		};
		return this.#withWrite ? this.#withWrite(write) : write();
	}

	/** Seal the head. It remains readable and can be forked, but never written again. */
	seal(): void {
		this.head.sealed = true;
	}

	/**
	 * Create a child generation. The current head is sealed first; the child
	 * starts empty and physically shares every parent block by reference.
	 * `createLayer` owns where the new head lives (memory, files, OPFS, objects).
	 */
	async fork(createLayer: (id: string, parent: string) => OverlayStore | Promise<OverlayStore>, id: string = crypto.randomUUID()): Promise<LayeredOverlayStore> {
		assertGenerationId(id);
		if (this.layers.some((layer) => layer.id === id)) throw new OverlayGenerationError(`duplicate overlay generation id ${id}`);
		this.seal();
		const store = await createLayer(id, this.head.id);
		return new LayeredOverlayStore([...this.layers, { id, parent: this.head.id, store, sealed: false }], { name: this.name, ...(this.#withWrite ? { withWrite: this.#withWrite } : {}) });
	}

	generation(): OverlayGenerationInfo {
		return {
			schemaVersion: OVERLAY_GENERATION_SCHEMA_VERSION,
			id: this.head.id,
			...(this.head.parent !== undefined ? { parent: this.head.parent } : {}),
			depth: this.layers.length,
			sealed: this.head.sealed,
			blocks: this.#index?.keys.size ?? new Set(this.layers.flatMap((layer) => [...layer.keys ?? []])).size,
		};
	}

	async usage(): Promise<OverlayGenerationUsage> {
		const layers: OverlayGenerationUsage["layers"] = [];
		let chunks = 0, bytes = 0, measured = true;
		for (const layer of this.layers) {
			const usage = await layerUsage(layer.store);
			if (usage) {
				chunks += usage.chunks;
				bytes += usage.bytes;
				layers.push({ id: layer.id, chunks: usage.chunks, bytes: usage.bytes, measured: true });
			} else {
				measured = false;
				layers.push({ id: layer.id, chunks: 0, bytes: 0, measured: false });
			}
		}
		return { chunks, bytes, measured, layers };
	}

	/** Generation layers may be shared by forks, so deleting them needs reference ownership outside this wrapper. */
	async clear(): Promise<void> {
		throw new OverlayGenerationError("clearing immutable overlay generations needs explicit owner/reference management");
	}
}

/** A small copying in-memory OverlayStore, useful for ephemeral generations and conformance tests. */
export class MemoryOverlayStore implements OverlayStore {
	readonly name: string;
	readonly ephemeral = true;
	readonly blocks = new Map<number, Uint8Array>();
	gen = 0;
	uid: string;
	#identity: string | undefined;
	#opened = false;
	#readOnly = false;

	constructor(opts: { name?: string; uid?: string } = {}) {
		this.name = opts.name ?? "memory-overlay";
		this.uid = opts.uid ?? crypto.randomUUID();
	}

	async open(identity: string, { onMismatch = "refuse", write = true }: { onMismatch?: "clear" | "refuse"; write?: boolean } = {}): Promise<StoreIndex> {
		if (this.#opened && this.#identity !== identity) {
			if (onMismatch === "refuse" || !write) return { keys: new Set(), initialized: false, mismatch: this.#identity, gen: this.gen, uid: this.uid };
			const cleared = this.#identity;
			await this.clear();
			this.#identity = identity;
			this.#readOnly = false;
			return { keys: new Set(), initialized: false, cleared, gen: this.gen, uid: this.uid };
		}
		this.#opened = true;
		this.#readOnly = !write;
		this.#identity ??= identity;
		return { keys: new Set(this.blocks.keys()), initialized: false, gen: this.gen, uid: this.uid };
	}

	async getBlocks(blocks: number[]): Promise<Map<number, Uint8Array>> {
		const out = new Map<number, Uint8Array>();
		for (const block of new Set(blocks)) {
			const data = this.blocks.get(block);
			if (data !== undefined) out.set(block, data.slice());
		}
		return out;
	}

	async save(puts: Array<[number, Uint8Array]>, dels: number[], meta?: { gen: number }): Promise<void> {
		if (this.#readOnly) throw new OverlayGenerationError("memory overlay store is read-only");
		const seen = new Set<number>();
		for (const [block] of puts) {
			if (!Number.isSafeInteger(block) || block < 0) throw new OverlayGenerationError(`invalid overlay block ${block}`);
			if (seen.has(block)) throw new OverlayGenerationError(`duplicate overlay block ${block} in save`);
			seen.add(block);
		}
		for (const block of dels) {
			if (!Number.isSafeInteger(block) || block < 0) throw new OverlayGenerationError(`invalid overlay block ${block}`);
			if (seen.has(block)) throw new OverlayGenerationError(`overlay block ${block} is both put and deleted in save`);
			seen.add(block);
		}
		for (const [block, data] of puts) this.blocks.set(block, data.slice());
		for (const block of dels) this.blocks.delete(block);
		if (meta) this.gen = meta.gen;
	}

	async clear(): Promise<void> {
		if (this.#readOnly) throw new OverlayGenerationError("memory overlay store is read-only");
		this.blocks.clear();
		this.gen = 0;
		this.uid = crypto.randomUUID();
	}

	usage(): { chunks: number; bytes: number } {
		let bytes = 0;
		for (const data of this.blocks.values()) bytes += data.byteLength;
		return { chunks: this.blocks.size, bytes };
	}
}
