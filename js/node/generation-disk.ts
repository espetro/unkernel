// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node data disks backed by file overlay generation catalogs. The template
// is seeded into the catalog once instead of materializing a full image;
// later writes become copy-on-write generation records. The catalog remains
// explicitly single-writer, like the underlying file overlay store.

import { CowDisk, ZeroBase } from "../core/block.ts";
import { readKwsparse, type KwsparseImage } from "../core/kwsparse.ts";
import { MemoryOverlayStore, type LayeredOverlayStore } from "../core/overlay-generations.ts";
import { createFileOverlayGeneration, listFileOverlayGenerations, openFileOverlayGenerationChain } from "./file-overlay-generations.ts";

const BLOCK = 4096;

export interface FileGenerationDataDiskOptions {
	/** Catalog root directory. It is created when the first generation is created. */
	dir: string;
	/** Generation to open, default "main". A missing generation is created only for an empty catalog. */
	generation?: string;
	/** The template: a kwsparse image (gzipped or not), or a decoded one. */
	template: Uint8Array | ArrayBuffer | KwsparseImage;
	/** Keep this run's writes in an ephemeral in-memory child generation, like --snapshot for a plain image. The catalog still creates/seeds the persistent generation on first use. */
	snapshot?: boolean;
	log?: (msg: string) => void;
	onError?: (err: unknown) => void;
}

export interface FileGenerationDataDisk {
	disk: CowDisk;
	chain: LayeredOverlayStore;
	generation: string;
	created: boolean;
	/** The template was written into the catalog by this open (first use, or completion after an interrupted first use). */
	seeded: boolean;
	identity: string;
}

async function decodeTemplate(template: FileGenerationDataDiskOptions["template"]): Promise<KwsparseImage> {
	const tpl = "indices" in template ? template : await readKwsparse(template);
	if (tpl.blockSize !== BLOCK) throw new Error(`data disk template: block size ${tpl.blockSize}, need ${BLOCK}`);
	return tpl;
}

/** Identity of the seeded data-disk format in a generation catalog. */
export function fileGenerationDataDiskIdentity(size: number): string {
	return `kwdata-v1 size=${size} bs=${BLOCK}`;
}

/**
 * Open a data disk whose writes persist in a file-backed generation chain.
 * Like the browser data disk, the template is seeded into the overlay once;
 * after that the catalog is self-contained and a kernel/template update does
 * not change the disk underneath the guest. The zero base plus seed records
 * keep discard/delete semantics correct, while immutable parent generations
 * still turn deletions into shadow records.
 */
export async function openFileGenerationDataDisk(opts: FileGenerationDataDiskOptions): Promise<FileGenerationDataDisk> {
	const generation = opts.generation ?? "main";
	const template = await decodeTemplate(opts.template);
	if (template.size < BLOCK) throw new Error(`data disk template: size ${template.size}, need at least ${BLOCK}`);
	const identity = fileGenerationDataDiskIdentity(template.size);
	const generations = await listFileOverlayGenerations(opts.dir);
	let created = false;
	if (!generations.some((meta) => meta.id === generation)) {
		if (generations.length) throw new Error(`overlay generation ${generation} is missing in ${opts.dir}; choose an existing generation or fork one explicitly`);
		await createFileOverlayGeneration(opts.dir, generation);
		created = true;
	}
	let chain = await openFileOverlayGenerationChain(opts.dir, generation);
	const st = await chain.open(identity, { write: true });
	if (st.mismatch !== undefined) {
		const e = new Error(`saved data belongs to "${st.mismatch}", expected "${identity}"`);
		e.name = "StoreMismatchError";
		throw e;
	}
	let seeded = false;
	if (!st.keys.size) {
		// One batch is the seed transaction: it is either wholly visible or
		// absent, so an interrupted first open simply seeds again. Once seeded,
		// even zeroing every template block leaves explicit zero/delete shadow
		// records, so an empty index cannot be mistaken for a seeded disk.
		const entries: Array<[number, Uint8Array]> = template.indices.map((block, i) => [block, template.block(i)]);
		// A blank template has no non-zero blocks, but it still needs one
		// zero record as the initialization marker; it reads exactly as zeros.
		if (!entries.length) entries.push([0, new Uint8Array(0)]);
		await chain.save(entries, []);
		seeded = true;
	}
	if (opts.snapshot) {
		// This fork is deliberately memory-only: do not write generation.json
		// for it. Sealing is in-memory too, so the persistent head remains the
		// writable parent for the next non-snapshot open.
		chain = await chain.fork((id) => new MemoryOverlayStore({ name: `memory-overlay-generation:${id}` }), "snapshot");
		await chain.open(identity, { write: true });
	}
	const base = new ZeroBase(template.size);
	base.identity = identity;
	const disk = new CowDisk(base, { store: chain, log: opts.log, onError: opts.onError });
	await disk.open({ onMismatch: "refuse" });
	disk.identity = identity;
	return { disk, chain, generation, created, identity, seeded };
}
