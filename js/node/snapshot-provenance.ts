// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node file helpers for snapshot provenance manifests. A manifest is useful
// only when the user transports or selects it as trusted input; these helpers
// never make a sibling file implicitly authoritative.

import { readFileSync, writeFileSync } from "node:fs";
import { createSnapshotProvenance, validateSnapshotProvenance, type SnapshotProvenance } from "../core/snapshot-provenance.ts";
import { snapshotDigest, type KernelSnapshot } from "../core/snapshot.ts";

/** The conventional manifest path for a snapshot file. */
export function snapshotProvenancePath(file: string): string {
	return `${file}.kwprov`;
}

/** Write FILE.kwprov for a snapshot and return its digest and manifest. */
export async function writeSnapshotProvenance(file: string, snapshot: KernelSnapshot): Promise<{ path: string; digest: string; provenance: SnapshotProvenance }> {
	const digest = await snapshotDigest(snapshot);
	const provenance = createSnapshotProvenance(snapshot, digest);
	const path = snapshotProvenancePath(file);
	writeFileSync(path, `${JSON.stringify(provenance, null, 2)}\n`);
	return { path, digest, provenance };
}

/** Read and strictly validate a provenance manifest selected by the user. */
export function readSnapshotProvenance(file: string): SnapshotProvenance {
	let value: unknown;
	try {
		value = JSON.parse(readFileSync(file, "utf8"));
	} catch (e) {
		throw new Error(`cannot read snapshot provenance ${file}: ${(e as Error).message}`);
	}
	try {
		return validateSnapshotProvenance(value);
	} catch (e) {
		throw new Error(`cannot use snapshot provenance ${file}: ${(e as Error).message}`);
	}
}
