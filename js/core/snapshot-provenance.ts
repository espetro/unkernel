// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Trusted-input provenance manifest for snapshot files. The manifest is
// deliberately separate from the snapshot: it carries a digest that must be
// transported or stored through a trusted path. A hash next to an untrusted
// file detects accidents, not an attacker who can rewrite both files.
import { SNAPSHOT_DIGEST_ALGORITHM, validSnapshotDigest, type KernelSnapshot } from "./snapshot.ts";

export const SNAPSHOT_PROVENANCE_SCHEMA_VERSION = 1 as const;

export interface SnapshotProvenance {
	schemaVersion: typeof SNAPSHOT_PROVENANCE_SCHEMA_VERSION;
	algorithm: typeof SNAPSHOT_DIGEST_ALGORITHM;
	digest: string;
	fingerprint: string;
	cpus: number;
	memoryBytes: number;
	createdAt: string;
	producer?: string;
}

export class SnapshotProvenanceError extends Error {
	readonly code = "SNAPSHOT_PROVENANCE_INVALID";
	constructor(message: string) {
		super(`invalid unkernel snapshot provenance: ${message}`);
		this.name = "SnapshotProvenanceError";
	}
}

const KEYS = new Set(["schemaVersion", "algorithm", "digest", "fingerprint", "cpus", "memoryBytes", "createdAt", "producer"]);

function bad(message: string): SnapshotProvenanceError {
	return new SnapshotProvenanceError(message);
}

function safeInt(v: unknown): v is number {
	return typeof v === "number" && Number.isSafeInteger(v);
}

/** Strictly validate a decoded JSON provenance manifest. Unknown or malformed fields are rejected. */
export function validateSnapshotProvenance(value: unknown): SnapshotProvenance {
	if (!value || typeof value !== "object" || Array.isArray(value)) throw bad("the manifest is not an object");
	const o = value as Record<string, unknown>;
	for (const key of Object.keys(o)) if (!KEYS.has(key)) throw bad(`unknown field ${JSON.stringify(key)}`);
	if (o.schemaVersion !== SNAPSHOT_PROVENANCE_SCHEMA_VERSION) throw bad(`unsupported schema version ${String(o.schemaVersion)}`);
	if (o.algorithm !== SNAPSHOT_DIGEST_ALGORITHM) throw bad(`unsupported digest algorithm ${String(o.algorithm)}`);
	if (typeof o.digest !== "string" || !validSnapshotDigest(o.digest)) throw bad("digest is not a sha256 digest");
	if (typeof o.fingerprint !== "string" || !o.fingerprint) throw bad("fingerprint is not a non-empty string");
	if (!safeInt(o.cpus) || o.cpus < 1) throw bad("cpus is not a positive integer");
	if (!safeInt(o.memoryBytes) || o.memoryBytes <= 0 || o.memoryBytes % 65536) throw bad("memoryBytes is not a positive whole number of 64 KiB chunks");
	if (typeof o.createdAt !== "string" || !Number.isFinite(Date.parse(o.createdAt))) throw bad("createdAt is not a valid date string");
	if (o.producer !== undefined && (typeof o.producer !== "string" || !o.producer)) throw bad("producer is not a non-empty string");
	return o as unknown as SnapshotProvenance;
}

/** Build a manifest for a snapshot and its digest. `createdAt` defaults to the current time. */
export function createSnapshotProvenance(snapshot: KernelSnapshot, digest: string, opts: { createdAt?: string; producer?: string } = {}): SnapshotProvenance {
	return validateSnapshotProvenance({
		schemaVersion: SNAPSHOT_PROVENANCE_SCHEMA_VERSION,
		algorithm: SNAPSHOT_DIGEST_ALGORITHM,
		digest,
		fingerprint: snapshot.fingerprint,
		cpus: snapshot.cpus ?? 1,
		memoryBytes: snapshot.memory.byteLength,
		createdAt: opts.createdAt ?? new Date().toISOString(),
		...(opts.producer ? { producer: opts.producer } : {}),
	});
}

/** Compare manifest metadata that is visible before restore; the digest itself is verified while decoding. */
export function snapshotProvenanceMismatch(snapshot: KernelSnapshot, provenance: SnapshotProvenance): string | null {
	if (provenance.fingerprint !== snapshot.fingerprint) return `fingerprint ${JSON.stringify(provenance.fingerprint)} does not match ${JSON.stringify(snapshot.fingerprint)}`;
	if (provenance.cpus !== (snapshot.cpus ?? 1)) return `cpus ${provenance.cpus} does not match ${snapshot.cpus ?? 1}`;
	if (provenance.memoryBytes !== snapshot.memory.byteLength) return `memoryBytes ${provenance.memoryBytes} does not match ${snapshot.memory.byteLength}`;
	return null;
}
