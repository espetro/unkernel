// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Tamper-evident export records for network-policy audit events.
//
// Each event is canonicalized, SHA-256 hashed and linked to the previous
// event; batches additionally carry a Merkle root and an optional host-held
// signature/provenance statement. A hash chain is evidence only when its head
// or signed batch is anchored outside the sandbox/host component being
// investigated: rewriting the whole stored log can otherwise recompute it.
// This module never signs with a key embedded in the serializable policy.

import type { NetPolicyAuditEvent } from "./net-policy-spec.ts";

export interface NetPolicyAuditChainRecord {
	v: 1;
	event: NetPolicyAuditEvent;
	eventHash: string;
	prevChainHash: string;
	chainHash: string;
}

export interface NetPolicyAuditBatchSignature {
	algorithm: "host-callback-v1";
	keyId: string;
	value: string;
}

export interface NetPolicyAuditBatch {
	v: 1;
	index: number;
	firstSeq: number;
	lastSeq: number;
	count: number;
	merkleRoot: string;
	chainHash: string;
	prevBatchHash: string;
	batchHash: string;
	signature?: NetPolicyAuditBatchSignature;
}

export interface NetPolicyAuditChainVerifyOptions {
	verifySignature?: (batchHash: string, signature: NetPolicyAuditBatchSignature) => boolean | Promise<boolean>;
}

export interface NetPolicyAuditChainVerification {
	ok: boolean;
	errors: { index: number; reason: string; message: string }[];
	events: number;
	batches: number;
	/** JSON bytes added by records and batches beyond the embedded canonical events. */
	bytesOverhead: number;
}

export interface NetPolicyAuditChainSigner {
	keyId: string;
	sign(batchHash: string): string | Promise<string>;
}

export interface TamperEvidentAuditSink {
	sink: (event: NetPolicyAuditEvent) => void;
	records(): NetPolicyAuditChainRecord[];
	batches(): NetPolicyAuditBatch[];
	/** Wait for queued hashes and close the current partial batch. */
	finalize(): Promise<void>;
}

const enc = new TextEncoder();
const ZERO = "0".repeat(64);

function canonicalValue(v: unknown): unknown {
	if (Array.isArray(v)) return v.map(canonicalValue);
	if (typeof v === "object" && v !== null) {
		const o = v as Record<string, unknown>;
		return Object.fromEntries(Object.keys(o).sort().flatMap((k) => o[k] === undefined ? [] : [[k, canonicalValue(o[k])] as const]));
	}
	return v;
}

const canonicalJson = (v: unknown): string => JSON.stringify(canonicalValue(v));
const jsonBytes = (v: unknown): number => enc.encode(JSON.stringify(v)).length;

async function sha256Hex(text: string): Promise<string> {
	const subtle = globalThis.crypto?.subtle;
	if (!subtle) throw new Error("tamper-evident audit requires WebCrypto SHA-256");
	const digest = await subtle.digest("SHA-256", enc.encode(text));
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const eventHash = (event: NetPolicyAuditEvent) => sha256Hex(`unkernel-net-policy-event-v1\0${canonicalJson(event)}`);
const chainHash = (prev: string, hash: string) => sha256Hex(`unkernel-net-policy-chain-v1\0${prev}\0${hash}`);

async function merkleRoot(hashes: string[]): Promise<string> {
	if (!hashes.length) return ZERO;
	let level = [...hashes];
	while (level.length > 1) {
		const next: string[] = [];
		for (let i = 0; i < level.length; i += 2)
			next.push(await sha256Hex(`unkernel-net-policy-merkle-v1\0${level[i]}\0${level[i + 1] ?? level[i]}`));
		level = next;
	}
	return level[0]!;
}

async function batchBody(index: number, records: NetPolicyAuditChainRecord[], prevBatchHash: string): Promise<Omit<NetPolicyAuditBatch, "batchHash" | "signature">> {
	return {
		v: 1,
		index,
		firstSeq: records[0]!.event.seq,
		lastSeq: records.at(-1)!.event.seq,
		count: records.length,
		merkleRoot: await merkleRoot(records.map((r) => r.eventHash)),
		chainHash: records.at(-1)!.chainHash,
		prevBatchHash,
	};
}

const hashBatch = (body: Omit<NetPolicyAuditBatch, "batchHash" | "signature">) => sha256Hex(`unkernel-net-policy-batch-v1\0${canonicalJson(body)}`);


export interface NetPolicyAuditChainExport {
	v: 1;
	kind: "unkernel-net-policy-audit-chain";
	exportedAt?: number;
	records: NetPolicyAuditChainRecord[];
	batches: NetPolicyAuditBatch[];
}

/** Deterministic JSON export of a chain and its batches. */
export function encodeNetPolicyAuditChain(records: NetPolicyAuditChainRecord[], batches: NetPolicyAuditBatch[], exportedAt?: number): string {
	const doc: NetPolicyAuditChainExport = { v: 1, kind: "unkernel-net-policy-audit-chain", ...(exportedAt !== undefined ? { exportedAt } : {}), records, batches };
	return `${canonicalJson(doc)}\n`;
}

/** Parse an audit-chain export, checking its envelope before cryptographic verification. */
export function decodeNetPolicyAuditChain(text: string): NetPolicyAuditChainExport {
	let doc: unknown;
	try { doc = JSON.parse(text); } catch (e) { throw new Error(`invalid audit chain export JSON: ${(e as Error).message}`); }
	const o = doc as NetPolicyAuditChainExport;
	if (!o || typeof o !== "object" || o.v !== 1 || o.kind !== "unkernel-net-policy-audit-chain" || !Array.isArray(o.records) || !Array.isArray(o.batches))
		throw new Error("invalid audit chain export envelope");
	return o;
}

/** Parse and verify an export in one step. */
export async function verifyNetPolicyAuditExport(text: string, opts: NetPolicyAuditChainVerifyOptions = {}): Promise<NetPolicyAuditChainVerification> {
	const doc = decodeNetPolicyAuditChain(text);
	return verifyNetPolicyAuditChain(doc.records, doc.batches, opts);
}

/**
 * Wrap an audit sink with ordered hash-chain records. The underlying event
 * stream stays unchanged; use records()/batches() after finalize() to export
 * or anchor the evidence.
 */
export function tamperEvidentNetPolicyAuditSink(downstream: (event: NetPolicyAuditEvent) => void, opts: { batchSize?: number; signer?: NetPolicyAuditChainSigner } = {}): TamperEvidentAuditSink {
	const batchSize = opts.batchSize ?? 64;
	if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 4096) throw new Error("audit batchSize must be an integer from 1 to 4096");
	const records: NetPolicyAuditChainRecord[] = [];
	const batches: NetPolicyAuditBatch[] = [];
	let pending: Promise<void> = Promise.resolve();
	let current: NetPolicyAuditChainRecord[] = [];
	let closed = false;
	const closeBatch = async () => {
		if (!current.length) return;
		const body = await batchBody(batches.length, current, batches.at(-1)?.batchHash ?? ZERO);
		const batchHash = await hashBatch(body);
		const signatureValue = opts.signer ? await opts.signer.sign(batchHash) : undefined;
		batches.push({ ...body, batchHash, ...(signatureValue !== undefined ? { signature: { algorithm: "host-callback-v1", keyId: opts.signer!.keyId, value: signatureValue } } : {}) });
		current = [];
	};
	return {
		sink(event) {
			if (closed) throw new Error("tamper-evident audit sink is finalized");
			pending = pending.then(async () => {
				const stored = structuredClone(event);
				const hash = await eventHash(stored);
				const prev = records.at(-1)?.chainHash ?? ZERO;
				const chain = await chainHash(prev, hash);
				const record: NetPolicyAuditChainRecord = { v: 1, event: stored, eventHash: hash, prevChainHash: prev, chainHash: chain };
				records.push(record);
				current.push(record);
				if (current.length >= batchSize) await closeBatch();
				downstream(event);
			});
		},
		records: () => [...records],
		batches: () => [...batches],
		async finalize() {
			await pending;
			if (!closed) {
				await closeBatch();
				closed = true;
			}
			await pending;
		},
	};
}

function pushError(errors: NetPolicyAuditChainVerification["errors"], index: number, reason: string, message: string): void {
	errors.push({ index, reason, message });
}

/** Verify event hashes, hash-chain continuity, batch Merkle roots, batch linkage and optional signatures. */
export async function verifyNetPolicyAuditChain(records: NetPolicyAuditChainRecord[], batches: NetPolicyAuditBatch[] = [], opts: NetPolicyAuditChainVerifyOptions = {}): Promise<NetPolicyAuditChainVerification> {
	const errors: NetPolicyAuditChainVerification["errors"] = [];
	let overhead = 0;
	let prev = ZERO;
	let expectedSeq: number | undefined;
	for (const [i, record] of records.entries()) {
		overhead += jsonBytes(record) - jsonBytes(canonicalValue(record.event));
		if (record.v !== 1) pushError(errors, i, "record-version", "unsupported record version");
		if (expectedSeq !== undefined && record.event.seq <= expectedSeq) pushError(errors, i, "event-sequence", "event sequence is not strictly increasing");
		expectedSeq = record.event.seq;
		const hash = await eventHash(record.event);
		if (hash !== record.eventHash) pushError(errors, i, "event-hash", "event does not match its recorded hash");
		if (record.prevChainHash !== prev) pushError(errors, i, "chain-link", "record does not link to the previous chain hash");
		const chain = await chainHash(record.prevChainHash, record.eventHash);
		if (chain !== record.chainHash) pushError(errors, i, "chain-hash", "recorded chain hash is incorrect");
		prev = record.chainHash;
	}
	let cursor = 0;
	let prevBatchHash = ZERO;
	for (const [i, batch] of batches.entries()) {
		overhead += jsonBytes(batch);
		const slice = records.slice(cursor, cursor + batch.count);
		cursor += batch.count;
		if (batch.v !== 1) pushError(errors, i, "batch-version", "unsupported batch version");
		if (batch.index !== i) pushError(errors, i, "batch-index", "batch indexes are not contiguous");
		if (slice.length !== batch.count || !slice.length) pushError(errors, i, "batch-count", "batch does not cover the next records");
		else {
			if (batch.firstSeq !== slice[0]!.event.seq || batch.lastSeq !== slice.at(-1)!.event.seq) pushError(errors, i, "batch-sequence", "batch sequence bounds do not match its records");
			const root = await merkleRoot(slice.map((r) => r.eventHash));
			if (root !== batch.merkleRoot) pushError(errors, i, "merkle-root", "batch Merkle root is incorrect");
			if (batch.chainHash !== slice.at(-1)!.chainHash) pushError(errors, i, "batch-chain", "batch does not commit to the final record chain hash");
		}
		if (batch.prevBatchHash !== prevBatchHash) pushError(errors, i, "batch-link", "batch does not link to the previous batch hash");
		const body = { v: batch.v, index: batch.index, firstSeq: batch.firstSeq, lastSeq: batch.lastSeq, count: batch.count, merkleRoot: batch.merkleRoot, chainHash: batch.chainHash, prevBatchHash: batch.prevBatchHash };
		const recomputed = await hashBatch(body as Omit<NetPolicyAuditBatch, "batchHash" | "signature">);
		if (recomputed !== batch.batchHash) pushError(errors, i, "batch-hash", "batch hash is incorrect");
		if (batch.signature) {
			if (!opts.verifySignature) pushError(errors, i, "signature-unverified", "batch is signed but no verification callback was supplied");
			else if (!(await opts.verifySignature(batch.batchHash, batch.signature))) pushError(errors, i, "signature", "batch signature is invalid");
		}
		prevBatchHash = batch.batchHash;
	}
	if (cursor !== records.length) pushError(errors, batches.length, "batch-coverage", "batches do not cover every record exactly once");
	return { ok: errors.length === 0, errors, events: records.length, batches: batches.length, bytesOverhead: overhead };
}
