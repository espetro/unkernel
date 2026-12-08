// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { decodeNetPolicyAuditChain, encodeNetPolicyAuditChain, tamperEvidentNetPolicyAuditSink, verifyNetPolicyAuditChain, verifyNetPolicyAuditExport, type NetPolicyAuditBatchSignature } from "../js/core/net-policy-audit-chain.ts";
import type { NetPolicyAuditEvent } from "../js/core/net-policy-spec.ts";

const event = (seq: number, host = "93.184.216.34"): NetPolicyAuditEvent => ({
	v: 1,
	seq,
	at: 1000 + seq,
	kind: "connect",
	outcome: "denied",
	decision: "deny",
	enforcement: "enforce",
	reason: "default-deny",
	transport: "tcp",
	host,
	port: 443,
	policy: { fingerprint: "abc123", generation: 1 },
});

const make = async (count = 5, batchSize = 2) => {
	const downstream: NetPolicyAuditEvent[] = [];
	const signed: string[] = [];
	const x = tamperEvidentNetPolicyAuditSink((e) => downstream.push(e), {
		batchSize,
		signer: { keyId: "test-key", sign: (hash) => { signed.push(hash); return `sig:${hash}`; } },
	});
	const originals: NetPolicyAuditEvent[] = [];
	for (let i = 1; i <= count; i++) {
		const e = event(i);
		originals.push(e);
		x.sink(e);
	}
	await x.finalize();
	return { x, downstream, signed, originals };
};
const verifySig = (hash: string, sig: NetPolicyAuditBatchSignature) => sig.keyId === "test-key" && sig.value === `sig:${hash}`;

test("audit events are hash-chained, batched, Merkle-rooted and signed without changing the downstream stream", async () => {
	const { x, downstream, signed, originals } = await make();
	assert.equal(downstream.length, 5);
	assert.equal(x.records().length, 5);
	assert.equal(x.batches().length, 3);
	assert.deepEqual(x.batches().map((b) => b.count), [2, 2, 1]);
	assert.equal(signed.length, 3);
	assert.equal(x.records()[1]!.prevChainHash, x.records()[0]!.chainHash);
	assert.equal(x.batches()[1]!.prevBatchHash, x.batches()[0]!.batchHash);
	const started = performance.now();
	const result = await verifyNetPolicyAuditChain(x.records(), x.batches(), { verifySignature: verifySig });
	assert.equal(result.ok, true, JSON.stringify(result.errors));
	assert.equal(result.events, 5);
	assert.equal(result.batches, 3);
	assert.equal(result.bytesOverhead > 0, true);
	assert.equal(performance.now() - started < 1000, true);
	originals[0]!.host = "mutated-after-the-fact";
	const again = await verifyNetPolicyAuditChain(x.records(), x.batches(), { verifySignature: verifySig });
	assert.equal(again.ok, true, "the sink snapshots events before hashing");
});

test("editing an event, removing a record or forging batch linkage is detected", async () => {
	{
		const { x } = await make();
		const records = x.records();
		records[1]!.event.host = "198.51.100.9";
		const result = await verifyNetPolicyAuditChain(records, x.batches(), { verifySignature: verifySig });
		assert.equal(result.ok, false);
		assert.equal(result.errors.some((e) => e.reason === "event-hash"), true);
	}
	{
		const { x } = await make();
		const records = x.records().filter((_, i) => i !== 2);
		const result = await verifyNetPolicyAuditChain(records, x.batches(), { verifySignature: verifySig });
		assert.equal(result.ok, false);
		assert.equal(result.errors.some((e) => e.reason === "chain-link" || e.reason === "batch-count" || e.reason === "batch-coverage"), true);
	}
	{
		const { x } = await make();
		const batches = x.batches();
		batches[1]!.prevBatchHash = "0".repeat(64);
		const result = await verifyNetPolicyAuditChain(x.records(), batches, { verifySignature: verifySig });
		assert.equal(result.ok, false);
		assert.equal(result.errors.some((e) => e.reason === "batch-link" || e.reason === "batch-hash"), true);
	}
});

test("a wrong signature is rejected only when the verifier checks provenance", async () => {
	const { x } = await make();
	const batches = x.batches();
	batches[0]!.signature = { algorithm: "host-callback-v1", keyId: "test-key", value: "sig:forged" };
	const noVerifier = await verifyNetPolicyAuditChain(x.records(), batches);
	assert.equal(noVerifier.errors.some((e) => e.reason === "signature-unverified"), true);
	const result = await verifyNetPolicyAuditChain(x.records(), batches, { verifySignature: verifySig });
	assert.equal(result.ok, false);
	assert.equal(result.errors.some((e) => e.reason === "signature"), true);
});

test("chain exports are deterministic, parseable and verifiable", async () => {
	const { x } = await make(3, 2);
	const encoded = encodeNetPolicyAuditChain(x.records(), x.batches(), 42);
	assert.equal(encoded, encodeNetPolicyAuditChain(x.records(), x.batches(), 42));
	const decoded = decodeNetPolicyAuditChain(encoded);
	assert.equal(decoded.kind, "unkernel-net-policy-audit-chain");
	assert.equal(decoded.exportedAt, 42);
	const result = await verifyNetPolicyAuditExport(encoded, { verifySignature: verifySig });
	assert.equal(result.ok, true, JSON.stringify(result.errors));
	assert.throws(() => decodeNetPolicyAuditChain("{"), /JSON/);
});
