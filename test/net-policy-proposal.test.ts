// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { applyNetPolicyProposal, proposeNetPolicyRule, type NetPolicyProposal } from "../js/core/net-policy-proposal.ts";
import { compileNetPolicySpec, evaluateNetPolicyFlow, type NetPolicyAuditEvent } from "../js/core/net-policy-spec.ts";

const policy = {
	version: 1 as const,
	defaults: { outbound: "deny" as const, dns: "deny" as const, enforcement: "enforce" as const },
	rules: [
		{ name: "api", decision: "allow" as const, match: { transport: "tcp" as const, hosts: ["api.example.com"], ports: [443] } },
	],
};

const denial = (over: Partial<NetPolicyAuditEvent> = {}): NetPolicyAuditEvent => ({
	v: 1,
	seq: 9,
	at: 1234,
	kind: "connect",
	outcome: "denied",
	decision: "deny",
	enforcement: "enforce",
	reason: "default-deny",
	transport: "tcp",
	host: "93.184.216.34",
	port: 443,
	dnsName: "downloads.example.com",
	policy: { fingerprint: compileNetPolicySpec(policy).fingerprint, generation: 1 },
	...over,
});

test("an enforced denial produces a narrow exact-host proposal and approval applies it effectively", () => {
	const made = proposeNetPolicyRule(policy, denial());
	assert.equal(made.status, "proposed");
	if (made.status !== "proposed") return;
	const p = made.proposal;
	assert.equal(p.rule.decision, "allow");
	assert.deepEqual(p.rule.match, { transport: "tcp", hosts: ["downloads.example.com"], ports: [443] });
	assert.equal(p.insertion.beforeRule, undefined);
	assert.match(p.rule.name!, /^proposal-downloads\.example\.com-[0-9a-f]+$/);
	assert.equal(JSON.stringify(p).includes("*.example"), false);
	const updated = applyNetPolicyProposal(policy, p, { approve: true, id: p.id });
	const compiled = compileNetPolicySpec(updated);
	assert.equal(evaluateNetPolicyFlow(compiled, p.subject).decision, "allow");
	assert.equal(compiled.rules.some((r) => r.name === p.rule.name), true);
});

test("a denial by an explicit rule is inserted before that rule; direct IP evidence becomes one /32", () => {
	const withDeny = { ...policy, rules: [{ name: "deny-all", decision: "deny" as const, match: { transport: "tcp" as const } }, ...policy.rules] };
	const made = proposeNetPolicyRule(withDeny, denial({ dnsName: undefined, name: undefined, rule: "deny-all", reason: "rule-deny:deny-all" }));
	assert.equal(made.status, "proposed");
	if (made.status !== "proposed") return;
	assert.deepEqual(made.proposal.rule.match, { transport: "tcp", cidrs: ["93.184.216.34/32"], ports: [443] });
	assert.equal(made.proposal.insertion.beforeRule, "deny-all");
	const updated = compileNetPolicySpec(applyNetPolicyProposal(withDeny, made.proposal, { approve: true, id: made.proposal.id }));
	assert.equal(updated.rules[0]!.name, made.proposal.rule.name);
});

test("guards, mismatched names, DNS-only events and already-allowed flows are not widened into proposals", () => {
	for (const [event, reason] of [
		[denial({ reason: "guard-private-ipv4", host: "10.0.0.8" }), "guard-denial"],
		[denial({ dnsName: "one.example.com", name: "two.example.com" }), "name-mismatch-evidence"],
		[denial({ kind: "dns", transport: undefined, host: undefined, port: undefined, name: "x.example.com", dnsName: undefined }), "unsupported-evidence"],
		[denial({ dnsName: "api.example.com" }), "already-allowed"],
	] as const) {
		const made = proposeNetPolicyRule(policy, event);
		assert.equal(made.status, "rejected");
		if (made.status === "rejected") assert.equal(made.reason, reason);
	}
});

test("approval is exact, fresh and cannot approve a broadened hand-edited proposal", () => {
	const made = proposeNetPolicyRule(policy, denial());
	assert.equal(made.status, "proposed");
	if (made.status !== "proposed") return;
	const p = made.proposal;
	assert.throws(() => applyNetPolicyProposal(policy, p, { approve: true, id: "wrong" }), /approval/);
	const broadened: NetPolicyProposal = structuredClone(p);
	broadened.rule.match = { transport: "tcp", hosts: ["*.example.com"], ports: [443] };
	assert.throws(() => applyNetPolicyProposal(policy, broadened, { approve: true, id: broadened.id }), /broader|id/);
	const changedPolicy = { ...policy, metadata: { name: "other" } };
	assert.throws(() => applyNetPolicyProposal(changedPolicy, p, { approve: true, id: p.id }), /stale/);
});

test("audit-only deny evidence is opt-in, never implicit authority", () => {
	const event = denial({ outcome: "allowed", enforcement: "audit", reason: "default-deny" });
	assert.equal(proposeNetPolicyRule(policy, event).status, "rejected");
	const made = proposeNetPolicyRule(policy, event, { includeAuditOnly: true });
	assert.equal(made.status, "proposed");
});
