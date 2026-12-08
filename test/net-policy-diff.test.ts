// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { diffNetPolicySpecs, exportNetPolicySpec, riskCheckNetPolicySpec } from "../js/core/net-policy-diff.ts";

const base = {
	version: 1 as const,
	metadata: { name: "egress" },
	defaults: { outbound: "deny" as const, dns: "deny" as const, enforcement: "enforce" as const },
	rules: [
		{ name: "api", decision: "allow" as const, match: { transport: "tcp" as const, hosts: ["api.example.com"], ports: [443] } },
	],
};

test("diff reports canonical rule changes, ordering and introduced/resolved risks", () => {
	const after = {
		...base,
		defaults: { ...base.defaults, dns: "allow" as const },
		rules: [
			{ name: "broad", decision: "allow" as const, match: { transport: "tcp" as const, hosts: ["*.example.com"], ports: [443] } },
			{ name: "api", decision: "allow" as const, match: { transport: "tcp" as const, hosts: ["api.example.com"], ports: [443, 80] } },
		],
	};
	const diff = diffNetPolicySpecs(base, after);
	assert.equal(diff.identical, false);
	assert.deepEqual(diff.changes.find((c) => c.path === "defaults.dns"), { type: "default", path: "defaults.dns", before: "deny", after: "allow" });
	assert.equal(diff.changes.some((c) => c.type === "rule-added" && c.rule === "broad"), true);
	assert.deepEqual(diff.changes.find((c) => c.rule === "api" && c.path.endsWith("match.ports")), { type: "rule-changed", rule: "api", path: "rules.api.match.ports", before: [443], after: [80, 443] });
	assert.equal(diff.changes.some((c) => c.type === "rules-order"), false, "new rule ordering is an addition, not a common-rule reorder");
	assert.equal(diff.risks.introduced.some((r) => r.id === "broad-dns-default"), true);
	assert.equal(diff.risks.introduced.some((r) => r.id === "shadowed-rule" && r.rule === "api"), false, "ports differ, so api is not covered");
	const reordered = diffNetPolicySpecs({ ...base, rules: [{ name: "z", decision: "deny" as const }, ...base.rules] }, { ...base, rules: [...base.rules, { name: "z", decision: "deny" as const }] });
	assert.equal(reordered.changes.some((c) => c.type === "rules-order"), true);
});

test("risk checks flag broad, audit-only, unpinned and shadowed rules deterministically", () => {
	const risks = riskCheckNetPolicySpec({
		version: 1,
		defaults: { outbound: "allow", dns: "allow", enforcement: "audit" },
		guards: { metadataEndpoints: "allow", nameMismatch: "allow" },
		rules: [
			{ name: "all", decision: "allow", match: { hosts: ["*"] }, handling: { connect: "address" } },
			{ name: "shadow", decision: "deny", match: { hosts: ["api.example.com"], ports: [443] }, enforcement: "audit" },
		],
	});
	const ids = risks.map((r) => `${r.id}:${r.rule ?? ""}`);
	for (const id of ["broad-allow-default:", "broad-dns-default:", "audit-only-default:", "guard-disabled:metadataEndpoints:", "guard-disabled:nameMismatch:", "wildcard-host-allow:all", "all-ports-allow:all", "unpinned-connect:all", "shadowed-rule:shadow", "audit-only-deny:shadow"])
		assert.equal(ids.includes(id), true, id);
	assert.deepEqual(ids, [...ids].sort(), "risk order is deterministic");
});

test("OpenShell export keeps representable TCP allow endpoints and reports semantic loss", () => {
	const out = exportNetPolicySpec({
		version: 1,
		rules: [
			{ name: "api", decision: "allow", match: { transport: "tcp", hosts: ["api.example.com"], ports: [443] }, enforcement: "audit" },
			{ name: "deny-tracking", decision: "deny", match: { hosts: ["tracking.example"], ports: [443] } },
			{ name: "udp-dns", decision: "allow", match: { transport: "udp", hosts: ["dns.example"], ports: [53] } },
		],
	}, "openshell");
	assert.deepEqual(out.document, {
		version: 1,
		network_policies: {
			api: { name: "api", endpoints: [{ host: "api.example.com", port: 443, protocol: "tcp", enforcement: "audit" }] },
		},
	});
	assert.deepEqual(out.unsupported.map((u) => `${u.reason}:${u.rule ?? ""}`), ["unordered-target:", "deny-rule:deny-tracking", "udp:udp-dns"]);
	const again = exportNetPolicySpec({
		version: 1,
		rules: [{ name: "api", decision: "allow", match: { transport: "tcp", hosts: ["api.example.com"], ports: [443] }, enforcement: "audit" }],
	}, "openshell");
	assert.deepEqual(JSON.stringify(again.document), JSON.stringify(exportNetPolicySpec({
		version: 1,
		rules: [{ name: "api", decision: "allow", match: { transport: "tcp", hosts: ["api.example.com", "api.example.com"], ports: [443, 443] }, enforcement: "audit" }],
	}, "openshell").document));
});

test("OPA input export is a canonical lossless input document, not a Rego policy", () => {
	const out = exportNetPolicySpec(base, "opa-input");
	assert.equal(out.unsupported.length, 0);
	const doc = out.document as { fingerprint: string; rules: unknown[]; defaults: { outbound: string } };
	assert.equal(typeof doc.fingerprint, "string");
	assert.equal(doc.defaults.outbound, "deny");
	assert.equal(doc.rules.length, 1);
});
