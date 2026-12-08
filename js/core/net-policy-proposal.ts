// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Human-reviewable network-policy proposals from denial evidence.
//
// A proposal is data, not authority: producing one never changes a backend,
// and applying one requires the host to pass an approval object naming the
// exact proposal id. Proposals are deliberately narrow (one transport, one
// port, one exact DNS name or one /32 address), are bound to the policy
// fingerprint that produced them, and are re-evaluated after insertion so a
// shadowed or ineffective grant cannot be applied silently.

import {
	compileNetPolicySpec,
	evaluateNetPolicyFlow,
	normalizeNetPolicyHostName,
	parseIPv4,
	type CompiledNetPolicyRule,
	type CompiledNetPolicySpec,
	type NetPolicyAuditEvent,
	type NetPolicyRuleSpec,
	type NetPolicySpec,
} from "./net-policy-spec.ts";

export interface NetPolicyProposalSubject {
	transport: "tcp" | "udp";
	host: string;
	port: number;
	name?: string;
	dnsName?: string;
}

export interface NetPolicyProposal {
	v: 1;
	id: string;
	baseFingerprint: string;
	subject: NetPolicyProposalSubject;
	rule: NetPolicyRuleSpec;
	insertion: { beforeRule?: string };
	evidence: {
		seq: number;
		at: number;
		kind: NetPolicyAuditEvent["kind"];
		reason?: string;
		rule?: string;
		policyGeneration: number;
	};
	rationale: string[];
}

export type NetPolicyProposalResult =
	| { status: "proposed"; proposal: NetPolicyProposal }
	| { status: "rejected"; reason: string; message: string };

export interface NetPolicyProposalApproval {
	approve: true;
	id: string;
}

const enc = new TextEncoder();

/** Same stable non-cryptographic fingerprint construction as the policy schema; correlation only. */
function fingerprint53(text: string): string {
	const b = enc.encode(text);
	let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
	for (const c of b) {
		h1 = Math.imul(h1 ^ c, 2654435761);
		h2 = Math.imul(h2 ^ c, 1597334677);
	}
	h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
	h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
	return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, "0");
}

const ipv4Text = (n: number) => `${n >>> 24}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;

function publicRule(rule: CompiledNetPolicyRule): NetPolicyRuleSpec {
	return {
		name: rule.name,
		match: {
			transport: rule.transport,
			...(rule.hosts.length ? { hosts: [...rule.hosts] } : {}),
			...(rule.cidrs.length ? { cidrs: rule.cidrs.map((c) => c.text) } : {}),
			...(rule.ports.length ? { ports: [...rule.ports] } : {}),
		},
		decision: rule.decision,
		...(rule.enforcement ? { enforcement: rule.enforcement } : {}),
		handling: { connect: rule.connect },
		...(rule.reason ? { reason: rule.reason } : {}),
	};
}

function specToSerializable(spec: CompiledNetPolicySpec): NetPolicySpec {
	return {
		version: 1,
		...(spec.metadata.name !== undefined ? { metadata: { name: spec.metadata.name } } : {}),
		defaults: { ...spec.defaults },
		guards: { ...spec.guards },
		rules: spec.rules.map(publicRule),
		audit: { events: [...spec.audit.events] },
	};
}

const reject = (reason: string, message: string): NetPolicyProposalResult => ({ status: "rejected", reason, message });

function canonicalValue(v: unknown): unknown {
	if (Array.isArray(v)) return v.map(canonicalValue);
	if (typeof v === "object" && v !== null) {
		const o = v as Record<string, unknown>;
		return Object.fromEntries(Object.keys(o).sort().map((k) => [k, canonicalValue(o[k])]));
	}
	return v;
}

function canonicalProposal(proposal: Omit<NetPolicyProposal, "id">): string {
	return JSON.stringify(canonicalValue(proposal));
}

function proposalId(proposal: Omit<NetPolicyProposal, "id">): string {
	return fingerprint53(canonicalProposal(proposal));
}

function validExactName(name: string): boolean {
	const h = normalizeNetPolicyHostName(name);
	return h.length > 0 && h.length <= 253 && !h.includes("*") && parseIPv4(h) === undefined && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/.test(h);
}

/**
 * Build a narrow allow proposal from one enforced denial. Guard denials,
 * mismatched SNI/DNS evidence and DNS-only evidence are rejected: they either
 * cannot be fixed by an ordinary rule or would be broader than the observed flow.
 */
export function proposeNetPolicyRule(input: unknown, event: NetPolicyAuditEvent, opts: { includeAuditOnly?: boolean } = {}): NetPolicyProposalResult {
	const spec = compileNetPolicySpec(input);
	if (event.kind !== "connect" && event.kind !== "udp") return reject("unsupported-evidence", "only connect/udp flow evidence identifies a narrow transport and port");
	if (event.decision !== "deny" || (event.outcome !== "denied" && !(event.enforcement === "audit" && opts.includeAuditOnly))) return reject("not-a-denial", "the audit event is not a denied flow");
	if (event.enforcement !== "enforce" && !opts.includeAuditOnly) return reject("audit-only-denial", "the denial was audit-only and did not block the flow");
	if (event.transport === undefined || event.host === undefined || event.port === undefined) return reject("incomplete-evidence", "the audit event lacks transport, host or port");
	if (event.reason?.startsWith("guard-")) return reject("guard-denial", "guards run before ordinary rules; a proposal must not weaken private, local, metadata or mismatch protection");
	const name = event.dnsName ?? event.name;
	if (event.dnsName !== undefined && event.name !== undefined && normalizeNetPolicyHostName(event.dnsName) !== normalizeNetPolicyHostName(event.name))
		return reject("name-mismatch-evidence", "the sniffed name differs from the DNS name, so the evidence does not identify one safe destination");
	const ip = parseIPv4(event.host);
	const useName = name !== undefined && validExactName(name);
	if (!useName && ip === undefined) return reject("no-narrow-subject", "the evidence has neither an exact DNS name nor an IPv4 address");
	const info = {
		transport: event.transport,
		host: event.host,
		port: event.port,
		...(event.name !== undefined ? { name: event.name } : {}),
		...(event.dnsName !== undefined ? { dnsName: event.dnsName } : {}),
	};
	const current = evaluateNetPolicyFlow(spec, info);
	if (current.decision === "allow") return reject("already-allowed", "the current policy already allows this flow");
	const subject: NetPolicyProposalSubject = {
		transport: event.transport,
		host: event.host,
		port: event.port,
		...(event.name !== undefined ? { name: event.name } : {}),
		...(event.dnsName !== undefined ? { dnsName: event.dnsName } : {}),
	};
	const slug = (useName ? normalizeNetPolicyHostName(name!) : ipv4Text(ip!).replaceAll(".", "-")).replace(/[^a-z0-9.-]+/gi, "-").replace(/^[-.]+|[-.]+$/g, "").slice(0, 80) || "flow";
	const rule: NetPolicyRuleSpec = {
		name: `proposal-${slug}-${fingerprint53(JSON.stringify(subject)).slice(0, 8)}`,
		match: {
			transport: event.transport,
			...(useName ? { hosts: [normalizeNetPolicyHostName(name!)] } : { cidrs: [`${ipv4Text(ip!)}/32`] }),
			ports: [event.port],
		},
		decision: "allow",
		enforcement: "enforce",
		reason: "proposal-narrow-allow",
	};
	const withoutId = {
		v: 1 as const,
		baseFingerprint: spec.fingerprint,
		subject,
		rule,
		insertion: { ...(current.rule ? { beforeRule: current.rule } : {}) },
		evidence: {
			seq: event.seq,
			at: event.at,
			kind: event.kind,
			...(event.reason !== undefined ? { reason: event.reason } : {}),
			...(event.rule !== undefined ? { rule: event.rule } : {}),
			policyGeneration: event.policy.generation,
		},
		rationale: [
			"narrowest observed flow: one transport, one port and one exact destination",
			useName ? "name rules are resolved and pinned by the policy backend before connecting" : "direct-IP evidence is proposed as one /32 CIDR",
			"approval and live update remain host operations; this object does not modify policy by itself",
		],
	};
	const withId = { ...withoutId, id: proposalId(withoutId) };
	// Put the id before the base field in the public object for stable readable output; canonicalization uses insertion order of withoutId.
	const proposal: NetPolicyProposal = { v: 1, id: withId.id, baseFingerprint: withoutId.baseFingerprint, subject, rule, insertion: withoutId.insertion, evidence: withoutId.evidence, rationale: withoutId.rationale };
	return { status: "proposed", proposal };
}

function validateProposal(v: NetPolicyProposal): void {
	if (!v || typeof v !== "object" || v.v !== 1 || typeof v.id !== "string") throw new Error("invalid network policy proposal");
	if (!v.subject || (v.subject.transport !== "tcp" && v.subject.transport !== "udp") || typeof v.subject.host !== "string" || !Number.isInteger(v.subject.port)) throw new Error("invalid network policy proposal subject");
	const match = v.rule?.match;
	if (!match || match.transport !== v.subject.transport || !Array.isArray(match.ports) || match.ports.length !== 1 || match.ports[0] !== v.subject.port) throw new Error("network policy proposal rule is broader than its subject");
	if (v.rule.decision !== "allow" || v.rule.enforcement !== "enforce") throw new Error("network policy proposal rule must be an enforced narrow allow");
	const names = [v.subject.dnsName, v.subject.name].filter((x): x is string => x !== undefined).map(normalizeNetPolicyHostName);
	if (new Set(names).size > 1) throw new Error("network policy proposal subject has conflicting names");
	const validNames = names.filter(validExactName);
	if (validNames.length) {
		if (!Array.isArray(match.hosts) || match.hosts.length !== 1 || normalizeNetPolicyHostName(match.hosts[0]!) !== validNames[0] || match.hosts[0]!.includes("*") || (match.cidrs?.length ?? 0) !== 0)
			throw new Error("network policy proposal host rule is broader than its subject");
	} else {
		const ip = parseIPv4(v.subject.host);
		if (ip === undefined || !Array.isArray(match.cidrs) || match.cidrs.length !== 1 || match.cidrs[0] !== `${ipv4Text(ip)}/32` || (match.hosts?.length ?? 0) !== 0)
			throw new Error("network policy proposal CIDR rule is broader than its subject");
	}
	const withoutId = {
		v: 1 as const,
		baseFingerprint: v.baseFingerprint,
		subject: v.subject,
		rule: v.rule,
		insertion: v.insertion,
		evidence: v.evidence,
		rationale: v.rationale,
	};
	if (proposalId(withoutId) !== v.id) throw new Error("invalid network policy proposal id");
}

/**
 * Apply an approved proposal to a serializable policy and return the new policy.
 * Throws unless approval.approve is true, the approval id is exact, the current
 * fingerprint matches the proposal base, insertion is effective, and the resulting
 * policy still compiles. This function is intentionally separate from backend update.
 */
export function applyNetPolicyProposal(input: unknown, proposal: NetPolicyProposal, approval: NetPolicyProposalApproval): NetPolicySpec {
	const spec = compileNetPolicySpec(input);
	validateProposal(proposal);
	if (approval.approve !== true || approval.id !== proposal.id) throw new Error("network policy proposal approval does not name the proposal id");
	if (spec.fingerprint !== proposal.baseFingerprint) throw new Error("network policy proposal is stale for the current policy");
	const out = specToSerializable(spec);
	const rules = [...(out.rules ?? [])];
	const at = proposal.insertion.beforeRule !== undefined ? rules.findIndex((r) => r.name === proposal.insertion.beforeRule) : -1;
	if (proposal.insertion.beforeRule !== undefined && at < 0) throw new Error("network policy proposal insertion point no longer exists");
	rules.splice(at < 0 ? rules.length : at, 0, proposal.rule);
	out.rules = rules;
	const compiled = compileNetPolicySpec(out);
	const ev = evaluateNetPolicyFlow(compiled, proposal.subject);
	if (ev.decision !== "allow" || ev.enforcement !== "enforce") throw new Error("network policy proposal would not effectively allow its subject");
	return out;
}
