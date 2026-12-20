// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Static diff, risk checks and lossy export adapters for declarative network
// policies. Pure and deterministic: this module never evaluates live traffic,
// resolves names, or pretends that a target system can express semantics it
// cannot; loss is returned as machine-readable unsupported entries.

import { compileNetPolicySpec, type CompiledNetPolicyRule, type CompiledNetPolicySpec } from "./net-policy-spec.ts";

export type NetPolicyRiskSeverity = "info" | "low" | "medium" | "high";

export interface NetPolicyRisk {
	id: string;
	severity: NetPolicyRiskSeverity;
	path: string;
	rule?: string;
	message: string;
}

export interface NetPolicyChange {
	type: "metadata" | "default" | "guard" | "audit" | "rules-order" | "rule-added" | "rule-removed" | "rule-changed";
	path: string;
	rule?: string;
	before?: unknown;
	after?: unknown;
}

export interface NetPolicyDiffReport {
	identical: boolean;
	before: { fingerprint: string; name?: string };
	after: { fingerprint: string; name?: string };
	changes: NetPolicyChange[];
	risks: {
		before: NetPolicyRisk[];
		after: NetPolicyRisk[];
		introduced: NetPolicyRisk[];
		resolved: NetPolicyRisk[];
	};
}

export interface NetPolicyExportUnsupported {
	path: string;
	rule?: string;
	reason: string;
	message: string;
}

export type NetPolicyExportFormat = "openshell" | "opa-input";

export interface NetPolicyExportResult {
	format: NetPolicyExportFormat;
	document: unknown;
	unsupported: NetPolicyExportUnsupported[];
}

const sorted = <T,>(xs: T[], cmp?: (a: T, b: T) => number) => [...xs].sort(cmp);
const sameSet = <T,>(a: T[], b: T[], cmp?: (x: T, y: T) => number) => JSON.stringify(sorted(a, cmp)) === JSON.stringify(sorted(b, cmp));
const riskKey = (r: NetPolicyRisk) => `${r.id}\0${r.path}\0${r.rule ?? ""}`;

function addRisk(out: NetPolicyRisk[], id: string, severity: NetPolicyRiskSeverity, path: string, message: string, rule?: string): void {
	out.push({ id, severity, path, ...(rule ? { rule } : {}), message });
}

/** Conservative static risks. These are review signals, not proof that traffic is or is not possible. */
export function riskCheckNetPolicySpec(input: unknown): NetPolicyRisk[] {
	return risksFor(compileNetPolicySpec(input));
}

function risksFor(spec: CompiledNetPolicySpec): NetPolicyRisk[] {
	const out: NetPolicyRisk[] = [];
	if (spec.defaults.outbound === "allow") addRisk(out, "broad-allow-default", "high", "defaults.outbound", "the default outbound decision allows otherwise unmatched egress");
	if (spec.defaults.dns === "allow") addRisk(out, "broad-dns-default", "medium", "defaults.dns", "the default DNS decision allows otherwise unmatched lookups");
	if (spec.defaults.enforcement === "audit") addRisk(out, "audit-only-default", "medium", "defaults.enforcement", "deny decisions are logged but not enforced by default");
	for (const [key, value] of Object.entries(spec.guards)) {
		if (value === "allow") addRisk(out, `guard-disabled:${key}`, key === "metadataEndpoints" || key === "nameMismatch" ? "high" : "medium", `guards.${key}`, `guard ${key} is disabled`, undefined);
	}
	for (const [i, rule] of spec.rules.entries()) {
		const path = `rules[${i}]`;
		if (rule.decision === "allow") {
			if (!rule.hosts.length && !rule.cidrs.length) addRisk(out, "broad-allow-rule", "high", path, "allow rule has no host or CIDR selector", rule.name);
			if (rule.hosts.includes("*")) addRisk(out, "wildcard-host-allow", "high", `${path}.match.hosts`, "allow rule uses the all-hosts wildcard", rule.name);
			if (rule.cidrs.some((c) => c.prefix === 0)) addRisk(out, "wildcard-cidr-allow", "high", `${path}.match.cidrs`, "allow rule uses 0.0.0.0/0", rule.name);
			if (!rule.ports.length) addRisk(out, "all-ports-allow", "medium", path, "allow rule matches every port", rule.name);
		}
		if ((rule.enforcement ?? spec.defaults.enforcement) === "audit" && rule.decision === "deny")
			addRisk(out, "audit-only-deny", "medium", `${path}.enforcement`, "deny rule is audit-only", rule.name);
		if (rule.connect === "address" && rule.hosts.length)
			addRisk(out, "unpinned-connect", "high", `${path}.handling.connect`, "name-matched connections opt out of validated-answer pinning", rule.name);
	}
	for (const [i, later] of spec.rules.entries()) {
		for (const prior of spec.rules.slice(0, i)) {
			if (!ruleCovers(prior, later)) continue;
			if (prior.decision === later.decision && (prior.enforcement ?? spec.defaults.enforcement) === (later.enforcement ?? spec.defaults.enforcement))
				addRisk(out, "redundant-rule", "low", `rules[${i}]`, `rule is covered by earlier same-decision rule ${prior.name}`, later.name);
			else addRisk(out, "shadowed-rule", "medium", `rules[${i}]`, `rule is unreachable because earlier rule ${prior.name} covers its match`, later.name);
			break;
		}
	}
	return out.sort((a, b) => riskKey(a) < riskKey(b) ? -1 : riskKey(a) > riskKey(b) ? 1 : 0);
}

function hostPatternCovers(a: string, b: string): boolean {
	if (a === "*" || a === b) return true;
	if (!a.startsWith("*.")) return false;
	const suffix = a.slice(1);
	if (!b.startsWith("*.")) return b.length > suffix.length && b.endsWith(suffix);
	const bSuffix = b.slice(1);
	return bSuffix.length > suffix.length && bSuffix.endsWith(suffix);
}

function cidrCovers(a: { base: number; prefix: number }, b: { base: number; prefix: number }): boolean {
	if (a.prefix > b.prefix) return false;
	const mask = a.prefix === 0 ? 0 : (0xffffffff << (32 - a.prefix)) >>> 0;
	return (b.base & mask) >>> 0 === a.base;
}

function ruleCovers(a: CompiledNetPolicyRule, b: CompiledNetPolicyRule): boolean {
	if (a.transport !== "any" && a.transport !== b.transport) return false;
	if (a.ports.length) {
		if (!b.ports.length || !b.ports.every((p) => a.ports.includes(p))) return false;
	}
	if (!a.hosts.length && !a.cidrs.length) return true;
	if (a.hosts.length && b.hosts.length && !a.cidrs.length && !b.cidrs.length)
		return b.hosts.every((h) => a.hosts.some((p) => hostPatternCovers(p, h)));
	if (a.cidrs.length && b.cidrs.length && !a.hosts.length && !b.hosts.length)
		return b.cidrs.every((c) => a.cidrs.some((p) => cidrCovers(p, c)));
	return false;
}

function ruleChange(path: string, name: string, before: CompiledNetPolicyRule, after: CompiledNetPolicyRule, changes: NetPolicyChange[]): void {
	const add = (field: string, b: unknown, a: unknown) => changes.push({ type: "rule-changed", rule: name, path: `${path}.${field}`, before: b, after: a });
	if (before.transport !== after.transport) add("match.transport", before.transport, after.transport);
	const beforeHosts = sorted(before.hosts), afterHosts = sorted(after.hosts);
	if (!sameSet(beforeHosts, afterHosts)) add("match.hosts", beforeHosts, afterHosts);
	const beforeCidrs = sorted(before.cidrs.map((c) => c.text)), afterCidrs = sorted(after.cidrs.map((c) => c.text));
	if (!sameSet(beforeCidrs, afterCidrs)) add("match.cidrs", beforeCidrs, afterCidrs);
	const beforePorts = sorted(before.ports, (a, b) => a - b), afterPorts = sorted(after.ports, (a, b) => a - b);
	if (!sameSet(beforePorts, afterPorts, (a, b) => a - b)) add("match.ports", beforePorts, afterPorts);
	if (before.decision !== after.decision) add("decision", before.decision, after.decision);
	if (before.enforcement !== after.enforcement) add("enforcement", before.enforcement, after.enforcement);
	if (before.connect !== after.connect) add("handling.connect", before.connect, after.connect);
	if (before.reason !== after.reason) add("reason", before.reason, after.reason);
}

/** Deterministically diff two serializable policies after schema canonicalization. */
export function diffNetPolicySpecs(beforeInput: unknown, afterInput: unknown): NetPolicyDiffReport {
	const before = compileNetPolicySpec(beforeInput);
	const after = compileNetPolicySpec(afterInput);
	const changes: NetPolicyChange[] = [];
	if (before.metadata.name !== after.metadata.name) changes.push({ type: "metadata", path: "metadata.name", before: before.metadata.name, after: after.metadata.name });
	for (const key of ["outbound", "dns", "enforcement"] as const)
		if (before.defaults[key] !== after.defaults[key]) changes.push({ type: "default", path: `defaults.${key}`, before: before.defaults[key], after: after.defaults[key] });
	for (const key of ["privateIPv4", "loopback", "linkLocal", "multicast", "metadataEndpoints", "nameMismatch"] as const)
		if (before.guards[key] !== after.guards[key]) changes.push({ type: "guard", path: `guards.${key}`, before: before.guards[key], after: after.guards[key] });
	if (!sameSet(before.audit.events, after.audit.events)) changes.push({ type: "audit", path: "audit.events", before: before.audit.events, after: after.audit.events });

	const beforeRules = new Map(before.rules.map((r) => [r.name, r]));
	const afterRules = new Map(after.rules.map((r) => [r.name, r]));
	for (const rule of before.rules) if (!afterRules.has(rule.name)) changes.push({ type: "rule-removed", rule: rule.name, path: `rules.${rule.name}`, before: publicRule(rule) });
	for (const rule of after.rules) {
		const old = beforeRules.get(rule.name);
		if (!old) changes.push({ type: "rule-added", rule: rule.name, path: `rules.${rule.name}`, after: publicRule(rule) });
		else ruleChange(`rules.${rule.name}`, rule.name, old, rule, changes);
	}
	const commonBefore = before.rules.filter((r) => afterRules.has(r.name)).map((r) => r.name);
	const commonAfter = after.rules.filter((r) => beforeRules.has(r.name)).map((r) => r.name);
	if (JSON.stringify(commonBefore) !== JSON.stringify(commonAfter)) changes.push({ type: "rules-order", path: "rules", before: before.rules.map((r) => r.name), after: after.rules.map((r) => r.name) });

	const beforeRisks = risksFor(before);
	const afterRisks = risksFor(after);
	const beforeKeys = new Set(beforeRisks.map(riskKey));
	const afterKeys = new Set(afterRisks.map(riskKey));
	return {
		identical: before.fingerprint === after.fingerprint,
		before: { fingerprint: before.fingerprint, ...(before.metadata.name ? { name: before.metadata.name } : {}) },
		after: { fingerprint: after.fingerprint, ...(after.metadata.name ? { name: after.metadata.name } : {}) },
		changes,
		risks: {
			before: beforeRisks,
			after: afterRisks,
			introduced: afterRisks.filter((r) => !beforeKeys.has(riskKey(r))),
			resolved: beforeRisks.filter((r) => !afterKeys.has(riskKey(r))),
		},
	};
}

function publicRule(rule: CompiledNetPolicyRule): unknown {
	return {
		name: rule.name,
		match: {
			transport: rule.transport,
			...(rule.hosts.length ? { hosts: sorted(rule.hosts) } : {}),
			...(rule.cidrs.length ? { cidrs: sorted(rule.cidrs.map((c) => c.text)) } : {}),
			...(rule.ports.length ? { ports: sorted(rule.ports, (a, b) => a - b) } : {}),
		},
		decision: rule.decision,
		...(rule.enforcement ? { enforcement: rule.enforcement } : {}),
		handling: { connect: rule.connect },
		...(rule.reason ? { reason: rule.reason } : {}),
	};
}

function unsupported(path: string, reason: string, message: string, rule?: string): NetPolicyExportUnsupported {
	return { path, ...(rule ? { rule } : {}), reason, message };
}

/**
 * Export a policy to an integration shape. `openshell` is intentionally lossy:
 * it represents only TCP allow rules with explicit host and port selectors.
 * `opa-input` is a canonical input document for an external Rego evaluator;
 * it is not itself a Rego policy.
 */
export function exportNetPolicySpec(input: unknown, format: NetPolicyExportFormat): NetPolicyExportResult {
	const spec = compileNetPolicySpec(input);
	const problems: NetPolicyExportUnsupported[] = [];
	if (format === "opa-input") {
		return {
			format,
			document: {
				version: 1,
				fingerprint: spec.fingerprint,
				defaults: spec.defaults,
				guards: spec.guards,
				rules: spec.rules.map(publicRule),
				audit: spec.audit,
			},
			unsupported: [],
		};
	}
	if (spec.defaults.outbound === "allow" || spec.defaults.dns === "allow")
		problems.push(unsupported("defaults", "implicit-default-allow", "OpenShell network_policies are allowlist entries; broad unkernel defaults are not exported"));
	if (spec.rules.length > 1) problems.push(unsupported("rules", "unordered-target", "OpenShell network_policies are keyed rules, so unkernel first-match ordering is not preserved"));
	const policies: Record<string, unknown> = {};
	for (const [i, rule] of spec.rules.entries()) {
		const path = `rules[${i}]`;
		if (rule.decision !== "allow") {
			problems.push(unsupported(path, "deny-rule", "OpenShell network policy entries grant access; explicit deny rules are not representable", rule.name));
			continue;
		}
		if (rule.transport === "udp") {
			problems.push(unsupported(path, "udp", "OpenShell network policy endpoints represent TCP/L7 egress, not UDP", rule.name));
			continue;
		}
		if (rule.transport === "any") problems.push(unsupported(path, "any-transport-narrowed", "the exported endpoint is TCP-only; the unkernel rule also matched UDP", rule.name));
		if (rule.cidrs.length) problems.push(unsupported(path, "cidr", "CIDR selectors are not exported as OpenShell host endpoints", rule.name));
		if (!rule.hosts.length || !rule.ports.length) {
			problems.push(unsupported(path, "broad-endpoint", "an OpenShell endpoint needs explicit host and port selectors", rule.name));
			continue;
		}
		if (rule.connect !== "by-name") problems.push(unsupported(`${path}.handling.connect`, "connect-handling", "OpenShell has no equivalent for unkernel's address-connect opt-out", rule.name));
		const endpoints = [];
		for (const host of sorted(rule.hosts)) for (const port of sorted(rule.ports, (a, b) => a - b))
			endpoints.push({ host, port, protocol: "tcp", enforcement: rule.enforcement ?? spec.defaults.enforcement });
		policies[rule.name] = { name: rule.name, endpoints };
	}
	return { format, document: { version: 1, network_policies: policies }, unsupported: problems };
}
