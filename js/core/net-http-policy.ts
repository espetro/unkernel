// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Serializable HTTP/1 request policy used by host-side L7 termination
// adapters. It is intentionally small and exact: methods, exact or
// trailing-* paths, exact query values and exact/present header values. This
// schema is host configuration, never guest or snapshot state.

import type { NetPolicyDecision, NetPolicyEnforcement } from "./net-policy-spec.ts";

export const NET_HTTP_POLICY_MAX_RULES = 512;
export const NET_HTTP_POLICY_MAX_MATCHES = 128;

export interface NetHttpPolicySpec {
	version: 1;
	default?: { decision?: NetPolicyDecision; enforcement?: NetPolicyEnforcement };
	rules?: NetHttpPolicyRuleSpec[];
}

export interface NetHttpPolicyRuleSpec {
	name: string;
	match?: {
		methods?: string[];
		paths?: string[];
		/** Exact query names to one or more exact values; `*` means the key is present. */
		query?: Record<string, string[]>;
		/** Header names to one or more exact values; `*` means the header is present. Names normalize lower-case. */
		headers?: Record<string, string[]>;
	};
	decision: NetPolicyDecision;
	enforcement?: NetPolicyEnforcement;
	reason?: string;
}

export interface CompiledNetHttpPolicyRule {
	name: string;
	methods: string[];
	paths: string[];
	query: [string, string[]][];
	headers: [string, string[]][];
	decision: NetPolicyDecision;
	enforcement?: NetPolicyEnforcement;
	reason?: string;
}

export interface CompiledNetHttpPolicySpec {
	version: 1;
	default: { decision: NetPolicyDecision; enforcement: NetPolicyEnforcement };
	rules: CompiledNetHttpPolicyRule[];
	/** Stable non-cryptographic fingerprint of the canonical policy, for correlating audit events. */
	fingerprint: string;
}

export interface NetHttpAuditEvent {
	v: 1;
	seq: number;
	at: number;
	kind: "http-request";
	outcome: "allowed" | "denied" | "error";
	decision?: NetPolicyDecision;
	enforcement?: NetPolicyEnforcement;
	reason?: string;
	rule?: string;
	host: string;
	port: number;
	servername?: string;
	method?: string;
	/** Path without the query string. Query and bodies are deliberately not audited. */
	path?: string;
	alpn?: string;
	error?: string;
	policy: { fingerprint: string };
}

export interface NetHttpRequestFacts {
	method: string;
	path: string;
	query: ReadonlyMap<string, readonly string[]>;
	headers: readonly (readonly [string, string])[];
}

export interface NetHttpPolicyEvaluation {
	decision: NetPolicyDecision;
	enforcement: NetPolicyEnforcement;
	reason: string;
	rule?: string;
}

const DECISIONS = new Set(["allow", "deny"]);
const ENFORCEMENTS = new Set(["enforce", "audit"]);
const METHOD = /^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$/;

const fail = (path: string, message: string): never => {
	throw new Error(`HTTP policy ${path}: ${message}`);
};

function objectAt(v: unknown, path: string, keys: readonly string[], required = true): Record<string, unknown> | undefined {
	if (v === undefined && !required) return undefined;
	if (typeof v !== "object" || v === null || Array.isArray(v)) fail(path, "expected an object");
	const o = v as Record<string, unknown>;
	for (const k of Object.keys(o)) if (!keys.includes(k)) fail(`${path}.${k}`, "unknown field");
	return o;
}

function stringArray(v: unknown, path: string, validate: (x: string) => boolean): string[] {
	if (v === undefined) return [];
	if (!Array.isArray(v) || !v.length || v.length > NET_HTTP_POLICY_MAX_MATCHES) fail(path, `expected 1-${NET_HTTP_POLICY_MAX_MATCHES} entries; omit the field to match everything`);
	const arr = v as unknown[];
	return [...new Set(arr.map((x, i) => {
		if (typeof x !== "string" || !validate(x)) fail(`${path}[${i}]`, "invalid entry");
		return x as string;
	}))];
}

function compileStringMap(v: unknown, path: string, normalizeKey: (x: string) => string): [string, string[]][] {
	if (v === undefined) return [];
	if (typeof v !== "object" || v === null || Array.isArray(v)) fail(path, "expected an object");
	return Object.entries(v as Record<string, unknown>).map(([key, values]) => {
		const nk = normalizeKey(key);
		if (!nk || nk.length > 256) fail(`${path}.${key}`, "invalid key");
		return [nk, stringArray(values, `${path}.${key}`, (x) => x.length <= 1024)] as const;
	});
}

function pathMatches(pattern: string, path: string): boolean {
	return pattern.endsWith("*") ? path.startsWith(pattern.slice(0, -1)) : path === pattern;
}


function fingerprint53(text: string): string {
	let h1 = 0xdeadbeef ^ text.length;
	let h2 = 0x41c6ce57 ^ text.length;
	for (let i = 0; i < text.length; i++) {
		const ch = text.charCodeAt(i);
		h1 = Math.imul(h1 ^ ch, 2654435761);
		h2 = Math.imul(h2 ^ ch, 1597334677);
	}
	h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
	h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
	return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0");
}

function canonicalHttpPolicy(spec: Omit<CompiledNetHttpPolicySpec, "fingerprint">): string {
	return JSON.stringify({
		version: spec.version,
		default: spec.default,
		rules: spec.rules.map((r) => ({
			name: r.name,
			methods: [...r.methods].sort(),
			paths: [...r.paths].sort(),
			query: [...r.query].sort((a, b) => a[0].localeCompare(b[0])).map(([k, vs]) => [k, [...vs].sort()]),
			headers: [...r.headers].sort((a, b) => a[0].localeCompare(b[0])).map(([k, vs]) => [k, [...vs].sort()]),
			decision: r.decision,
			...(r.enforcement !== undefined ? { enforcement: r.enforcement } : {}),
			...(r.reason !== undefined ? { reason: r.reason } : {}),
		})),
	});
}

/** Parse and validate a serializable HTTP request policy. */
export function compileNetHttpPolicySpec(input: unknown): CompiledNetHttpPolicySpec {
	const root = objectAt(input, "$", ["version", "default", "rules"])!;
	if (root.version !== 1) fail("version", "expected 1");
	const def = objectAt(root.default, "default", ["decision", "enforcement"], false);
	const decision = def?.decision === undefined ? "deny" : def.decision;
	const enforcement = def?.enforcement === undefined ? "enforce" : def.enforcement;
	if (typeof decision !== "string" || !DECISIONS.has(decision)) fail("default.decision", "expected allow or deny");
	if (typeof enforcement !== "string" || !ENFORCEMENTS.has(enforcement)) fail("default.enforcement", "expected enforce or audit");
	if (root.rules !== undefined && !Array.isArray(root.rules)) fail("rules", "expected an array");
	const rulesIn = (root.rules ?? []) as unknown[];
	if (rulesIn.length > NET_HTTP_POLICY_MAX_RULES) fail("rules", `at most ${NET_HTTP_POLICY_MAX_RULES} rules`);
	const names = new Set<string>();
	const rules = rulesIn.map((v, i): CompiledNetHttpPolicyRule => {
		const path = `rules[${i}]`;
		const ro = objectAt(v, path, ["name", "match", "decision", "enforcement", "reason"])!;
		if (typeof ro.name !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,127}$/i.test(ro.name)) fail(`${path}.name`, "expected a stable machine-readable name");
		const ruleName = ro.name as string;
		if (names.has(ruleName)) fail(`${path}.name`, "duplicate rule name");
		names.add(ruleName);
		const mo = objectAt(ro.match, `${path}.match`, ["methods", "paths", "query", "headers"], false);
		if (typeof ro.decision !== "string" || !DECISIONS.has(ro.decision)) fail(`${path}.decision`, "expected allow or deny");
		if (ro.enforcement !== undefined && (typeof ro.enforcement !== "string" || !ENFORCEMENTS.has(ro.enforcement))) fail(`${path}.enforcement`, "expected enforce or audit");
		if (ro.reason !== undefined && (typeof ro.reason !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,127}$/i.test(ro.reason))) fail(`${path}.reason`, "use a stable machine-readable reason");
		return {
			name: ruleName,
			methods: stringArray(mo?.methods, `${path}.match.methods`, (x) => METHOD.test(x)).map((x) => x.toUpperCase()),
			paths: stringArray(mo?.paths, `${path}.match.paths`, (x) => x.startsWith("/") && !x.includes("?") && (!x.includes("*") || x.endsWith("*"))),
			query: compileStringMap(mo?.query, `${path}.match.query`, (x) => x),
			headers: compileStringMap(mo?.headers, `${path}.match.headers`, (x) => x.toLowerCase()),
			decision: ro.decision as NetPolicyDecision,
			...(ro.enforcement !== undefined ? { enforcement: ro.enforcement as NetPolicyEnforcement } : {}),
			...(ro.reason !== undefined ? { reason: ro.reason as string } : {}),
		};
	});
	const noFingerprint = {
		version: 1 as const,
		default: Object.freeze({ decision: decision as NetPolicyDecision, enforcement: enforcement as NetPolicyEnforcement }),
		rules: Object.freeze(rules.map((r) => Object.freeze(r))) as CompiledNetHttpPolicyRule[],
	};
	return Object.freeze({ ...noFingerprint, fingerprint: fingerprint53(canonicalHttpPolicy(noFingerprint)) });
}

function valuesMatch(actual: readonly string[] | undefined, wanted: string[]): boolean {
	if (actual === undefined) return false;
	return wanted.some((w) => w === "*" || actual.includes(w));
}

/** Evaluate one already parsed HTTP/1 request head deterministically; rules are first-match-wins. */
export function evaluateNetHttpPolicy(spec: CompiledNetHttpPolicySpec, facts: NetHttpRequestFacts): NetHttpPolicyEvaluation {
	const method = facts.method.toUpperCase();
	const headers = new Map<string, string[]>();
	for (const [name, value] of facts.headers) {
		const key = name.toLowerCase();
		headers.set(key, [...(headers.get(key) ?? []), value]);
	}
	for (const rule of spec.rules) {
		if (rule.methods.length && !rule.methods.includes(method)) continue;
		if (rule.paths.length && !rule.paths.some((p) => pathMatches(p, facts.path))) continue;
		let matched = true;
		for (const [key, wanted] of rule.query) {
			if (!valuesMatch(facts.query.get(key), wanted)) { matched = false; break; }
		}
		if (!matched) continue;
		for (const [key, wanted] of rule.headers) {
			if (!valuesMatch(headers.get(key), wanted)) { matched = false; break; }
		}
		if (!matched) continue;
		return { decision: rule.decision, enforcement: rule.enforcement ?? spec.default.enforcement, reason: rule.reason ?? (rule.decision === "allow" ? `rule-allow:${rule.name}` : `rule-deny:${rule.name}`), rule: rule.name };
	}
	return { decision: spec.default.decision, enforcement: spec.default.enforcement, reason: spec.default.decision === "allow" ? "default-allow" : "default-deny" };
}
