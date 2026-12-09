// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A serializable declarative network policy: schema validation, canonical
// identity and deterministic L4/DNS evaluation. net-policy-declarative.ts
// composes it with a NetBackend and structured audit events.
//
// The policy is host configuration, never guest or snapshot state. It is
// deliberately small: layer-4 destinations, DNS answers and sniffed names,
// with deny-by-default guards for local and metadata address space. A rule
// that matches by name resolves that name on the host and connects to a
// validated answer by default, so the guest's choice of address cannot
// broaden the destination it was authorized for.
import type { NetPolicyInfo, SniffProtocol } from "./net-policy.ts";

export const NET_POLICY_SPEC_VERSION = 1;
export const NET_POLICY_MAX_RULES = 1024;
export const NET_POLICY_MAX_MATCHES = 128;
export const NET_POLICY_NAME_CACHE = 4096;

export type NetPolicyDecision = "allow" | "deny";
export type NetPolicyEnforcement = "enforce" | "audit";
export type NetPolicyTransport = "tcp" | "udp" | "any";
export type NetPolicyGuardDecision = "allow" | "deny";
export type NetPolicyConnectHandling = "by-name" | "address";

export interface NetPolicySpec {
	version: 1;
	metadata?: { name?: string };
	defaults?: {
		outbound?: NetPolicyDecision;
		dns?: NetPolicyDecision;
		enforcement?: NetPolicyEnforcement;
	};
	guards?: {
		privateIPv4?: NetPolicyGuardDecision;
		loopback?: NetPolicyGuardDecision;
		linkLocal?: NetPolicyGuardDecision;
		multicast?: NetPolicyGuardDecision;
		metadataEndpoints?: NetPolicyGuardDecision;
		/** Deny a sniffed TLS SNI/HTTP Host that differs from the DNS name that yielded the address. */
		nameMismatch?: NetPolicyGuardDecision;
	};
	rules?: NetPolicyRuleSpec[];
	audit?: { events?: NetPolicyAuditKind[] };
}

export interface NetPolicyRuleSpec {
	name: string;
	match?: {
		transport?: NetPolicyTransport;
		hosts?: string[];
		cidrs?: string[];
		ports?: number[];
	};
	decision: NetPolicyDecision;
	enforcement?: NetPolicyEnforcement;
	handling?: { connect?: NetPolicyConnectHandling };
	reason?: string;
}

export interface CompiledNetPolicyRule {
	name: string;
	transport: NetPolicyTransport;
	hosts: string[];
	cidrs: NetPolicyCidr[];
	ports: number[];
	decision: NetPolicyDecision;
	enforcement: NetPolicyEnforcement | undefined;
	connect: NetPolicyConnectHandling;
	reason: string | undefined;
}

export interface CompiledNetPolicySpec {
	version: 1;
	metadata: { name?: string };
	defaults: {
		outbound: NetPolicyDecision;
		dns: NetPolicyDecision;
		enforcement: NetPolicyEnforcement;
	};
	guards: {
		privateIPv4: NetPolicyGuardDecision;
		loopback: NetPolicyGuardDecision;
		linkLocal: NetPolicyGuardDecision;
		multicast: NetPolicyGuardDecision;
		metadataEndpoints: NetPolicyGuardDecision;
		nameMismatch: NetPolicyGuardDecision;
	};
	rules: CompiledNetPolicyRule[];
	audit: { events: NetPolicyAuditKind[] };
	/** A stable non-cryptographic fingerprint of the canonical policy, for correlating audit events. */
	fingerprint: string;
}

export type NetPolicyAuditKind = "policy-load" | "dns" | "connect" | "udp";
export type NetPolicyAuditOutcome = "allowed" | "denied" | "error";

export interface NetPolicyAuditEvent {
	v: 1;
	seq: number;
	at: number;
	kind: NetPolicyAuditKind;
	outcome?: NetPolicyAuditOutcome;
	decision?: NetPolicyDecision;
	enforcement?: NetPolicyEnforcement;
	reason?: string;
	rule?: string;
	transport?: "tcp" | "udp";
	host?: string;
	port?: number;
	name?: string;
	dnsName?: string;
	protocol?: SniffProtocol;
	/** The validated destination the backend connected to, when policy pinning changed it from `host`. */
	targetHost?: string;
	answers?: number;
	filteredAnswers?: number;
	error?: string;
	policy: {
		fingerprint: string;
		generation: number;
		name?: string;
	};
}

export type NetPolicyAuditSink = (event: NetPolicyAuditEvent) => void;

export interface NetPolicyCidr {
	base: number;
	prefix: number;
	text: string;
}

export interface NetPolicyEvaluation {
	decision: NetPolicyDecision;
	enforcement: NetPolicyEnforcement;
	reason: string;
	rule?: string;
	/** When present, connect inner to this host instead of the guest-chosen address. */
	connectHost?: string;
}

const DECISIONS = new Set(["allow", "deny"]);
const ENFORCEMENTS = new Set(["enforce", "audit"]);
const TRANSPORTS = new Set(["tcp", "udp", "any"]);
const CONNECT_HANDLING = new Set(["by-name", "address"]);
const AUDIT_KINDS = ["policy-load", "dns", "connect", "udp"] as const;
const AUDIT_KIND_SET = new Set<string>(AUDIT_KINDS);
const enc = new TextEncoder();

type Obj = Record<string, unknown>;

export class NetPolicySpecError extends Error {
	readonly code = "ENETPOLICY";
	readonly path: string;
	constructor(path: string, message: string) {
		super(`network policy ${path}: ${message}`);
		this.name = "NetPolicySpecError";
		this.path = path;
	}
}

const fail = (path: string, message: string): never => {
	throw new NetPolicySpecError(path, message);
};

function objectAt(v: unknown, path: string, keys: readonly string[], required = true): Obj | undefined {
	if (v === undefined && !required) return undefined;
	if (typeof v !== "object" || v === null || Array.isArray(v)) fail(path, "expected an object");
	const o = v as Obj;
	for (const k of Object.keys(o)) if (!keys.includes(k)) fail(`${path}.${k}`, "unknown field");
	return o;
}

function stringAt(o: Obj, key: string, path: string, required: boolean, max = 256): string | undefined {
	const v = o[key];
	if (v === undefined) {
		if (required) fail(path, "missing required field");
		return undefined;
	}
	if (typeof v !== "string" || v.length === 0 || v.length > max) fail(path, `expected a string of 1-${max} characters`);
	return v as string;
}

function boolStringAt<T extends string>(o: Obj, key: string, path: string, values: Set<string>, fallback: T): T {
	const v = o[key];
	if (v === undefined) return fallback;
	if (typeof v !== "string" || !values.has(v)) fail(path, `expected one of ${[...values].join(", ")}`);
	return v as T;
}

function requiredStringChoice<T extends string>(o: Obj, key: string, path: string, values: Set<string>): T {
	const v = o[key];
	if (typeof v !== "string" || !values.has(v)) fail(path, `expected one of ${[...values].join(", ")}`);
	return v as T;
}

function arrayAt(o: Obj, key: string, path: string, allowEmpty = false): unknown[] | undefined {
	const v = o[key];
	if (v === undefined) return undefined;
	if (!Array.isArray(v)) fail(path, "expected an array");
	const a = v as unknown[];
	if (!allowEmpty && a.length === 0) fail(path, "expected at least one entry; omit the field to match everything");
	if (a.length > NET_POLICY_MAX_MATCHES) fail(path, `at most ${NET_POLICY_MAX_MATCHES} entries`);
	return a;
}

/** Validate and normalize one dotted-quad IPv4 address; undefined when malformed. */
export function parseIPv4(text: string): number | undefined {
	const parts = text.split(".");
	if (parts.length !== 4) return undefined;
	let n = 0;
	for (const p of parts) {
		if (!/^\d{1,3}$/.test(p) || Number(p) > 255 || (p.length > 1 && p[0] === "0")) return undefined;
		n = ((n << 8) | Number(p)) >>> 0;
	}
	return n;
}

const ipv4Text = (n: number) => `${n >>> 24}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;

function parseCidr(v: unknown, path: string): NetPolicyCidr {
	if (typeof v !== "string") fail(path, "expected an IPv4 CIDR string");
	const text = v as string;
	const slash = text.indexOf("/");
	const ipText = slash < 0 ? text : text.slice(0, slash);
	const base = parseIPv4(ipText);
	if (base === undefined) fail(path, "expected a dotted-quad IPv4 address");
	const baseIp = base as number;
	let prefix = 32;
	if (slash >= 0) {
		const p = text.slice(slash + 1);
		if (!/^\d{1,2}$/.test(p) || Number(p) > 32) fail(path, "expected a prefix length from 0 to 32");
		prefix = Number(p);
	}
	const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
	const masked = (baseIp & mask) >>> 0;
	if (masked !== baseIp) fail(path, "host bits must be zero; write the network address");
	return { base: baseIp, prefix, text: `${ipv4Text(baseIp)}/${prefix}` };
}

function normalizeHost(v: unknown, path: string): string {
	if (typeof v !== "string") fail(path, "expected a host pattern string");
	let h = (v as string).toLowerCase();
	while (h.endsWith(".")) h = h.slice(0, -1);
	if (h.length === 0 || h.length > 253) fail(path, "expected a host pattern of 1-253 characters");
	if (h === "*") return h;
	if (parseIPv4(h) !== undefined) fail(path, "use cidrs for IPv4 addresses");
	const wildcard = h.startsWith("*.");
	const body = wildcard ? h.slice(2) : h;
	if (body.includes("*") || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/.test(body))
		fail(path, "expected a DNS name, '*' or a leading '*.example.com' wildcard");
	return wildcard ? `*.${body}` : body;
}

function matchHostPattern(pattern: string, host: string): boolean {
	if (pattern === "*") return true;
	if (!pattern.startsWith("*.")) return host === pattern;
	const suffix = pattern.slice(1); // includes the dot: .example.com
	return host.length > suffix.length && host.endsWith(suffix);
}

export function normalizeNetPolicyHostName(name: string): string {
	let h = name.toLowerCase();
	while (h.endsWith(".")) h = h.slice(0, -1);
	return h;
}

function inCidr(ip: number, cidr: NetPolicyCidr): boolean {
	const mask = cidr.prefix === 0 ? 0 : (0xffffffff << (32 - cidr.prefix)) >>> 0;
	return (ip & mask) >>> 0 === cidr.base;
}

const PRIVATE_V4: [number, number][] = [
	[0x0a000000, 8],
	[0x64400000, 10],
	[0xac100000, 12],
	[0xc0a80000, 16],
];
const inRange = (ip: number, base: number, prefix: number) => {
	const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
	return (ip & mask) >>> 0 === base;
};

function guardFor(ip: number, guards: CompiledNetPolicySpec["guards"]): string | undefined {
	if ((inRange(ip, 0x7f000000, 8) || inRange(ip, 0x00000000, 8)) && guards.loopback === "deny") return "guard-loopback";
	if (ip === 0xa9fea9fe && guards.metadataEndpoints === "deny") return "guard-metadata-endpoint";
	if (inRange(ip, 0xa9fe0000, 16) && guards.linkLocal === "deny") return "guard-link-local";
	if (inRange(ip, 0xe0000000, 4) && guards.multicast === "deny") return "guard-multicast";
	if (PRIVATE_V4.some(([base, prefix]) => inRange(ip, base, prefix)) && guards.privateIPv4 === "deny") return "guard-private-ipv4";
	return undefined;
}

/** The stable serialized form used for fingerprints. Keys and unordered match entries are canonical. */
function canonicalSpec(spec: Omit<CompiledNetPolicySpec, "fingerprint">): string {
	const rules = spec.rules.map((r) => ({
		name: r.name,
		match: {
			...(r.transport !== "any" ? { transport: r.transport } : {}),
			...(r.hosts.length ? { hosts: [...r.hosts].sort() } : {}),
			...(r.cidrs.length ? { cidrs: r.cidrs.map((c) => c.text).sort() } : {}),
			...(r.ports.length ? { ports: [...r.ports].sort((a, b) => a - b) } : {}),
		},
		decision: r.decision,
		...(r.enforcement ? { enforcement: r.enforcement } : {}),
		handling: { connect: r.connect },
		...(r.reason ? { reason: r.reason } : {}),
	}));
	return JSON.stringify({
		version: spec.version,
		metadata: spec.metadata,
		defaults: spec.defaults,
		guards: spec.guards,
		rules,
		audit: { events: [...spec.audit.events] },
	});
}

/** cyrb53, hex: stable across engines and available where crypto.subtle is not. Not a security hash. */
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

function compileRule(v: unknown, index: number): CompiledNetPolicyRule {
	const path = `rules[${index}]`;
	const ro = objectAt(v, path, ["name", "match", "decision", "enforcement", "handling", "reason"])!;
	const name = stringAt(ro, "name", `${path}.name`, true, 128)!;
	const mo = objectAt(ro.match, `${path}.match`, ["transport", "hosts", "cidrs", "ports"], false);
	const hostsRaw = mo ? arrayAt(mo, "hosts", `${path}.match.hosts`) : undefined;
	const cidrsRaw = mo ? arrayAt(mo, "cidrs", `${path}.match.cidrs`) : undefined;
	const portsRaw = mo ? arrayAt(mo, "ports", `${path}.match.ports`) : undefined;
	const hosts = [...new Set((hostsRaw ?? []).map((h, i) => normalizeHost(h, `${path}.match.hosts[${i}]`)))];
	const cidrs = [...new Map((cidrsRaw ?? []).map((c, i) => {
		const parsed = parseCidr(c, `${path}.match.cidrs[${i}]`);
		return [parsed.text, parsed] as const;
	})).values()];
	const ports = [...new Set((portsRaw ?? []).map((p, i) => {
		if (!Number.isInteger(p) || (p as number) < 1 || (p as number) > 65535) fail(`${path}.match.ports[${i}]`, "expected an integer port from 1 to 65535");
		return p as number;
	}))];
	const ho = objectAt(ro.handling, `${path}.handling`, ["connect"], false);
	const reason = stringAt(ro, "reason", `${path}.reason`, false, 256);
	if (reason !== undefined && !/^[a-z0-9][a-z0-9_.-]{0,127}$/i.test(reason)) fail(`${path}.reason`, "use a stable machine-readable reason");
	return {
		name,
		transport: mo ? boolStringAt(mo, "transport", `${path}.match.transport`, TRANSPORTS, "any" as const) : "any",
		hosts,
		cidrs,
		ports,
		decision: requiredStringChoice(ro, "decision", `${path}.decision`, DECISIONS),
		enforcement: ro.enforcement === undefined ? undefined : boolStringAt(ro, "enforcement", `${path}.enforcement`, ENFORCEMENTS, "enforce" as const),
		connect: ho ? boolStringAt(ho, "connect", `${path}.handling.connect`, CONNECT_HANDLING, "by-name" as const) : "by-name",
		reason,
	};
}


function deepFreeze<T>(v: T): T {
	if (typeof v === "object" && v !== null && !Object.isFrozen(v)) {
		Object.freeze(v);
		for (const x of Object.values(v)) deepFreeze(x);
	}
	return v;
}

/** Parse, validate and normalize a serializable policy. Invalid input fails closed by throwing NetPolicySpecError. */
export function compileNetPolicySpec(input: unknown): CompiledNetPolicySpec {
	const root = objectAt(input, "$", ["version", "metadata", "defaults", "guards", "rules", "audit"])!;
	if (root.version !== 1) fail("version", `expected ${NET_POLICY_SPEC_VERSION}`);
	const metadata = objectAt(root.metadata, "metadata", ["name"], false);
	const defaultsIn = objectAt(root.defaults, "defaults", ["outbound", "dns", "enforcement"], false);
	const guardsIn = objectAt(root.guards, "guards", ["privateIPv4", "loopback", "linkLocal", "multicast", "metadataEndpoints", "nameMismatch"], false);
	const auditIn = objectAt(root.audit, "audit", ["events"], false);
	if (root.rules !== undefined && !Array.isArray(root.rules)) fail("rules", "expected an array");
	const rulesIn = (root.rules === undefined ? [] : root.rules) as unknown[];
	if (rulesIn.length > NET_POLICY_MAX_RULES) fail("rules", `at most ${NET_POLICY_MAX_RULES} rules`);
	const eventsRaw = auditIn ? arrayAt(auditIn, "events", "audit.events", true) : undefined;
	const events = eventsRaw === undefined
		? [...AUDIT_KINDS]
		: [...new Set(eventsRaw.map((e, i) => {
			if (typeof e !== "string" || !AUDIT_KIND_SET.has(e)) fail(`audit.events[${i}]`, `expected one of ${AUDIT_KINDS.join(", ")}`);
			return e as NetPolicyAuditKind;
		}))].sort((a, b) => AUDIT_KINDS.indexOf(a) - AUDIT_KINDS.indexOf(b));
	const guardValue = (key: keyof NonNullable<NetPolicySpec["guards"]>): NetPolicyGuardDecision =>
		guardsIn ? boolStringAt(guardsIn, key, `guards.${key}`, DECISIONS, "deny" as const) : "deny";
	const noFingerprint = {
		version: 1 as const,
		metadata: {
			...(metadata?.name !== undefined ? { name: stringAt(metadata, "name", "metadata.name", false, 128)! } : {}),
		},
		defaults: {
			outbound: defaultsIn ? boolStringAt(defaultsIn, "outbound", "defaults.outbound", DECISIONS, "deny" as const) : "deny" as const,
			dns: defaultsIn ? boolStringAt(defaultsIn, "dns", "defaults.dns", DECISIONS, "deny" as const) : "deny" as const,
			enforcement: defaultsIn ? boolStringAt(defaultsIn, "enforcement", "defaults.enforcement", ENFORCEMENTS, "enforce" as const) : "enforce" as const,
		},
		guards: {
			privateIPv4: guardValue("privateIPv4"),
			loopback: guardValue("loopback"),
			linkLocal: guardValue("linkLocal"),
			multicast: guardValue("multicast"),
			metadataEndpoints: guardValue("metadataEndpoints"),
			nameMismatch: guardValue("nameMismatch"),
		},
		rules: rulesIn.map(compileRule),
		audit: { events },
	};
	const seen = new Set<string>();
	for (const [i, rule] of noFingerprint.rules.entries()) {
		if (seen.has(rule.name)) fail(`rules[${i}].name`, `duplicate rule name "${rule.name}"`);
		seen.add(rule.name);
	}
	return deepFreeze({ ...noFingerprint, fingerprint: fingerprint53(canonicalSpec(noFingerprint)) });
}

function destinationMatch(rule: CompiledNetPolicyRule, info: NetPolicyInfo): { matched: boolean; name?: string } {
	let anySelector = false;
	let hostMatched = false;
	let matchedName: string | undefined;
	if (rule.hosts.length) {
		anySelector = true;
		const candidates = [info.name, info.dnsName]
			.filter((n): n is string => n !== undefined)
			.map(normalizeNetPolicyHostName);
		for (const candidate of candidates) {
			if (rule.hosts.some((p) => matchHostPattern(p, candidate))) {
				hostMatched = true;
				matchedName ??= candidate;
			}
		}
	}
	let cidrMatched = false;
	if (rule.cidrs.length) {
		anySelector = true;
		const ip = parseIPv4(info.host);
		cidrMatched = ip !== undefined && rule.cidrs.some((c) => inCidr(ip, c));
	}
	if (!anySelector) return { matched: true };
	return { matched: hostMatched || cidrMatched, ...(matchedName ? { name: matchedName } : {}) };
}

/** Evaluate one TCP/UDP flow deterministically. Rules are first-match-wins; guards come before ordinary rules. */
export function evaluateNetPolicyFlow(spec: CompiledNetPolicySpec, info: NetPolicyInfo): NetPolicyEvaluation {
	const ip = parseIPv4(info.host);
	if (ip !== undefined) {
		const guard = guardFor(ip, spec.guards);
		if (guard) return { decision: "deny", enforcement: "enforce", reason: guard };
	}
	if (spec.guards.nameMismatch === "deny" && info.name !== undefined && info.dnsName !== undefined &&
		normalizeNetPolicyHostName(info.name) !== normalizeNetPolicyHostName(info.dnsName))
		return { decision: "deny", enforcement: "enforce", reason: "guard-name-mismatch" };
	for (const rule of spec.rules) {
		if (rule.transport !== "any" && rule.transport !== info.transport) continue;
		if (rule.ports.length && !rule.ports.includes(info.port)) continue;
		const dest = destinationMatch(rule, info);
		if (!dest.matched) continue;
		const enforcement = rule.enforcement ?? spec.defaults.enforcement;
		return {
			decision: rule.decision,
			enforcement,
			reason: rule.reason ?? (rule.decision === "allow" ? `rule-allow:${rule.name}` : `rule-deny:${rule.name}`),
			rule: rule.name,
			...(rule.decision === "allow" && rule.connect === "by-name" && dest.name ? { connectHost: dest.name } : {}),
		};
	}
	return {
		decision: spec.defaults.outbound,
		enforcement: spec.defaults.enforcement,
		reason: spec.defaults.outbound === "allow" ? "default-allow" : "default-deny",
	};
}

/** Evaluate a DNS question. A host rule that allows egress also authorizes the prerequisite lookup. */
export function evaluateNetPolicyDns(spec: CompiledNetPolicySpec, name: string): NetPolicyEvaluation {
	const host = normalizeNetPolicyHostName(name);
	for (const rule of spec.rules) {
		if (!rule.hosts.length) continue;
		if (!rule.hosts.some((p) => matchHostPattern(p, host))) continue;
		const enforcement = rule.enforcement ?? spec.defaults.enforcement;
		return {
			decision: rule.decision,
			enforcement,
			reason: rule.reason ?? (rule.decision === "allow" ? `rule-allow:${rule.name}` : `rule-deny:${rule.name}`),
			rule: rule.name,
		};
	}
	return {
		decision: spec.defaults.dns,
		enforcement: spec.defaults.enforcement,
		reason: spec.defaults.dns === "allow" ? "default-dns-allow" : "default-dns-deny",
	};
}

/** Filter DNS answers through the non-overridable address guards. Returns the kept addresses. */
export function filterNetPolicyAnswers(spec: CompiledNetPolicySpec, answers: string[]): string[] {
	return answers.filter((a) => {
		const ip = parseIPv4(a);
		return ip !== undefined && guardFor(ip, spec.guards) === undefined;
	});
}

