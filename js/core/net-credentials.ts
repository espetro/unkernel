// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Credential-injecting reverse-proxy adapter for plaintext HTTP/1.x traffic.
//
// The guest only ever carries a placeholder. This host-side backend replaces
// that placeholder as bytes leave the sandbox, scoped by endpoint, method and
// path. Secrets come from a host callback/map, are never part of the serializable
// network policy, and audit events name only the binding and stable metadata.
// HTTPS needs the separate TLS-termination layer; this adapter must not be
// presented as end-to-end TLS credential injection.

import type { NetBackend, NetConnectionEvents } from "./net.ts";
import { normalizeNetPolicyHostName, parseIPv4 } from "./net-policy-spec.ts";
import { Http11RequestParser, serializeHead, type HttpRequestMeta } from "./net-http11.ts";

export interface NetCredentialEndpointMatch {
	/** Exact DNS names or leading wildcards (`*.example.com`), matched against DNS names known from lookup() and then the connect host. */
	hosts?: string[];
	cidrs?: string[];
	ports?: number[];
	/** Uppercase-insensitive HTTP methods; absent means all. */
	methods?: string[];
	/** Exact paths or a trailing `*` prefix (`/v1/*`), matched before the query string; absent means all. */
	paths?: string[];
}

export interface NetCredentialBinding {
	/** Stable audit identifier. */
	name: string;
	match: NetCredentialEndpointMatch;
	/** Header to inject, matched ASCII case-insensitively. */
	header: string;
	/** Identifier passed to the secret source. Never written to audit. */
	secretId: string;
	/** Exact placeholder text the guest is allowed to carry in the header. */
	placeholder: string;
	/** Value used when the request has no header; `{secret}` is replaced. Default `{secret}`. */
	template?: string;
	/** Inject the template when the header is absent (default true). */
	injectIfMissing?: boolean;
}

export type NetCredentialSecretSource = Record<string, string> | ((secretId: string) => string | Promise<string | undefined> | undefined);

export interface NetCredentialAuditEvent {
	v: 1;
	at: number;
	kind: "credential-injection";
	outcome: "injected" | "error";
	action?: "replace" | "add";
	binding?: string;
	host: string;
	port: number;
	name?: string;
	method?: string;
	path?: string;
	header?: string;
	reason?: string;
}

export interface NetCredentialBackendOptions {
	bindings: NetCredentialBinding[];
	secrets: NetCredentialSecretSource;
	audit?: (event: NetCredentialAuditEvent) => void;
	log?: (msg: string) => void;
	/** HTTP request-head and trailer ceiling; default 16 KiB. */
	maxHeadBytes?: number;
}

interface CompiledCidr { base: number; prefix: number }
interface CompiledBinding {
	name: string;
	hosts: string[];
	cidrs: CompiledCidr[];
	ports: Set<number>;
	methods: Set<string>;
	paths: string[];
	header: string;
	headerLower: string;
	secretId: string;
	placeholder: string;
	template: string;
	injectIfMissing: boolean;
}

function parseCidr(text: string): CompiledCidr {
	const [ipText, prefixText] = text.split("/");
	const ip = ipText !== undefined ? parseIPv4(ipText) : undefined;
	const prefix = prefixText !== undefined && /^\d+$/.test(prefixText) ? Number(prefixText) : -1;
	if (ip === undefined || prefix < 0 || prefix > 32) throw new Error(`invalid credential endpoint CIDR ${text}`);
	const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
	if ((ip & mask) >>> 0 !== ip) throw new Error(`credential endpoint CIDR ${text} has host bits set`);
	return { base: ip, prefix };
}

function inCidr(ip: number, cidr: CompiledCidr): boolean {
	const mask = cidr.prefix === 0 ? 0 : (0xffffffff << (32 - cidr.prefix)) >>> 0;
	return (ip & mask) >>> 0 === cidr.base;
}

function hostPattern(pattern: string, host: string): boolean {
	if (pattern === "*") return true;
	if (!pattern.startsWith("*.")) return host === pattern;
	const suffix = pattern.slice(1);
	return host.length > suffix.length && host.endsWith(suffix);
}

function validateHeaderName(name: string): string {
	if (!/^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$/.test(name)) throw new Error("credential binding header is not a valid HTTP field name");
	return name;
}

function compileBinding(input: NetCredentialBinding, index: number): CompiledBinding {
	const path = `bindings[${index}]`;
	if (!input || typeof input !== "object") throw new Error(`${path}: expected an object`);
	if (typeof input.name !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,127}$/i.test(input.name)) throw new Error(`${path}.name: expected a stable machine-readable name`);
	if (typeof input.secretId !== "string" || !input.secretId) throw new Error(`${path}.secretId: expected a non-empty identifier`);
	if (typeof input.placeholder !== "string" || input.placeholder.length < 8 || /[\r\n\0]/.test(input.placeholder)) throw new Error(`${path}.placeholder: expected at least 8 characters without CR/LF/NUL`);
	const template = input.template ?? "{secret}";
	if (!template.includes("{secret}")) throw new Error(`${path}.template: expected {secret}`);
	if (/[\r\n\0]/.test(template)) throw new Error(`${path}.template: CR/LF/NUL is not allowed`);
	const m = input.match;
	if (!m || typeof m !== "object") throw new Error(`${path}.match: expected an object`);
	for (const key of ["hosts", "cidrs", "ports", "methods", "paths"] as const) if (m[key] !== undefined && !Array.isArray(m[key])) throw new Error(`${path}.match.${key}: expected an array`);
	if (!(m.ports ?? []).length) throw new Error(`${path}.match.ports: credential endpoints must name their plaintext HTTP ports explicitly`);
	if (!(m.hosts ?? []).length && !(m.cidrs ?? []).length) throw new Error(`${path}.match: credential endpoints must name hosts or cidrs explicitly`);
	if ((m.ports ?? []).some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) throw new Error(`${path}.match.ports: expected TCP ports 1-65535`);
	if ((m.methods ?? []).some((x) => typeof x !== "string" || !/^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$/.test(x))) throw new Error(`${path}.match.methods: expected HTTP method tokens`);
	const hosts = (m.hosts ?? []).map((h) => {
		const n = normalizeNetPolicyHostName(h);
		if (!n || (n.includes("*") && !n.startsWith("*."))) throw new Error(`${path}.match.hosts: invalid host ${h}`);
		return n;
	});
	for (const p of m.paths ?? []) {
		if (typeof p !== "string" || !p.startsWith("/") || p.includes("?") || (p.includes("*") && !p.endsWith("*"))) throw new Error(`${path}.match.paths: use exact paths or a trailing * prefix`);
	}
	return {
		name: input.name,
		hosts,
		cidrs: (m.cidrs ?? []).map(parseCidr),
		ports: new Set(m.ports ?? []),
		methods: new Set((m.methods ?? []).map((x) => x.toUpperCase())),
		paths: m.paths ?? [],
		header: validateHeaderName(input.header),
		headerLower: input.header.toLowerCase(),
		secretId: input.secretId,
		placeholder: input.placeholder,
		template,
		injectIfMissing: input.injectIfMissing ?? true,
	};
}

function endpointMatches(binding: CompiledBinding, host: string, port: number, names: readonly string[] = []): boolean {
	if (binding.ports.size && !binding.ports.has(port)) return false;
	let hostOk = !binding.hosts.length && !binding.cidrs.length;
	const ip = parseIPv4(host);
	if (!hostOk && binding.cidrs.length && ip !== undefined) hostOk = binding.cidrs.some((c) => inCidr(ip, c));
	if (!hostOk && binding.hosts.length) {
		const candidates = [...names, ...(!ip ? [normalizeNetPolicyHostName(host)] : [])].filter((x) => x !== "");
		hostOk = candidates.some((candidate) => binding.hosts.some((p) => hostPattern(p, candidate)));
	}
	return hostOk;
}

function pathMatches(pattern: string, path: string): boolean {
	return pattern.endsWith("*") ? path.startsWith(pattern.slice(0, -1)) : path === pattern;
}

function requestMatches(binding: CompiledBinding, meta: HttpRequestMeta): boolean {
	// CONNECT and Upgrade turn later bytes opaque, so this plaintext HTTP layer
	// cannot keep scoping subsequent requests and does not inject into them.
	if (meta.method === "CONNECT" || meta.headers.some(([n]) => n.toLowerCase() === "upgrade")) return false;
	if (binding.methods.size && !binding.methods.has(meta.method.toUpperCase())) return false;
	if (binding.hosts.length) {
		const hostHeader = meta.headers.find(([n]) => n.toLowerCase() === "host")?.[1];
		const authority = hostHeader?.replace(/^\[/, "").replace(/\](?::\d+)?$/, "").replace(/:\d+$/, "");
		if (!authority || !binding.hosts.some((p) => hostPattern(p, normalizeNetPolicyHostName(authority)))) return false;
	}
	return !binding.paths.length || binding.paths.some((p) => pathMatches(p, meta.path));
}

function validSecret(secret: string): boolean {
	return secret.length > 0 && secret.length <= 4096 && !/[\r\n\0]/.test(secret);
}

/** Wrap inner with endpoint-scoped plaintext HTTP credential injection. */
export function credentialInjectBackend(inner: NetBackend, input: NetCredentialBackendOptions): NetBackend {
	if (!input || typeof input !== "object" || !Array.isArray(input.bindings)) throw new Error("credential backend options require a bindings array");
	if (!input.secrets || (typeof input.secrets !== "object" && typeof input.secrets !== "function")) throw new Error("credential backend options require a secret source");
	const bindings = input.bindings.map(compileBinding);
	if (new Set(bindings.map((b) => b.name)).size !== bindings.length) throw new Error("credential binding names must be unique");
	const maxHeadBytes = input.maxHeadBytes ?? 16 * 1024;
	if (!Number.isInteger(maxHeadBytes) || maxHeadBytes < 1024 || maxHeadBytes > 1024 * 1024) throw new Error("maxHeadBytes must be an integer from 1024 to 1048576");
	const names = new Map<string, Set<string>>();
	const secrets = new Map<string, Promise<string | undefined>>();
	const secret = (binding: CompiledBinding): Promise<string | undefined> => {
		let p = secrets.get(binding.secretId);
		if (!p) {
			p = Promise.resolve().then(() => typeof input.secrets === "function" ? input.secrets(binding.secretId) : input.secrets[binding.secretId]);
			p.then(() => { if (secrets.get(binding.secretId) === p) secrets.delete(binding.secretId); }, () => { if (secrets.get(binding.secretId) === p) secrets.delete(binding.secretId); });
			secrets.set(binding.secretId, p);
		}
		return p;
	};
	const audit = (event: Omit<NetCredentialAuditEvent, "v" | "at">) => {
		try { input.audit?.({ v: 1, at: Date.now(), ...event }); } catch (e) { input.log?.(`credential audit failed: ${(e as Error).message}`); }
	};

	return {
		connect(addr, ev) {
			const knownNames = [...(names.get(addr.host) ?? [])];
			const name = knownNames[0];
			const scoped = bindings.filter((b) => endpointMatches(b, addr.host, addr.port, knownNames));
			if (!scoped.length) return inner.connect(addr, ev);
			let closed = false;
			let failed = false;
			const outerEvents: NetConnectionEvents = {
				onConnect: () => ev.onConnect(),
				onData: (d) => ev.onData(d),
				onEnd: () => ev.onEnd(),
				onDrain: () => ev.onDrain(),
				onClose: (err) => { closed = true; ev.onClose(err); },
			};
			const conn = inner.connect(addr, outerEvents);
			const parser = new Http11RequestParser(maxHeadBytes);
			let chain = Promise.resolve();
			let queuedBytes = 0;
			const fail = (e: unknown) => {
				if (failed) return;
				failed = true;
				conn.destroy();
				if (!closed) {
					closed = true;
					ev.onClose(Object.assign(new Error((e as Error)?.message ?? String(e)), { code: "ECONNRESET" }));
				}
			};
			const enqueue = (bytes: number, task: () => void | Promise<void>) => {
				queuedBytes += bytes;
				chain = chain.then(async () => {
					if (failed) return;
					try { await task(); } finally { queuedBytes -= bytes; }
				}).catch(fail);
			};
			const writeRaw = (data: Uint8Array) => {
				const copy = data.slice();
				enqueue(copy.length, () => conn.write(copy));
			};
			const processHead = (raw: Uint8Array, meta: HttpRequestMeta) => {
				enqueue(raw.length, async () => {
					const edits = new Map<number, string>();
					const additions: [string, string][] = [];
					let touched = false;
					for (const binding of scoped) {
						if (!requestMatches(binding, meta)) continue;
						const value = await secret(binding);
						if (value === undefined || !validSecret(value)) {
							audit({ kind: "credential-injection", outcome: "error", binding: binding.name, host: addr.host, port: addr.port, ...(name ? { name } : {}), method: meta.method, path: meta.path, header: binding.header, reason: "secret-unavailable-or-invalid" });
							throw new Error("credential secret unavailable or invalid");
						}
						const index = meta.headers.findIndex(([n]) => n.toLowerCase() === binding.headerLower);
						if (index >= 0) {
							const old = meta.headers[index]![1];
							if (!old.includes(binding.placeholder) || edits.has(index)) continue;
							edits.set(index, old.split(binding.placeholder).join(value));
							touched = true;
							audit({ kind: "credential-injection", outcome: "injected", action: "replace", binding: binding.name, host: addr.host, port: addr.port, ...(name ? { name } : {}), method: meta.method, path: meta.path, header: binding.header });
						} else if (binding.injectIfMissing && !additions.some(([n]) => n.toLowerCase() === binding.headerLower)) {
							additions.push([binding.header, binding.template.split("{secret}").join(value)]);
							touched = true;
							audit({ kind: "credential-injection", outcome: "injected", action: "add", binding: binding.name, host: addr.host, port: addr.port, ...(name ? { name } : {}), method: meta.method, path: meta.path, header: binding.header });
						}
					}
					if (!touched) {
						conn.write(raw);
						return;
					}
					for (const [index, value] of edits) meta.headers[index]![1] = value;
					meta.headers.push(...additions);
					const rewritten = serializeHead(meta);
					if (rewritten.length > maxHeadBytes) throw new Error("rewritten HTTP request head too large");
					conn.write(rewritten);
				});
			};
			return {
				write(data) {
					if (failed) return;
					try {
						for (const emission of parser.feed(data)) {
							if (emission.type === "pass") writeRaw(emission.data);
							else processHead(emission.raw, emission.meta);
						}
					} catch (e) { fail(e); }
				},
				end() {
					chain = chain.then(() => { if (!failed) conn.end(); }).catch(fail);
				},
				destroy() {
					failed = true;
					conn.destroy();
				},
				pause() { conn.pause(); },
				resume() { conn.resume(); },
				get buffered() { return queuedBytes + conn.buffered; },
			};
		},
		...(inner.udp ? { udp: inner.udp.bind(inner) } : {}),
		lookup(name) {
			return inner.lookup(name).then((ips) => {
				const normalized = normalizeNetPolicyHostName(name);
				for (const ip of ips) {
					const set = names.get(ip) ?? new Set<string>();
					set.add(normalized);
					names.delete(ip);
					names.set(ip, set);
					if (names.size > 4096) names.delete(names.keys().next().value!);
				}
				return ips;
			});
		},
		...(inner.ping ? { ping: inner.ping.bind(inner) } : {}),
		close: () => inner.close?.(),
	};
}
