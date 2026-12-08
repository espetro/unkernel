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

interface HttpRequestMeta {
	method: string;
	target: string;
	path: string;
	version: string;
	headers: [string, string][];
}

type ParserEmission =
	| { type: "head"; raw: Uint8Array; meta: HttpRequestMeta }
	| { type: "pass"; data: Uint8Array };

const latin1Decode = (u8: Uint8Array): string => String.fromCharCode(...u8);
const latin1Encode = (text: string): Uint8Array => {
	const out = new Uint8Array(text.length);
	for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
	return out;
};
const concat = (parts: Uint8Array[]): Uint8Array => {
	let len = 0;
	for (const p of parts) len += p.length;
	const out = new Uint8Array(len);
	let at = 0;
	for (const p of parts) { out.set(p, at); at += p.length; }
	return out;
};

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

function parseHead(raw: Uint8Array): HttpRequestMeta | undefined {
	const text = latin1Decode(raw.subarray(0, raw.length - 4));
	const lines = text.split("\r\n");
	const start = lines.shift();
	if (!start) return undefined;
	const parts = start.split(" ");
	if (parts.length !== 3 || !parts[2]?.startsWith("HTTP/")) return undefined;
	const [method, target, version] = parts as [string, string, string];
	if (!/^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$/.test(method) || /[\x00-\x20\x7f]/.test(target)) return undefined;
	const headers: [string, string][] = [];
	for (const line of lines) {
		const colon = line.indexOf(":");
		if (colon <= 0) return undefined;
		const name = line.slice(0, colon);
		const value = line.slice(colon + 1).replace(/^[\t ]+/, "").replace(/[\t ]+$/, "");
		if (!/^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$/.test(name) || /[\x00-\x08\x0a-\x1f\x7f]/.test(value)) return undefined;
		headers.push([name, value]);
	}
	return { method, target, path: target.split("?", 1)[0] || "/", version, headers };
}

function serializeHead(meta: HttpRequestMeta): Uint8Array {
	return latin1Encode(`${meta.method} ${meta.target} ${meta.version}\r\n${meta.headers.map(([n, v]) => `${n}: ${v}\r\n`).join("")}\r\n`);
}

type BodyState =
	| { kind: "head" }
	| { kind: "length"; remaining: number }
	| { kind: "chunk-size" }
	| { kind: "chunk-data"; remaining: number }
	| { kind: "chunk-end"; needed: number }
	| { kind: "trailers" }
	| { kind: "opaque" };

/** Incremental HTTP/1 request-framing parser. It copies only control bytes; bodies stream through. */
class Http11RequestParser {
	private state: BodyState = { kind: "head" };
	private control: Uint8Array[] = [];
	private controlLen = 0;
	private tail: number[] = [];
	private readonly maxHeadBytes: number;
	constructor(maxHeadBytes: number) {
		this.maxHeadBytes = maxHeadBytes;
	}

	private pushControlByte(byte: Uint8Array): void {
		this.control.push(byte.slice(0, 1));
		this.controlLen++;
		this.tail.push(byte[0]!);
		if (this.tail.length > 4) this.tail.shift();
		const limit = this.state.kind === "chunk-size" || this.state.kind === "chunk-end" ? 1024 : this.maxHeadBytes;
		if (this.controlLen > limit) throw new Error(this.state.kind === "head" ? "HTTP request head too large" : "invalid HTTP control bytes");
	}

	private controlEndsWith(text: string): boolean {
		const bytes = latin1Encode(text);
		if (this.controlLen < bytes.length || this.tail.length < bytes.length) return false;
		const at = this.tail.length - bytes.length;
		for (let i = 0; i < bytes.length; i++) if (this.tail[at + i] !== bytes[i]) return false;
		return true;
	}

	private takeControl(): Uint8Array {
		const out = concat(this.control);
		this.control = [];
		this.controlLen = 0;
		this.tail = [];
		return out;
	}

	private bodyState(meta: HttpRequestMeta): BodyState {
		if (meta.method === "CONNECT" || meta.headers.some(([n, v]) => n.toLowerCase() === "upgrade" || (n.toLowerCase() === "connection" && v.toLowerCase().split(",").map((x) => x.trim()).includes("upgrade")))) return { kind: "opaque" };
		const transfers = meta.headers.filter(([n]) => n.toLowerCase() === "transfer-encoding");
		if (transfers.length > 1) throw new Error("conflicting Transfer-Encoding headers");
		if (meta.headers.filter(([n]) => n.toLowerCase() === "host").length > 1) throw new Error("conflicting Host headers");
		const transfer = transfers[0]?.[1]?.toLowerCase() ?? "";
		const lengths = meta.headers.filter(([n]) => n.toLowerCase() === "content-length");
		if (lengths.length > 1) throw new Error("conflicting Content-Length headers");
		if (transfer) {
			const tokens = transfer.split(",").map((x) => x.trim()).filter(Boolean);
			if (tokens.length !== 1 || tokens[0] !== "chunked") throw new Error("unsupported Transfer-Encoding");
			if (lengths.length) throw new Error("chunked body with Content-Length");
			return { kind: "chunk-size" };
		}
		const length = lengths[0]?.[1];
		if (length === undefined) return { kind: "head" };
		if (!/^\d+$/.test(length)) throw new Error("invalid Content-Length");
		const n = Number(length);
		if (!Number.isSafeInteger(n)) throw new Error("invalid Content-Length");
		return n ? { kind: "length", remaining: n } : { kind: "head" };
	}

	feed(data: Uint8Array): ParserEmission[] {
		const out: ParserEmission[] = [];
		let rest = data;
		while (rest.length) {
			if (this.state.kind === "length") {
				const n = Math.min(rest.length, this.state.remaining);
				if (n) out.push({ type: "pass", data: rest.slice(0, n) });
				this.state.remaining -= n;
				rest = rest.subarray(n);
				if (this.state.remaining === 0) this.state = { kind: "head" };
				continue;
			}
			if (this.state.kind === "chunk-data") {
				const n = Math.min(rest.length, this.state.remaining);
				if (n) out.push({ type: "pass", data: rest.slice(0, n) });
				this.state.remaining -= n;
				rest = rest.subarray(n);
				if (this.state.remaining === 0) this.state = { kind: "chunk-end", needed: 2 };
				continue;
			}
			if (this.state.kind === "opaque") {
				out.push({ type: "pass", data: rest });
				break;
			}

			const kind = this.state.kind;
			this.pushControlByte(rest.slice(0, 1));
			rest = rest.subarray(1);
			if (kind === "head") {
				if (!this.controlEndsWith("\r\n\r\n")) continue;
				const control = this.takeControl();
				const meta = parseHead(control);
				if (!meta) throw new Error("invalid HTTP request head");
				out.push({ type: "head", raw: control, meta });
				this.state = this.bodyState(meta);
				continue;
			}
			if (kind === "chunk-size") {
				if (!this.controlEndsWith("\r\n")) continue;
				const control = this.takeControl();
				const line = latin1Decode(control.subarray(0, control.length - 2)).split(";", 1)[0]!.trim();
				if (!/^[0-9a-fA-F]+$/.test(line)) throw new Error("invalid chunk size");
				const size = Number.parseInt(line, 16);
				if (!Number.isSafeInteger(size)) throw new Error("invalid chunk size");
				out.push({ type: "pass", data: control });
				this.state = size === 0 ? { kind: "trailers" } : { kind: "chunk-data", remaining: size };
				continue;
			}
			if (kind === "chunk-end") {
				if (this.controlLen < 2) continue;
				const control = this.takeControl();
				if (control[0] !== 13 || control[1] !== 10) throw new Error("invalid chunked body");
				out.push({ type: "pass", data: control });
				this.state = { kind: "chunk-size" };
				continue;
			}
			if (kind === "trailers") {
				const emptyDone = this.controlLen === 2 && this.tail[0] === 13 && this.tail[1] === 10;
				const done = emptyDone || (this.controlLen >= 4 && this.controlEndsWith("\r\n\r\n"));
				if (!done) continue;
				const control = this.takeControl();
				out.push({ type: "pass", data: control });
				this.state = { kind: "head" };
			}
		}
		return out;
	}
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
