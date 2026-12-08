// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node-only selective TLS termination for unkernel network backends.
//
// This is explicit MITM tooling, not end-to-end TLS: the host configuration
// supplies the per-machine CA/leaf certificate material and chooses exact
// endpoints. Unselected connections pass through untouched. Selected
// connections fail closed when the guest speaks plaintext, offers only an
// unsupported ALPN, omits a required SNI, or sends a Host that differs from
// the TLS server name. HTTP/1 is the only L7 protocol in v1; HTTP/2,
// WebSocket and other protocols are outside this adapter's scope.

import tls from "node:tls";
import type net from "node:net";
import { Duplex } from "node:stream";
import type { NetBackend, NetConnection } from "../core/net.ts";
import { Http11RequestParser, type HttpRequestMeta } from "../core/net-http11.ts";
import { compileNetHttpPolicySpec, evaluateNetHttpPolicy, type CompiledNetHttpPolicySpec } from "../core/net-http-policy.ts";
import { normalizeNetPolicyHostName, parseIPv4 } from "../core/net-policy-spec.ts";

export interface NetTlsEndpointMatch {
	hosts?: string[];
	cidrs?: string[];
	ports: number[];
}

export interface NetTlsCertificate {
	key: string | Uint8Array;
	cert: string | Uint8Array;
	ca?: string | Uint8Array | (string | Uint8Array)[];
}

export interface NetTlsHttpAuditEvent {
	v: 1;
	at: number;
	kind: "http-request";
	outcome: "allowed" | "denied" | "error";
	decision?: "allow" | "deny";
	enforcement?: "enforce" | "audit";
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
}

export interface NetTlsTerminateBackendOptions {
	endpoints: NetTlsEndpointMatch[];
	/** Fallback certificate used when there is no SNI or certificateFor has no per-name answer. */
	certificate: NetTlsCertificate;
	/** Per-server-name certificate source, normally minted offline from an explicit machine-local CA. */
	certificateFor?: (servername: string) => NetTlsCertificate | Promise<NetTlsCertificate | undefined> | undefined;
	/** Serializable HTTP method/path/query/header policy; default deny. */
	policy?: unknown;
	audit?: (event: NetTlsHttpAuditEvent) => void;
	log?: (msg: string) => void;
	maxHeadBytes?: number;
	maxBodyBytes?: number;
	/** Upstream certificate validation; default true. false is for tests/lab endpoints only. */
	rejectUnauthorized?: boolean;
	/** Optional upstream CA passed to tls.connect. */
	upstreamCA?: string | Uint8Array | (string | Uint8Array)[];
}

interface CompiledCidr { base: number; prefix: number }
interface CompiledEndpoint {
	hosts: string[];
	cidrs: CompiledCidr[];
	ports: Set<number>;
}

class CallbackDuplex extends Duplex {
	private readonly writeDown: (data: Uint8Array) => void;
	private readonly endDown: () => void;
	constructor(writeDown: (data: Uint8Array) => void, endDown: () => void) {
		super({ allowHalfOpen: true });
		this.writeDown = writeDown;
		this.endDown = endDown;
	}
	override _read(): void {}
	override _write(chunk: Buffer, _encoding: BufferEncoding, callback: () => void): void {
		this.writeDown(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
		callback();
	}
	override _final(callback: () => void): void {
		this.endDown();
		callback();
	}
}

class BackendDuplex extends Duplex {
	private conn: NetConnection | undefined;
	override _read(): void {}
	attach(conn: NetConnection): void { this.conn = conn; }
	override _write(chunk: Buffer, _encoding: BufferEncoding, callback: () => void): void {
		this.conn?.write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
		callback();
	}
	override _final(callback: () => void): void {
		this.conn?.end();
		callback();
	}
	override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
		this.conn?.destroy();
		callback(error);
	}
}

function parseCidr(text: string): CompiledCidr {
	const [ipText, prefixText] = text.split("/");
	const ip = ipText !== undefined ? parseIPv4(ipText) : undefined;
	const prefix = prefixText !== undefined && /^\d+$/.test(prefixText) ? Number(prefixText) : -1;
	if (ip === undefined || prefix < 0 || prefix > 32) throw new Error(`invalid TLS endpoint CIDR ${text}`);
	const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
	if ((ip & mask) >>> 0 !== ip) throw new Error(`TLS endpoint CIDR ${text} has host bits set`);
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

function compileEndpoint(input: NetTlsEndpointMatch, index: number): CompiledEndpoint {
	const path = `endpoints[${index}]`;
	if (!input || typeof input !== "object") throw new Error(`${path}: expected an object`);
	if (!Array.isArray(input.ports) || !input.ports.length || input.ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) throw new Error(`${path}.ports: expected explicit TCP ports`);
	if (!(input.hosts ?? []).length && !(input.cidrs ?? []).length) throw new Error(`${path}: expected hosts or cidrs`);
	return {
		hosts: (input.hosts ?? []).map((h) => {
			const n = normalizeNetPolicyHostName(h);
			if (!n || (n.includes("*") && !n.startsWith("*."))) throw new Error(`${path}.hosts: invalid host ${h}`);
			return n;
		}),
		cidrs: (input.cidrs ?? []).map(parseCidr),
		ports: new Set(input.ports),
	};
}

function endpointMatches(endpoint: CompiledEndpoint, host: string, port: number, names: readonly string[]): boolean {
	if (!endpoint.ports.has(port)) return false;
	const ip = parseIPv4(host);
	if (ip !== undefined && endpoint.cidrs.some((c) => inCidr(ip, c))) return true;
	const candidates = [...names, ...(!ip ? [normalizeNetPolicyHostName(host)] : [])];
	return candidates.some((candidate) => endpoint.hosts.some((p) => hostPattern(p, candidate)));
}

function sniAllowed(endpoints: CompiledEndpoint[], servername: string): boolean {
	return endpoints.some((e) => !e.hosts.length || e.hosts.some((p) => hostPattern(p, servername)));
}

function hostAuthority(value: string | undefined): string | undefined {
	if (!value) return undefined;
	return normalizeNetPolicyHostName(value.replace(/^\[/, "").replace(/\](?::\d+)?$/, "").replace(/:\d+$/, ""));
}

function queryOf(target: string): Map<string, string[]> {
	const at = target.indexOf("?");
	const out = new Map<string, string[]>();
	if (at < 0) return out;
	for (const [key, value] of new URLSearchParams(target.slice(at + 1))) out.set(key, [...(out.get(key) ?? []), value]);
	return out;
}

const tlsBytes = (v: string | Uint8Array): string | Buffer => typeof v === "string" ? v : Buffer.from(v.buffer, v.byteOffset, v.byteLength);
const tlsCa = (v: string | Uint8Array | (string | Uint8Array)[]): string | Buffer | (string | Buffer)[] => Array.isArray(v) ? v.map(tlsBytes) : tlsBytes(v);

function secureContext(cert: NetTlsCertificate): tls.SecureContext {
	return tls.createSecureContext({ key: tlsBytes(cert.key), cert: tlsBytes(cert.cert), ...(cert.ca !== undefined ? { ca: tlsCa(cert.ca) } : {}) });
}

/** Wrap inner with explicit endpoint-scoped TLS termination and HTTP/1 policy enforcement. */
export function tlsTerminateBackend(inner: NetBackend, input: NetTlsTerminateBackendOptions): NetBackend {
	if (!input || typeof input !== "object" || !Array.isArray(input.endpoints)) throw new Error("TLS termination options require endpoints");
	const endpoints = input.endpoints.map(compileEndpoint);
	const policy: CompiledNetHttpPolicySpec = compileNetHttpPolicySpec(input.policy ?? { version: 1 });
	const maxHeadBytes = input.maxHeadBytes ?? 16 * 1024;
	const maxBodyBytes = input.maxBodyBytes ?? 1024 * 1024;
	if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > 128 * 1024 * 1024) throw new Error("maxBodyBytes must be an integer from 1 to 134217728");
	const fallbackContext = secureContext(input.certificate);
	const contexts = new Map<string, Promise<tls.SecureContext | undefined>>();
	const names = new Map<string, Set<string>>();
	const audit = (event: Omit<NetTlsHttpAuditEvent, "v" | "at">) => {
		try { input.audit?.({ v: 1, at: Date.now(), ...event }); } catch (e) { input.log?.(`TLS audit failed: ${(e as Error).message}`); }
	};
	const contextFor = (servername: string): Promise<tls.SecureContext | undefined> => {
		let p = contexts.get(servername);
		if (!p) {
			p = Promise.resolve().then(async () => {
				const cert = await input.certificateFor?.(servername);
				return cert ? secureContext(cert) : undefined;
			});
			contexts.set(servername, p);
			if (contexts.size > 1024) contexts.delete(contexts.keys().next().value!);
		}
		return p;
	};
	const passthrough = {
		...(inner.udp ? { udp: inner.udp.bind(inner) } : {}),
		lookup(name: string) {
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

	return {
		...passthrough,
		connect(addr, ev) {
			const knownNames = [...(names.get(addr.host) ?? [])];
			const scoped = endpoints.filter((e) => endpointMatches(e, addr.host, addr.port, knownNames));
			if (!scoped.length) return inner.connect(addr, ev);

			let closed = false;
			const closeGuest = (err?: Error) => {
				if (closed) return;
				closed = true;
				ev.onClose(err ?? null);
			};
			// TLS ciphertext written by the server side goes back to the guest.
			const guestStream = new CallbackDuplex((d) => ev.onData(d), () => ev.onEnd());
			const server = new tls.TLSSocket(guestStream, {
				isServer: true,
				secureContext: fallbackContext,
				ALPNProtocols: ["http/1.1"],
				SNICallback: (servername, callback) => {
					void contextFor(normalizeNetPolicyHostName(servername)).then((ctx) => callback(null, ctx), (e) => callback(e as Error));
				},
			});
			server.on("error", () => closeGuest(Object.assign(new Error("TLS termination failed"), { code: "ECONNRESET" })));
			queueMicrotask(() => { if (!closed) ev.onConnect(); });

			server.once("secure", () => {
				const servername = server.servername ? normalizeNetPolicyHostName(server.servername) : undefined;
				const alpn = server.alpnProtocol || undefined;
				const base = { host: addr.host, port: addr.port, ...(servername ? { servername } : {}), ...(alpn ? { alpn } : {}) };
				if (alpn && alpn !== "http/1.1") {
					audit({ kind: "http-request", outcome: "error", reason: "unsupported-alpn", ...base });
					server.destroy();
					closeGuest(Object.assign(new Error("unsupported ALPN"), { code: "ECONNRESET" }));
					return;
				}
				if (!servername && scoped.some((e) => e.hosts.length)) {
					audit({ kind: "http-request", outcome: "error", reason: "missing-sni", host: addr.host, port: addr.port });
					server.destroy();
					closeGuest(Object.assign(new Error("TLS SNI is required"), { code: "ECONNRESET" }));
					return;
				}
				if (servername && !sniAllowed(scoped, servername)) {
					audit({ kind: "http-request", outcome: "denied", decision: "deny", enforcement: "enforce", reason: "sni-not-endpoint", ...base });
					server.destroy();
					closeGuest(Object.assign(new Error("TLS SNI is outside the termination endpoint"), { code: "ECONNRESET" }));
					return;
				}

				const upstreamStream = new BackendDuplex();
				let upstreamTls: tls.TLSSocket | undefined;
				let upstreamReady = false;
				const plaintextQueue: Uint8Array[] = [];
				const writeUpstream = (d: Uint8Array) => {
					if (upstreamReady && upstreamTls) upstreamTls.write(d);
					else plaintextQueue.push(d.slice());
				};
				const destroyAll = (err?: Error) => {
					server.destroy();
					upstreamTls?.destroy();
					upstreamStream.destroy();
					closeGuest(err);
				};
				const upstreamConn = inner.connect(addr, {
					onConnect() {
						upstreamTls = tls.connect({
							socket: upstreamStream as unknown as net.Socket,
							host: addr.host,
							...(servername ? { servername } : {}),
							rejectUnauthorized: input.rejectUnauthorized ?? true,
							...(input.upstreamCA !== undefined ? { ca: tlsCa(input.upstreamCA) } : {}),
							ALPNProtocols: ["http/1.1"],
						});
						upstreamTls.once("secureConnect", () => {
							upstreamReady = true;
							for (const d of plaintextQueue.splice(0)) upstreamTls!.write(d);
						});
						upstreamTls.on("error", (e) => destroyAll(Object.assign(e, { code: "ECONNRESET" })));
						upstreamTls.pipe(server, { end: false });
						upstreamTls.on("end", () => server.end());
					},
					onData(d) { upstreamStream.push(Buffer.from(d.buffer, d.byteOffset, d.byteLength)); },
					onEnd() { upstreamStream.push(null); },
					onDrain() { ev.onDrain(); },
					onClose(err) { destroyAll(err ?? undefined); },
				});
				upstreamStream.attach(upstreamConn);

				const parser = new Http11RequestParser(maxHeadBytes);
				let denied = false;
				let bodyBytes = 0;
				const denyRequest = (meta: HttpRequestMeta, reason: string, rule?: string, decision: "deny" | undefined = "deny") => {
					denied = true;
					audit({ kind: "http-request", outcome: "denied", ...(decision ? { decision } : {}), enforcement: "enforce", reason, ...(rule ? { rule } : {}), ...base, method: meta.method, path: meta.path });
					server.write(`HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
					server.end();
					upstreamConn.destroy();
				};
				server.on("data", (chunk: Buffer) => {
					if (denied || closed) return;
					try {
						for (const emission of parser.feed(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))) {
							if (emission.type === "pass") {
								bodyBytes += emission.data.length;
								if (bodyBytes > maxBodyBytes) throw new Error("HTTP request body too large");
								writeUpstream(emission.data);
								continue;
							}
							bodyBytes = 0;
							const meta = emission.meta;
							const authority = hostAuthority(meta.headers.find(([n]) => n.toLowerCase() === "host")?.[1]);
							if (servername && authority !== servername) {
								denyRequest(meta, "host-sni-mismatch");
								return;
							}
							if (meta.method === "CONNECT" || meta.headers.some(([n]) => n.toLowerCase() === "upgrade")) {
								denyRequest(meta, "upgrade-unsupported");
								return;
							}
							const evaluation = evaluateNetHttpPolicy(policy, { method: meta.method, path: meta.path, query: queryOf(meta.target), headers: meta.headers });
							if (evaluation.decision === "deny" && evaluation.enforcement === "enforce") {
								denyRequest(meta, evaluation.reason, evaluation.rule);
								return;
							}
							const length = meta.headers.find(([n]) => n.toLowerCase() === "content-length")?.[1];
							if (length !== undefined && Number(length) > maxBodyBytes) {
								denyRequest(meta, "body-limit");
								return;
							}
							audit({
								kind: "http-request",
								outcome: evaluation.decision === "deny" && evaluation.enforcement === "enforce" ? "denied" : "allowed",
								decision: evaluation.decision,
								enforcement: evaluation.enforcement,
								reason: evaluation.reason,
								...(evaluation.rule ? { rule: evaluation.rule } : {}),
								...base,
								method: meta.method,
								path: meta.path,
							});
							writeUpstream(emission.raw);
						}
					} catch (e) {
						audit({ kind: "http-request", outcome: "error", reason: "invalid-http", ...base, error: (e as Error).message });
						destroyAll(Object.assign(new Error((e as Error).message), { code: "ECONNRESET" }));
					}
				});
			});

			return {
				write(data) { if (!closed) guestStream.push(Buffer.from(data.buffer, data.byteOffset, data.byteLength)); },
				end() { if (!closed) guestStream.push(null); },
				destroy() { server.destroy(); closeGuest(); },
				pause() { server.pause(); },
				resume() { server.resume(); },
				get buffered() { return guestStream.writableLength + server.writableLength; },
			};
		},
	};
}
