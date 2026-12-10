// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// NetStack backend for Wisp v1 and v2 servers (https://github.com/MercuryWorkshop/wisp-protocol):
// the guest's TCP connections and UDP flows, multiplexed over one
// WebSocket. Works wherever there is a global WebSocket (browsers, Node >= 22).
// Wisp v2 adds an INFO handshake with extension negotiation; this client
// negotiates UDP and stream-open confirmation, and answers password
// authentication when the endpoint carries credentials
// (wss://user:password@host/ or the username/password options). The
// wisp-v2 subprotocol, the server's signal to speak v2, is offered only
// where v2 is needed — an endpoint with credentials — because a server
// that does not echo it fails the WebSocket itself; credentialless
// endpoints stay v1-compatible.
//
// Packets: [type u8][stream id u32 LE][payload], all integers little-endian.
//   0x01 CONNECT  type u8 (1 = TCP, 2 = UDP), port u16, hostname   client -> server
//   0x02 DATA     bytes (one datagram on a UDP stream)            both
//   0x03 CONTINUE buffer remaining u32 (packets)                   server -> client
//   0x04 CLOSE    reason u8                                        both
// The server opens with CONTINUE on stream 0 (the per-stream packet credit
// of TCP streams; UDP streams have none).
//
// What the guest can see, compared with real sockets:
//   * Wisp has no DNS. lookup() hands out stable fake addresses from
//     198.18.0.0/15 and connect() maps them back to the name, so the server
//     resolves it. Every name "resolves"; a bad one fails at connect time.
//     The table keeps the most recently used names. The `lookup` option
//     replaces all this with a real resolver (connect() sends an address
//     it did not hand out as is).
//   * There is no connect acknowledgement, so the guest's connect succeeds
//     at once and a refused or unreachable host shows up as a reset.
//   * There is no half-close: the guest's FIN is not forwarded (the stream
//     stays open until the server closes it).
//   * Only the client -> server direction is flow-controlled; pause() is
//     a no-op and NetStack buffers what the server sends.
//   * A UDP flow is a stream to one host and port. A server without UDP
//     closes it (reason 0x41 or 0x48), and the guest's datagrams are lost.

import { UDP_QUEUE, type NetBackend, type NetConnection, type NetConnectionEvents, type NetDatagramSocket } from "./net.ts";

/** Parse a comma-separated Wisp server list, as accepted by the CLI and page settings. */
export function parseWispServerList(value: string): string[] {
	return value.split(",").map((server) => server.trim()).filter(Boolean);
}

export interface WispBackendOptions {
	log?: (msg: string) => void;
	/**
	 * Extra handshake headers, e.g. `{ Origin: "http://localhost" }`. Only
	 * runtimes whose WebSocket takes `{ headers }` (Node, Deno, Bun) send
	 * them; in browsers, which set Origin themselves, the option is ignored.
	 */
	headers?: Record<string, string>;
	/**
	 * Resolve names yourself (e.g. over DNS-over-HTTPS), with the contract of
	 * NetBackend.lookup, instead of getting fake addresses: the guest sees
	 * real addresses and unknown names, and connect() sends the address to
	 * the server.
	 */
	lookup?: (name: string) => Promise<string[]>;
	/**
	 * Wisp v2 password authentication. Credentials in the endpoint URL
	 * (`wss://user:password@host/`) take precedence; these options apply to
	 * endpoints without them. Sent only inside the protocol's INFO handshake,
	 * never as HTTP basic auth.
	 */
	username?: string;
	password?: string;
}

/** Browsers (window or worker) cannot set WebSocket handshake headers. */
const isBrowser = () => typeof (globalThis as { document?: unknown }).document !== "undefined" ||
	typeof (globalThis as { WorkerGlobalScope?: unknown }).WorkerGlobalScope !== "undefined";

/** A Wisp backend; close() drops the WebSocket (and with it every stream). */
export interface WispBackend extends NetBackend {
	udp: NonNullable<NetBackend["udp"]>;
	close(): void;
}

const RETRY_MS = 5000;
const HANDSHAKE_TIMEOUT_MS = 10000;
const MAX_PACKET = 64 * 1024;          // coalesce guest segments up to this size
const UDP_WS_HIGH = 1 << 20;           // WebSocket bytes buffered past which UDP datagrams are dropped
const TYPE_TCP = 0x01, TYPE_UDP = 0x02;
const FAKE_BASE = (198 << 24 | 18 << 16) >>> 0, FAKE_SIZE = 1 << 17;
const enc = new TextEncoder();

const CLOSE_REASONS: Record<number, string> = {
	0x01: "unspecified", 0x03: "network error", 0x04: "incompatible extensions", 0x41: "invalid info", 0x42: "host unreachable",
	0x43: "connect timed out", 0x44: "connection refused", 0x47: "transfer timed out",
	0x48: "blocked by the proxy", 0x49: "throttled",
	0xc0: "authentication failed: invalid username or password",
	0xc1: "authentication failed: invalid signature",
	0xc2: "authentication required: add credentials to the URL (wss://user:password@host/)",
};

const WISP_SUBPROTOCOL = "wisp-v2";
const EXT_UDP = 0x01, EXT_PASSWORD = 0x02, EXT_KEY = 0x03, EXT_MOTD = 0x04, EXT_STREAM_CONFIRM = 0x05;

interface WispEndpoint {
	url: string;
	username?: string;
	password?: string;
}

/** Split credentials out of an endpoint URL; browsers refuse WebSocket URLs that carry them. */
function parseEndpoint(raw: string): WispEndpoint {
	try {
		const parsed = new URL(raw);
		if (!parsed.username && !parsed.password) return { url: raw };
		const endpoint: WispEndpoint = {
			url: "",
			username: decodeURIComponent(parsed.username),
			password: decodeURIComponent(parsed.password),
		};
		parsed.username = "";
		parsed.password = "";
		endpoint.url = parsed.toString();
		return endpoint;
	} catch {
		return { url: raw };
	}
}

interface WispServerInfo {
	udp: boolean;
	passwordRequired: boolean;
	passwordOffered: boolean;
	keyRequired: boolean;
	motd?: string;
}

/** Parse the extension entries of an INFO packet payload (after the two version bytes). */
function parseInfoExtensions(payload: Uint8Array): [number, Uint8Array][] {
	const out: [number, Uint8Array][] = [];
	const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
	let at = 0;
	while (at + 5 <= payload.length) {
		const id = payload[at]!;
		const length = dv.getUint32(at + 1, true);
		if (at + 5 + length > payload.length) break;
		out.push([id, payload.subarray(at + 5, at + 5 + length)]);
		at += 5 + length;
	}
	return out;
}

function parseServerInfo(m: Uint8Array): WispServerInfo | null {
	if (m.length < 7) return null;
	const info: WispServerInfo = { udp: false, passwordRequired: false, passwordOffered: false, keyRequired: false };
	for (const [id, data] of parseInfoExtensions(m.subarray(7))) {
		if (id === EXT_UDP) info.udp = true;
		else if (id === EXT_PASSWORD && data.length >= 1) { info.passwordOffered = true; info.passwordRequired = data[0] !== 0; }
		else if (id === EXT_KEY && data.length >= 1) info.keyRequired = data[0] !== 0;
		else if (id === EXT_MOTD) info.motd = new TextDecoder().decode(data);
	}
	return info;
}

function extensionEntry(id: number, payload: Uint8Array): Uint8Array<ArrayBuffer> {
	const out = new Uint8Array(5 + payload.length);
	out[0] = id;
	new DataView(out.buffer).setUint32(1, payload.length, true);
	out.set(payload, 5);
	return out;
}

/** The client's INFO packet: version 2.1, UDP and stream-open confirmation, plus password credentials when given. */
function clientInfo(username: string | undefined, password: string | undefined): Uint8Array<ArrayBuffer> {
	const entries: Uint8Array[] = [extensionEntry(EXT_UDP, new Uint8Array(0)), extensionEntry(EXT_STREAM_CONFIRM, new Uint8Array(0))];
	if (username !== undefined || password !== undefined) {
		const user = enc.encode(username ?? "");
		const pass = enc.encode(password ?? "");
		if (user.length > 255) throw new Error("wisp username is over 255 bytes");
		const payload = new Uint8Array(1 + user.length + pass.length);
		payload[0] = user.length;
		payload.set(user, 1);
		payload.set(pass, 1 + user.length);
		entries.push(extensionEntry(EXT_PASSWORD, payload));
	}
	const body = new Uint8Array(entries.reduce((n, e) => n + e.length, 0));
	let at = 0;
	for (const e of entries) { body.set(e, at); at += e.length; }
	const out = new Uint8Array(2 + body.length);
	out[0] = 2;
	out[1] = 1;
	out.set(body, 2);
	return packet(0x05, 0, out);
}

function packet(type: number, id: number, payload?: Uint8Array): Uint8Array<ArrayBuffer> {
	const b = new Uint8Array(5 + (payload?.length ?? 0));
	b[0] = type;
	new DataView(b.buffer).setUint32(1, id, true);
	if (payload) b.set(payload, 5);
	return b;
}

const ip4 = (s: string) => s.split(".").reduce((a, b) => ((a << 8) | Number(b)) >>> 0, 0);
const isIPv4 = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);

interface Stream {
	ev: NetConnectionEvents;
	/** A UDP stream: one DATA packet per datagram, no credit. */
	udp: boolean;
	credit: number;
	out: Uint8Array[];
	outBytes: number;
	done: boolean;
	scheduled: boolean;
	open: boolean;
	closed(err: Error | null): void;
	pump(): void;
}

/**
 * @param url  Wisp endpoint(s), e.g. "wss://wisp.example/" (trailing slash
 *   per the spec). Several are raced; the fastest handshake wins. The server
 *   sees the host names and ports the guest connects to, and plain-HTTP
 *   content (the guest's TLS is end to end). A ws:// server is blocked as
 *   mixed content on an https page.
 */
export function wispBackend(url: string | readonly string[], opts: WispBackendOptions = {}): WispBackend {
	const endpoints = (typeof url === "string" ? [url] : [...url]).map((raw) => {
		const endpoint = parseEndpoint(raw);
		if (!endpoint.username && opts.username) endpoint.username = opts.username;
		if (!endpoint.password && opts.password) endpoint.password = opts.password;
		return endpoint;
	});
	const urls = endpoints.map((e) => e.url);
	for (const endpoint of endpoints) {
		if (endpoint.username && enc.encode(endpoint.username).length > 255) throw new Error("wisp username is over 255 bytes");
	}
	const log = opts.log ?? (() => {});
	// Node's WebSocket takes { protocols, headers } as its second argument;
	// browsers take the protocol list positionally. The subprotocol is what
	// tells a server to speak v2 — but a server that does not echo it fails
	// the WebSocket itself, so it is offered only where v2 is needed: an
	// endpoint with credentials. Credentialless endpoints stay v1-compatible
	// and still answer an INFO handshake should one arrive.
	const wsInit = (browser: boolean, v2: boolean): unknown => {
		if (browser) return v2 ? [WISP_SUBPROTOCOL] : undefined;
		const init: { protocols?: string[]; headers?: Record<string, string> } = {};
		if (v2) init.protocols = [WISP_SUBPROTOCOL];
		if (opts.headers) init.headers = opts.headers;
		return init;
	};
	let ws: WebSocket | null = null, ready: Promise<WebSocket> | null = null, failedAt = -Infinity, warned = false;
	let initialCredit = 0;
	let udpUnsupported = false;
	let nextId = 1;
	const streams = new Map<number, Stream>();
	const nameToIp = new Map<string, number>(), ipToName = new Map<number, string>();
	let nextFake = 1;
	let udpWarned = false;
	// nameToIp is kept in order of last use (lookup or connect), oldest first.
	const touch = (name: string, ip: number) => { nameToIp.delete(name); nameToIp.set(name, ip); };
	let connecting: WebSocket[] = [];   // sockets racing for the handshake

	// With several URLs, all are tried at once and the first to complete the
	// handshake wins; the others are closed. A v2 server opens with INFO on
	// stream 0 and expects the client's INFO (with credentials, when the
	// endpoint carries them) before its accepting CONTINUE; a v1 server opens
	// with CONTINUE at once.
	function connectWs(): Promise<WebSocket> {
		if (ready) return ready;
		if (performance.now() - failedAt < RETRY_MS) return Promise.reject(new Error("wisp server unavailable"));
		ready = new Promise<WebSocket>((resolve, reject) => {
			const t0 = performance.now();
			const sockets: WebSocket[] = (connecting = []);
			const browser = isBrowser();
			let settled = false, pending = endpoints.length, detail = "";
			const fail = (why?: string) => {
				if (why) detail = why;
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				for (const s of sockets) s.close();
				ready = null; failedAt = performance.now();
				const suffix = detail ? ` (${detail})` : "";
				if (!warned) log(`[net] wisp ${urls.length > 1 ? "servers" : "server"} ${urls.join(", ")} unavailable; guest network offline (check connectivity or configure another Wisp server)${suffix}`);
				warned = true;
				reject(new Error(detail ? `wisp server unavailable: ${detail}` : "wisp server unavailable"));
			};
			const timer = setTimeout(() => fail(), HANDSHAKE_TIMEOUT_MS);
			for (const endpoint of endpoints) {
				const v2 = endpoint.username !== undefined || endpoint.password !== undefined;
				let s: WebSocket;
				try { s = new WebSocket(endpoint.url, wsInit(browser, v2) as string[]); } catch { if (--pending === 0) fail(); continue; }
				sockets.push(s);
				s.binaryType = "arraybuffer";
				s.onerror = () => {};
				s.onclose = () => {
					if (ws === s) {
						ws = null; ready = null;
						log("[net] wisp connection closed");
						for (const st of [...streams.values()]) st.closed(new Error("wisp connection closed"));
					} else if (--pending === 0) fail();
				};
				let stage: "first" | "accept" = "first";
				let serverUdp = true;
				const settle = (m: Uint8Array, version: string) => {
					settled = true;
					clearTimeout(timer);
					initialCredit = new DataView(m.buffer, m.byteOffset, m.byteLength).getUint32(5, true);
					udpUnsupported = !serverUdp;
					ws = s; warned = false;
					for (const o of sockets) if (o !== s) o.close();
					log(`[net] wisp connected: ${endpoint.url} (${version}, handshake ${Math.round(performance.now() - t0)} ms, buffer ${initialCredit} packets)`);
					resolve(s);
				};
				s.onmessage = (e) => {
					const m = new Uint8Array(e.data as ArrayBuffer);
					if (ws === s) return onPacket(m);
					if (settled || m.length < 5) return;
					const streamId = new DataView(m.buffer, m.byteOffset, m.byteLength).getUint32(1, true);
					if (streamId !== 0) return;
					if (m[0] === 0x04) {
						const reason = m.length > 5 ? m[5]! : 0x01;
						detail = `server closed the handshake: ${CLOSE_REASONS[reason] ?? `reason 0x${reason.toString(16)}`}`;
						s.close();
						return;
					}
					if (stage === "first" && m[0] === 0x05) {
						const info = parseServerInfo(m);
						if (!info) return;
						serverUdp = info.udp;
						if (info.motd) log(`[net] wisp server message: ${info.motd}`);
						const hasCredentials = endpoint.username !== undefined || endpoint.password !== undefined;
						if ((info.passwordRequired || info.keyRequired) && !hasCredentials) {
							detail = "the wisp server requires authentication; add credentials to the URL (wss://user:password@host/)";
							s.close();
							return;
						}
						if (info.keyRequired && !info.passwordOffered) {
							detail = "the wisp server requires public-key authentication, which this client does not support";
							s.close();
							return;
						}
						try { s.send(clientInfo(endpoint.username, endpoint.password)); } catch (err) { detail = err instanceof Error ? err.message : String(err); s.close(); return; }
						stage = "accept";
						return;
					}
					if (m[0] !== 0x03 || m.length < 9) return;
					settle(m, stage === "first" ? "v1" : "v2");
				};
			}
		});
		ready.catch(() => {});
		return ready;
	}

	function onPacket(m: Uint8Array): void {
		if (m.length < 5) return;
		const dv = new DataView(m.buffer, m.byteOffset, m.byteLength);
		const st = streams.get(dv.getUint32(1, true));
		if (!st) return;
		switch (m[0]) {
		case 0x02: st.ev.onData(m.subarray(5)); break;
		case 0x03:
			if (m.length >= 9) { st.credit = dv.getUint32(5, true); st.pump(); }
			break;
		case 0x04: {
			const r = m.length > 5 ? m[5]! : 0x01;
			if (r === 0x02) { st.closed(null); break; }
			const err = new Error(`wisp: ${CLOSE_REASONS[r] ?? `close reason 0x${r.toString(16)}`}`);
			if (r === 0x44) (err as Error & { code: string }).code = "ECONNREFUSED";
			if (st.udp && (r === 0x41 || r === 0x48) && !udpWarned) {
				udpWarned = true;
				log("[net] the wisp server refused a UDP stream; it may not carry UDP");
			}
			st.closed(err);
			break;
		}
		}
	}

	/** Open a stream (CONNECT once the WebSocket is up). */
	function open(type: number, host: string, port: number, ev: NetConnectionEvents): { id: number; st: Stream } {
		const id = nextId++;
		const udp = type === TYPE_UDP;
		const name = isIPv4(host) ? ipToName.get(ip4(host)) ?? host : host;
		if (name !== host) touch(name, ip4(host));
		const st: Stream = {
			ev, udp, credit: 0, out: [], outBytes: 0, done: false, scheduled: false, open: false,
			closed(err) {
				if (st.done) return;
				st.done = true;
				streams.delete(id);
				ev.onClose(err);
			},
			// Send queued guest data as DATA packets while credit lasts.
			pump() {
				st.scheduled = false;
				if (!st.open || st.done || !ws) return;
				if (udp) { for (const d of st.out.splice(0)) ws.send(packet(0x02, id, d)); return; }
				const before = st.outBytes;
				while (st.out.length && st.credit > 0) {
					let n = 0, k = 0;
					while (k < st.out.length && n + st.out[k]!.length <= MAX_PACKET) n += st.out[k++]!.length;
					if (k === 0) { n = st.out[0]!.length; k = 1; }
					const p = new Uint8Array(5 + n);
					p[0] = 0x02;
					new DataView(p.buffer).setUint32(1, id, true);
					let o = 5;
					for (const c of st.out.splice(0, k)) { p.set(c, o); o += c.length; }
					ws.send(p);
					st.credit--;
					st.outBytes -= n;
				}
				if (st.outBytes < before) ev.onDrain();
			},
		};
		streams.set(id, st);
		connectWs().then((s) => {
			if (st.done) return;
			const host = enc.encode(name);
			const req = new Uint8Array(3 + host.length);
			req[0] = type;
			new DataView(req.buffer).setUint16(1, port, true);
			req.set(host, 3);
			s.send(packet(0x01, id, req));
			st.credit = initialCredit;
			st.open = true;
			ev.onConnect();
			st.pump();
		}, (e) => queueMicrotask(() => st.closed(e)));
		return { id, st };
	}

	/** Drop a stream from this side (CLOSE, reason 0x02); no events follow. */
	function drop(id: number, st: Stream): void {
		if (st.done) return;
		st.done = true;
		streams.delete(id);
		if (st.open) ws?.send(packet(0x04, id, Uint8Array.of(0x02)));
	}

	return {
		connect({ host, port }, ev): NetConnection {
			const { id, st } = open(TYPE_TCP, host, port, ev);
			return {
				write(u8) {
					if (st.done) return;
					st.out.push(u8.slice());
					st.outBytes += u8.length;
					if (!st.scheduled) { st.scheduled = true; queueMicrotask(st.pump); }
				},
				end() {},
				destroy() { drop(id, st); },
				pause() {},
				resume() {},
				get buffered() { return st.outBytes; },
			};
		},
		udp({ host, port }, ev): NetDatagramSocket {
			if (udpUnsupported) {
				const err = new Error("the wisp server does not carry UDP");
				queueMicrotask(() => ev.onClose(err));
				return { send() {}, close() {} };
			}
			const { id, st } = open(TYPE_UDP, host, port, {
				onConnect() {}, onEnd() {}, onDrain() {},
				onData: (u8) => ev.onMessage(u8),
				onClose: (err) => ev.onClose(err),
			});
			return {
				send(data) {
					if (st.done) return;
					// No credit on UDP streams: drop when the WebSocket is backed up, as a NAT would.
					if (st.open && ws) { if (ws.bufferedAmount < UDP_WS_HIGH) ws.send(packet(0x02, id, data)); }
					else if (st.out.length < UDP_QUEUE) st.out.push(data);
				},
				close() { drop(id, st); },
			};
		},
		lookup(name) {
			if (isIPv4(name)) return Promise.resolve([name]);
			if (opts.lookup) return opts.lookup(name);
			let ip = nameToIp.get(name);
			if (ip !== undefined) touch(name, ip);
			else {
				// When the table is full, the least recently used name gives up its address.
				if (nextFake < FAKE_SIZE) ip = (FAKE_BASE + nextFake++) >>> 0;
				else {
					const [old, oldIp] = nameToIp.entries().next().value!;
					nameToIp.delete(old);
					ip = oldIp;
				}
				nameToIp.set(name, ip);
				ipToName.set(ip, name);
			}
			return Promise.resolve([`${ip >>> 24}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`]);
		},
		/** Drop the WebSocket (and with it every stream), or abandon a handshake in progress. */
		close() {
			ws?.close();
			if (!ws) for (const s of connecting) s.close();
		},
	};
}
