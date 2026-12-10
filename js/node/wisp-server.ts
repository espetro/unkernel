// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A local Wisp v1/v2 server for browser unkernel instances: TCP and UDP streams
// multiplexed over one WebSocket, forwarded through this machine's sockets.
// No runtime dependencies; the small server side of RFC 6455 lives here.
// Clients that offer a Sec-WebSocket-Protocol header get the Wisp v2 INFO
// handshake with extension negotiation (UDP, stream-open confirmation, and
// password authentication when the server is configured with credentials);
// clients without one get the v1 handshake, as the protocol specifies.

import { createHash, randomBytes } from "node:crypto";
import dgram from "node:dgram";
import dns from "node:dns";
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import net from "node:net";
import type { Duplex } from "node:stream";

export interface WispServerOptions {
	/** Bind address. Defaults to loopback; the token is what authorizes clients. */
	host?: string;
	/**
	 * Wisp v2 password authentication. When set, v2 clients must send these
	 * credentials in their INFO handshake; v1 clients, which cannot
	 * authenticate, are refused when this is set.
	 */
	auth?: { username: string; password: string };
	/** Bind port. Defaults to an ephemeral port, printed in the returned URL. */
	port?: number;
	/** URL path token. Defaults to a random URL-safe token. */
	token?: string;
	/** Per-TCP-stream packet credit advertised to clients. Defaults to 64. */
	credit?: number;
	/** Maximum bytes of one WebSocket message. Defaults to 1 MiB. */
	maxMessageBytes?: number;
	/** A message of the day in the server's v2 INFO, for clients to surface. */
	motd?: string;
}

export interface WispServer {
	/** The endpoint to pass to wispBackend() or the page's Wisp server setting. */
	readonly url: string;
	readonly host: string;
	readonly port: number;
	readonly token: string;
	close(): Promise<void>;
}

interface AcceptedWebSocket {
	send(payload: Uint8Array): boolean;
	close(code?: number): void;
	onDrain(listener: () => void): () => void;
}

const TYPE_TCP = 0x01, TYPE_UDP = 0x02;
const CONNECT_TIMEOUT_MS = 20000;
const UDP_QUEUE = 64;

function packet(type: number, id: number, payload?: Uint8Array): Uint8Array<ArrayBuffer> {
	const b = new Uint8Array(5 + (payload?.length ?? 0));
	b[0] = type;
	new DataView(b.buffer).setUint32(1, id, true);
	if (payload) b.set(payload, 5);
	return b;
}

function u32(n: number): Uint8Array {
	const out = new Uint8Array(4);
	new DataView(out.buffer).setUint32(0, n, true);
	return out;
}

function wsFrame(op: number, payload: Uint8Array): Buffer {
	const n = payload.length;
	const header = n < 126 ? Buffer.from([0x80 | op, n])
		: n < 65536 ? Buffer.from([0x80 | op, 126, n >> 8, n & 255])
		: Buffer.from([0x80 | op, 127, 0, 0, 0, 0, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255]);
	return n ? Buffer.concat([header, Buffer.from(payload)]) : header;
}

/** Accept one RFC 6455 client: binary messages, ping/pong and close, no extensions. */
function acceptWebSocket(req: IncomingMessage, socket: Duplex & { setNoDelay?(v: boolean): void }, head: Buffer | undefined,
	maxMessageBytes: number, onMessage: (msg: Buffer) => void, onClose: () => void): AcceptedWebSocket {
	const key = req.headers["sec-websocket-key"];
	const accept = createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
	const offered = req.headers["sec-websocket-protocol"]?.split(",")[0]?.trim();
	socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		`Sec-WebSocket-Accept: ${accept}\r\n` + (offered ? `Sec-WebSocket-Protocol: ${offered}\r\n` : "") + "\r\n");
	socket.setNoDelay?.(true);
	let buf: Buffer = head?.length ? Buffer.from(head) : Buffer.alloc(0);
	let fragments: Buffer[] = [], fragmented = false, fragmentBytes = 0, closed = false;
	const drainListeners = new Set<() => void>();

	const ws: AcceptedWebSocket = {
		send: (payload) => {
			if (closed) return false;
			return socket.write(wsFrame(2, payload));
		},
		close: (code = 1000) => {
			if (closed) return;
			closed = true;
			try {
				socket.write(wsFrame(8, Buffer.from([code >> 8, code & 255])));
			} finally {
				socket.end();
			}
		},
		onDrain: (listener) => {
			drainListeners.add(listener);
			return () => drainListeners.delete(listener);
		},
	};
	const protocolError = () => ws.close(1002);

	socket.on("data", (chunk: Buffer) => {
		buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
		while (buf.length >= 2 && !closed) {
			const fin = (buf[0]! & 0x80) !== 0, rsv = buf[0]! & 0x70, op = buf[0]! & 15;
			if (rsv) return protocolError();
			let len = buf[1]! & 127, off = 2;
			if (len === 126) {
				if (buf.length < 4) return;
				len = buf.readUInt16BE(2); off = 4;
			} else if (len === 127) {
				if (buf.length < 10) return;
				const wide = buf.readBigUInt64BE(2);
				if (wide > BigInt(maxMessageBytes)) return ws.close(1009);
				len = Number(wide); off = 10;
			}
			if (len > maxMessageBytes) return ws.close(1009);
			if ((buf[1]! & 0x80) === 0) return protocolError(); // clients mask
			if (buf.length < off + 4 + len) return;
			const mask = buf.subarray(off, off + 4);
			const payload = Buffer.from(buf.subarray(off + 4, off + 4 + len));
			for (let i = 0; i < len; i++) payload[i] = payload[i]! ^ mask[i & 3]!;
			buf = buf.subarray(off + 4 + len);
			if (op >= 8) {
				if (!fin || len > 125) return protocolError();
				if (op === 8) { ws.close(); return; }
				if (op === 9 && !closed) socket.write(wsFrame(10, payload));
				continue;
			}
			if (op === 0) {
				if (!fragmented) return protocolError();
			} else if (op === 2) {
				if (fragmented) return protocolError();
				fragmented = true;
				fragments = [];
				fragmentBytes = 0;
			} else return protocolError();
			fragments.push(payload);
			fragmentBytes += payload.length;
			if (fragmentBytes > maxMessageBytes) return ws.close(1009);
			if (fin) {
				const msg = fragments.length === 1 ? fragments[0]! : Buffer.concat(fragments);
				fragments = [];
				fragmented = false;
				fragmentBytes = 0;
				onMessage(msg);
			}
		}
	});
	socket.on("drain", () => {
		for (const listener of [...drainListeners]) listener();
	});
	socket.on("error", () => {});
	socket.on("close", () => { closed = true; onClose(); });
	return ws;
}

const EXT_UDP = 0x01, EXT_PASSWORD = 0x02, EXT_MOTD = 0x04, EXT_STREAM_CONFIRM = 0x05;

function extensionEntry(id: number, payload: Uint8Array): Uint8Array {
	const out = new Uint8Array(5 + payload.length);
	out[0] = id;
	new DataView(out.buffer).setUint32(1, payload.length, true);
	out.set(payload, 5);
	return out;
}

/** The server's INFO packet: version 2.1, UDP and stream-open confirmation, plus auth/MOTD when configured. */
function serverInfo(auth: { username: string; password: string } | undefined, motd: string | undefined): Uint8Array {
	const entries: Uint8Array[] = [extensionEntry(EXT_UDP, new Uint8Array(0)), extensionEntry(EXT_STREAM_CONFIRM, new Uint8Array(0))];
	if (auth) entries.push(extensionEntry(EXT_PASSWORD, Uint8Array.of(1)));
	if (motd) entries.push(extensionEntry(EXT_MOTD, new TextEncoder().encode(motd)));
	const body = new Uint8Array(entries.reduce((n, e) => n + e.length, 0));
	let at = 0;
	for (const e of entries) { body.set(e, at); at += e.length; }
	const out = new Uint8Array(2 + body.length);
	out[0] = 2;
	out[1] = 1;
	out.set(body, 2);
	return packet(0x05, 0, out);
}

/** Parse the extension entries of an INFO payload (after the two version bytes). */
function parseInfoExtensions(payload: Buffer): [number, Buffer][] {
	const out: [number, Buffer][] = [];
	let at = 0;
	while (at + 5 <= payload.length) {
		const id = payload[at]!;
		const length = payload.readUInt32LE(at + 1);
		if (at + 5 + length > payload.length) break;
		out.push([id, payload.subarray(at + 5, at + 5 + length)]);
		at += 5 + length;
	}
	return out;
}

/** The credentials of a client INFO packet, when it carries the password extension. */
function clientCredentials(infoPayload: Buffer): { username: string; password: string } | null {
	for (const [id, data] of parseInfoExtensions(infoPayload.subarray(2))) {
		if (id !== EXT_PASSWORD || data.length < 1) continue;
		const userLength = data[0]!;
		if (1 + userLength > data.length) return null;
		return {
			username: data.subarray(1, 1 + userLength).toString(),
			password: data.subarray(1 + userLength).toString(),
		};
	}
	return null;
}

function closeReason(err: unknown): number {
	const code = (err as NodeJS.ErrnoException | null | undefined)?.code;
	if (code === "ECONNREFUSED") return 0x44;
	if (code === "ETIMEDOUT") return 0x43;
	if (code === "ENOTFOUND" || code === "EHOSTUNREACH" || code === "ENETUNREACH" || code === "EAI_AGAIN") return 0x42;
	return 0x03;
}

interface TcpStream {
	kind: "tcp";
	socket: net.Socket;
	timer: NodeJS.Timeout;
	ready: boolean;
	queue: Buffer[];
	buffer: number;
	closing: boolean;
	offDrain?: () => void;
}

interface UdpStream {
	kind: "udp";
	socket: dgram.Socket;
	ready: boolean;
	queue: Buffer[];
	closing: boolean;
}

type WispStream = TcpStream | UdpStream;

/** Serve one authenticated websocket as a Wisp v1/v2 connection. */
function serveWispConnection(req: IncomingMessage, socket: Duplex & { setNoDelay?(v: boolean): void }, head: Buffer | undefined,
	maxMessageBytes: number, credit: number, v2: boolean, auth: { username: string; password: string } | undefined, motd: string | undefined): void {
	const streams = new Map<number, WispStream>();
	const udpPending = new Set<number>();
	const udpEarlyData = new Map<number, Buffer[]>();
	const udpCancelled = new Set<number>();
	let ws!: AcceptedWebSocket;

	const sendClose = (id: number, reason: number) => ws.send(packet(0x04, id, Uint8Array.of(reason)));
	const sendContinue = (id: number) => ws.send(packet(0x03, id, u32(credit)));

	const removeStream = (id: number, st: WispStream, reason: number, notify: boolean) => {
		if (st.closing) return;
		st.closing = true;
		streams.delete(id);
		if (st.kind === "tcp") {
			st.offDrain?.();
			clearTimeout(st.timer);
			st.socket.destroy();
		} else {
			try { st.socket.close(); } catch { /* not running */ }
		}
		if (notify) sendClose(id, reason);
	};

	// Wisp credits count received packets, not bytes or socket writes: after
	// a window of them the server resets the window with one CONTINUE packet.
	const tcpData = (id: number, st: TcpStream, data: Buffer) => {
		if (st.closing) return;
		if (st.ready) st.socket.write(data);
		else st.queue.push(data);
		st.buffer--;
		if (!st.buffer) {
			st.buffer = credit;
			sendContinue(id);
		}
	};

	const connectTcp = (id: number, hostName: string, hostPort: number) => {
		const socket = net.connect({ host: hostName, port: hostPort, noDelay: true, allowHalfOpen: true });
		const timer = setTimeout(() => socket.destroy(Object.assign(new Error("connect timeout"), { code: "ETIMEDOUT" })), CONNECT_TIMEOUT_MS);
		const st: TcpStream = { kind: "tcp", socket, timer, ready: false, queue: [], buffer: credit, closing: false };
		streams.set(id, st);
		socket.on("connect", () => {
			clearTimeout(timer);
			st.ready = true;
			for (const data of st.queue.splice(0)) socket.write(data);
		});
		socket.on("data", (data) => {
			if (!st.closing && !ws.send(packet(0x02, id, data))) socket.pause();
		});
		st.offDrain = ws.onDrain(() => {
			if (!st.closing) socket.resume();
		});
		socket.on("end", () => removeStream(id, st, 0x02, true));
		socket.on("error", () => {});
		socket.on("close", () => removeStream(id, st, socket.errored ? closeReason(socket.errored) : 0x02, true));
	};

	const connectUdp = (id: number, hostName: string, hostPort: number) => {
		udpPending.add(id);
		dns.lookup(hostName, (err, address, family) => {
			udpPending.delete(id);
			if (udpCancelled.delete(id)) return;
			if (err) return sendClose(id, closeReason(err));
			const socket = dgram.createSocket(family === 6 ? "udp6" : "udp4");
			const st: UdpStream = { kind: "udp", socket, ready: false, queue: udpEarlyData.get(id) ?? [], closing: false };
			udpEarlyData.delete(id);
			streams.set(id, st);
			socket.on("message", (data) => {
				if (!st.closing) ws.send(packet(0x02, id, data));
			});
			socket.on("error", (e) => removeStream(id, st, closeReason(e), true));
			try {
				socket.connect(hostPort, address, (err?: Error) => {
					if (err) return removeStream(id, st, closeReason(err), true);
					st.ready = true;
					for (const data of st.queue.splice(0)) socket.send(data);
				});
			} catch (e) {
				removeStream(id, st, closeReason(e), true);
			}
		});
	};

	const onMessage = (msg: Buffer) => {
		if (msg.length < 5) return;
		const type = msg[0]!;
		const id = msg.readUInt32LE(1);
		if (type === 0x01) {
			if (msg.length < 8 || streams.has(id) || udpPending.has(id)) return sendClose(id, 0x41);
			const streamType = msg[5]!;
			const hostPort = msg.readUInt16LE(6);
			const hostName = msg.subarray(8).toString();
			if (!hostPort || !hostName.length || hostName.length > 255) return sendClose(id, 0x41);
			if (streamType === TYPE_TCP) connectTcp(id, hostName, hostPort);
			else if (streamType === TYPE_UDP) connectUdp(id, hostName, hostPort);
			else sendClose(id, 0x41);
		} else if (type === 0x02) {
			const st = streams.get(id);
			const data = msg.subarray(5);
			if (!st) {
				if (udpPending.has(id)) {
					const early = udpEarlyData.get(id) ?? [];
					if (early.length < UDP_QUEUE) early.push(Buffer.from(data));
					udpEarlyData.set(id, early);
				}
				return;
			}
			if (st.kind === "tcp") tcpData(id, st, data);
			else if (st.ready) st.socket.send(Buffer.from(data));
			else if (st.queue.length < UDP_QUEUE) st.queue.push(Buffer.from(data));
		} else if (type === 0x04) {
			const st = streams.get(id);
			if (st) removeStream(id, st, 0x02, false);
			else if (udpPending.delete(id)) {
				udpEarlyData.delete(id);
				udpCancelled.add(id);
			}
		}
	};
	const onClose = () => {
		for (const [id, st] of [...streams]) removeStream(id, st, 0x02, false);
	};

	// A v2 connection opens with the server's INFO and carries no stream
	// traffic until the client's INFO has been accepted; a rejected
	// handshake is CLOSEd on stream 0 and the websocket dropped, as the
	// protocol specifies.
	let handshaken = !v2;
	const gated = (msg: Buffer) => {
		if (handshaken) return onMessage(msg);
		if (msg.length < 7 || msg[0] !== 0x05 || msg.readUInt32LE(1) !== 0) {
			ws.send(packet(0x04, 0, Uint8Array.of(0x04)));
			ws.close();
			return;
		}
		if (auth) {
			const credentials = clientCredentials(msg.subarray(5));
			if (!credentials) {
				ws.send(packet(0x04, 0, Uint8Array.of(0xc2)));
				ws.close();
				return;
			}
			if (credentials.username !== auth.username || credentials.password !== auth.password) {
				ws.send(packet(0x04, 0, Uint8Array.of(0xc0)));
				ws.close();
				return;
			}
		}
		handshaken = true;
		ws.send(packet(0x03, 0, u32(credit)));
	};
	ws = acceptWebSocket(req, socket, head, maxMessageBytes, gated, onClose);
	if (v2) ws.send(serverInfo(auth, motd));
	else ws.send(packet(0x03, 0, u32(credit)));
}

/** Start a Wisp v1/v2 server. Bind loopback unless you mean to expose the machine's network access. */
export async function startWispServer(opts: WispServerOptions = {}): Promise<WispServer> {
	const host = opts.host ?? "127.0.0.1";
	const port = opts.port ?? 0;
	const token = opts.token ?? randomBytes(18).toString("base64url");
	const credit = opts.credit ?? 64;
	const maxMessageBytes = opts.maxMessageBytes ?? 1024 * 1024;
	if (!/^[A-Za-z0-9_-]{8,128}$/.test(token)) throw new Error("the Wisp token must be 8 to 128 URL-safe letters, digits, '-' or '_'");
	if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("the Wisp port must be an integer from 0 to 65535");
	if (!Number.isInteger(credit) || credit < 1 || credit > 65535) throw new Error("the Wisp credit must be an integer from 1 to 65535");
	if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 4096) throw new Error("the Wisp message limit must be at least 4096 bytes");

	const server: HttpServer = createHttpServer((_req, res) => res.writeHead(404).end());
	const liveSockets = new Set<Duplex>();
	server.on("connection", (socket) => {
		liveSockets.add(socket);
		socket.on("close", () => liveSockets.delete(socket));
	});
	server.on("upgrade", (req, socket, head) => {
		const fail = (status: string) => {
			socket.write(`HTTP/1.1 ${status}\r\nConnection: close\r\n\r\n`);
			socket.destroy();
		};
		liveSockets.add(socket);
		socket.on("close", () => liveSockets.delete(socket));
		const pathname = new URL(req.url ?? "/", "http://wisp.local").pathname;
		if (pathname !== `/${token}/`) return fail("404 Not Found");
		if (req.headers.upgrade?.toLowerCase() !== "websocket" || !req.headers["sec-websocket-key"] || req.headers["sec-websocket-version"] !== "13")
			return fail("400 Bad Request");
		const v2 = req.headers["sec-websocket-protocol"] !== undefined;
		if (opts.auth && !v2) return fail("401 Unauthorized");
		serveWispConnection(req, socket, head, maxMessageBytes, credit, v2, opts.auth, opts.motd);
	});

	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => resolve());
	});
	const address = server.address() as AddressInfo;
	let printableHost = host;
	if (host === "0.0.0.0") printableHost = "127.0.0.1";
	else if (host.includes(":") && !host.startsWith("[")) printableHost = `[${host}]`;
	return {
		url: `ws://${printableHost}:${address.port}/${token}/`,
		host,
		port: address.port,
		token,
		close: async () => {
			for (const socket of [...liveSockets]) socket.destroy();
			server.closeAllConnections?.();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}
