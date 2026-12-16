// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A NetBackend proxied over structured-clone messages. worker-host keeps the
// embedder's backend on the owner thread; the kernel worker uses this module's
// remote backend, so custom routing works without a Wisp protocol hop.
//
// TCP flow control is credit-like rather than exact across the boundary. For
// guest-to-host bytes the worker counts what it has posted; the owner coalesces
// reports of the real connection's buffered bytes, tagged with the write
// sequence they cover. The worker's `buffered` is then the last owner-side
// amount plus writes still in flight, an upper bound suitable for NetStack's
// receive window. For host-to-guest bytes the owner numbers what it forwards,
// pauses the real connection at a high-water mark and resumes it after the
// worker acknowledges delivery below a low-water mark. Payloads are copied
// once at the API boundary and transferred, because NetBackend does not
// transfer ownership of the caller's Uint8Array.

import type { NetBackend, NetBackendAddress, NetConnection, NetConnectionEvents, NetDatagramEvents, NetDatagramSocket } from "./net.ts";

export interface NetProxyError {
	name: string;
	message: string;
	code?: string;
}

/** Worker -> owner network-backend commands. */
export type NetProxyCommand =
	| { op: "tcp-open"; id: number; addr: NetBackendAddress }
	| { op: "tcp-write"; id: number; seq: number; data: Uint8Array }
	| { op: "tcp-end"; id: number }
	| { op: "tcp-destroy"; id: number }
	| { op: "tcp-pause"; id: number; paused: boolean }
	| { op: "tcp-data-ack"; id: number; seq: number }
	| { op: "udp-open"; id: number; addr: NetBackendAddress }
	| { op: "udp-send"; id: number; data: Uint8Array }
	| { op: "udp-close"; id: number }
	| { op: "lookup"; id: number; name: string }
	| { op: "ping"; id: number; host: string; timeoutMs: number }
	| { op: "close" };

/** Owner -> worker network-backend events and answers. */
export type NetProxyEvent =
	| { op: "tcp-connect"; id: number }
	| { op: "tcp-data"; id: number; seq: number; data: Uint8Array }
	| { op: "tcp-end"; id: number }
	| { op: "tcp-drain"; id: number; seq: number; buffered: number }
	| { op: "tcp-buffer"; id: number; seq: number; buffered: number }
	| { op: "tcp-close"; id: number; error: NetProxyError | null }
	| { op: "udp-message"; id: number; data: Uint8Array }
	| { op: "udp-close"; id: number; error: NetProxyError | null }
	| { op: "lookup-result"; id: number; ok: true; addresses: string[] } | { op: "lookup-result"; id: number; ok: false; error: NetProxyError }
	| { op: "ping-result"; id: number; ok: boolean };

/** Which optional methods the owner-side backend has. */
export interface NetProxyCapabilities {
	udp?: boolean;
	ping?: boolean;
}

export type NetProxyPost<T> = (msg: T, transfer?: ArrayBuffer[]) => void;

const TCP_READ_HIGH = 256 * 1024;
const TCP_READ_LOW = TCP_READ_HIGH / 2;

const errorOf = (e: unknown): NetProxyError => {
	const err = e as Error & { code?: string };
	return { name: err?.name ?? "Error", message: err?.message ?? String(e), ...(typeof err?.code === "string" ? { code: err.code } : {}) };
};

const realError = (e: NetProxyError): Error => Object.assign(new Error(e.message), { name: e.name, ...(e.code ? { code: e.code } : {}) });

const copyForTransfer = (data: Uint8Array): Uint8Array => data.slice();
const transferOf = (data: Uint8Array): ArrayBuffer[] => [data.buffer as ArrayBuffer];

interface RemoteTcp {
	ev: NetConnectionEvents;
	closed: boolean;
	paused: boolean;
	queued: Array<{ seq: number; data: Uint8Array }>;
	sentBytes: number;
	ackBytes: number;
	ownerBuffered: number;
	dataAckSeq: number;
	dataAckQueued: boolean;
}

interface RemoteUdp {
	ev: NetDatagramEvents;
	closed: boolean;
}

export interface RemoteNetBackend extends NetBackend {
	/** Close the owner-side backend through the proxy. */
	close(): void;
	/** Handle one owner event; false when it is not a network-proxy event. */
	handle(msg: NetProxyEvent): boolean;
	/** Drop local state after the transport is gone without emitting more events. */
	shutdown(): void;
}

/** The worker-side NetBackend: posts commands and applies owner events. */
export function remoteNetBackend(post: NetProxyPost<NetProxyCommand>, capabilities: NetProxyCapabilities = {}): RemoteNetBackend {
	let nextTcp = 1, nextUdp = 1, nextCall = 1;
	const tcp = new Map<number, RemoteTcp>();
	const udp = new Map<number, RemoteUdp>();
	const lookups = new Map<number, { resolve: (addresses: string[]) => void; reject: (error: Error) => void }>();
	const pings = new Map<number, (ok: boolean) => void>();

	const updateBuffered = (flow: RemoteTcp, seq: number, buffered: number): void => {
		if (seq < flow.ackBytes) return;
		flow.ackBytes = seq;
		flow.ownerBuffered = buffered;
	};
	const buffered = (flow: RemoteTcp): number => flow.closed ? 0 : Math.max(0, flow.ownerBuffered + flow.sentBytes - flow.ackBytes);
	const queueDataAck = (flow: RemoteTcp, id: number, seq: number): void => {
		if (seq > flow.dataAckSeq) flow.dataAckSeq = seq;
		if (flow.dataAckQueued) return;
		flow.dataAckQueued = true;
		queueMicrotask(() => {
			flow.dataAckQueued = false;
			if (!flow.closed && flow.dataAckSeq) post({ op: "tcp-data-ack", id, seq: flow.dataAckSeq });
		});
	};
	const deliverTcp = (flow: RemoteTcp, id: number): void => {
		let delivered = 0;
		while (!flow.paused && !flow.closed && flow.queued.length) {
			const item = flow.queued.shift()!;
			flow.ev.onData(item.data);
			delivered = item.seq;
		}
		if (delivered) queueDataAck(flow, id, delivered);
	};

	return {
		connect(addr, ev) {
			const id = nextTcp++;
			const flow: RemoteTcp = { ev, closed: false, paused: false, queued: [], sentBytes: 0, ackBytes: 0, ownerBuffered: 0, dataAckSeq: 0, dataAckQueued: false };
			tcp.set(id, flow);
			post({ op: "tcp-open", id, addr });
			let seq = 0;
			return {
				write(data) {
					if (flow.closed) return;
					const copy = copyForTransfer(data);
					seq += copy.length;
					flow.sentBytes += copy.length;
					post({ op: "tcp-write", id, seq, data: copy }, transferOf(copy));
				},
				end() { if (!flow.closed) post({ op: "tcp-end", id }); },
				destroy() {
					if (flow.closed) return;
					flow.closed = true;
					tcp.delete(id);
					post({ op: "tcp-destroy", id });
				},
				pause() {
					if (flow.closed || flow.paused) return;
					flow.paused = true;
					post({ op: "tcp-pause", id, paused: true });
				},
				resume() {
					if (flow.closed || !flow.paused) return;
					flow.paused = false;
					post({ op: "tcp-pause", id, paused: false });
					deliverTcp(flow, id);
				},
				get buffered() { return buffered(flow); },
			};
		},
		...(capabilities.udp ? {
			udp(addr: NetBackendAddress, ev: NetDatagramEvents): NetDatagramSocket {
				const id = nextUdp++;
				const flow: RemoteUdp = { ev, closed: false };
				udp.set(id, flow);
				post({ op: "udp-open", id, addr });
				return {
					send(data) {
						if (flow.closed) return;
						const copy = copyForTransfer(data);
						post({ op: "udp-send", id, data: copy }, transferOf(copy));
					},
					close() {
						if (flow.closed) return;
						flow.closed = true;
						udp.delete(id);
						post({ op: "udp-close", id });
					},
				};
			},
		} : {}),
		lookup(name) {
			const id = nextCall++;
			return new Promise((resolve, reject) => {
				lookups.set(id, { resolve, reject });
				post({ op: "lookup", id, name });
			});
		},
		...(capabilities.ping ? {
			ping(host: string, timeoutMs: number): Promise<boolean> {
				const id = nextCall++;
				return new Promise((resolve) => {
					pings.set(id, resolve);
					post({ op: "ping", id, host, timeoutMs });
				});
			},
		} : {}),
		close() { post({ op: "close" }); },
		handle(msg) {
			switch (msg.op) {
			case "tcp-connect": {
				const flow = tcp.get(msg.id);
				if (flow && !flow.closed) flow.ev.onConnect();
				return true;
			}
			case "tcp-data": {
				const flow = tcp.get(msg.id);
				if (flow && !flow.closed) {
					flow.queued.push({ seq: msg.seq, data: msg.data });
					deliverTcp(flow, msg.id);
				}
				return true;
			}
			case "tcp-end": {
				const flow = tcp.get(msg.id);
				if (flow && !flow.closed) flow.ev.onEnd();
				return true;
			}
			case "tcp-drain": {
				const flow = tcp.get(msg.id);
				if (flow && !flow.closed) {
					updateBuffered(flow, msg.seq, msg.buffered);
					flow.ev.onDrain();
				}
				return true;
			}
			case "tcp-buffer": {
				const flow = tcp.get(msg.id);
				if (flow && !flow.closed) updateBuffered(flow, msg.seq, msg.buffered);
				return true;
			}
			case "tcp-close": {
				const flow = tcp.get(msg.id);
				if (flow && !flow.closed) {
					flow.closed = true;
					tcp.delete(msg.id);
					flow.ev.onClose(msg.error ? realError(msg.error) : null);
				}
				return true;
			}
			case "udp-message": {
				const flow = udp.get(msg.id);
				if (flow && !flow.closed) flow.ev.onMessage(msg.data);
				return true;
			}
			case "udp-close": {
				const flow = udp.get(msg.id);
				if (flow && !flow.closed) {
					flow.closed = true;
					udp.delete(msg.id);
					flow.ev.onClose(msg.error ? realError(msg.error) : null);
				}
				return true;
			}
			case "lookup-result": {
				const call = lookups.get(msg.id);
				lookups.delete(msg.id);
				if (call) {
					if (msg.ok) call.resolve(msg.addresses);
					else call.reject(realError(msg.error));
				}
				return true;
			}
			case "ping-result": {
				pings.get(msg.id)?.(msg.ok);
				pings.delete(msg.id);
				return true;
			}
			default:
				return false;
			}
		},
		shutdown() {
			tcp.clear();
			udp.clear();
			for (const call of lookups.values()) call.reject(new Error("the kernel worker ended"));
			lookups.clear();
			for (const resolve of pings.values()) resolve(false);
			pings.clear();
		},
	};
}

interface OwnerTcp {
	conn?: NetConnection;
	receivedBytes: number;
	dataSentBytes: number;
	dataAckBytes: number;
	workerPaused: boolean;
	connPaused: boolean;
	reportQueued: boolean;
	pollTimer?: ReturnType<typeof setTimeout>;
	destroyed: boolean;
	closed: boolean;
}

interface OwnerUdp {
	sock?: NetDatagramSocket;
	closed: boolean;
}

export interface NetBackendServer {
	/** Handle one worker command; false when it is not a network-proxy command. */
	handle(msg: NetProxyCommand): boolean;
	/** Close the embedder's backend and drop proxy state. */
	close(): void;
}

/** The owner-side server: applies worker commands to the embedder's backend. */
export function serveNetBackend(backend: NetBackend, post: NetProxyPost<NetProxyEvent>): NetBackendServer {
	const tcp = new Map<number, OwnerTcp>();
	const udp = new Map<number, OwnerUdp>();
	let closed = false;

	const sendUdpData = (id: number, data: Uint8Array): void => {
		const copy = copyForTransfer(data);
		post({ op: "udp-message", id, data: copy }, transferOf(copy));
	};
	const closeBackend = (): void => {
		if (closed) return;
		closed = true;
		backend.close?.();
	};
	const bufferedNow = (conn: NetConnection | undefined): number => {
		if (!conn) return 0;
		try { return conn.buffered; } catch { return 0; }
	};
	const report = (id: number, flow: OwnerTcp, drain = false): void => {
		if (flow.closed || flow.destroyed) return;
		post({ op: drain ? "tcp-drain" : "tcp-buffer", id, seq: flow.receivedBytes, buffered: bufferedNow(flow.conn) });
	};
	const applyReadPause = (flow: OwnerTcp): void => {
		if (flow.closed || flow.destroyed) return;
		const outstanding = flow.dataSentBytes - flow.dataAckBytes;
		const want = flow.connPaused
			? flow.workerPaused || outstanding > TCP_READ_LOW
			: flow.workerPaused || outstanding >= TCP_READ_HIGH;
		if (want === flow.connPaused) return;
		flow.connPaused = want;
		const conn = flow.conn;
		if (!conn) return; // data before connect() returned: pause it as soon as it does
		try {
			if (want) conn.pause();
			else conn.resume();
		} catch { /* the backend's close event reports it */ }
	};
	const sendTcpData = (id: number, flow: OwnerTcp, data: Uint8Array): void => {
		const copy = copyForTransfer(data);
		flow.dataSentBytes += copy.length;
		post({ op: "tcp-data", id, seq: flow.dataSentBytes, data: copy }, transferOf(copy));
		applyReadPause(flow);
	};
	const stopReport = (flow: OwnerTcp): void => {
		if (flow.pollTimer !== undefined) clearTimeout(flow.pollTimer);
		flow.pollTimer = undefined;
	};
	const scheduleReport = (id: number, flow: OwnerTcp): void => {
		// conn.write() may accept data without a later drain event when the
		// backend never crosses its own high-water mark. If bytes remain buffered
		// after the write batch, poll until they drain so the worker's conservative
		// buffered estimate returns to the real value even when the backend emits
		// no drain event. The interval backs off and caps at 256 ms.
		const startPoll = () => {
			if (flow.pollTimer !== undefined) return;
			const delays = [2, 8, 32, 128, 256];
			const poll = (at: number) => {
				flow.pollTimer = setTimeout(() => {
					flow.pollTimer = undefined;
					if (flow.closed || flow.destroyed) return;
					report(id, flow);
					if (bufferedNow(flow.conn) > 0) poll(Math.min(at + 1, delays.length - 1));
				}, delays[at]);
			};
			poll(0);
		};
		if (flow.reportQueued) return;
		flow.reportQueued = true;
		queueMicrotask(() => {
			flow.reportQueued = false;
			report(id, flow);
			if (bufferedNow(flow.conn) > 0) startPoll();
		});
	};

	return {
		handle(msg) {
			switch (msg.op) {
			case "tcp-open": {
				if (closed || tcp.has(msg.id)) return true;
				const flow: OwnerTcp = { receivedBytes: 0, dataSentBytes: 0, dataAckBytes: 0, workerPaused: false, connPaused: false, reportQueued: false, destroyed: false, closed: false };
				tcp.set(msg.id, flow);
				const ev: NetConnectionEvents = {
					onConnect: () => { if (!flow.destroyed && !flow.closed) post({ op: "tcp-connect", id: msg.id }); },
					onData: (data) => { if (!flow.destroyed && !flow.closed) sendTcpData(msg.id, flow, data); },
					onEnd: () => { if (!flow.destroyed && !flow.closed) post({ op: "tcp-end", id: msg.id }); },
					onDrain: () => { if (!flow.destroyed && !flow.closed) report(msg.id, flow, true); },
					onClose: (error) => {
						if (flow.destroyed || flow.closed) return;
						flow.closed = true;
						stopReport(flow);
						tcp.delete(msg.id);
						post({ op: "tcp-close", id: msg.id, error: error ? errorOf(error) : null });
					},
				};
				try {
					flow.conn = backend.connect(msg.addr, ev);
					if (flow.connPaused && !flow.closed && !flow.destroyed) {
						try { flow.conn.pause(); } catch { /* the backend's close event reports it */ }
					}
				} catch (e) {
					flow.closed = true;
					tcp.delete(msg.id);
					post({ op: "tcp-close", id: msg.id, error: errorOf(e) });
				}
				return true;
			}
			case "tcp-write": {
				const flow = tcp.get(msg.id);
				if (flow?.conn && !flow.closed && !flow.destroyed) {
					flow.receivedBytes = Math.max(flow.receivedBytes, msg.seq);
					try { flow.conn.write(msg.data); } catch { /* the backend's close event reports it */ }
					scheduleReport(msg.id, flow);
				}
				return true;
			}
			case "tcp-end": {
				const flow = tcp.get(msg.id);
				if (flow?.conn && !flow.closed && !flow.destroyed) flow.conn.end();
				return true;
			}
			case "tcp-destroy": {
				const flow = tcp.get(msg.id);
				if (flow) {
					flow.destroyed = true;
					stopReport(flow);
					tcp.delete(msg.id);
					flow.conn?.destroy();
				}
				return true;
			}
			case "tcp-data-ack": {
				const flow = tcp.get(msg.id);
				if (flow && !flow.closed && !flow.destroyed) {
					flow.dataAckBytes = Math.max(flow.dataAckBytes, msg.seq);
					applyReadPause(flow);
				}
				return true;
			}
			case "tcp-pause": {
				const flow = tcp.get(msg.id);
				if (flow?.conn && !flow.closed && !flow.destroyed) {
					flow.workerPaused = msg.paused;
					applyReadPause(flow);
				}
				return true;
			}
			case "udp-open": {
				if (closed || udp.has(msg.id)) return true;
				const flow: OwnerUdp = { closed: false };
				udp.set(msg.id, flow);
				if (!backend.udp) {
					udp.delete(msg.id);
					post({ op: "udp-close", id: msg.id, error: errorOf(Object.assign(new Error("backend has no UDP"), { code: "EHOSTUNREACH" })) });
					return true;
				}
				const ev: NetDatagramEvents = {
					onMessage: (data) => { if (!flow.closed) sendUdpData(msg.id, data); },
					onClose: (error) => {
						if (flow.closed) return;
						flow.closed = true;
						udp.delete(msg.id);
						post({ op: "udp-close", id: msg.id, error: error ? errorOf(error) : null });
					},
				};
				try {
					flow.sock = backend.udp(msg.addr, ev);
				} catch (e) {
					flow.closed = true;
					udp.delete(msg.id);
					post({ op: "udp-close", id: msg.id, error: errorOf(e) });
				}
				return true;
			}
			case "udp-send": {
				const flow = udp.get(msg.id);
				if (flow?.sock && !flow.closed) {
					try { flow.sock.send(msg.data); } catch { /* the backend's close event reports it */ }
				}
				return true;
			}
			case "udp-close": {
				const flow = udp.get(msg.id);
				if (flow) {
					flow.closed = true;
					udp.delete(msg.id);
					flow.sock?.close();
				}
				return true;
			}
			case "lookup": {
				void backend.lookup(msg.name).then(
					(addresses) => post({ op: "lookup-result", id: msg.id, ok: true, addresses }),
					(e) => post({ op: "lookup-result", id: msg.id, ok: false, error: errorOf(e) }),
				);
				return true;
			}
			case "ping": {
				const ping = backend.ping;
				if (!ping) post({ op: "ping-result", id: msg.id, ok: false });
				else void ping.call(backend, msg.host, msg.timeoutMs).then(
					(ok) => post({ op: "ping-result", id: msg.id, ok }),
					() => post({ op: "ping-result", id: msg.id, ok: false }),
				);
				return true;
			}
			case "close":
				closeBackend();
				return true;
			default:
				return false;
			}
		},
		close() {
			closeBackend();
			tcp.clear();
			udp.clear();
		},
	};
}
