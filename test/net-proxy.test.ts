// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { remoteNetBackend, serveNetBackend, type NetProxyCommand, type NetProxyEvent } from "../js/core/net-proxy.ts";
import { ip4, type NetBackend, type NetBackendAddress, type NetConnectionEvents, type NetDatagramEvents } from "../js/core/net.ts";
import { mkStack, tcp, udp, until, type Parsed } from "./net-helpers.ts";
import { checkWorkerOptions } from "../js/core/worker-host.ts";

function proxyPair(backend: NetBackend, capabilities: { udp?: boolean; ping?: boolean } = {}) {
	const commands: NetProxyCommand[] = [];
	const events: NetProxyEvent[] = [];
	const server = serveNetBackend(backend, (event) => events.push(event));
	const remote = remoteNetBackend((command) => commands.push(command), capabilities);
	const pump = () => {
		for (let rounds = 0; rounds < 20; rounds++) {
			const c = commands.splice(0);
			const e = events.splice(0);
			if (!c.length && !e.length) return;
			for (const command of c) server.handle(command);
			for (const event of e) remote.handle(event);
		}
		throw new Error("net proxy messages did not settle");
	};
	const settle = async () => {
		for (let i = 0; i < 8; i++) {
			pump();
			await Promise.resolve();
		}
		pump();
	};
	return { server, remote, pump, settle };
}

test("worker options accept a custom NetBackend and still refuse a NetDevice", () => {
	const platform = { spawnWorker: () => { throw new Error("unused"); } } as never;
	const backend: NetBackend = { connect: () => { throw new Error("unused"); }, lookup: async () => [] };
	assert.doesNotThrow(() => checkWorkerOptions(platform, { net: backend }));
	assert.throws(
		() => checkWorkerOptions(platform, { net: { send() {}, close() {} } as never }),
		/NetDevice object/,
	);
	assert.throws(
		() => checkWorkerOptions(platform, { net: { kind: "net", backend: { kind: "owner" } } }),
		/backend "owner" is internal/,
	);
});

test("worker net proxy carries TCP commands, events, half-close and pause/resume", async () => {
	let ev!: NetConnectionEvents;
	const calls: string[] = [];
	const writes: Uint8Array[] = [];
	let pauseState = false;
	let ownerBuffered = 0;
	const conn = {
		write(d: Uint8Array) { writes.push(d.slice()); ownerBuffered += d.length; },
		end() { calls.push("end"); },
		destroy() { calls.push("destroy"); },
		pause() { pauseState = true; calls.push("pause"); },
		resume() { pauseState = false; calls.push("resume"); },
		get buffered() { return ownerBuffered; },
	};
	const backend: NetBackend = {
		connect(addr, events) {
			calls.push(`connect ${addr.host}:${addr.port} from ${addr.sourceHost}:${addr.sourcePort}`);
			ev = events;
			return conn;
		},
		lookup: async () => [],
	};
	const { remote, settle } = proxyPair(backend);
	const seen: string[] = [];
	const c = remote.connect({ host: "10.77.0.5", port: 80, sourceHost: "10.0.2.15", sourcePort: 41000 }, {
		onConnect: () => seen.push("connect"),
		onData: (d) => seen.push(`data ${new TextDecoder().decode(d)}`),
		onEnd: () => seen.push("end"),
		onDrain: () => seen.push("drain"),
		onClose: (e) => seen.push(`close ${e?.message ?? "clean"}`),
	});
	await settle();
	assert.deepEqual(calls, ["connect 10.77.0.5:80 from 10.0.2.15:41000"]);
	ev.onConnect();
	await settle();
	assert.deepEqual(seen, ["connect"]);

	c.write(new TextEncoder().encode("hello"));
	assert.equal(c.buffered, 5, "posted bytes count until the owner report returns");
	await settle();
	assert.equal(new TextDecoder().decode(writes[0]), "hello");
	assert.equal(c.buffered, 5, "owner-side buffered amount plus nothing in flight");
	ownerBuffered = 0;
	ev.onDrain();
	await settle();
	assert.equal(c.buffered, 0);
	assert.ok(seen.includes("drain"));

	c.pause();
	ev.onData(new TextEncoder().encode("held"));
	await settle();
	assert.equal(seen.includes("data held"), false);
	assert.equal(pauseState, true);
	c.resume();
	await settle();
	assert.equal(pauseState, false);
	assert.ok(seen.includes("data held"));

	c.end();
	await settle();
	assert.ok(calls.includes("end"));
	ev.onEnd();
	ev.onClose(null);
	await settle();
	assert.ok(seen.includes("end"));
	assert.ok(seen.includes("close clean"));

	c.write(new TextEncoder().encode("late"));
	c.destroy();
	assert.equal(calls.filter((x) => x === "destroy").length, 0, "a closed flow does not destroy again");
});

test("worker net proxy bounds owner-to-worker TCP data with pause acknowledgements", async () => {
	let ev!: NetConnectionEvents;
	let pauses = 0, resumes = 0;
	const conn = {
		write() {}, end() {}, destroy() {},
		pause() { pauses++; }, resume() { resumes++; },
		get buffered() { return 0; },
	};
	const backend: NetBackend = {
		connect: (_addr, events) => { ev = events; return conn; },
		lookup: async () => [],
	};
	const { remote, settle } = proxyPair(backend);
	const delivered: number[] = [];
	remote.connect({ host: "10.77.0.5", port: 80 }, {
		onConnect() {}, onData: (d) => delivered.push(d.length), onEnd() {}, onDrain() {}, onClose() {},
	});
	await settle();
	const chunk = new Uint8Array(64 * 1024);
	for (let i = 0; i < 4; i++) ev.onData(chunk);
	assert.equal(pauses, 1, "the owner pauses the real connection at its high-water mark");
	await settle();
	assert.deepEqual(delivered, [65536, 65536, 65536, 65536]);
	assert.equal(resumes, 1, "the cumulative delivery acknowledgement resumes it");
});


test("worker net proxy refreshes buffered bytes without a drain event", async () => {
	let ev!: NetConnectionEvents;
	let ownerBuffered = 0;
	const backend: NetBackend = {
		connect: (_addr, events) => {
			ev = events;
			return {
				write(d: Uint8Array) { ownerBuffered += d.length; },
				end() {}, destroy() {}, pause() {}, resume() {},
				get buffered() { return ownerBuffered; },
			};
		},
		lookup: async () => [],
	};
	const { remote, settle } = proxyPair(backend);
	const c = remote.connect({ host: "10.77.0.5", port: 80 }, { onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {} });
	await settle();
	ev.onConnect();
	c.write(new Uint8Array(100));
	await settle();
	const buffered = () => c.buffered;
	assert.equal(buffered(), 100);
	setTimeout(() => { ownerBuffered = 0; }, 2);
	for (let i = 0; i < 20 && buffered() !== 0; i++) {
		await new Promise((r) => setTimeout(r, 10));
		await settle();
	}
	assert.equal(buffered(), 0);
});

test("worker net proxy carries UDP, DNS, ping and close errors", async () => {
	let udpEvents!: NetDatagramEvents;
	const datagrams: Uint8Array[] = [];
	const backend: NetBackend = {
		connect: () => { throw new Error("unused"); },
		udp(addr, ev) {
			assert.equal(addr.host, "93.184.216.34");
			udpEvents = ev;
			return { send: (d) => datagrams.push(d.slice()), close() {} };
		},
		async lookup(name) {
			if (name === "bad.invalid") throw Object.assign(new Error("no such host"), { code: "ENOTFOUND" });
			return ["93.184.216.34"];
		},
		async ping(host, timeoutMs) {
			assert.equal(host, "93.184.216.34");
			assert.equal(timeoutMs, 100);
			return true;
		},
	};
	const { remote, settle } = proxyPair(backend, { udp: true, ping: true });
	assert.deepEqual(await Promise.all([remote.lookup("example.com"), settle()]).then(([x]) => x), ["93.184.216.34"]);
	await assert.rejects(Promise.all([remote.lookup("bad.invalid"), settle()]).then(([x]) => x), (e: Error & { code?: string }) => e.code === "ENOTFOUND");
	assert.equal(await Promise.all([remote.ping!("93.184.216.34", 100), settle()]).then(([x]) => x), true);

	const messages: string[] = [];
	const closes: string[] = [];
	const sock = remote.udp!({ host: "93.184.216.34", port: 53 }, {
		onMessage: (d) => messages.push(new TextDecoder().decode(d)),
		onClose: (e) => closes.push(e?.message ?? "clean"),
	});
	sock.send(new TextEncoder().encode("query"));
	await settle();
	assert.equal(new TextDecoder().decode(datagrams[0]), "query");
	udpEvents.onMessage(new TextEncoder().encode("answer"));
	udpEvents.onClose(Object.assign(new Error("port closed"), { code: "ECONNREFUSED" }));
	await settle();
	assert.deepEqual(messages, ["answer"]);
	assert.deepEqual(closes, ["port closed"]);
});

test("worker net proxy closes the owner backend once", async () => {
	let closes = 0;
	const backend: NetBackend = {
		connect: () => { throw new Error("unused"); },
		lookup: async () => [],
		close() { closes++; },
	};
	const { server, remote, settle } = proxyPair(backend);
	remote.close();
	await settle();
	server.close();
	server.close();
	assert.equal(closes, 1);
});

test("a NetStack over the worker proxy passes guest source attribution to the owner backend", async () => {
	const seen: NetBackendAddress[] = [];
	let tcpEvents!: NetConnectionEvents;
	let udpEvents!: NetDatagramEvents;
	const backend: NetBackend = {
		connect(addr, ev) {
			seen.push(addr);
			tcpEvents = ev;
			queueMicrotask(() => ev.onConnect());
			return { write() {}, end() {}, destroy() {}, pause() {}, resume() {}, get buffered() { return 0; } };
		},
		udp(addr, ev) {
			seen.push(addr);
			udpEvents = ev;
			return { send() {}, close() {} };
		},
		lookup: async () => [],
	};
	const { remote, settle } = proxyPair(backend, { udp: true });
	const { stack, out } = mkStack(remote);
	stack.send(tcp(41000, ip4("93.184.216.34"), 443, 100, 0, 2, undefined, undefined, ip4("192.0.2.10")));
	stack.send(udp(41001, ip4("93.184.216.34"), 53, new Uint8Array([1])));
	await settle();
	await until(() => seen.length === 2 && out.length > 0);
	assert.deepEqual(seen.map((a) => [a.host, a.port, a.sourceHost, a.sourcePort]), [
		["93.184.216.34", 443, "192.0.2.10", 41000],
		["93.184.216.34", 53, "10.0.2.15", 41001],
	]);
	assert.equal(typeof tcpEvents.onConnect, "function");
	assert.equal(typeof udpEvents.onMessage, "function");
	const synAck = out.find((p: Parsed) => p.proto === 6);
	assert.equal(synAck?.flags, 2 | 16);
	stack.close();
});
