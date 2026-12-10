// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Local Wisp server protocol tests: TCP flow control, UDP datagrams,
// tokenized upgrade authorization, and the CLI launcher.
//
//   node --test test/wisp-server.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import dgram from "node:dgram";
import { createServer, type AddressInfo } from "node:net";
import { createServer as createHttpServer } from "node:http";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { wispBackend } from "../js/core/net-wisp.ts";
import { startWispServer } from "../js/node/wisp-server.ts";


const wispPacket = (type: number, id: number, payload = new Uint8Array(0)): Uint8Array<ArrayBuffer> => {
	const out = new Uint8Array(5 + payload.length);
	out[0] = type;
	new DataView(out.buffer).setUint32(1, id, true);
	out.set(payload, 5);
	return out;
};

const wispExtension = (id: number, payload = new Uint8Array(0)): Uint8Array<ArrayBuffer> => {
	const out = new Uint8Array(5 + payload.length);
	out[0] = id;
	new DataView(out.buffer).setUint32(1, payload.length, true);
	out.set(payload, 5);
	return out;
};

const wsBinaryFrame = (payload: Uint8Array): Buffer => {
	assert.ok(payload.length < 126);
	return Buffer.concat([Buffer.from([0x82, payload.length]), Buffer.from(payload)]);
};

const u32le = (n: number): Uint8Array<ArrayBuffer> => {
	const out = new Uint8Array(4);
	new DataView(out.buffer).setUint32(0, n, true);
	return out;
};

/** A minimal v2 server for negotiation cases the local server does not implement. */
async function startFakeWispV2(entries: Uint8Array[], accept: boolean): Promise<{ url: string; close(): Promise<void> }> {
	const sockets = new Set<import("node:stream").Duplex>();
	const server = createHttpServer();
	server.on("upgrade", (req, socket) => {
		sockets.add(socket);
		socket.on("close", () => sockets.delete(socket));
		const key = req.headers["sec-websocket-key"];
		const acceptKey = createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
		const offered = req.headers["sec-websocket-protocol"]?.split(",")[0]?.trim();
		socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			`Sec-WebSocket-Accept: ${acceptKey}\r\n` + (offered ? `Sec-WebSocket-Protocol: ${offered}\r\n` : "") + "\r\n");
		const body = new Uint8Array(entries.reduce((n, entry) => n + entry.length, 0));
		let at = 0;
		for (const entry of entries) { body.set(entry, at); at += entry.length; }
		const info = new Uint8Array(2 + body.length);
		info[0] = 2; info[1] = 1; info.set(body, 2);
		socket.write(wsBinaryFrame(wispPacket(0x05, 0, info)));
		if (accept) setTimeout(() => socket.write(wsBinaryFrame(wispPacket(0x03, 0, u32le(4)))), 10);
		else setTimeout(() => socket.end(), 30);
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const port = (server.address() as AddressInfo).port;
	return {
		url: `ws://127.0.0.1:${port}/fake/`,
		close: () => new Promise<void>((resolve) => {
			for (const socket of sockets) socket.destroy();
			server.close(() => resolve());
		}),
	};
}

const waitFor = async (cond: () => boolean, ms = 5000): Promise<void> => {
	const end = Date.now() + ms;
	while (!cond()) {
		if (Date.now() > end) throw new Error("timeout");
		await new Promise((resolve) => setTimeout(resolve, 5));
	}
};

test("forwards TCP with flow control through a tokenized Wisp endpoint", async () => {
	const echo = createServer((socket) => socket.on("data", (data) => socket.write(data)));
	await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", resolve));
	const echoPort = (echo.address() as AddressInfo).port;
	const server = await startWispServer({ token: "testtoken", credit: 4 });
	const backend = wispBackend(server.url);
	try {
		const received: Buffer[] = [];
		let connected = false;
		const conn = backend.connect({ host: "127.0.0.1", port: echoPort }, {
			onConnect() { connected = true; },
			onEnd() {},
			onDrain() {},
			onData(data) { received.push(Buffer.from(data)); },
			onClose() {},
		});
		await waitFor(() => connected);
		const payload = new Uint8Array(400 * 1024).map((_, i) => (i * 13) & 255);
		for (let at = 0; at < payload.length; at += 997) conn.write(payload.subarray(at, at + 997));
		await waitFor(() => received.reduce((n, part) => n + part.length, 0) >= payload.length);
		assert.deepEqual(Buffer.concat(received), Buffer.from(payload));
		conn.destroy();
	} finally {
		backend.close();
		await server.close();
		echo.close();
	}
});

test("maps a refused TCP connection to the Wisp close reason", async () => {
	const probe = createServer();
	await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
	const port = (probe.address() as AddressInfo).port;
	await new Promise<void>((resolve) => probe.close(() => resolve()));
	const server = await startWispServer({ token: "testtoken" });
	const backend = wispBackend(server.url);
	try {
		let closed: Error | null | undefined;
		backend.connect({ host: "127.0.0.1", port }, {
			onConnect() {}, onEnd() {}, onDrain() {}, onData() {},
			onClose(err) { closed = err; },
		});
		await waitFor(() => closed !== undefined);
		assert.equal((closed as Error & { code?: string }).code, "ECONNREFUSED");
	} finally {
		backend.close();
		await server.close();
	}
});

test("forwards UDP datagrams without coalescing them", async () => {
	const echo = dgram.createSocket("udp4");
	echo.on("message", (msg, remote) => echo.send(msg, remote.port, remote.address));
	await new Promise<void>((resolve) => echo.bind(0, "127.0.0.1", resolve));
	const server = await startWispServer({ token: "testtoken" });
	const backend = wispBackend(server.url);
	try {
		const received: Buffer[] = [];
		const udp = backend.udp({ host: "127.0.0.1", port: echo.address().port }, {
			onMessage(data) { received.push(Buffer.from(data)); },
			onClose() {},
		});
		udp.send(new TextEncoder().encode("one"));
		udp.send(new TextEncoder().encode("two-two"));
		await waitFor(() => received.length === 2);
		assert.deepEqual(received.map((part) => part.toString()), ["one", "two-two"]);
		udp.close();
	} finally {
		backend.close();
		await server.close();
		echo.close();
	}
});

test("refuses a WebSocket upgrade with the wrong token", async () => {
	const server = await startWispServer({ token: "testtoken" });
	try {
		const badUrl = server.url.replace("testtoken", "wrongtoken");
		const ws = new WebSocket(badUrl);
		const outcome = await new Promise<string>((resolve) => {
			ws.onerror = () => resolve("error");
			ws.onclose = () => resolve("close");
		});
		assert.ok(outcome === "error" || outcome === "close");
	} finally {
		await server.close();
	}
	await assert.rejects(startWispServer({ token: "bad/token" }), /token/);
});


test("v2 password authentication accepts the credentials in the endpoint URL", async () => {
	const echo = createServer((socket) => socket.on("data", (data) => socket.write(data)));
	await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", resolve));
	const echoPort = (echo.address() as AddressInfo).port;
	const server = await startWispServer({ token: "testtoken", auth: { username: "alice", password: "s3cret" }, motd: "test deployment" });
	const endpoint = server.url.replace("ws://", "ws://alice:s3cret@");
	const logs: string[] = [];
	const backend = wispBackend(endpoint, { log: (m) => logs.push(m) });
	try {
		const received: Buffer[] = [];
		let connected = false;
		const conn = backend.connect({ host: "127.0.0.1", port: echoPort }, {
			onConnect() { connected = true; },
			onEnd() {}, onDrain() {},
			onData(data) { received.push(Buffer.from(data)); },
			onClose() {},
		});
		await waitFor(() => connected);
		conn.write(new TextEncoder().encode("authenticated"));
		await waitFor(() => Buffer.concat(received).toString().includes("authenticated"));
		assert.ok(logs.some((m) => m.includes("(v2,")), logs.join("\n"));
		assert.ok(logs.some((m) => m.includes("test deployment")), logs.join("\n"));
		conn.destroy();
	} finally {
		backend.close();
		await server.close();
		echo.close();
	}
});

test("v2 password authentication rejects the wrong password and missing credentials", async () => {
	const server = await startWispServer({ token: "testtoken", auth: { username: "alice", password: "s3cret" } });
	try {
		for (const [label, endpoint, expect] of [
			["wrong password", server.url.replace("ws://", "ws://alice:wrong@"), "authentication failed"],
			["no credentials", server.url, "unavailable"],
		] as const) {
			const logs: string[] = [];
			const backend = wispBackend(endpoint, { log: (m) => logs.push(m) });
			let closed: Error | null | undefined;
			backend.connect({ host: "127.0.0.1", port: 80 }, {
				onConnect() {}, onEnd() {}, onDrain() {}, onData() {},
				onClose(err) { closed = err; },
			});
			await waitFor(() => closed !== undefined);
			assert.ok((closed as Error).message.includes(expect.replace("authentication failed", "authentication")) || logs.some((m) => m.includes(expect)),
				`${label}: ${(closed as Error).message} / ${logs.join("\n")}`);
			backend.close();
		}
	} finally {
		await server.close();
	}
});

test("v2 password authentication accepts the username/password options", async () => {
	const echo = createServer((socket) => socket.on("data", (data) => socket.write(data)));
	await new Promise<void>((resolve) => echo.listen(0, "127.0.0.1", resolve));
	const echoPort = (echo.address() as AddressInfo).port;
	const server = await startWispServer({ token: "testtoken", auth: { username: "bob", password: "hunter2" } });
	const backend = wispBackend(server.url, { username: "bob", password: "hunter2" });
	try {
		let connected = false;
		const conn = backend.connect({ host: "127.0.0.1", port: echoPort }, {
			onConnect() { connected = true; },
			onEnd() {}, onDrain() {}, onData() {}, onClose() {},
		});
		await waitFor(() => connected);
		conn.destroy();
	} finally {
		backend.close();
		await server.close();
		echo.close();
	}
});

test("v2 negotiation surfaces the MOTD and disables UDP without the UDP capability", async () => {
	const fake = await startFakeWispV2([
		wispExtension(0x05),
		wispExtension(0x04, new TextEncoder().encode("capability test deployment")),
	], true);
	const logs: string[] = [];
	const backend = wispBackend(fake.url.replace("ws://", "ws://alice:s3cret@"), { log: (m) => logs.push(m) });
	try {
		const conn = backend.connect({ host: "127.0.0.1", port: 80 }, {
			onConnect() {}, onEnd() {}, onDrain() {}, onData() {}, onClose() {},
		});
		await waitFor(() => logs.some((m) => m.includes("wisp connected")));
		conn.destroy();
		assert.ok(logs.some((m) => m.includes("capability test deployment")), logs.join("\n"));
		let closed: Error | null | undefined;
		backend.udp({ host: "127.0.0.1", port: 53 }, {
			onMessage() {},
			onClose(err) { closed = err; },
		});
		await waitFor(() => closed !== undefined);
		assert.match((closed as Error).message, /does not carry UDP/);
	} finally {
		backend.close();
		await fake.close();
	}
});

test("v2 negotiation refuses a key-only authentication requirement", async () => {
	const fake = await startFakeWispV2([wispExtension(0x03, Uint8Array.of(1))], false);
	const logs: string[] = [];
	const backend = wispBackend(fake.url.replace("ws://", "ws://alice:s3cret@"), { log: (m) => logs.push(m) });
	try {
		let closed: Error | null | undefined;
		backend.connect({ host: "127.0.0.1", port: 80 }, {
			onConnect() {}, onEnd() {}, onDrain() {}, onData() {},
			onClose(err) { closed = err; },
		});
		await waitFor(() => closed !== undefined);
		assert.match((closed as Error).message, /public-key authentication/);
	} finally {
		backend.close();
		await fake.close();
	}
});

test("the CLI starts a tokenized server without booting a kernel", async () => {
	const child = spawn(process.execPath, ["js/cli.ts", "wisp-server", "--port", "0", "--token", "clitoken1"], {
		cwd: fileURLToPath(new URL("..", import.meta.url)),
		stdio: ["ignore", "pipe", "pipe"],
	});
	let stdout = "", stderr = "";
	child.stdout.on("data", (data) => { stdout += data; });
	child.stderr.on("data", (data) => { stderr += data; });
	try {
		await waitFor(() => /Wisp server: ws:\/\/127\.0\.0\.1:\d+\/clitoken1\//.test(stdout), 10000);
		const url = stdout.match(/Wisp server: (ws:\/\/\S+)/)?.[1];
		assert.ok(url, stderr);
		const backend = wispBackend(url!);
		backend.close();
	} finally {
		child.kill("SIGTERM");
		await new Promise<void>((resolve) => child.once("exit", () => resolve()));
	}
	assert.equal(stderr.includes("cannot load the kernel"), false);
});
