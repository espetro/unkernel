// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import tls from "node:tls";
import type net from "node:net";
import { Duplex } from "node:stream";
import { execSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { tlsTerminateBackend, type NetTlsHttpAuditEvent } from "../js/node/net-tls.ts";
import { directBackend } from "../js/node/net.ts";

const hasOpenssl = (() => { try { execSync("openssl version", { stdio: "ignore" }); return true; } catch { return false; } })();
const until = async (fn: () => boolean, ms = 1500) => {
	const end = Date.now() + ms;
	while (!fn()) {
		if (Date.now() > end) throw new Error("condition not reached");
		await new Promise((r) => setTimeout(r, 2));
	}
};

function certificate(): { key: string; cert: string } {
	const dir = mkdtempSync(path.join(tmpdir(), "unkernel-tls-test-"));
	execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${JSON.stringify(path.join(dir, "key.pem"))} -out ${JSON.stringify(path.join(dir, "cert.pem"))} -days 1 -nodes -subj /CN=api.example.com`, { stdio: "ignore", shell: "/bin/sh" });
	return { key: readFileSync(path.join(dir, "key.pem"), "utf8"), cert: readFileSync(path.join(dir, "cert.pem"), "utf8") };
}

class ConnDuplex extends Duplex {
	conn?: { write(d: Uint8Array): void; end(): void };
	override _read(): void {}
	override _write(chunk: Buffer, _e: BufferEncoding, cb: () => void): void { this.conn?.write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)); cb(); }
	override _final(cb: () => void): void { this.conn?.end(); cb(); }
}

async function upstream(cert: { key: string; cert: string }) {
	const requests: string[] = [];
	const server = tls.createServer(cert, (sock) => {
		sock.once("data", (d) => {
			requests.push(d.toString("latin1"));
			sock.end("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
		});
	});
	server.listen(0, "127.0.0.1");
	await new Promise((r) => server.once("listening", r));
	return { server, requests, port: (server.address() as net.AddressInfo).port };
}

async function fixture(policy: unknown = {
	version: 1,
	rules: [{ name: "read", decision: "allow", match: { methods: ["GET"], paths: ["/v1/*"], query: { a: ["1"] }, headers: { "x-test": ["yes"] } } }],
}) {
	const cert = certificate();
	const up = await upstream(cert);
	const audits: NetTlsHttpAuditEvent[] = [];
	const backend = tlsTerminateBackend(directBackend(), {
		endpoints: [{ cidrs: ["127.0.0.0/8"], ports: [up.port] }],
		certificate: cert,
		policy,
		audit: (e) => audits.push(e),
		rejectUnauthorized: false,
	});
	return { ...up, backend, audits };
}

async function request(backend: ReturnType<typeof directBackend>, port: number, text: string, servername = "api.example.com") {
	const stream = new ConnDuplex();
	let response = Buffer.alloc(0);
	const conn = backend.connect({ host: "127.0.0.1", port }, {
		onConnect() {},
		onData(d) { stream.push(Buffer.from(d.buffer, d.byteOffset, d.byteLength)); },
		onEnd() { stream.push(null); },
		onDrain() {},
		onClose() {},
	});
	stream.conn = conn;
	const client = tls.connect({ socket: stream as unknown as net.Socket, servername, rejectUnauthorized: false, ALPNProtocols: ["http/1.1"] });
	client.on("data", (d: Buffer) => { response = Buffer.concat([response, d]); });
	client.write(text);
	await new Promise((resolve, reject) => { client.once("secureConnect", resolve); client.once("error", reject); });
	await until(() => response.length > 0 || client.destroyed);
	return { response: response.toString("latin1"), client, conn };
}

test("selective TLS termination enforces method/path/query/header policy and returns the upstream response", { skip: !hasOpenssl }, async () => {
	const f = await fixture();
	const r = await request(f.backend, f.port, "GET /v1/items?a=1&secret=no HTTP/1.1\r\nHost: api.example.com\r\nX-Test: yes\r\nConnection: close\r\n\r\n");
	await until(() => f.requests.length === 1);
	assert.match(r.response, /200 OK/);
	assert.match(f.requests[0]!, /GET \/v1\/items\?a=1&secret=no/);
	const audit = f.audits.find((e) => e.kind === "http-request" && e.method === "GET");
	assert.equal(audit?.outcome, "allowed");
	assert.equal(audit?.path, "/v1/items");
	assert.equal(JSON.stringify(audit).includes("secret=no"), false);
	r.client.destroy();
	r.conn.destroy();
	f.backend.close?.();
	f.server.close();
});

test("policy denial and Host/SNI mismatch produce local 403s and never reach upstream", { skip: !hasOpenssl }, async () => {
	const f = await fixture();
	const denied = await request(f.backend, f.port, "POST /v1/items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-Test: yes\r\nContent-Length: 0\r\n\r\n");
	assert.match(denied.response, /403 Forbidden/);
	const mismatch = await request(f.backend, f.port, "GET /v1/items?a=1 HTTP/1.1\r\nHost: evil.example\r\nX-Test: yes\r\n\r\n");
	assert.match(mismatch.response, /403 Forbidden/);
	await new Promise((r) => setTimeout(r, 20));
	assert.equal(f.requests.length, 0);
	assert.equal(f.audits.some((e) => e.reason === "default-deny" || e.reason === "host-sni-mismatch"), true);
	assert.equal(f.audits.some((e) => e.reason === "host-sni-mismatch"), true);
	denied.client.destroy();
	denied.conn.destroy();
	mismatch.client.destroy();
	mismatch.conn.destroy();
	f.backend.close?.();
	f.server.close();
});

test("websocket upgrade is outside HTTP v1 scope and fails closed", { skip: !hasOpenssl }, async () => {
	const f = await fixture({ version: 1, default: { decision: "allow" } });
	const r = await request(f.backend, f.port, "GET /ws HTTP/1.1\r\nHost: api.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
	assert.match(r.response, /403 Forbidden/);
	await new Promise((r2) => setTimeout(r2, 20));
	assert.equal(f.requests.length, 0);
	r.client.destroy();
	r.conn.destroy();
	f.backend.close?.();
	f.server.close();
});

test("selected plaintext endpoints fail closed and oversized bodies are denied before upstream", { skip: !hasOpenssl }, async () => {
	const cert = certificate();
	const up = await upstream(cert);
	const audits: NetTlsHttpAuditEvent[] = [];
	const backend = tlsTerminateBackend(directBackend(), {
		endpoints: [{ cidrs: ["127.0.0.0/8"], ports: [up.port] }],
		certificate: cert,
		policy: { version: 1, default: { decision: "allow" } },
		audit: (e) => audits.push(e),
		rejectUnauthorized: false,
		maxBodyBytes: 3,
	});
	{
		let closed = false;
		const conn = backend.connect({ host: "127.0.0.1", port: up.port }, {
			onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() { closed = true; },
		});
		conn.write(new TextEncoder().encode("GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n"));
		await until(() => closed);
		conn.destroy();
	}
	{
		const r = await request(backend, up.port, "POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\nabcd");
		assert.match(r.response, /403 Forbidden/);
		r.client.destroy();
		r.conn.destroy();
	}
	await new Promise((r) => setTimeout(r, 20));
	assert.equal(up.requests.length, 0);
	assert.equal(audits.some((e) => e.reason === "body-limit"), true);
	backend.close?.();
	up.server.close();
});
