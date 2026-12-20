// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { gzipSync } from "node:zlib";
import type { AddressInfo } from "node:net";
import test from "node:test";
import type { HostCommandContext } from "../js/core/commands.ts";
import { hostFetchCommand } from "../js/core/host-fetch.ts";
import { createKernel } from "../js/node.ts";

function collect(): { stream: WritableStream<Uint8Array | string>; bytes(): Uint8Array; text(): string } {
	const chunks: Uint8Array[] = [];
	const enc = new TextEncoder();
	return {
		stream: new WritableStream<Uint8Array | string>({
			write(chunk) {
				chunks.push(typeof chunk === "string" ? enc.encode(chunk) : chunk.slice());
			},
		}),
		bytes() {
			const total = chunks.reduce((n, chunk) => n + chunk.length, 0);
			const out = new Uint8Array(total);
			let at = 0;
			for (const chunk of chunks) {
				out.set(chunk, at);
				at += chunk.length;
			}
			return out;
		},
		text() {
			return new TextDecoder().decode(this.bytes());
		},
	};
}

function context(args: string[]): { ctx: HostCommandContext; stdout: ReturnType<typeof collect>; stderr: ReturnType<typeof collect>; abort(): void } {
	const ac = new AbortController();
	const stdout = collect(), stderr = collect();
	return {
		ctx: {
			name: "hfetch",
			args,
			env: {},
			cwd: "/",
			pid: 1,
			uid: 0,
			gid: 0,
			isTTY: { stdin: false, stdout: false, stderr: false },
			cols: 0,
			rows: 0,
			stdin: new ReadableStream<Uint8Array>({ start(c) { c.close(); } }),
			stdout: stdout.stream,
			stderr: stderr.stream,
			signal: ac.signal,
		},
		stdout,
		stderr,
		abort: () => ac.abort(),
	};
}

function streamedResponse(chunks: Uint8Array[], init?: ResponseInit): Response {
	return new Response(new ReadableStream<Uint8Array>({
		start(c) {
			for (const chunk of chunks) c.enqueue(chunk);
			c.close();
		},
	}), init);
}

test("hostFetchCommand streams a successful body exactly", async () => {
	const calls: Array<{ url: string; redirect?: string }> = [];
	const command = hostFetchCommand({
		allow: true,
		fetch: (async (input: string | URL | Request, init?: RequestInit) => {
			calls.push({ url: String(input), redirect: init?.redirect });
			return streamedResponse([new TextEncoder().encode("hel"), new TextEncoder().encode("lo\n")]);
		}) as typeof fetch,
	});
	const call = context(["https://example.com/file"]);
	assert.equal(await command(call.ctx), 0);
	assert.equal(call.stdout.text(), "hello\n");
	assert.equal(call.stderr.text(), "");
	assert.deepEqual(calls, [{ url: "https://example.com/file", redirect: "manual" }]);
});

test("hostFetchCommand reports usage errors without fetching", async () => {
	let fetched = 0;
	const command = hostFetchCommand({
		allow: true,
		fetch: (async () => {
			fetched++;
			return new Response("bad");
		}) as typeof fetch,
	});
	for (const args of [[], ["https://example.com/a", "https://example.com/b"], ["--help"]]) {
		const call = context(args);
		assert.equal(await command(call.ctx), 2);
		assert.equal(call.stdout.text(), "");
		assert.equal(call.stderr.text(), "usage: hfetch URL\n");
	}
	assert.equal(fetched, 0);
});

test("hostFetchCommand rejects unsupported protocols and non-2xx responses without body output", async () => {
	const command = hostFetchCommand({
		allow: true,
		fetch: (async () => new Response("error body", { status: 404, statusText: "Not Found" })) as typeof fetch,
	});
	await assert.rejects(async () => command(context(["file:///etc/passwd"]).ctx), /unsupported URL protocol/);
	await assert.rejects(async () => command(context(["https://user:pass@example.com/"]).ctx), /credentials in URLs/);
	const call = context(["https://example.com/missing"]);
	await assert.rejects(async () => command(call.ctx), /HTTP 404 Not Found/);
	assert.equal(call.stdout.text(), "");
});

test("hostFetchCommand enforces exact, wildcard and callback allow rules", async () => {
	const fetcher = (async () => new Response("ok")) as typeof fetch;
	assert.equal(await hostFetchCommand({ allow: "example.com", fetch: fetcher })(context(["https://example.com/"]).ctx), 0);
	assert.equal(await hostFetchCommand({ allow: "*.example.com", fetch: fetcher })(context(["https://cdn.example.com/"]).ctx), 0);
	await assert.rejects(async () => hostFetchCommand({ allow: "*.example.com", fetch: fetcher })(context(["https://example.com/"]).ctx), /not allowed/);
	await assert.rejects(async () => hostFetchCommand({ allow: ["example.com"], fetch: fetcher })(context(["https://evil.example/"]).ctx), /not allowed/);
	let seen = "";
	const callbackCommand = hostFetchCommand({
		allow: (url) => {
			seen = url.hostname;
			return url.hostname === "example.com";
		},
		fetch: fetcher,
	});
	assert.equal(await callbackCommand(context(["https://example.com/"]).ctx), 0);
	assert.equal(seen, "example.com");
});

test("hostFetchCommand follows redirects manually and checks every redirect target", async () => {
	const seen: string[] = [];
	const command = hostFetchCommand({
		allow: ["example.com", "cdn.example"],
		fetch: (async (input: string | URL | Request) => {
			const url = String(input);
			seen.push(url);
			if (url === "https://example.com/start") return new Response(null, { status: 302, headers: { location: "/next" } });
			if (url === "https://example.com/next") return new Response(null, { status: 307, headers: { location: "https://cdn.example/final" } });
			return new Response("final\n");
		}) as typeof fetch,
	});
	const call = context(["https://example.com/start"]);
	assert.equal(await command(call.ctx), 0);
	assert.equal(call.stdout.text(), "final\n");
	assert.deepEqual(seen, ["https://example.com/start", "https://example.com/next", "https://cdn.example/final"]);

	const blocked = hostFetchCommand({
		allow: "example.com",
		fetch: (async () => new Response(null, { status: 302, headers: { location: "https://evil.example/" } })) as typeof fetch,
	});
	await assert.rejects(async () => blocked(context(["https://example.com/start"]).ctx), /evil.example.*not allowed/);
});

test("hostFetchCommand rejects opaque redirect responses rather than bypassing allow rules", async () => {
	const opaque = { type: "opaqueredirect", status: 0, ok: false, headers: new Headers(), body: null } as Response;
	const command = hostFetchCommand({
		allow: "example.com",
		fetch: (async () => opaque) as typeof fetch,
	});
	await assert.rejects(async () => command(context(["https://example.com/redirect"]).ctx), /redirect cannot be checked/);
});

test("hostFetchCommand enforces redirect and body byte limits", async () => {
	const looping = hostFetchCommand({
		allow: true,
		maxRedirects: 1,
		fetch: (async () => new Response(null, { status: 302, headers: { location: "https://example.com/loop" } })) as typeof fetch,
	});
	await assert.rejects(async () => looping(context(["https://example.com/loop"]).ctx), /too many redirects/);

	const capped = hostFetchCommand({
		allow: true,
		maxBodyBytes: 3,
		fetch: (async () => streamedResponse([new TextEncoder().encode("ab"), new TextEncoder().encode("cd")])) as typeof fetch,
	});
	const call = context(["https://example.com/file"]);
	await assert.rejects(async () => capped(call.ctx), /exceeds 3 bytes/);
	assert.equal(call.stdout.text(), "ab");
});


test("hostFetchCommand can stream gzip-artifact-decompressed output", async () => {
	const plain = new TextEncoder().encode("artifact-tar-stream\n".repeat(1000));
	const compressed = gzipSync(plain);
	const split = Math.floor(compressed.length / 2);
	const command = hostFetchCommand({
		allow: true,
		decompress: "gzip",
		fetch: (async () => streamedResponse([compressed.subarray(0, split), compressed.subarray(split)])) as typeof fetch,
	});
	const call = context(["https://example.com/artifact.tar.gz"]);
	assert.equal(await command(call.ctx), 0);
	assert.deepEqual(call.stdout.bytes(), plain);
	assert.notDeepEqual(call.stdout.bytes(), compressed);
});

test("hostFetchCommand gzip mode rejects an uncompressed response", async () => {
	const command = hostFetchCommand({
		allow: true,
		decompress: "gzip",
		fetch: (async () => new Response("not gzip")) as typeof fetch,
	});
	await assert.rejects(async () => command(context(["https://example.com/plain"]).ctx));
});

test("hostFetchCommand gzip body caps count decompressed bytes", async () => {
	const compressed = gzipSync(new TextEncoder().encode("abcdef"));
	const command = hostFetchCommand({
		allow: true,
		decompress: "gzip",
		maxBodyBytes: 3,
		fetch: (async () => new Response(compressed)) as typeof fetch,
	});
	await assert.rejects(async () => command(context(["https://example.com/artifact.tgz"]).ctx), /exceeds 3 bytes/);
});

test("hostFetchCommand times out and propagates guest-process aborts", async () => {
	const hanging = (async (_input: string | URL | Request, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
		init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
	})) as typeof fetch;
	const timed = hostFetchCommand({ allow: true, timeoutMs: 20, fetch: hanging });
	await assert.rejects(async () => timed(context(["https://example.com/hang"]).ctx), /timed out after 20 ms/);

	const aborted = hostFetchCommand({ allow: true, fetch: hanging });
	const call = context(["https://example.com/hang"]);
	const running = Promise.resolve(aborted(call.ctx));
	setTimeout(() => call.abort(), 10);
	assert.deepEqual(await running, { signal: "SIGTERM" });
});

test("hostFetchCommand requires an explicit allow rule", () => {
	assert.throws(() => hostFetchCommand({ allow: undefined } as never), /allow is required/);
});

test("hostFetchCommand runs in a real guest without guest networking", async (t) => {
	const artifact = gzipSync(Buffer.from("gzip-artifact-ok\n"));
	const server = createServer((req, res) => {
		if (req.url === "/redirect") {
			res.statusCode = 302;
			res.setHeader("location", "/hello");
			res.end();
			return;
		}
		if (req.url === "/artifact.tgz") {
			res.statusCode = 200;
			res.end(artifact);
			return;
		}
		res.statusCode = req.url === "/hello" ? 200 : 404;
		res.end(req.url === "/hello" ? "host-fetch-ok\n" : "missing\n");
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const port = (server.address() as AddressInfo).port;
	t.after(() => {
		server.closeAllConnections();
		server.close();
	});
	const vm = await createKernel({
		memoryMiB: 128,
		commands: {
			hfetch: hostFetchCommand({ allow: "127.0.0.1" }),
			hgzip: hostFetchCommand({ allow: "127.0.0.1", decompress: "gzip" }),
		},
		log: () => {},
		onOutput: () => {},
	});
	t.after(() => { void vm.stop({ code: 0, reason: "test done" }).catch(() => {}); });
	const result = await vm.exec("hfetch", [`http://127.0.0.1:${port}/redirect`], { timeout: 20_000 });
	assert.equal(result.exitCode, 0, result.stderr);
	assert.equal(result.stdout, "host-fetch-ok\n");
	assert.equal(result.stderr, "");
	const decoded = await vm.exec("hgzip", [`http://127.0.0.1:${port}/artifact.tgz`], { timeout: 20_000 });
	assert.equal(decoded.exitCode, 0, decoded.stderr);
	assert.equal(decoded.stdout, "gzip-artifact-ok\n");
	assert.equal(decoded.stderr, "");
	const missing = await vm.exec("hfetch", [`http://127.0.0.1:${port}/missing`], { timeout: 20_000 });
	assert.equal(missing.exitCode, 1);
	assert.equal(missing.stdout, "");
	assert.match(missing.stderr, /HTTP 404/);
});
