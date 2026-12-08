// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { Http11RequestParser, parseHead, latin1Encode } from "../js/core/net-http11.ts";

const head = (target: string, version = "HTTP/1.1") => latin1Encode(`GET ${target} ${version}\r\nHost: example.com\r\n\r\n`);

test("HTTP parser accepts canonical origin-form paths", () => {
	const meta = parseHead(head("/v1/items?a=1"));
	assert.equal(meta?.path, "/v1/items");
	assert.equal(meta?.version, "HTTP/1.1");
});

test("HTTP parser rejects forms that would make policy path matching ambiguous", () => {
	for (const target of ["https://example.com/admin", "/%61dmin", "/foo/../admin", "/foo//admin", "/foo\\admin"]) {
		assert.equal(parseHead(head(target)), undefined, target);
	}
	assert.equal(parseHead(head("/v1/items", "HTTP/2.0")), undefined);
});

test("incremental parsing fails closed on a rejected target", () => {
	const parser = new Http11RequestParser(1024);
	assert.throws(() => parser.feed(head("/%61dmin")), /invalid HTTP request head/);
});
