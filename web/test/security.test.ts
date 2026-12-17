// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for web security boundaries that do not need a browser: the
// guest preview shim's HTML sniffing and the profile page's HTML escaping.
//
//   node --test web/test/security.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { runInNewContext } from "node:vm";

const root = new URL("../", import.meta.url);
const sw = readFileSync(new URL("public/vm-sw.js", root), "utf8");

function shimOffset() {
	const start = sw.indexOf("function shimOffset");
	const end = sw.indexOf("\n}\n\n/** A body transform", start);
	assert.notEqual(start, -1);
	assert.notEqual(end, -1);
	return runInNewContext(`(${sw.slice(start, end + 3)})`, { SNIFF_BYTES: 1024 }) as (b: Uint8Array, end: boolean) => number;
}

const bytes = (s: string) => new TextEncoder().encode(s);

test("vm-sw shimOffset: complete comments and a doctype are skipped in linear scans", () => {
	const offset = shimOffset();
	const html = " \n\t<!-- one --><!-- two --><!doctype html><html><body>x</body></html>";
	assert.equal(offset(bytes(html), false), html.indexOf("><html") + 1);
	assert.equal(offset(bytes("<!doctype html>"), false), 15);
	assert.equal(offset(bytes("<html>"), false), 0);
});

test("vm-sw shimOffset: incomplete prefixes wait for bytes, never for regex backtracking", () => {
	const offset = shimOffset();
	assert.equal(offset(bytes("<!doc"), false), -1);
	assert.equal(offset(bytes("<!doc"), true), 0);
	assert.equal(offset(bytes("<!-- unfinished"), false), -1);
	assert.equal(offset(bytes("<!-- unfinished"), true), 0);
	const adversarial = bytes(`<!--${"--><!--".repeat(22)}x`);
	const t0 = performance.now();
	assert.equal(offset(adversarial, false), -1);
	assert.ok(performance.now() - t0 < 8, "the scan stays linear");
});

test("profile render escapes every attacker-controlled interpolated string", () => {
	const source = readFileSync(new URL("src/profile.ts", root), "utf8");
	assert.match(source, /const escapeHtml = /);
	for (const pattern of [
			/\$\{escapeHtml\(r\.conf\.label\)\}/,
			/\$\{escapeHtml\(r\.guestCpus\)\}/,
			/\$\{escapeHtml\(label\(id\)\)\}/,
			/\$\{escapeHtml\(w\.error\)\}/,
			/\$\{escapeHtml\(r\.error \?\? ""\)\}/,
		]) assert.match(source, pattern);
	assert.doesNotMatch(source, /\$\{r\.conf\.label\}/);
	assert.doesNotMatch(source, /\$\{label\(id\)\}/);
	assert.doesNotMatch(source, /w\.error\.replace/);
	assert.doesNotMatch(source, /\$\{r\.error \?\? ""\}/);
});
