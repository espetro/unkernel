// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { parseTrySpec, trySpecApp, trySpecSummary, trySpecUrl } from "../js/core/try-spec.ts";

const sha = "a".repeat(64);

test("parses a packages/setup/try spec and maps it to an Alpine launcher app", () => {
	const spec = parseTrySpec(JSON.stringify({
		unkernel: 1,
		name: "cowsay",
		description: "Cows say things",
		packages: ["nodejs", "npm"],
		setup: ["npm i -g cowsay"],
		try: ["cowsay hi"],
		future: { ignored: true },
	}));
	assert.equal(spec.name, "cowsay");
	const app = trySpecApp(spec);
	assert.equal(app.dir, "~/try/cowsay");
	assert.deepEqual(app.packages, { alpine: ["nodejs", "npm"] });
	assert.deepEqual(app.commands, ["npm i -g cowsay", "cowsay hi"]);
	const summary = trySpecSummary(spec, "https://example.com/unkernel.json");
	assert.match(summary, /Packages: nodejs, npm/);
	assert.match(summary, /\$ npm i -g cowsay/);
	assert.match(summary, /\$ cowsay hi/);
});

test("maps a pinned bare aarch64 binary to a verified guest download", () => {
	const spec = parseTrySpec(JSON.stringify({
		unkernel: 1,
		name: "jq",
		install: { aarch64: { url: "https://example.com/jq-linux-arm64", sha256: sha } },
		try: ["jq --version"],
	}));
	const app = trySpecApp(spec);
	assert.equal(app.downloads?.length, 1);
	assert.equal(app.downloads?.[0]?.sha256, sha);
	const script = (app.files as Record<string, { content: string }>)["install-download.sh"]!.content;
	assert.match(script, /sha256sum download\.bin/);
	assert.match(script, new RegExp(sha));
	assert.match(script, /HOME\/\.local\/bin\/jq/);
});

test("supports tar and zip archive bin paths and adds unzip for zip", () => {
	for (const [file, tool] of [["tool.tar.gz", "tar -xzf"], ["tool.zip", "unzip -q"]] as const) {
		const spec = parseTrySpec(JSON.stringify({
			unkernel: 1,
			name: "tool",
			install: { aarch64: { url: `https://example.com/${file}`, sha256: sha, bin: "bin/tool" } },
			setup: ["tool --version"],
		}));
		const app = trySpecApp(spec);
		const script = (app.files as Record<string, { content: string }>)["install-download.sh"]!.content;
		assert.match(script, new RegExp(tool));
		if (file.endsWith(".zip")) assert.deepEqual(app.packages, { alpine: ["unzip"] });
	}
});


test("generated bare-binary installer verifies the hash and installs atomically", () => {
	const dir = path.join(tmpdir(), `kw-try-test-${process.pid}`);
	rmSync(dir, { recursive: true, force: true });
	mkdirSync(dir, { recursive: true });
	try {
		const payload = new TextEncoder().encode("#!/bin/sh\necho ok\n");
		const digest = createHash("sha256").update(payload).digest("hex");
		const spec = parseTrySpec(JSON.stringify({ unkernel: 1, name: "tool", install: { aarch64: { url: "https://example.com/tool", sha256: digest } } }));
		const app = trySpecApp(spec);
		writeFileSync(path.join(dir, "download.bin"), payload);
		writeFileSync(path.join(dir, "install-download.sh"), (app.files as Record<string, { content: string }>)["install-download.sh"]!.content);
		chmodSync(path.join(dir, "install-download.sh"), 0o755);
		execFileSync(path.join(dir, "install-download.sh"), { cwd: dir, env: { ...process.env, HOME: dir }, stdio: "pipe" });
		assert.equal(readFileSync(path.join(dir, ".local/bin/tool"), "utf8"), "#!/bin/sh\necho ok\n");
		writeFileSync(path.join(dir, "download.bin"), "corrupt");
		assert.throws(() => execFileSync(path.join(dir, "install-download.sh"), { cwd: dir, env: { ...process.env, HOME: dir }, stdio: "pipe" }));
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("resolves gh and https try parameters to spec URLs", () => {
	assert.equal(trySpecUrl("gh:owner/repo"), "https://raw.githubusercontent.com/owner/repo/HEAD/unkernel.json");
	assert.equal(trySpecUrl("gh:owner/repo@v1.2.0"), "https://raw.githubusercontent.com/owner/repo/v1.2.0/unkernel.json");
	assert.equal(trySpecUrl("gh:owner/repo@feature/test"), "https://raw.githubusercontent.com/owner/repo/feature/test/unkernel.json");
	assert.equal(trySpecUrl("https://example.com/spec.json"), "https://example.com/spec.json");
	assert.throws(() => trySpecUrl("http://example.com/spec.json"), /https/);
	assert.throws(() => trySpecUrl("gh:owner/repo@../main"), /\.\./);
});

test("falls back to x86_64 or riscv64 for qemu-user and warns in the installer", () => {
	for (const arch of ["x86_64", "riscv64"] as const) {
		const spec = parseTrySpec(JSON.stringify({
			unkernel: 1,
			name: "rg",
			install: { [arch]: { url: "https://example.com/rg", sha256: sha } },
			try: ["rg --version"],
		}));
		assert.equal(spec.install?.arch, arch);
		const app = trySpecApp(spec);
		const script = (app.files as Record<string, { content: string }>)["install-download.sh"]!.content;
		assert.match(script, /qemu-user/);
		assert.match(trySpecSummary(spec, "https://example.com/spec"), new RegExp(`Download \\(${arch}\\)`));
	}
});

test("rejects unsafe or unsupported specs fail-closed", () => {
	const bads = [
		{ unkernel: 2, name: "x", setup: ["true"] },
		{ unkernel: 1, name: "../x", setup: ["true"] },
		{ unkernel: 1, name: "x" },
		{ unkernel: 1, name: "x", packages: ["bad name"], setup: ["true"] },
		{ unkernel: 1, name: "x", install: { aarch64: { url: "http://example.com/x", sha256: sha } } },
		{ unkernel: 1, name: "x", install: { aarch64: { url: "https://example.com/x", sha256: sha.toUpperCase() } } },
		{ unkernel: 1, name: "x", install: { aarch64: { url: "https://example.com/x.tgz", sha256: sha, bin: "../x" } } },
	];
	for (const one of bads) assert.throws(() => parseTrySpec(JSON.stringify(one)), /./, JSON.stringify(one));
});
