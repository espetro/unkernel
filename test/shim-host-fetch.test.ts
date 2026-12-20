// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The first-use install shim's optional kwshimfetchgz hook, with fake download
// commands and no kernel or network.
//
//   node --test test/shim-host-fetch.test.ts

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kw-shim-host-fetch-"));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const pkg = path.join(tmp, "pkg");
fs.mkdirSync(pkg);
fs.copyFileSync("/bin/true", path.join(pkg, "fx"));
fs.chmodSync(path.join(pkg, "fx"), 0o755);
const tar = path.join(tmp, "fx.tar");
execFileSync("/usr/bin/tar", ["-cf", tar, "fx"], { cwd: pkg });
const tarball = path.join(tmp, "fx.tar.gz");
execFileSync("/usr/bin/tar", ["-czf", tarball, "fx"], { cwd: pkg });

const shimDir = path.join(tmp, "shim");
fs.mkdirSync(shimDir);
const shim = path.join(shimDir, "fx");
fs.copyFileSync(new URL("../guest/base/rootfs/usr/lib/kw/shim", import.meta.url).pathname, shim);
fs.chmodSync(shim, 0o755);

function fakeCommand(dir: string, name: "kwshimfetchgz" | "wget", countFile: string, fail: boolean): void {
	const output = name === "kwshimfetchgz" ? tar : tarball;
	fs.writeFileSync(path.join(dir, name), `#!/bin/sh
n=0
[ -f "${countFile}" ] && n=$(cat "${countFile}")
n=$((n + 1))
echo "$n" > "${countFile}"
${fail ? "exit 1\n" : ""}cat "${output}"
`);
	fs.chmodSync(path.join(dir, name), 0o755);
}

function fixture(name: string, commands: Array<"kwshimfetchgz" | "wget">, fail?: "kwshimfetchgz" | "wget") {
	const bin = path.join(tmp, `bin-${name}`);
	const home = path.join(tmp, `home-${name}`);
	fs.mkdirSync(bin, { recursive: true });
	fs.mkdirSync(home, { recursive: true });
	const counts = {
		kwshimfetchgz: path.join(tmp, `count-host-${name}`),
		wget: path.join(tmp, `count-wget-${name}`),
	};
	for (const command of commands) fakeCommand(bin, command, counts[command], fail === command);
	return { bin, home, counts };
}

function count(file: string): number {
	return fs.existsSync(file) ? Number(fs.readFileSync(file, "utf8").trim()) : 0;
}

function run(fx: ReturnType<typeof fixture>) {
	return spawnSync("/usr/bin/bash", [shim], {
		encoding: "utf8",
		env: { ...process.env, HOME: fx.home, PATH: `${fx.bin}:/usr/bin:/bin`, KW_FX_VERSION: "v1.2.3", KW_SHIM_DOWNLOAD_ATTEMPTS: "1" },
	});
}

test("first-use shim prefers an explicit host gzip artifact fetch", () => {
	const fx = fixture("preferred", ["kwshimfetchgz", "wget"]);
	const result = run(fx);
	assert.equal(result.status, 0, result.stderr);
	assert.equal(count(fx.counts.kwshimfetchgz), 1);
	assert.equal(count(fx.counts.wget), 0);
	assert.ok(fs.existsSync(path.join(fx.home, ".local", "bin", "fx")));
});

test("first-use shim keeps compressed wget as the default", () => {
	const fx = fixture("default", ["wget"]);
	const result = run(fx);
	assert.equal(result.status, 0, result.stderr);
	assert.equal(count(fx.counts.wget), 1);
	assert.ok(fs.existsSync(path.join(fx.home, ".local", "bin", "fx")));
});

test("first-use shim falls back to the guest download after host artifact failure", () => {
	const fx = fixture("failure", ["kwshimfetchgz", "wget"], "kwshimfetchgz");
	const result = run(fx);
	assert.equal(result.status, 0, result.stderr);
	assert.equal(count(fx.counts.kwshimfetchgz), 1);
	assert.equal(count(fx.counts.wget), 1);
	assert.ok(fs.existsSync(path.join(fx.home, ".local", "bin", "fx")));
	assert.match(result.stderr, /host artifact fetch failed; trying the guest download/);
});

test("first-use shim reports download failure when host and guest fetches fail", () => {
	const fx = fixture("both-fail", ["kwshimfetchgz", "wget"], "kwshimfetchgz");
	fs.writeFileSync(path.join(fx.bin, "wget"), `#!/bin/sh
n=0
[ -f "${fx.counts.wget}" ] && n=$(cat "${fx.counts.wget}")
n=$((n + 1))
echo "$n" > "${fx.counts.wget}"
exit 1
`);
	fs.chmodSync(path.join(fx.bin, "wget"), 0o755);
	const result = run(fx);
	assert.equal(result.status, 127);
	assert.equal(count(fx.counts.kwshimfetchgz), 2);
	assert.equal(count(fx.counts.wget), 2);
	assert.match(result.stderr, /download failed; retrying \(2\/2\)/);
	assert.match(result.stderr, /download failed: https:\/\/releases\.fx\.sh\//);
});
