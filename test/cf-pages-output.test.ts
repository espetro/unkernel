// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Structural checks for a Cloudflare Pages build output. These need
// `pnpm cf-pages-build` first and skip cleanly before one, like the
// kernel-artifact tests.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const dist = new URL("../web/dist/", import.meta.url).pathname;
const built = existsSync(join(dist, "_routes.json")) && existsSync(join(dist, "_worker.js", "index.js"));

function walk(dir: string, prefix = ""): string[] {
	const out: string[] = [];
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
		const file = join(dir, entry.name);
		if (entry.isDirectory()) out.push(...walk(file, rel));
		else if (entry.isFile()) out.push(rel);
	}
	return out;
}

test("cloudflare pages output keeps distro files static and immutable", { skip: !built }, () => {
	const routes = JSON.parse(readFileSync(join(dist, "_routes.json"), "utf8")) as { exclude?: string[] };
	assert.ok(routes.exclude?.includes("/assets/*"));
	assert.ok(routes.exclude?.includes("/distros/*"));
	const headers = readFileSync(join(dist, "_headers"), "utf8");
	const distro = /^\/distros\/\*\n((?:  .+\n)+)/im.exec(headers)?.[1] ?? "";
	assert.match(distro, /cache-control: public, max-age=31536000, immutable/);
	assert.match(distro, /cross-origin-resource-policy: same-origin/);
});

test("cloudflare pages output embeds kernels and renderers without oversized files", { skip: !built }, () => {
	const files = walk(dist);
	for (const file of files) assert.ok(statSync(join(dist, file)).size < 25 * 1024 * 1024, `${file} exceeds the Pages 25 MiB file limit`);
	const assets = files.filter((file) => file.startsWith("assets/") && !/\.(br|gz|zst)$/.test(file));
	const kernel = assets.find((file) => /^assets\/unkernel-[^/]+\.wasm$/.test(file));
	const smp = assets.find((file) => /^assets\/unkernel-smp-[^/]+\.wasm$/.test(file));
	const vk = assets.find((file) => /^assets\/kwvk-naga-[^/]+\.wasm$/.test(file));
	assert.ok(kernel, "no embedded UP kernel asset");
	assert.ok(smp, "no embedded SMP kernel asset");
	assert.ok(vk, "no embedded Vulkan translator asset");
	for (const file of [kernel!, smp!, vk!]) assert.deepEqual([...readFileSync(join(dist, file)).subarray(0, 2)], [0x1f, 0x8b], `${file} should carry the release's gzip payload`);
	assert.ok(assets.some((file) => /^assets\/virgl-[0-9a-f]{16}\/virgl\.mjs$/.test(file)), "no embedded GL module");
	assert.ok(assets.some((file) => /^assets\/virgl-[0-9a-f]{16}\/virgl\.wasm$/.test(file)), "no embedded GL wasm");
	const scripts = files.filter((file) => file.endsWith(".js")).map((file) => readFileSync(join(dist, file), "utf8"));
	assert.ok(scripts.some((text) => text.includes(`/${kernel!}`)), "the page does not reference the embedded UP kernel");
	assert.ok(scripts.some((text) => text.includes(`/${smp!}`)), "the page does not reference the embedded SMP kernel");
	assert.ok(scripts.some((text) => text.includes("debian.erofs") && text.includes("alpine.erofs")), "the page does not keep both distro images on the lazy release mirror");
});
