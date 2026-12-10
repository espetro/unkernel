// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The browser time zone's safe kernel-command-line form (web/src/timezone.ts).
import test from "node:test";
import assert from "node:assert/strict";
import { hostTimeZone, timeZoneCmdline, validTimeZoneName } from "../web/src/timezone.ts";

test("validTimeZoneName: IANA paths, no traversal or command-line whitespace", () => {
	for (const zone of ["UTC", "Etc/UTC", "Europe/Madrid", "America/Argentina/Buenos_Aires", "Etc/GMT+1"]) assert.equal(validTimeZoneName(zone), true, zone);
	for (const zone of ["", "/UTC", "../UTC", "Europe/../UTC", "Europe/Madrid now", "Europe\\Madrid", "UTC\nreboot"]) assert.equal(validTimeZoneName(zone), false, zone);
});

test("timeZoneCmdline appends the zone unless the command line already has one", () => {
	assert.equal(timeZoneCmdline("console=hvc0 rdinit=/init", "Europe/Madrid"), "console=hvc0 rdinit=/init kw.tz=Europe/Madrid");
	assert.equal(timeZoneCmdline("console=hvc0 kw.tz=Etc/UTC", "Europe/Madrid"), "console=hvc0 kw.tz=Etc/UTC");
	assert.equal(timeZoneCmdline("console=hvc0", null), "console=hvc0");
	assert.equal(timeZoneCmdline("console=hvc0", "../UTC"), "console=hvc0");
});

test("hostTimeZone is the browser's valid IANA name or null", () => {
	const host = hostTimeZone();
	if (host !== null) assert.equal(validTimeZoneName(host), true);
});
