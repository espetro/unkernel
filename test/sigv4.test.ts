// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Dependency-free SigV4 signing: the AWS documentation vector, object payload
// headers, strict input refusal and the fetch wrapper shape.
//
//   node --test test/sigv4.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { SigV4RequestSigner, sigV4Fetch } from "../js/core/sigv4.ts";

const ACCESS = "AKIDEXAMPLE";
const SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const NOW = new Date("2015-08-30T12:36:00Z");

function signer(service = "iam"): SigV4RequestSigner {
	return new SigV4RequestSigner({ accessKeyId: ACCESS, secretAccessKey: SECRET, region: "us-east-1", service, now: () => NOW });
}

test("the AWS documentation GET vector matches byte-for-byte", async () => {
	const out = await signer().signRequest("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", {
		headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
	});
	assert.equal(
		new Headers(out.headers).get("authorization"),
		"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
	);
});

test("the AWS S3 ranged GET vector matches byte-for-byte", async () => {
	const s3 = new SigV4RequestSigner({
		accessKeyId: "AKIAIOSFODNN7EXAMPLE",
		secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		region: "us-east-1",
		service: "s3",
		now: () => new Date("2013-05-24T00:00:00Z"),
	});
	const out = await s3.signRequest("https://examplebucket.s3.amazonaws.com/test.txt", { headers: { range: "bytes=0-9" } });
	assert.equal(
		new Headers(out.headers).get("authorization"),
		"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
	);
});


test("the AWS query canonicalization vectors match byte-for-byte", async () => {
	const vectors: Array<[string, string]> = [
		["/?Param1=value1", "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"],
		["/?-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197"],
		["/?ሴ=bar", "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04"],
		["/?Param1=value2&Param1=Value1", "eedbc4e291e521cf13422ffca22be7d2eb8146eecf653089df300a15b2382bd1"],
		["/?Param2=value2&Param1=value1", "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"],
		["/?Param1=value2&Param1=value1", "5772eed61e12b33fae39ee5e7012498b51d56abc0abb7c60486157bd471c4694"],
	];
	const awsService = new SigV4RequestSigner({ accessKeyId: ACCESS, secretAccessKey: SECRET, region: "us-east-1", service: "service", now: () => NOW });
	for (const [query, signature] of vectors) {
		const out = await awsService.signRequest(`https://example.amazonaws.com${query}`);
		assert.equal(new Headers(out.headers).get("authorization")?.match(/Signature=([0-9a-f]+)/)?.[1], signature);
	}
});


test("s3 object PUTs sign the payload hash and date", async () => {
	const out = await signer("s3").signRequest("https://example.s3.us-east-1.amazonaws.com/unkernel/chunks/ab/cd", { method: "PUT", body: new Uint8Array([1, 2, 3]) });
	const headers = new Headers(out.headers);
	assert.equal(headers.get("x-amz-content-sha256"), "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81");
	assert.equal(headers.get("x-amz-date"), "20150830T123600Z");
	assert.equal(
		headers.get("authorization"),
		"AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=bf47de21def30127a612f28ea98e5fe820d70acc5efe9a969c854debddfd2bdf",
	);
});

test("session tokens are signed and malformed input is refused", async () => {
	const withToken = new SigV4RequestSigner({ accessKeyId: ACCESS, secretAccessKey: SECRET, sessionToken: "session-token", region: "auto", now: () => NOW });
	const out = await withToken.signRequest("https://example.r2.cloudflarestorage.com/object", { method: "HEAD" });
	const headers = new Headers(out.headers);
	assert.equal(headers.get("x-amz-security-token"), "session-token");
	assert.match(headers.get("authorization") ?? "", /SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token/);
	assert.throws(() => new SigV4RequestSigner({ accessKeyId: "", secretAccessKey: SECRET, region: "auto" }), /accessKeyId/);
	assert.throws(() => new SigV4RequestSigner({ accessKeyId: ACCESS, secretAccessKey: SECRET, region: "bad region" }), /region/);
	await assert.rejects(signer().signRequest("not-a-url"), /absolute URL/);
	await assert.rejects(signer().signRequest("data:text/plain,x"), /http\(s\) URL/);
	await assert.rejects(signer().signRequest("https://example.com/", { body: new ReadableStream() }), /body must be/);
});

test("unsigned payloads avoid body hashing and require HTTPS", async () => {
	const unsigned = new SigV4RequestSigner({ accessKeyId: ACCESS, secretAccessKey: SECRET, region: "auto", unsignedPayload: true, now: () => NOW });
	const out = await unsigned.signRequest("https://example.r2.cloudflarestorage.com/object", { method: "PUT", body: new ReadableStream() });
	assert.equal(new Headers(out.headers).get("x-amz-content-sha256"), "UNSIGNED-PAYLOAD");
	await assert.rejects(unsigned.signRequest("http://example.com/object", { method: "PUT", body: new Uint8Array(1) }), /https URL/);
});


test("the fetch wrapper signs before delegating", async () => {
	const requests: string[] = [];
	const fetch = sigV4Fetch({ accessKeyId: ACCESS, secretAccessKey: SECRET, region: "auto", now: () => NOW }, async (_input, init) => {
		requests.push(new Headers(init?.headers).get("authorization") ?? "");
		return new Response(null, { status: 200 });
	});
	const response = await fetch("https://example.r2.cloudflarestorage.com/object");
	assert.equal(response.status, 200);
	assert.match(requests[0] ?? "", /^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/20150830\/auto\/s3\/aws4_request, /);
});
