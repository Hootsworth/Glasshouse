import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { test } from "node:test";
import { S3ObjectStore } from "../src/vault/s3-object-store.ts";
import { buildAssetObjectKey, ObjectStoreError } from "../src/vault/types.ts";

test("S3ObjectStore signs SigV4 requests, enforces SSE and immutability, and handles CRUD", async () => {
  const captured: Array<{ url: string; method: string; headers: Record<string, string>; body?: Uint8Array }> = [];
  const stored = new Map<string, Buffer>();
  const fixedNow = new Date("2026-11-21T10:30:00.000Z");

  const secretKey = "mock-s3-secret-key-for-unit-tests";
  const sessionToken = "mock-s3-session-token-12345";
  const store = new S3ObjectStore({
    endpoint: "https://s3.us-east-1.amazonaws.com",
    bucket: "glasshouse-vault-dev",
    region: "us-east-1",
    keyPrefix: "env-dev",
    serverSideEncryption: {
      mode: "aws:kms",
      kmsKeyId: "arn:aws:kms:us-east-1:123456789012:key/test-key",
    },
    getCredentials: async () => ({
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      secretAccessKey: secretKey,
      sessionToken,
    }),
    now: () => fixedNow,
    fetcher: async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const body = init?.body ? Buffer.from(init.body as Uint8Array) : undefined;
      captured.push({ url, method, headers, ...(body === undefined ? {} : { body }) });

      if (method === "PUT") {
        if (stored.has(url) && headers["if-none-match"] === "*") {
          return new Response("PreconditionFailed", { status: 412 });
        }
        stored.set(url, body ?? Buffer.alloc(0));
        return new Response(null, { status: 200 });
      }
      if (method === "HEAD") {
        return new Response(null, { status: stored.has(url) ? 200 : 404 });
      }
      if (method === "GET") {
        const existing = stored.get(url);
        if (!existing) return new Response(null, { status: 404 });
        return new Response(new Uint8Array(existing), { status: 200 });
      }
      if (method === "DELETE") {
        if (!stored.has(url)) return new Response(null, { status: 404 });
        stored.delete(url);
        return new Response(null, { status: 204 });
      }
      return new Response(null, { status: 405 });
    },
  });

  const objectKey = buildAssetObjectKey("org-1", "project-1", "asset-1", 1);
  const ciphertext = Buffer.from("ciphertext-payload-bytes", "utf8");
  await store.put(objectKey, ciphertext);

  const putReq = captured[0]!;
  assert.equal(
    putReq.url,
    "https://s3.us-east-1.amazonaws.com/glasshouse-vault-dev/env-dev/orgs/org-1/projects/project-1/assets/asset-1/v1.enc",
  );
  assert.equal(putReq.headers["if-none-match"], "*");
  assert.equal(putReq.headers["x-amz-server-side-encryption"], "aws:kms");
  assert.equal(
    putReq.headers["x-amz-server-side-encryption-aws-kms-key-id"],
    "arn:aws:kms:us-east-1:123456789012:key/test-key",
  );
  assert.equal(putReq.headers["x-amz-date"], "20261121T103000Z");
  assert.equal(putReq.headers["x-amz-security-token"], sessionToken);
  assert.equal(
    putReq.headers["x-amz-content-sha256"],
    createHash("sha256").update(ciphertext).digest("hex"),
  );
  assert.match(
    putReq.headers.authorization ?? "",
    /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20261121\/us-east-1\/s3\/aws4_request, SignedHeaders=.*, Signature=[0-9a-f]{64}$/,
  );

  // Independently verify the SigV4 signature matches AWS SigV4 calculation
  const signedHeadersMatch = /SignedHeaders=([^,]+), Signature=([0-9a-f]{64})/.exec(
    putReq.headers.authorization ?? "",
  );
  assert.ok(signedHeadersMatch);
  const signedList = signedHeadersMatch[1]!.split(";");
  const headerValues: Record<string, string> = {
    ...putReq.headers,
    host: "s3.us-east-1.amazonaws.com",
  };
  const canonicalHeaders = signedList.map((name) => `${name}:${headerValues[name]}\n`).join("");
  const canonicalRequest = [
    "PUT",
    "/glasshouse-vault-dev/env-dev/orgs/org-1/projects/project-1/assets/asset-1/v1.enc",
    "",
    canonicalHeaders + signedList.join(";"),
    putReq.headers["x-amz-content-sha256"]!,
  ].join("\n");
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    "20261121T103000Z",
    "20261121/us-east-1/s3/aws4_request",
    createHash("sha256").update(canonicalRequest).digest("hex"),
  ].join("\n");
  const kDate = createHmac("sha256", `AWS4${secretKey}`).update("20261121").digest();
  const kRegion = createHmac("sha256", kDate).update("us-east-1").digest();
  const kService = createHmac("sha256", kRegion).update("s3").digest();
  const kSigning = createHmac("sha256", kService).update("aws4_request").digest();
  const expectedSig = createHmac("sha256", kSigning).update(stringToSign).digest("hex");
  assert.equal(signedHeadersMatch[2], expectedSig);

  // Duplicate put fails closed with ObjectStoreError
  await assert.rejects(store.put(objectKey, ciphertext), /Object already exists/);

  assert.equal(await store.has(objectKey), true);
  assert.deepEqual(await store.get(objectKey), ciphertext);
  assert.equal(await store.delete(objectKey), true);
  assert.equal(await store.delete(objectKey), false);
  assert.equal(await store.has(objectKey), false);
  assert.equal(await store.get(objectKey), undefined);
});

test("S3ObjectStore validates config/keys and sanitizes credential and remote failures", async () => {
  assert.throws(
    () =>
      new S3ObjectStore({
        endpoint: "http://insecure.s3.example",
        bucket: "glasshouse-vault",
        region: "us-east-1",
        serverSideEncryption: { mode: "AES256" },
        getCredentials: async () => ({ accessKeyId: "id", secretAccessKey: "secret" }),
      }),
    ObjectStoreError,
  );
  assert.throws(
    () =>
      new S3ObjectStore({
        endpoint: "https://user:pass@s3.example",
        bucket: "glasshouse-vault",
        region: "us-east-1",
        serverSideEncryption: { mode: "AES256" },
        getCredentials: async () => ({ accessKeyId: "id", secretAccessKey: "secret" }),
      }),
    ObjectStoreError,
  );

  const failingS3 = new S3ObjectStore({
    endpoint: "https://s3.us-east-1.amazonaws.com",
    bucket: "glasshouse-vault",
    region: "us-east-1",
    serverSideEncryption: { mode: "AES256" },
    getCredentials: async () => ({
      accessKeyId: "SENSITIVE_ACCESS_KEY",
      secretAccessKey: "SENSITIVE_SECRET_KEY",
    }),
    fetcher: async () => new Response("SENSITIVE_S3_INTERNAL_BODY", { status: 500 }),
  });

  const validKey = buildAssetObjectKey("org-1", "project-1", "asset-1", 1);
  await assert.rejects(failingS3.get("../escape"), ObjectStoreError);
  await assert.rejects(failingS3.put(validKey, Buffer.from("abc")), (err: unknown) => {
    assert.ok(err instanceof ObjectStoreError);
    assert.match(err.message, /500/);
    assert.equal(err.message.includes("SENSITIVE"), false);
    return true;
  });
});
