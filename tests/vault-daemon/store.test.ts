/**
 * Tests for vault store encryption and persistence.
 */

import { createCipheriv, randomBytes, scryptSync } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { resetVaultStore, VaultStore } from "../../src/vault-daemon/store.js";

const TEST_DIR = join(process.cwd(), ".test-vault");
const TEST_FILE = join(TEST_DIR, "vault.json");
const TEST_KEY = "test-encryption-key-at-least-32-chars";

describe("VaultStore", () => {
	beforeEach(() => {
		// Clean up and create test directory
		try {
			rmSync(TEST_DIR, { recursive: true });
		} catch {
			// Ignore if doesn't exist
		}
		mkdirSync(TEST_DIR, { recursive: true });
		resetVaultStore();
	});

	afterEach(() => {
		resetVaultStore();
		try {
			rmSync(TEST_DIR, { recursive: true });
		} catch {
			// Ignore
		}
	});

	it("should store and retrieve a bearer credential", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store("http", "api.openai.com", {
			type: "bearer",
			token: "sk-secret-token-12345",
		});

		const entry = await store.get("http", "api.openai.com");

		expect(entry).not.toBeNull();
		expect(entry?.protocol).toBe("http");
		expect(entry?.target).toBe("api.openai.com");
		expect(entry?.credential.type).toBe("bearer");
		expect((entry?.credential as { token: string }).token).toBe("sk-secret-token-12345");
	});

	it("should store and retrieve an api-key credential", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store("http", "api.anthropic.com", {
			type: "api-key",
			token: "sk-ant-api-key",
			header: "x-api-key",
		});

		const entry = await store.get("http", "api.anthropic.com");

		expect(entry).not.toBeNull();
		expect(entry?.credential.type).toBe("api-key");
		const cred = entry?.credential as { token: string; header: string };
		expect(cred.token).toBe("sk-ant-api-key");
		expect(cred.header).toBe("x-api-key");
	});

	it("should return null for non-existent credential", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		const entry = await store.get("http", "nonexistent.com");
		expect(entry).toBeNull();
	});

	it("should delete a credential", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store("http", "api.example.com", {
			type: "bearer",
			token: "test-token",
		});

		// Verify it exists
		expect(await store.has("http", "api.example.com")).toBe(true);

		// Delete it
		const deleted = await store.delete("http", "api.example.com");
		expect(deleted).toBe(true);

		// Verify it's gone
		expect(await store.has("http", "api.example.com")).toBe(false);
		expect(await store.get("http", "api.example.com")).toBeNull();
	});

	it("should list credentials without exposing secrets", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store(
			"http",
			"api.openai.com",
			{ type: "bearer", token: "secret-1" },
			{ label: "OpenAI API" },
		);
		await store.store(
			"http",
			"api.github.com",
			{ type: "bearer", token: "secret-2" },
			{ label: "GitHub API" },
		);

		const entries = await store.list();

		expect(entries).toHaveLength(2);

		// List should not expose tokens
		const openai = entries.find((e) => e.target === "api.openai.com");
		expect(openai).toBeDefined();
		expect(openai?.credentialType).toBe("bearer");
		expect(openai?.label).toBe("OpenAI API");
		expect((openai as Record<string, unknown>).token).toBeUndefined();
	});

	it("should filter list by protocol", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store("http", "api.example.com", { type: "bearer", token: "t1" });
		await store.store("postgres", "db.example.com:5432", {
			type: "db",
			username: "admin",
			password: "pass",
		});

		const httpOnly = await store.list("http");
		expect(httpOnly).toHaveLength(1);
		expect(httpOnly[0].protocol).toBe("http");

		const postgresOnly = await store.list("postgres");
		expect(postgresOnly).toHaveLength(1);
		expect(postgresOnly[0].protocol).toBe("postgres");
	});

	it("should persist and survive store recreation", async () => {
		const store1 = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store1.store("http", "api.test.com", {
			type: "bearer",
			token: "persistent-token",
		});

		// Create a new store instance (simulating process restart)
		resetVaultStore();
		const store2 = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		const entry = await store2.get("http", "api.test.com");
		expect(entry).not.toBeNull();
		expect((entry?.credential as { token: string }).token).toBe("persistent-token");
	});

	it("should fail with wrong encryption key", async () => {
		const store1 = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store1.store("http", "api.test.com", {
			type: "bearer",
			token: "secret",
		});

		// Create a new store with different key
		resetVaultStore();
		const store2 = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: "wrong-key-that-is-at-least-32-chars",
		});

		// Should return null (decryption fails)
		const entry = await store2.get("http", "api.test.com");
		expect(entry).toBeNull();
	});

	it("should set file permissions to 0600", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store("http", "api.test.com", {
			type: "bearer",
			token: "test",
		});

		const stats = statSync(TEST_FILE);
		const mode = stats.mode & 0o777;
		expect(mode).toBe(0o600);
	});

	it("should store oauth2 credentials", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store("http", "api.google.com", {
			type: "oauth2",
			clientId: "client-123",
			clientSecret: "secret-456",
			refreshToken: "refresh-789",
			tokenEndpoint: "https://oauth2.googleapis.com/token",
			scope: "email profile",
		});

		const entry = await store.get("http", "api.google.com");
		expect(entry).not.toBeNull();
		expect(entry?.credential.type).toBe("oauth2");

		const cred = entry?.credential as {
			clientId: string;
			clientSecret: string;
			refreshToken: string;
		};
		expect(cred.clientId).toBe("client-123");
		expect(cred.clientSecret).toBe("secret-456");
		expect(cred.refreshToken).toBe("refresh-789");
	});

	it("should store with optional metadata", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store(
			"http",
			"api.limited.com",
			{ type: "bearer", token: "test" },
			{
				label: "Rate Limited API",
				allowedPaths: ["^/v1/safe/.*", "^/v2/also-safe/.*"],
				rateLimitPerMinute: 60,
			},
		);

		const entry = await store.get("http", "api.limited.com");
		expect(entry?.label).toBe("Rate Limited API");
		expect(entry?.allowedPaths).toEqual(["^/v1/safe/.*", "^/v2/also-safe/.*"]);
		expect(entry?.rateLimitPerMinute).toBe(60);
	});

	it("should round-trip the optional scheme override", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});

		await store.store(
			"http",
			"local-service.lan:8080",
			{ type: "query", param: "apikey", token: "test-token" },
			{ scheme: "http" },
		);

		const entry = await store.get("http", "local-service.lan:8080");
		expect(entry?.scheme).toBe("http");
	});

	it("fails closed on corrupted vault.json without overwriting or returning empty vault", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});
		await store.store("http", "api.keep.com", { type: "bearer", token: "must-not-vanish" });

		// Corrupt vault.json
		const corruptBytes = "{ not valid json !!!";
		writeFileSync(TEST_FILE, corruptBytes, "utf8");

		const reader = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});
		await expect(reader.get("http", "api.keep.com")).rejects.toThrow(/Vault file corrupted/i);
		await expect(
			reader.store("http", "api.new.com", { type: "bearer", token: "should-not-overwrite" }),
		).rejects.toThrow(/Vault file corrupted/i);

		// Original corrupt file must remain intact on disk for manual recovery
		expect(readFileSync(TEST_FILE, "utf8")).toBe(corruptBytes);
	});

	it("binds AES-256-GCM AAD (v2) to storage key and salt, preventing cross-key swap and downgrade", async () => {
		const store = new VaultStore({
			filePath: TEST_FILE,
			encryptionKey: TEST_KEY,
		});
		await store.store("http", "api.alpha.com", { type: "bearer", token: "alpha-secret" });
		await store.store("http", "api.beta.com", { type: "bearer", token: "beta-secret" });

		const raw = JSON.parse(readFileSync(TEST_FILE, "utf8")) as {
			version: number;
			salt: string;
			entries: Record<string, { v?: number; iv: string; data: string; tag: string }>;
		};
		expect(raw.entries["http:api.alpha.com"]?.v).toBe(2);
		expect(raw.entries["http:api.beta.com"]?.v).toBe(2);

		// 1. Cross-key swap of v2 ciphertext must fail AAD authentication
		const swapped = structuredClone(raw);
		swapped.entries["http:api.beta.com"] = swapped.entries["http:api.alpha.com"];
		writeFileSync(TEST_FILE, JSON.stringify(swapped, null, 2), "utf8");

		const swappedStore = new VaultStore({ filePath: TEST_FILE, encryptionKey: TEST_KEY });
		expect(await swappedStore.get("http", "api.beta.com")).toBeNull();

		// 2. Downgrade attack (stripping v: 2) must fail GCM authentication
		const downgraded = structuredClone(raw);
		delete downgraded.entries["http:api.alpha.com"].v;
		writeFileSync(TEST_FILE, JSON.stringify(downgraded, null, 2), "utf8");

		const downgradedStore = new VaultStore({ filePath: TEST_FILE, encryptionKey: TEST_KEY });
		expect(await downgradedStore.get("http", "api.alpha.com")).toBeNull();
	});

	it("reads legacy v1 entries transparently, rejects v1 cross-key swap, and upgrades to v2 on write", async () => {
		// Construct a genuine legacy v1 vault file (no `v` field, no AAD)
		const salt = randomBytes(16);
		const saltB64 = salt.toString("base64");
		const key = scryptSync(TEST_KEY, salt, 32);
		const encryptV1 = (plaintext: string) => {
			const iv = randomBytes(12);
			const cipher = createCipheriv("aes-256-gcm", key, iv);
			const data = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
			return {
				iv: iv.toString("base64"),
				data: data.toString("base64"),
				tag: cipher.getAuthTag().toString("base64"),
			};
		};

		const legacyEntry = {
			protocol: "http",
			target: "api.legacy.com",
			credential: { type: "bearer", token: "legacy-token-123" },
			createdAt: new Date().toISOString(),
		};
		const legacyCiphertext = encryptV1(JSON.stringify(legacyEntry));

		writeFileSync(
			TEST_FILE,
			JSON.stringify(
				{
					version: 1,
					salt: saltB64,
					entries: {
						"http:api.legacy.com": legacyCiphertext,
						// Swapped copy placed under a different target key
						"http:api.imposter.com": legacyCiphertext,
					},
				},
				null,
				2,
			),
			"utf8",
		);

		const store = new VaultStore({ filePath: TEST_FILE, encryptionKey: TEST_KEY });

		// Genuine v1 entry reads transparently
		const entry = await store.get("http", "api.legacy.com");
		expect(entry).not.toBeNull();
		expect(entry?.credential.type === "bearer" && entry.credential.token).toBe("legacy-token-123");

		// Cross-key swapped v1 entry is rejected by protocol/target assertion
		expect(await store.get("http", "api.imposter.com")).toBeNull();

		// Writing upgrades the entry to v2 with AAD binding
		await store.store("http", "api.legacy.com", { type: "bearer", token: "upgraded-token-456" });
		const upgradedRaw = JSON.parse(readFileSync(TEST_FILE, "utf8")) as {
			entries: Record<string, { v?: number }>;
		};
		expect(upgradedRaw.entries["http:api.legacy.com"]?.v).toBe(2);
	});

	it("enforces atomic CAS on rotateOAuth2RefreshToken using previous refreshToken", async () => {
		const store = new VaultStore({ filePath: TEST_FILE, encryptionKey: TEST_KEY });
		await store.store("http", "openai-codex", {
			type: "oauth2",
			clientId: "cid",
			clientSecret: "csec",
			refreshToken: "rt-1",
			tokenEndpoint: "https://auth.openai.com/oauth/token",
		});

		// Stale expected refreshToken must be rejected (returns false, no overwrite)
		const staleResult = await store.rotateOAuth2RefreshToken(
			"http",
			"openai-codex",
			{ clientId: "cid", clientSecret: "csec", refreshToken: "rt-0" },
			"rt-bad",
		);
		expect(staleResult).toBe(false);

		// Matching expected refreshToken succeeds
		const okResult = await store.rotateOAuth2RefreshToken(
			"http",
			"openai-codex",
			{ clientId: "cid", clientSecret: "csec", refreshToken: "rt-1" },
			"rt-2",
		);
		expect(okResult).toBe(true);

		// Replaying the same rotation with old refreshToken fails CAS
		const replayResult = await store.rotateOAuth2RefreshToken(
			"http",
			"openai-codex",
			{ clientId: "cid", clientSecret: "csec", refreshToken: "rt-1" },
			"rt-3",
		);
		expect(replayResult).toBe(false);

		const entry = await store.get("http", "openai-codex");
		expect(entry?.credential.type === "oauth2" && entry.credential.refreshToken).toBe("rt-2");
	});
});
