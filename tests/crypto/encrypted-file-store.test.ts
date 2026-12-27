/**
 * Regression tests for EncryptedFileStore corruption handling.
 *
 * Security fix under test: a backing file that exists but cannot be read must
 * make every access THROW and must stay in place. Returning an empty store
 * silently disables TOTP 2FA. Only a missing file is an empty store.
 */

import { createCipheriv, randomBytes, scryptSync } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { EncryptedFileStore } from "../../src/crypto/encrypted-file-store.js";

const KEY = "test-encryption-key-at-least-32-chars-long"; // gitleaks:allow -- fake test passphrase, not a real secret
const isRoot = typeof process.getuid === "function" && process.getuid() === 0;

describe("EncryptedFileStore", () => {
	let tempDir: string;
	let filePath: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-encfs-"));
		filePath = path.join(tempDir, "secrets.json");
	});

	afterEach(() => {
		// Restore perms first so a permission-test failure can still be cleaned up.
		try {
			fs.chmodSync(tempDir, 0o700);
		} catch {
			// best effort
		}
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	it("round-trips a stored secret through a fresh instance over the same file", () => {
		const writer = new EncryptedFileStore(filePath, KEY);
		writer.store("totp:alice", "JBSWY3DPEHPK3PXP");

		// A brand new instance reading the same file (simulates a process restart)
		// must decrypt and return the value it never held in memory.
		const reader = new EncryptedFileStore(filePath, KEY);
		expect(reader.get("totp:alice")).toBe("JBSWY3DPEHPK3PXP");
		expect(reader.has("totp:alice")).toBe(true);
		expect(reader.get("totp:missing")).toBeNull();
	});

	it("throws on a corrupt file and leaves its bytes in place", () => {
		new EncryptedFileStore(filePath, KEY).store("totp:alice", "JBSWY3DPEHPK3PXP");
		const truncated = fs.readFileSync(filePath, "utf8").slice(0, -20);
		fs.writeFileSync(filePath, truncated);

		const store = new EncryptedFileStore(filePath, KEY);
		expect(() => store.has("totp:alice")).toThrow(`Encrypted file ${filePath} is unreadable`);
		expect(() => store.get("totp:alice")).toThrow(/restore it from a backup/);
		expect(() => store.store("totp:bob", "GEZDGNBVGY3TQOJQ")).toThrow(/unreadable/);
		expect(() => store.delete("totp:alice")).toThrow(/unreadable/);

		expect(fs.readdirSync(tempDir)).toEqual([path.basename(filePath)]);
		expect(fs.readFileSync(filePath, "utf8")).toBe(truncated);
	});

	it("throws on structurally-valid-but-wrong-shape JSON and leaves it in place", () => {
		for (const shape of ["{}", JSON.stringify({ salt: "" }), JSON.stringify({ salt: "x" })]) {
			fs.writeFileSync(filePath, shape);

			const store = new EncryptedFileStore(filePath, KEY);
			expect(() => store.has("anything"), `shape ${shape}`).toThrow(/unreadable/);

			expect(fs.readdirSync(tempDir)).toEqual([path.basename(filePath)]);
			expect(fs.readFileSync(filePath, "utf8")).toBe(shape);
		}
	});

	it.skipIf(isRoot)("throws when permissions hide a valid file, then recovers", () => {
		const store = new EncryptedFileStore(filePath, KEY);
		store.store("totp:alice", "JBSWY3DPEHPK3PXP");

		fs.chmodSync(tempDir, 0o000);
		expect(() => store.has("totp:alice")).toThrow(/EACCES/);
		fs.chmodSync(tempDir, 0o700);

		fs.chmodSync(filePath, 0o000);
		expect(() => store.has("totp:alice")).toThrow(/EACCES/);
		fs.chmodSync(filePath, 0o600);

		expect(store.get("totp:alice")).toBe("JBSWY3DPEHPK3PXP");
	});

	it("writes v2 AAD-bound entries and rejects cross-key swap and v1 downgrade", () => {
		const store = new EncryptedFileStore(filePath, KEY);
		store.store("totp:alice", "ALICE_SECRET");
		store.store("totp:bob", "BOB_SECRET");

		const raw = JSON.parse(fs.readFileSync(filePath, "utf8")) as {
			salt: string;
			secrets: Record<string, { v?: number; iv: string; data: string; tag: string }>;
		};
		expect(raw.secrets["totp:alice"]?.v).toBe(2);
		expect(raw.secrets["totp:bob"]?.v).toBe(2);

		// Swapping alice's ciphertext into bob's slot must fail AAD authentication
		const swapped = structuredClone(raw);
		swapped.secrets["totp:bob"] = swapped.secrets["totp:alice"];
		fs.writeFileSync(filePath, JSON.stringify(swapped, null, 2), "utf8");
		expect(new EncryptedFileStore(filePath, KEY).get("totp:bob")).toBeNull();

		// Stripping v: 2 (downgrade attempt) must fail GCM authentication
		const downgraded = structuredClone(raw);
		delete downgraded.secrets["totp:alice"].v;
		fs.writeFileSync(filePath, JSON.stringify(downgraded, null, 2), "utf8");
		expect(new EncryptedFileStore(filePath, KEY).get("totp:alice")).toBeNull();
	});

	it("transparently reads legacy v1 entries and upgrades them to v2 on write", () => {
		const salt = randomBytes(16);
		const derived = scryptSync(KEY, salt, 32);
		const iv = randomBytes(12);
		const cipher = createCipheriv("aes-256-gcm", derived, iv);
		const data = Buffer.concat([cipher.update("LEGACY_TOTP_SECRET", "utf8"), cipher.final()]);

		fs.writeFileSync(
			filePath,
			JSON.stringify({
				salt: salt.toString("base64"),
				secrets: {
					"totp:legacy": {
						iv: iv.toString("base64"),
						data: data.toString("base64"),
						tag: cipher.getAuthTag().toString("base64"),
					},
				},
			}),
			"utf8",
		);

		const store = new EncryptedFileStore(filePath, KEY);
		expect(store.get("totp:legacy")).toBe("LEGACY_TOTP_SECRET");

		// Re-storing upgrades entry to v2
		store.store("totp:legacy", "UPGRADED_TOTP_SECRET");
		const updated = JSON.parse(fs.readFileSync(filePath, "utf8")) as {
			secrets: Record<string, { v?: number }>;
		};
		expect(updated.secrets["totp:legacy"]?.v).toBe(2);
		expect(new EncryptedFileStore(filePath, KEY).get("totp:legacy")).toBe("UPGRADED_TOTP_SECRET");
	});

	it("blocks prototype-polluting keys and Object.prototype lookups", () => {
		const store = new EncryptedFileStore(filePath, KEY);

		// Empty store must not report Object.prototype properties as existing secrets
		expect(store.has("toString")).toBe(false);
		expect(store.get("toString")).toBeNull();
		expect(store.delete("toString")).toBe(false);
		expect(store.has("constructor")).toBe(false);
		expect(store.has("__proto__")).toBe(false);
		expect(store.has("prototype")).toBe(false);

		// Writing forbidden prototype keys must fail closed
		for (const forbidden of ["__proto__", "constructor", "prototype", ""]) {
			expect(() => store.store(forbidden, "evil")).toThrow("Invalid secret key");
			expect(store.get(forbidden)).toBeNull();
			expect(store.delete(forbidden)).toBe(false);
		}
	});
});
