import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { consumeLinkCode, generateLinkCode } from "../../src/security/linking.js";
import {
	checkTOTPAuthGate,
	consumePendingTOTPMessage,
	savePendingTOTPMessage,
} from "../../src/security/totp-auth-gate.js";
import { closeDb, resetDatabase } from "../../src/storage/db.js";
import { getTOTPClient, resetTOTPClient } from "../../src/totp-client/client.js";
import { startServer } from "../../src/totp-daemon/server.js";

const ORIGINAL_DATA_DIR = process.env.TELCLAUDE_DATA_DIR;

describe("TOTP auth gate pending message replay", () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-totp-auth-gate-"));
		process.env.TELCLAUDE_DATA_DIR = tempDir;
		resetDatabase();
	});

	afterEach(() => {
		closeDb();
		fs.rmSync(tempDir, { recursive: true, force: true });
		if (ORIGINAL_DATA_DIR === undefined) {
			delete process.env.TELCLAUDE_DATA_DIR;
		} else {
			process.env.TELCLAUDE_DATA_DIR = ORIGINAL_DATA_DIR;
		}
	});

	it("preserves the original Telegram sender and thread while awaiting verification", () => {
		savePendingTOTPMessage({
			chatId: 123,
			messageId: "msg-original",
			body: "continue the original request",
			username: "alice",
			senderId: 456,
			messageThreadId: 789,
		});

		const pending = consumePendingTOTPMessage(123);

		expect(pending).toMatchObject({
			chatId: 123,
			messageId: "msg-original",
			body: "continue the original request",
			username: "alice",
			senderId: 456,
			messageThreadId: 789,
		});
		expect(consumePendingTOTPMessage(123)).toBeNull();
	});
});

describe("TOTP auth gate with a damaged secrets file", () => {
	it("blocks the message and leaves the file in place", async () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-totp-damaged-"));
		const socketPath = path.join(dir, "totp.sock");
		const secretsPath = path.join(dir, "totp-secrets.json");
		vi.stubEnv("TELCLAUDE_DATA_DIR", dir);
		vi.stubEnv("TELCLAUDE_TOTP_SOCKET", socketPath);
		vi.stubEnv("TOTP_STORAGE_BACKEND", "file");
		vi.stubEnv("TOTP_ENCRYPTION_KEY", "test-totp-encryption-key-damaged-file");
		vi.stubEnv("TOTP_SECRETS_FILE", secretsPath);
		resetDatabase();
		resetTOTPClient();
		const daemon = await startServer({ socketPath });

		try {
			consumeLinkCode(generateLinkCode("alice"), 123, "test");
			await getTOTPClient().setup("alice");
			const message = { chatId: 123, messageId: "msg-1", body: "hello" };
			expect((await checkTOTPAuthGate(123, "hello", message)).status).toBe("challenge");

			const truncated = fs.readFileSync(secretsPath, "utf8").slice(0, -20);
			fs.writeFileSync(secretsPath, truncated);

			expect((await checkTOTPAuthGate(123, "hello", message)).status).toBe("error");
			expect(fs.readFileSync(secretsPath, "utf8")).toBe(truncated);
		} finally {
			await daemon.stop();
			closeDb();
			resetTOTPClient();
			vi.unstubAllEnvs();
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});
});
