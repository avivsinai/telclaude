import fs from "node:fs";
import { createConnection } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

const cleanupDirs = new Set<string>();

function createTempPaths() {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-totp-server-"));
	cleanupDirs.add(dir);
	return {
		dir,
		socketPath: path.join(dir, "totp.sock"),
		secretsPath: path.join(dir, "totp-secrets.json"),
	};
}

afterEach(() => {
	for (const dir of cleanupDirs) {
		fs.rmSync(dir, { recursive: true, force: true });
	}
	cleanupDirs.clear();
});

describe("TOTP daemon server socket hardening", () => {
	it("enforces 64KB MAX_REQUEST_SIZE before buffering, never logs raw invalid lines, and serializes pipelined frames", async () => {
		const warn = vi.fn();
		const logger = {
			debug: vi.fn(),
			info: vi.fn(),
			warn,
			error: vi.fn(),
		};

		vi.resetModules();
		vi.doMock("../../src/logging.js", () => ({
			getChildLogger: () => logger,
		}));

		const { startServer } = await import("../../src/totp-daemon/server.js");
		const { socketPath } = createTempPaths();
		const handle = await startServer({ socketPath });

		try {
			// 1. Oversized request (> 64KB) rejected before buffering
			const oversizedResp = await new Promise<string>((resolve, reject) => {
				const sock = createConnection(socketPath);
				let out = "";
				sock.on("connect", () => {
					sock.write(Buffer.alloc(64 * 1024 + 32, 0x78));
				});
				sock.on("data", (chunk) => {
					out += chunk.toString();
				});
				sock.on("close", () => resolve(out));
				sock.on("error", reject);
			});
			expect(JSON.parse(oversizedResp.trim())).toEqual({
				type: "error",
				error: "Request too large",
			});

			// 2. Invalid request line must NOT be logged or echoed in error response
			warn.mockClear();
			const secretSentinel = "SUPER_SECRET_TOTP_CODE_987654";
			const invalidResp = await new Promise<string>((resolve, reject) => {
				const sock = createConnection(socketPath);
				let out = "";
				sock.on("connect", () => {
					sock.write(`{"type":"verify","code":"${secretSentinel}"\n`);
				});
				sock.on("data", (chunk) => {
					out += chunk.toString();
					if (out.includes("\n")) {
						sock.end();
						resolve(out);
					}
				});
				sock.on("error", reject);
			});
			expect(JSON.parse(invalidResp.trim())).toEqual({
				type: "error",
				error: "Invalid request",
			});
			expect(invalidResp).not.toContain(secretSentinel);
			const loggedJson = JSON.stringify(warn.mock.calls);
			expect(loggedJson).not.toContain(secretSentinel);

			// 3. Pipelined pings return serialized FIFO responses
			const pipelined = await new Promise<Array<Record<string, unknown>>>((resolve, reject) => {
				const sock = createConnection(socketPath);
				let buf = "";
				const results: Array<Record<string, unknown>> = [];
				sock.on("connect", () => {
					sock.write(
						`${JSON.stringify({ type: "ping" })}\n${JSON.stringify({ type: "ping" })}\n${JSON.stringify({ type: "ping" })}\n`,
					);
				});
				sock.on("data", (chunk) => {
					buf += chunk.toString();
					const lines = buf.split("\n");
					buf = lines.pop() ?? "";
					for (const line of lines) {
						if (line.trim()) results.push(JSON.parse(line));
					}
					if (results.length === 3) {
						sock.end();
						resolve(results);
					}
				});
				sock.on("error", reject);
			});
			expect(pipelined).toEqual([{ type: "pong" }, { type: "pong" }, { type: "pong" }]);
		} finally {
			await handle.stop();
			vi.doUnmock("../../src/logging.js");
			vi.resetModules();
		}
	});
});
