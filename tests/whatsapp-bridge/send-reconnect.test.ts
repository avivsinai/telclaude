import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { WhatsAppBridgeRuntime } from "../../src/whatsapp-bridge/index.js";

type FakeSocket = {
	options: Record<string, unknown>;
	update: (update: unknown) => void;
	sent: string[];
	ended: boolean;
};

const baileys = vi.hoisted(() => ({
	sockets: [] as FakeSocket[],
	fetchLatestBaileysVersion: vi.fn(),
}));

vi.mock("@whiskeysockets/baileys", () => ({
	default: (options: Record<string, unknown>) => {
		const socket: FakeSocket = { options, update: () => {}, sent: [], ended: false };
		baileys.sockets.push(socket);
		return {
			ev: {
				on: (name: string, handler: (update: unknown) => void) => {
					if (name === "connection.update") socket.update = handler;
				},
			},
			sendMessage: async (_jid: string, content: { text: string }) => {
				socket.sent.push(content.text);
				return {};
			},
			end: () => {
				socket.ended = true;
			},
		};
	},
	Browsers: { macOS: () => ["", "", ""] },
	DisconnectReason: { loggedOut: 401 },
	fetchLatestBaileysVersion: baileys.fetchLatestBaileysVersion,
	makeCacheableSignalKeyStore: (keys: unknown) => keys,
	useMultiFileAuthState: async () => ({
		state: { creds: {}, keys: {} },
		saveCreds: async () => {},
	}),
	useSqliteAuthState: async () => ({
		state: { creds: {}, keys: {} },
		saveCreds: async () => {},
		close: () => {},
	}),
}));

let dataDir: string;
let runtime: WhatsAppBridgeRuntime;

beforeEach(async () => {
	dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-wa-bridge-send-"));
	baileys.sockets.length = 0;
	baileys.fetchLatestBaileysVersion.mockReset().mockResolvedValue({ version: [1] });
	vi.stubEnv("LOG_LEVEL", "silent");
	vi.resetModules();
	const bridge = await import("../../src/whatsapp-bridge/index.js");
	runtime = new bridge.WhatsAppBridgeRuntime(dataDir);
	vi.useFakeTimers();
});

afterEach(async () => {
	await runtime.stop();
	vi.useRealTimers();
	vi.unstubAllEnvs();
	fs.rmSync(dataDir, { recursive: true, force: true });
});

function send(body: string): Promise<Record<string, unknown>> {
	const request = {
		schemaVersion: "1",
		outboundRef: body,
		idempotencyKey: body,
		destination: { kind: "address", addressRef: "whatsapp:+15551234567" },
		body,
	};
	return runtime.send(request, `sha256:${"a".repeat(64)}`);
}

it("sends a reply that arrives during a handshake or a reconnect, once", async () => {
	await runtime.start();
	const duringHandshake = send("one");
	await vi.advanceTimersByTimeAsync(4_000);
	baileys.sockets.at(-1)?.update({ connection: "open" });

	expect(await duringHandshake).toMatchObject({ ok: true });
	expect(baileys.sockets, "connections until the first open").toHaveLength(1);

	baileys.sockets[0].update({ connection: "close" });
	const duringReconnect = send("two");
	await vi.advanceTimersByTimeAsync(9_000);
	baileys.sockets.at(-1)?.update({ connection: "open" });

	expect(await duringReconnect).toMatchObject({ ok: true });
	expect(baileys.sockets.map(({ sent }) => sent)).toEqual([["one"], ["two"]]);
});

it("does not announce itself online, which would hold back the owner's phone alerts", async () => {
	await runtime.start();
	expect(baileys.sockets[0]?.options.markOnlineOnConnect).toBe(false);
});

it("connects again after a failed attempt, and refuses a send that waited 15 s", async () => {
	baileys.fetchLatestBaileysVersion.mockRejectedValueOnce(new Error("offline"));
	await runtime.start().catch(() => {});
	await vi.advanceTimersByTimeAsync(5_000);
	expect(baileys.sockets, "connections after the failed attempt").toHaveLength(1);

	const waiting = send("one");
	await vi.advanceTimersByTimeAsync(15_000);

	expect(await waiting).toMatchObject({ ok: false, retryable: true });
	expect(baileys.sockets, "connections after the refused send").toHaveLength(1);
});
