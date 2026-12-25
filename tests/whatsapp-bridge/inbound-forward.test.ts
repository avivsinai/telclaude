import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const SENDER_JID = "15551234567@s.whatsapp.net";

const baileys = vi.hoisted(() => ({
	handlers: new Map<string, (event: unknown) => void>(),
	downloadMediaMessage: vi.fn(),
}));

vi.mock("@whiskeysockets/baileys", () => ({
	default: () => ({
		ev: {
			on: (name: string, handler: (event: unknown) => void) => baileys.handlers.set(name, handler),
		},
		signalRepository: { lidMapping: { getPNForLID: async () => null } },
		end: () => {},
	}),
	Browsers: { macOS: () => ["", "", ""] },
	DisconnectReason: { loggedOut: 401 },
	fetchLatestBaileysVersion: async () => ({ version: [1] }),
	isPnUser: (jid: string) => jid.endsWith("@s.whatsapp.net"),
	isHostedPnUser: () => false,
	isLidUser: () => false,
	isHostedLidUser: () => false,
	makeCacheableSignalKeyStore: (keys: unknown) => keys,
	useMultiFileAuthState: async () => ({ state: { creds: {}, keys: {} }, saveCreds: async () => {} }),
	useSqliteAuthState: async () => ({
		state: { creds: {}, keys: {} },
		saveCreds: async () => {},
		close: () => {},
	}),
	downloadMediaMessage: baileys.downloadMediaMessage,
}));

describe("WhatsApp bridge inbound forwarding", () => {
	let dataDir: string;
	let forwarded: Array<Record<string, unknown>>;
	let runtime: { start(): Promise<void>; stop(): Promise<void> };

	beforeEach(async () => {
		dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-wa-bridge-forward-"));
		forwarded = [];
		baileys.downloadMediaMessage.mockReset();
		vi.stubEnv("TELCLAUDE_WHATSAPP_INBOUND_SECRET", "test-inbound-secret");
		vi.stubEnv("LOG_LEVEL", "silent");
		vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
			forwarded.push(JSON.parse(String(init.body)).event);
			return new Response(null, { status: 202 });
		});
		vi.resetModules();
		const { WhatsAppBridgeRuntime } = await import("../../src/whatsapp-bridge/index.js");
		runtime = new WhatsAppBridgeRuntime(dataDir);
		await runtime.start();
	});

	afterEach(async () => {
		await runtime.stop();
		vi.unstubAllEnvs();
		vi.unstubAllGlobals();
		fs.rmSync(dataDir, { recursive: true, force: true });
	});

	async function receive(id: string, rest: Record<string, unknown>) {
		baileys.handlers.get("messages.upsert")?.({
			type: "notify",
			messages: [{ key: { id, remoteJid: SENDER_JID, fromMe: false }, ...rest }],
		});
		await new Promise((resolve) => setImmediate(resolve));
	}

	it("forwards only the decrypted message, not its empty stub, a reaction or an edit", async () => {
		await receive("MSG-1", { messageStubType: 2 });
		await receive("MSG-2", { message: { reactionMessage: { text: "+", key: { id: "MSG-0" } } } });
		await receive("MSG-3", {
			message: { editedMessage: { message: { protocolMessage: { type: 14 } } } },
		});
		await receive("MSG-1", { message: { conversation: "hello" } });

		expect(forwarded.map(({ messageId, text }) => ({ messageId, text }))).toEqual([
			{ messageId: "MSG-1", text: "hello" },
		]);
	});

	it("reports media over the transport limit once without downloading or uploading it", async () => {
		baileys.downloadMediaMessage.mockResolvedValue(Buffer.from("video"));
		await receive("MSG-1", {
			message: {
				videoMessage: { mimetype: "video/mp4", caption: "look", fileLength: 23 * 1024 * 1024 },
			},
		});

		expect(forwarded).toEqual([
			expect.objectContaining({ text: "look", attachments: [], contentUndelivered: true }),
		]);
		expect(baileys.downloadMediaMessage).not.toHaveBeenCalled();
	});

	it("forwards the photos of an album", async () => {
		baileys.downloadMediaMessage.mockResolvedValue(Buffer.from("photo"));
		await receive("MSG-1", { message: { albumMessage: { expectedImageCount: 2 } } });
		await receive("MSG-2", {
			message: {
				associatedChildMessage: { message: { imageMessage: { mimetype: "image/jpeg" } } },
			},
		});

		expect(forwarded).toEqual([
			expect.objectContaining({
				messageId: "MSG-2",
				attachments: [expect.objectContaining({ mediaType: "image/jpeg" })],
			}),
		]);
	});

	it("reports a photo that could not be downloaded and a location instead of dropping them", async () => {
		baileys.downloadMediaMessage.mockRejectedValue(new Error("gone"));
		await receive("MSG-1", { message: { imageMessage: { mimetype: "image/jpeg" } } });
		await receive("MSG-2", { message: { locationMessage: { degreesLatitude: 1 } } });

		expect(forwarded).toEqual([
			expect.objectContaining({ messageId: "MSG-1", contentUndelivered: true }),
			expect.objectContaining({ messageId: "MSG-2", contentUndelivered: true }),
		]);
	});
});
