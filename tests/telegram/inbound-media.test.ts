import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Bot } from "grammy";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const CHAT = 42;
const BANNED_CHAT = 43;

const executeHermesQuery = vi.hoisted(() => vi.fn());
const transcription = vi.hoisted(() => ({ available: true, reason: undefined as string | undefined }));
vi.mock("../../src/hermes/private-execute.js", () => ({ executeHermesQuery }));
vi.mock("../../src/security/totp.js", async (importOriginal) => ({
	...(await importOriginal<object>()),
	hasTOTP: async () => ({ hasTOTP: false }),
}));
vi.mock("../../src/services/transcription.js", async (importOriginal) => ({
	...(await importOriginal<object>()),
	getTranscriptionAvailability: async () => ({ ...transcription, provider: "openai" }),
	transcribeAudio: async () => ({ text: "buy milk", confidenceSource: "unavailable" }),
}));

let tempDir: string;
let autoReply: typeof import("../../src/telegram/auto-reply.js")["__test"];
let monitorTelegramInbox: typeof import("../../src/telegram/inbound.js")["monitorTelegramInbox"];

/** Texts that the bot sent, and the prompts that started a turn. */
let sent: string[];
let prompts: string[];
let getFileError: string | undefined;
let nextId = 1;

// The data directory is read at import time, so the modules load after it is set.
beforeAll(async () => {
	tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-media-"));
	vi.stubEnv("TELCLAUDE_DATA_DIR", tempDir);
	vi.stubEnv("TELCLAUDE_CONFIG", path.join(tempDir, "telclaude.json"));
	vi.stubEnv("TELCLAUDE_MEDIA_INBOX_DIR", path.join(tempDir, "inbox"));
	vi.stubEnv("TELCLAUDE_MEDIA_OUTBOX_DIR", path.join(tempDir, "outbox"));
	fs.writeFileSync(path.join(tempDir, "telclaude.json"), "{}");
	({ __test: autoReply } = await import("../../src/telegram/auto-reply.js"));
	({ monitorTelegramInbox } = await import("../../src/telegram/inbound.js"));
	const { getDb } = await import("../../src/storage/db.js");
	getDb()
		.prepare(
			"INSERT INTO identity_links (chat_id, local_user_id, linked_at, linked_by) VALUES (999, 'admin', 1, 'test')",
		)
		.run();
	getDb()
		.prepare("INSERT INTO banned_chats (chat_id, banned_at, banned_by) VALUES (?, 1, 'test')")
		.run(BANNED_CHAT);
}, 120_000); // a cold import of auto-reply is slow on a busy machine

afterAll(async () => {
	const { resetDatabase } = await import("../../src/storage/db.js");
	resetDatabase();
	vi.unstubAllEnvs();
	fs.rmSync(tempDir, { recursive: true, force: true });
});

beforeEach(() => {
	sent = [];
	prompts = [];
	getFileError = undefined;
	Object.assign(transcription, { available: true, reason: undefined });
	executeHermesQuery.mockImplementation(async function* (prompt: string) {
		prompts.push(prompt);
		yield {
			type: "done",
			result: { response: "ok", success: true, costUsd: 0, numTurns: 1, durationMs: 1 },
		};
	});
	vi.stubGlobal("fetch", async () => new Response("bytes"));
	vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
});

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

const CONFIG = { security: {}, inbound: { reply: { enabled: true, streaming: { enabled: false } } } };
const AUDIT = { log: async () => {}, logRateLimited: async () => {} };

/** Sends the messages through the real Telegram intake, against an in-process Bot API. */
async function receive(
	messages: object[],
	{ chatId = CHAT, profile = "simple" as "simple" | "strict" } = {},
): Promise<void> {
	const answer = (method: string, body: { text?: string }) => {
		if (method === "getFile") {
			return getFileError
				? { ok: false, error_code: 400, description: getFileError }
				: { ok: true, result: { file_id: "f", file_unique_id: "f", file_path: "f.bin" } };
		}
		if (method === "sendMessage") sent.push(body.text ?? "");
		return { ok: true, result: method === "sendMessage" ? { message_id: 1, date: 1 } : true };
	};
	const bot = new Bot("123456:media-test", {
		botInfo: { id: 1, is_bot: true, first_name: "t", username: "t_bot" } as never,
		client: {
			fetch: (async (url: string, init: { body: string }) => ({
				json: async () => answer(url.split("/").pop() ?? "", JSON.parse(init.body)),
			})) as never,
		},
	});
	await monitorTelegramInbox({
		bot,
		botInfo: bot.botInfo,
		verbose: false,
		allowedChats: [CHAT, BANNED_CHAT],
		onMessage: (msg) =>
			autoReply.handleInboundMessage(
				msg,
				bot,
				CONFIG as never,
				{ analyze: async () => ({ classification: "BLOCK", confidence: 1 }) } as never,
				{ checkLimit: async () => ({ allowed: true }) } as never,
				AUDIT as never,
				new Set(),
				profile,
			),
	});
	const chat = { id: chatId, type: "private", first_name: "o" };
	const from = { id: chatId, is_bot: false, first_name: "o" };
	const handled = Promise.all(
		messages.map((message) => {
			const id = nextId++;
			return bot.handleUpdate({
				update_id: id,
				message: { message_id: id, date: 1, chat, from, ...message },
			} as never);
		}),
	);
	await vi.advanceTimersByTimeAsync(10_000);
	await handled;
}

const PHOTO = { photo: [{ file_id: "p", file_unique_id: "p", width: 1, height: 1 }] };
const PDF = { document: { file_id: "d", file_unique_id: "d", mime_type: "application/pdf" } };
const VOICE = { voice: { file_id: "v", file_unique_id: "v", duration: 1, mime_type: "audio/ogg" } };

describe("Telegram files that the runtime cannot open", () => {
	it("answers a photo without a caption with one notice, before any approval or turn", async () => {
		await receive([PHOTO], { profile: "strict" });

		expect(sent).toEqual([expect.stringMatching(/cannot open images/i)]);
		expect(prompts).toEqual([]);
	});

	it("runs a caption as the message and tells the agent that the file cannot be opened", async () => {
		await receive([{ ...PDF, caption: "summarise this" }]);

		expect(prompts).toEqual([expect.stringMatching(/^summarise this\n\n.*PDF.*cannot be opened/)]);
		expect(prompts[0]).not.toMatch(/Read tool|inbox/);
	});

	it("treats an album as one message, with the caption on any of its photos", async () => {
		await receive([1, 2, 3].map(() => ({ ...PHOTO, media_group_id: "a" })));
		expect({ notices: sent.length, turns: prompts.length }).toEqual({ notices: 1, turns: 0 });

		sent = [];
		await receive([
			{ ...PHOTO, media_group_id: "b" },
			{ ...PHOTO, media_group_id: "b", caption: "who is this?" },
		]);
		expect(prompts).toEqual([expect.stringContaining("who is this?")]);
		expect(sent).toEqual([expect.stringMatching(/^ok\s*$/)]);
	});

	it("reports a failed download once and starts no turn, but never answers a banned chat", async () => {
		getFileError = "Bad Request: file is too big";
		await receive([{ ...PDF, caption: "summarise this" }]);
		expect(prompts).toEqual([]);
		expect(sent).toEqual([expect.stringContaining("20 MB")]);

		sent = [];
		getFileError = "Bad Request: wrong file_id";
		await receive([VOICE]);
		expect(prompts).toEqual([]);
		expect(sent).toEqual([expect.stringMatching(/could not download/)]);
		expect(sent[0]).not.toContain("20 MB");

		sent = [];
		await receive([VOICE], { chatId: BANNED_CHAT });
		expect(sent).toEqual([]);
	});

	it("runs a transcribed voice message, and asks for text when it cannot be transcribed", async () => {
		await receive([VOICE]);
		expect(prompts).toEqual([
			"The user sent a voice message.\n\n[Voice/Audio Transcript]\nbuy milk",
		]);

		sent = [];
		prompts = [];
		Object.assign(transcription, { available: false, reason: "No API key." });
		await receive([VOICE]);
		expect(prompts).toEqual([]);
		expect(sent).toEqual([expect.stringMatching(/could not transcribe.*No API key/i)]);
	});

	it("plans with the content of a voice message and knows about a file it cannot open", async () => {
		const plan = (approval: object) =>
			autoReply.executePlanPhase(
				{ chatId: CHAT, sendComposing: async () => {}, reply: async () => {} } as never,
				CONFIG as never,
				{
					requestId: `plan-${nextId++}`,
					chatId: CHAT,
					createdAt: Date.now(),
					tier: "FULL_ACCESS",
					from: "tg:42",
					to: "tg:1",
					messageId: "1",
					observerClassification: "WARN",
					observerConfidence: 0.9,
					...approval,
				} as never,
				AUDIT as never,
			);

		await plan({ body: "", mediaPath: "/inbox/v.ogg", mediaType: "voice" });
		await plan({ body: "fix this", mediaPath: "/inbox/p.jpg", mediaType: "photo" });

		expect(prompts).toEqual([
			expect.stringMatching(/buy milk[\s\S]*Planning mode/),
			expect.stringMatching(/^fix this[\s\S]*image[\s\S]*cannot be opened[\s\S]*Planning mode/),
		]);
	});
});
