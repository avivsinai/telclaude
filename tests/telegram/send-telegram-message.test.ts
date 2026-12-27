import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/** In-process Bot API: `answer` decides per call, and `sent` holds each request. */
const api = vi.hoisted(() => ({
	sent: [] as Array<{ method: string; text?: string; parse_mode?: string }>,
	answer: (_call: number): object | undefined => undefined,
}));

vi.mock("grammy", async (importOriginal) => {
	const actual = await importOriginal<typeof import("grammy")>();
	return {
		...actual,
		Bot: class extends actual.Bot {
			constructor(token: string) {
				const fetch = async (url: string, init: { body: unknown }) => {
					const body = typeof init.body === "string" ? JSON.parse(init.body) : {};
					api.sent.push({ ...body, method: url.split("/").pop() });
					const result = api.answer(api.sent.length) ?? { ok: true, result: { message_id: 7 } };
					return { json: async () => result };
				};
				super(token, { client: { fetch: fetch as never } });
			}
		},
	};
});
// `telclaude send` can run where the database cannot be opened: a delivered message is still sent.
vi.mock("../../src/storage/db.js", () => ({
	getDb: () => {
		throw new Error("no database");
	},
}));

const { sendTelegramMessage } = await import("../../src/telegram/outbound.js");

const SECRET = `ghp_${"a1B2".repeat(9)}`;
const send = (options: object) => sendTelegramMessage({ token: "1:t", chatId: 42, ...options });
const rateLimited = (seconds: number) => ({
	ok: false,
	error_code: 429,
	description: "Too Many Requests",
	parameters: { retry_after: seconds },
});

describe("sendTelegramMessage", () => {
	beforeEach(() => {
		Object.assign(api, { sent: [], answer: () => undefined });
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
	});
	afterEach(() => vi.useRealTimers());

	it("delivers after a short 429 and a rejected Markdown", async () => {
		api.answer = (call) =>
			[
				rateLimited(5),
				{ ok: false, error_code: 400, description: "Bad Request: can't parse entities" },
			][call - 1];
		const result = send({ text: "the *result*" });
		await vi.advanceTimersByTimeAsync(5_000);

		expect(await result).toEqual({ success: true, messageId: 7 });
		expect(api.sent.at(-1)).toMatchObject({ text: "the *result*" });
		expect(api.sent.at(-1)?.parse_mode).toBeUndefined();
	});

	it("gives up after 2 minutes and sends nothing later", async () => {
		api.answer = () => rateLimited(50);
		const result = send({ text: "the result" });
		await vi.advanceTimersByTimeAsync(120_000);

		expect(await result).toEqual({
			success: false,
			error: expect.stringMatching(/120 s.*429: Too Many Requests/),
		});
		const requests = api.sent.length;
		await vi.advanceTimersByTimeAsync(600_000);
		expect(api.sent).toHaveLength(requests);
	});

	it("fails at once when the media source cannot be read", async () => {
		for (const mediaPath of ["/nonexistent/typo.png", os.tmpdir()]) {
			const result = await send({ mediaPath });
			expect(result).toEqual({ success: false, error: expect.stringContaining(mediaPath) });
		}
		expect(api.sent).toEqual([]);

		// grammY reports a media URL that it cannot fetch as a failed request.
		api.answer = () => {
			throw new Error("Download failed");
		};
		const result = send({ mediaPath: "https://media.invalid/typo.png" });
		await vi.advanceTimersByTimeAsync(120_000);
		expect(api.sent).toHaveLength(1);
		expect(await result).toEqual({ success: false, error: expect.stringMatching(/sendPhoto/) });
	});

	it("reports text and files that the secret filter blocked as not sent", async () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-send-"));
		const mediaPath = path.join(dir, "notes.txt");
		fs.writeFileSync(mediaPath, SECRET);
		try {
			// The zero-width space hides the token from the filter until sanitizing removes it.
			const hidden = `${SECRET.slice(0, 9)}\u200B${SECRET.slice(9)}`;
			for (const options of [{ text: SECRET }, { text: hidden }, { mediaPath }]) {
				api.sent.length = 0;
				expect(await send(options)).toMatchObject({ success: false, blocked: true });
				expect(api.sent).toEqual([
					expect.objectContaining({
						method: "sendMessage",
						text: expect.stringContaining("blocked by security filter"),
					}),
				]);
			}

			// The caller must know it also when the notice is not delivered.
			api.answer = () => ({ ok: false, error_code: 403, description: "Forbidden" });
			expect(await send({ text: SECRET })).toMatchObject({ success: false, blocked: true });
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});
});
