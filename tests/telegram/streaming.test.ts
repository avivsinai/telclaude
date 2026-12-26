import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const loggerImpl = vi.hoisted(() => ({
	info: vi.fn(),
	warn: vi.fn(),
	error: vi.fn(),
	debug: vi.fn(),
}));

vi.mock("../../src/storage/reactions.js", () => ({ recordBotMessage: vi.fn() }));
vi.mock("../../src/storage/chat-turns.js", () => ({ moveChatTurnPlaceholder: vi.fn() }));
vi.mock("../../src/logging.js", () => ({ getChildLogger: () => loggerImpl }));

import { StreamingResponse } from "../../src/telegram/streaming.js";

const codeLines = Array.from({ length: 200 }, (_, i) => `    value_${i} = compute(${i})`);
const answer = `Intro\n\n\`\`\`python\n${codeLines.join("\n")}\n\`\`\`\n\nEnd`;

/** Fake Bot API that keeps the text each message shows in the end. */
const fakeChat = () => {
	const shown = new Map<number, string>();
	const api = {
		sendMessage: async (_chatId: number, text: string) => {
			const message_id = shown.size + 1;
			shown.set(message_id, text);
			return { message_id };
		},
		editMessageText: async (_chatId: number, message_id: number, text: string) => {
			shown.set(message_id, text);
			return { message_id };
		},
		deleteMessage: async (_chatId: number, message_id: number) => shown.delete(message_id),
	};
	return { api, shown };
};

describe("StreamingResponse long answers", () => {
	it.each([
		{ name: "streamed", streamed: answer, finalText: answer },
		{ name: "final-only", streamed: "", finalText: answer },
	])("cuts a $name code block at a line end and reopens it", async ({ streamed, finalText }) => {
		const { api, shown } = fakeChat();
		const streamer = new StreamingResponse(api as never, 123, {
			showTypingIndicator: false,
			minUpdateIntervalMs: 0,
		});
		await streamer.start();
		if (streamed) await streamer.append(streamed);
		await streamer.finish(finalText);

		const messages = [...shown.values()];
		expect(messages).toHaveLength(2);
		const code = messages.map((text) => /```\n([\s\S]*?)\n```/.exec(text)?.[1].split("\n") ?? []);
		expect(code.flat()).toEqual(codeLines);
		expect(messages[1].trimEnd()).toMatch(/\n```\n\nEnd$/);
	});
});

describe("StreamingResponse blocked finish (yz-ox7)", () => {
	it("logs a failed delete of a finalized rollover message", async () => {
		const deleteCalls: number[] = [];
		const api = {
			sendMessage: async (_chatId: number, _text: string) => ({
				message_id: deleteCalls.length + 10,
			}),
			editMessageText: async (_chatId: number, message_id: number) => ({ message_id }),
			deleteMessage: async (_chatId: number, message_id: number) => {
				deleteCalls.push(message_id);
				throw new Error("400: Bad Request: message to delete not found");
			},
		};
		const streamer = new StreamingResponse(api as never, 42, {
			showTypingIndicator: false,
			minUpdateIntervalMs: 0,
		});
		await streamer.start();
		// A rollover needs clean content: long enough to exceed 3900 chars, no secret.
		await streamer.append(answer);
		// The secret appears only in the concatenated content, so no live update
		// was blocked, but finish() blocks the whole answer.
		await streamer.append(" ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2 tail");
		await streamer.finish("");

		expect(deleteCalls.length).toBeGreaterThan(0);
		// The delete failed with an error; the log must say so.
		const errorCalls = loggerImpl.error.mock.calls as unknown as Array<[Record<string, unknown>, string]>;
		const deleteFailure = errorCalls.find(([, msg]) =>
			msg.includes("failed to delete finalized rollover message"),
		);
		expect(deleteFailure).toBeDefined();
		expect(JSON.stringify(deleteFailure?.[0])).toContain("message to delete not found");
		expect(JSON.stringify(deleteFailure?.[0])).not.toContain("line 50");
	});
});

describe("StreamingResponse live updates", () => {
	beforeEach(() => {
		vi.useFakeTimers();
	});

	afterEach(() => {
		vi.useRealTimers();
	});

	it("does not show an encoded secret in a live update", async () => {
		const editMessageText = vi.fn(async () => ({ message_id: 7 }));
		const api = { sendMessage: vi.fn(async () => ({ message_id: 7 })), editMessageText };
		const streamer = new StreamingResponse(api as never, 42, { showTypingIndicator: false });
		const encoded = Buffer.from(`sk-ant-${"fake0".repeat(8)}`).toString("base64");

		await streamer.start();
		await streamer.append(`Here is the value you asked for: ${encoded}`);
		await vi.advanceTimersByTimeAsync(20_000);
		await streamer.finish("");

		expect(JSON.stringify(editMessageText.mock.calls)).not.toContain(encoded.slice(0, 20));
		expect(editMessageText).toHaveBeenLastCalledWith(
			42,
			7,
			expect.stringContaining("blocked by security filter"),
		);
	});

	it("removes a blocked answer when Telegram rejects the edit to the warning", async () => {
		const { api, shown } = fakeChat();
		const streamer = new StreamingResponse(api as never, 42, { showTypingIndicator: false });
		await streamer.start();
		await streamer.append("The key starts with ghp_a1B2");
		await vi.advanceTimersByTimeAsync(20_000);
		expect([...shown.values()].join()).toContain("The key starts with");
		api.editMessageText = async () => {
			throw new Error("400: Bad Request: message can't be edited");
		};
		await streamer.append("a1B2".repeat(8));
		await streamer.finish("");

		expect([...shown.values()]).toEqual([expect.stringContaining("blocked by security filter")]);
	});
});
