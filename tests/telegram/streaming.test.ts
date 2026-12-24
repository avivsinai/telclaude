import { describe, expect, it, vi } from "vitest";

vi.mock("../../src/storage/reactions.js", () => ({ recordBotMessage: vi.fn() }));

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
