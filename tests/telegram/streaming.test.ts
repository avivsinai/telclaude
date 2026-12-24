import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { StreamingResponse } from "../../src/telegram/streaming.js";

vi.mock("../../src/storage/reactions.js", () => ({ recordBotMessage: vi.fn() }));

describe("StreamingResponse", () => {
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
		await streamer.finish();

		expect(JSON.stringify(editMessageText.mock.calls)).not.toContain(encoded.slice(0, 20));
		expect(editMessageText).toHaveBeenLastCalledWith(
			42,
			7,
			expect.stringContaining("blocked by security filter"),
		);
	});
});
