import { afterEach, beforeEach, expect, it, vi } from "vitest";

const network = vi.hoisted(() => ({ uploads: 0 }));

vi.mock("grammy", async (importOriginal) => {
	const actual = await importOriginal<typeof import("grammy")>();
	return {
		...actual,
		Bot: class extends actual.Bot {
			constructor(token: string, config?: ConstructorParameters<typeof actual.Bot>[1]) {
				const fetch = async (url: string) => {
					if (url.endsWith("/getMe"))
						return { json: async () => ({ ok: true, result: { id: 1 } }) };
					network.uploads++;
					return new Promise(() => {}); // the connection is dead: no answer and no error
				};
				super(token, { ...config, client: { ...config?.client, fetch: fetch as never } });
			}
		},
	};
});

import { createTelegramBot } from "../../src/telegram/client.js";

beforeEach(() => {
	vi.useFakeTimers();
});

afterEach(() => {
	vi.useRealTimers();
});

it("sends a request again when the connection is dead for three minutes", async () => {
	const { bot } = await createTelegramBot({ token: "123456:timeout-test" });
	void bot.api.sendMessage(1, "answer").catch(() => {});

	await vi.advanceTimersByTimeAsync(170_000);
	expect(network.uploads).toBe(1);
	await vi.advanceTimersByTimeAsync(20_000);

	expect(network.uploads).toBe(2);
});
