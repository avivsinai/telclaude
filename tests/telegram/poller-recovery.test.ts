import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { inspect } from "node:util";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const TOKEN = "123456:poller-test";
const CONFLICT = {
	ok: false,
	error_code: 409,
	description: "Conflict: terminated by other getUpdates request",
};

/** In-process Bot API. A poll without a scripted answer is an empty long poll. */
const api = vi.hoisted(() => ({
	longPollMs: 30_000,
	polls: 0,
	goodPolls: 0,
	down: false,
	sentTo: [] as number[],
	/** Texts that the user sees now, by message id. */
	chat: new Map<number, string>(),
	onPoll: (_poll: number): unknown => undefined,
}));

vi.mock("grammy", async (importOriginal) => {
	const actual = await importOriginal<typeof import("grammy")>();
	const answer = async (url: string, init: { body?: string; signal: AbortSignal }) => {
		if (api.down) throw new Error(`request to ${url} failed, reason: getaddrinfo ENOTFOUND`);
		const method = url.split("/").pop();
		if (method === "getMe") {
			return { ok: true, result: { id: 1, is_bot: true, first_name: "t", username: "t" } };
		}
		if (method === "getUpdates") {
			const scripted = api.onPoll(++api.polls);
			if (scripted) return scripted;
			api.goodPolls++;
			await new Promise<void>((resolve, reject) => {
				const timer = setTimeout(resolve, api.longPollMs);
				init.signal.addEventListener("abort", () => {
					clearTimeout(timer);
					reject(new Error("aborted"));
				});
			});
			return { ok: true, result: [] };
		}
		if (method === "sendMessage") {
			const { chat_id: chatId, text } = JSON.parse(init.body ?? "{}");
			api.sentTo.push(chatId);
			const messageId = 1000 + api.sentTo.length;
			api.chat.set(messageId, text);
			return {
				ok: true,
				result: { message_id: messageId, date: 1, chat: { id: chatId, type: "private" } },
			};
		}
		if (method === "editMessageText") {
			const { message_id: messageId, text } = JSON.parse(init.body ?? "{}");
			api.chat.set(messageId, text);
		}
		return { ok: true, result: true };
	};
	return {
		...actual,
		Bot: class extends actual.Bot {
			constructor(token: string) {
				const fetch = async (url: string, init: never) => {
					const body = await answer(url, init);
					return { json: async () => body };
				};
				super(token, { client: { fetch: fetch as never } });
			}
		},
	};
});

// Housekeeping deletes stale files in the skill folders of the working directory and HOME.
vi.mock("../../src/commands/skill-manage.js", async (importOriginal) => ({
	...(await importOriginal<object>()),
	cleanupManagedSkillHousekeeping: () => ({ auditLog: {} }),
}));
vi.mock("../../src/env.js", () => ({ readEnv: async () => ({ telegramBotToken: TOKEN }) }));
vi.mock("../../src/security/totp.js", async (importOriginal) => ({
	...(await importOriginal<object>()),
	hasTOTP: async () => ({ hasTOTP: false }),
}));
vi.mock("../../src/services/openai-client.js", async (importOriginal) => ({
	...(await importOriginal<object>()),
	initializeOpenAIKey: async () => true,
}));
vi.mock("../../src/services/git-credentials.js", async (importOriginal) => ({
	...(await importOriginal<object>()),
	initializeGitCredentials: async () => false,
}));

let tempDir: string;
let abort: AbortController;
let monitor: Promise<void>;
let monitorTelegramProvider: typeof import("../../src/telegram/auto-reply.js").monitorTelegramProvider;
let background: typeof import("../../src/background/index.js");

// The data directory is read at import time, so the modules load after it is set.
beforeAll(async () => {
	tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-poller-"));
	vi.stubEnv("TELCLAUDE_DATA_DIR", tempDir);
	vi.stubEnv("TELCLAUDE_CONFIG", path.join(tempDir, "telclaude.json"));
	vi.stubEnv("TELCLAUDE_MEDIA_INBOX_DIR", path.join(tempDir, "inbox"));
	vi.stubEnv("TELCLAUDE_MEDIA_OUTBOX_DIR", path.join(tempDir, "outbox"));
	fs.writeFileSync(
		path.join(tempDir, "telclaude.json"),
		JSON.stringify({ telegram: { allowedChats: [42] } }),
	);
	({ monitorTelegramProvider } = await import("../../src/telegram/auto-reply.js"));
	background = await import("../../src/background/index.js");
}, 120_000); // a cold import of auto-reply is slow on a busy machine

afterAll(async () => {
	const { resetDatabase } = await import("../../src/storage/db.js");
	resetDatabase();
	vi.unstubAllEnvs();
	fs.rmSync(tempDir, { recursive: true, force: true });
});

beforeEach(() => {
	Object.assign(api, {
		longPollMs: 30_000,
		polls: 0,
		goodPolls: 0,
		down: false,
		sentTo: [],
		chat: new Map(),
		onPoll: () => undefined,
	});
	vi.spyOn(Math, "random").mockReturnValue(0.5); // no backoff jitter
	vi.spyOn(console, "log").mockImplementation(() => {});
	vi.spyOn(console, "error").mockImplementation(() => {});
	vi.useFakeTimers();
	abort = new AbortController();
});

afterEach(async () => {
	abort.abort();
	await monitor.catch(() => {}); // an abort during the backoff rejects
	vi.useRealTimers();
	vi.restoreAllMocks();
});

async function startMonitor(): Promise<void> {
	await new Promise<void>((resolve, reject) => {
		monitor = monitorTelegramProvider({
			verbose: false,
			abortSignal: abort.signal,
			onReady: resolve,
		});
		monitor.catch(reject);
	});
	await vi.advanceTimersByTimeAsync(0);
}

/** One poll result with a text message from the owner. */
function incoming(id: number, text: string) {
	const chat = { id: 42, type: "private", first_name: "o" };
	const from = { id: 42, is_bot: false, first_name: "o" };
	return {
		ok: true,
		result: [{ update_id: id, message: { message_id: id, date: 1, chat, from, text } }],
	};
}

it("answers messages again after one 409, without treating it as a relay restart", async () => {
	api.onPoll = (poll) => {
		if (poll === 2) return CONFLICT;
		return poll === 4 ? incoming(5, "hello") : undefined;
	};
	await startMonitor();
	const job = background.createJob({
		title: "long job",
		userId: "u",
		tier: "WRITE_LOCAL",
		payload: { kind: "noop" },
	});
	background.claimQueuedJobs();
	const timersBefore = vi.getTimerCount();

	await vi.advanceTimersByTimeAsync(api.longPollMs + 5_000);
	const timersAfter = vi.getTimerCount();
	await vi.advanceTimersByTimeAsync(api.longPollMs);

	// The answer does real file and database work, which the fake clock does not wait for.
	await vi.waitFor(() => expect(api.sentTo, "chats answered after the 409").toContain(42), {
		timeout: 10_000,
	});
	expect(background.getJob(job.id)?.status).toBe("running");
	expect(timersAfter, "timers left behind by the reconnect").toBe(timersBefore);
});

it("polls within 5 s of the end of a network outage and keeps the bot token out of the console", async () => {
	await startMonitor();
	api.down = true;
	await vi.advanceTimersByTimeAsync(api.longPollMs + 60_000);
	api.down = false;
	const pollsBefore = api.goodPolls;

	await vi.advanceTimersByTimeAsync(5_000);

	expect(api.goodPolls - pollsBefore, "polls in the 5 s after the outage").toBe(1);
	expect(inspect(vi.mocked(console.error).mock.calls, { depth: 6 })).not.toContain(TOKEN);
});

it("backs off while a second poller keeps the token", async () => {
	api.onPoll = () => CONFLICT;
	await startMonitor();

	await vi.advanceTimersByTimeAsync(64_000);

	// 0, 1, 3, 7, 15, 31 and 63 s
	expect(api.polls).toBe(7);
});

it("delivers a waiting answer within a minute of the end of a long network outage", async () => {
	monitor = Promise.resolve(); // no poller here
	const { createTelegramBot } = await import("../../src/telegram/client.js");
	const { bot } = await createTelegramBot({ token: TOKEN });
	api.down = true;
	const answer = bot.api.sendMessage(42, "answer");
	await vi.advanceTimersByTimeAsync(60 * 60_000);
	expect(api.sentTo).toEqual([]);
	api.down = false;

	await vi.advanceTimersByTimeAsync(60_000);

	expect(api.sentTo, "chats that got the answer").toEqual([42]);
	await answer;
});

describe("turns of the owner", () => {
	let updates: unknown[];
	let prompts: string[];
	let streamed: string;
	let runTurn: (prompt: string) => Promise<string>;
	let endTurn: (answer: string) => void = () => {};

	beforeEach(async () => {
		const { completeAdminClaim } = await import("../../src/security/admin-claim.js");
		completeAdminClaim(42);
		const { setHermesPrivateRuntimeAdapterForTest } = await import(
			"../../src/hermes/private-execute.js"
		);
		updates = [];
		prompts = [];
		streamed = "";
		api.longPollMs = 1_000;
		api.onPoll = () => updates.shift();
		setHermesPrivateRuntimeAdapterForTest({
			run: async function* ({ prompt }) {
				prompts.push(prompt);
				if (streamed) yield { type: "text_delta", text: streamed };
				yield { type: "done", response: await runTurn(prompt) };
			},
		});
	});

	afterEach(() => endTurn("late")); // frees the session for the next test

	it("answers a message that repeats the last answer of the bot", async () => {
		runTurn = async () => "Yes";
		await startMonitor();
		updates.push(incoming(11, "Is the light on?"));
		await vi.waitFor(
			() => expect([...api.chat.values()]).toEqual([expect.stringMatching(/^Yes\s*$/)]),
			10_000,
		);

		updates.push(incoming(12, "Yes"));

		await vi.waitFor(
			() => expect(prompts, "messages that reached the agent").toHaveLength(2),
			5_000,
		);
	});

	it.each([
		{ streaming: true, text: "", where: "the placeholder", kept: [] },
		{
			streaming: true,
			text: "word ".repeat(1_000),
			where: "the second part of a long answer",
			kept: [expect.stringMatching(/^word [\w\s]*$/)],
		},
		{ streaming: false, text: "", where: "a new message", kept: [] },
	])("reports a turn that a restart interrupted once, in $where", async (example) => {
		const { streaming, text, kept } = example;
		streamed = text;
		fs.writeFileSync(
			path.join(tempDir, "telclaude.json"),
			JSON.stringify({
				telegram: { allowedChats: [42] },
				inbound: { reply: { streaming: { enabled: streaming } } },
			}),
		);
		runTurn = () => new Promise((resolve) => (endTurn = resolve));
		const restart = async () => {
			abort.abort();
			await monitor;
			abort = new AbortController();
			await startMonitor();
			await vi.advanceTimersByTimeAsync(2_000);
		};
		await startMonitor();
		updates.push(incoming(21, "Plan my week"));
		await vi.waitFor(() => expect(prompts).toHaveLength(1), 10_000);
		await vi.advanceTimersByTimeAsync(6_000); // the forced update of a streamed text

		await restart();
		const afterRestart = [...api.chat.values()];
		const sent = api.sentTo.length;
		await restart();

		expect(afterRestart, "what the chat shows after the restart").toEqual([
			...kept,
			expect.stringMatching(/restarted .* send your message again/),
		]);
		expect(api.sentTo.length, "messages after a second restart").toBe(sent);
		expect(prompts, "the interrupted turn never runs again").toHaveLength(1);
	});
});
