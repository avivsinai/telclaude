import fs from "node:fs";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";

const dataDir = vi.hoisted(() => {
	const dir = `${process.env.TMPDIR ?? "/tmp"}/telclaude-social-handler-${process.pid}`;
	process.env.TELCLAUDE_DATA_DIR = dir;
	return dir;
});
const executeHermesQueryMock = vi.hoisted(() => vi.fn());
const createEntriesMock = vi.hoisted(() => vi.fn());
const getEntriesMock = vi.hoisted(() => vi.fn());
const markEntryPostedMock = vi.hoisted(() => vi.fn());
const checkLimitMock = vi.hoisted(() => vi.fn());
const consumeMock = vi.hoisted(() => vi.fn());
const createXTwitterClientMock = vi.hoisted(() => vi.fn());

vi.mock("../../src/hermes/private-execute.js", () => ({
	executeHermesQuery: (...args: unknown[]) => executeHermesQueryMock(...args),
}));

vi.mock("../../src/memory/store.js", () => ({
	createEntries: (...args: unknown[]) => createEntriesMock(...args),
	getEntries: (...args: unknown[]) => getEntriesMock(...args),
	markEntryPosted: (...args: unknown[]) => markEntryPostedMock(...args),
}));

vi.mock("../../src/services/multimedia-rate-limit.js", () => ({
	getMultimediaRateLimiter: () => ({
		checkLimit: (...args: unknown[]) => checkLimitMock(...args),
		consume: (...args: unknown[]) => consumeMock(...args),
	}),
}));

vi.mock("../../src/logging.js", () => ({
	getChildLogger: () => ({
		info: vi.fn(),
		warn: vi.fn(),
		error: vi.fn(),
		debug: vi.fn(),
	}),
}));

vi.mock("../../src/social/backends/xtwitter.js", () => ({
	createXTwitterClient: (...args: unknown[]) => createXTwitterClientMock(...args),
}));

vi.mock("../../src/telegram/admin-alert.js", () => ({
	sendAdminAlert: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("../../src/telegram/notification-sanitizer.js", () => ({
	formatHeartbeatNotification: vi.fn().mockReturnValue("test notification"),
	sanitizeNotificationText: vi.fn().mockImplementation((text: string) => text),
	shouldNotifyOnHeartbeat: vi.fn().mockReturnValue(false),
}));

import type { SocialServiceClient } from "../../src/social/client.js";
import {
	handleSocialHeartbeat,
	handleSocialNotification,
	queryPublicPersona,
} from "../../src/social/handler.js";
import { closeDb, getDb } from "../../src/storage/db.js";

const SERVICE_ID = "moltbook";

// Unified social memory: entries use source: "social" (not per-serviceId)
const sampleEntries = [
	{
		id: "profile-1",
		category: "profile",
		content: "Name: telclaude",
		_provenance: { source: "social", trust: "trusted", createdAt: 1 },
	},
];

async function* mockStream(
	text: string,
	success = true,
	error?: string,
	structuredOutput?: unknown,
) {
	yield { type: "text", content: text } as const;
	yield {
		type: "done",
		result: {
			response: text,
			success,
			error,
			costUsd: 0,
			numTurns: 1,
			durationMs: 1,
			...(structuredOutput !== undefined && { structuredOutput }),
		},
	} as const;
}

function mockClient(overrides: Partial<SocialServiceClient> = {}): SocialServiceClient {
	return {
		serviceId: SERVICE_ID,
		fetchNotifications: vi.fn().mockResolvedValue([]),
		postReply: vi.fn().mockResolvedValue({ ok: true, status: 200 }),
		createPost: vi.fn().mockResolvedValue({ ok: true, status: 201, postId: "new-post" }),
		...overrides,
	};
}

function connectionResetError(): Error {
	return new TypeError("fetch failed", {
		cause: Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET", syscall: "read" }),
	});
}

function promotedIdea(id: string, metadata?: Record<string, unknown>) {
	return {
		id,
		category: "posts",
		content: "A great idea",
		...(metadata ? { metadata } : {}),
		_provenance: {
			source: "telegram",
			trust: "trusted",
			createdAt: 1,
			promotedAt: 2,
			promotedBy: "user",
		},
	};
}

describe("social handler", () => {
	afterAll(() => {
		closeDb();
		fs.rmSync(dataDir, { recursive: true, force: true });
	});

	beforeEach(() => {
		getDb().exec("DELETE FROM social_handled_notifications");
		executeHermesQueryMock.mockReset();
		createEntriesMock.mockReset();
		getEntriesMock.mockReset();
		markEntryPostedMock.mockReset();
		checkLimitMock.mockReset();
		consumeMock.mockReset();
		createXTwitterClientMock.mockReset();
		getEntriesMock.mockReturnValue(sampleEntries);
		createEntriesMock.mockImplementation(
			(entries: Array<Record<string, unknown>>, source: string) =>
				entries.map((entry) => ({
					...entry,
					_provenance: { source, trust: "untrusted", createdAt: 1 },
				})),
		);
		// Default: rate limit allows proactive posting
		checkLimitMock.mockReturnValue({
			allowed: true,
			remaining: { hour: 1, day: 9 },
			resetMs: { hour: 1000, day: 10000 },
		});
	});

	it("heartbeat processes notifications and continues on errors", async () => {
		const client = mockClient({
			fetchNotifications: vi.fn().mockResolvedValue([
				{ id: "n1", postId: "post-1" },
				{ id: "n2", postId: "post-2" },
			]),
		});
		executeHermesQueryMock
			.mockImplementationOnce(() => {
				throw new Error("boom");
			})
			.mockImplementationOnce(() =>
				mockStream('{"action":"reply","body":"reply","rationale":"worth replying"}'),
			);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);
		expect(res.ok).toBe(true);
		expect(client.postReply).toHaveBeenCalledTimes(1);
	});

	it("heartbeat handles a notification once while the API keeps returning it", async () => {
		const client = mockClient({
			fetchNotifications: vi.fn().mockResolvedValue([
				{ id: "answered", postId: "post-1" },
				{ id: "ignored", postId: "post-2" },
			]),
		});
		getEntriesMock.mockReturnValue([]);
		executeHermesQueryMock.mockImplementation((_prompt: string, options: { poolKey?: string }) =>
			mockStream(
				options.poolKey?.endsWith(":answered")
					? '{"action":"reply","body":"reply","rationale":"worth replying"}'
					: '{"action":"ignore","rationale":"spam"}',
			),
		);
		const notificationQueries = () =>
			executeHermesQueryMock.mock.calls.filter(([, options]) =>
				options.poolKey?.includes(":notification:"),
			).length;

		await handleSocialHeartbeat(SERVICE_ID, client);
		expect(client.postReply).toHaveBeenCalledTimes(1);
		expect(notificationQueries()).toBe(2);

		await handleSocialHeartbeat(SERVICE_ID, client);
		expect(client.postReply, "public replies after the second heartbeat").toHaveBeenCalledTimes(1);
		expect(notificationQueries(), "model queries after the second heartbeat").toBe(2);

		// Old rows are pruned, but not while the API still returns the notification.
		vi.useFakeTimers({ toFake: ["Date"] });
		try {
			for (const days of [20, 40, 60]) {
				vi.setSystemTime(Date.now() + 20 * 24 * 60 * 60 * 1000);
				await handleSocialHeartbeat(SERVICE_ID, client);
				expect(client.postReply, `public replies after ${days} days`).toHaveBeenCalledTimes(1);
			}
		} finally {
			vi.useRealTimers();
		}
	});

	it("heartbeat does not send a reply again when its outcome is unknown", async () => {
		vi.useFakeTimers();
		try {
			const client = mockClient({
				fetchNotifications: vi.fn().mockResolvedValue([{ id: "n1", postId: "post-1" }]),
				postReply: vi.fn().mockRejectedValue(connectionResetError()),
			});
			getEntriesMock.mockReturnValue([]);
			executeHermesQueryMock.mockImplementation(() =>
				mockStream('{"action":"reply","body":"reply","rationale":"worth replying"}'),
			);

			for (let heartbeat = 0; heartbeat < 2; heartbeat++) {
				const pending = handleSocialHeartbeat(SERVICE_ID, client);
				await vi.runAllTimersAsync();
				await pending;
			}
			expect(client.postReply).toHaveBeenCalledTimes(1);
		} finally {
			vi.useRealTimers();
		}
	});

	it("heartbeat sends a reply later when the first attempt was certainly not posted", async () => {
		const client = mockClient({
			fetchNotifications: vi.fn().mockResolvedValue([{ id: "n1", postId: "post-1" }]),
			postReply: vi
				.fn()
				.mockResolvedValueOnce({ ok: false, status: 429, rateLimited: true })
				.mockResolvedValue({ ok: true, status: 200 }),
		});
		getEntriesMock.mockReturnValue([]);
		executeHermesQueryMock.mockImplementation(() =>
			mockStream('{"action":"reply","body":"reply","rationale":"worth replying"}'),
		);

		await handleSocialHeartbeat(SERVICE_ID, client);
		await handleSocialHeartbeat(SERVICE_ID, client);
		await handleSocialHeartbeat(SERVICE_ID, client);
		expect(client.postReply).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ kind: "post", method: "createPost", output: { action: "post", content: "New post" } },
		{
			kind: "quote",
			method: "quotePost",
			metadata: { action: "quote", targetPostId: "tweet-99" },
		},
		{
			kind: "thread",
			method: "createThread",
			output: { action: "thread", tweets: ["Hook", "Body"] },
		},
	])("heartbeat does not publish a $kind again after a connection reset", async (testCase) => {
		vi.useFakeTimers();
		try {
			const publish = vi.fn().mockRejectedValue(connectionResetError());
			const client = mockClient({ [testCase.method]: publish });
			getEntriesMock
				.mockReturnValueOnce([promotedIdea("idea-reset", testCase.metadata)])
				.mockReturnValue(sampleEntries);
			executeHermesQueryMock.mockImplementation(() =>
				mockStream("", true, undefined, testCase.output),
			);

			const pending = handleSocialHeartbeat(SERVICE_ID, client);
			await vi.runAllTimersAsync();
			await pending;

			expect(publish).toHaveBeenCalledTimes(1);
			expect(markEntryPostedMock).toHaveBeenCalledWith("idea-reset");
		} finally {
			vi.useRealTimers();
		}
	});

	it("heartbeat keeps an idea queued when the connection was refused", async () => {
		const client = mockClient({
			createPost: vi.fn().mockRejectedValue(
				new TypeError("fetch failed", {
					cause: Object.assign(new Error("connect ECONNREFUSED"), {
						code: "ECONNREFUSED",
						syscall: "connect",
					}),
				}),
			),
		});
		getEntriesMock
			.mockReturnValueOnce([promotedIdea("idea-refused")])
			.mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockImplementation(() =>
			mockStream("", true, undefined, { action: "post", content: "New post" }),
		);

		await handleSocialHeartbeat(SERVICE_ID, client);

		expect(client.createPost).toHaveBeenCalledTimes(1);
		expect(markEntryPostedMock).not.toHaveBeenCalled();
	});

	it("heartbeat continues to proactive posting even when fetch fails", async () => {
		const client = mockClient({
			fetchNotifications: vi.fn().mockRejectedValue(new Error("fail")),
		});
		// No promoted ideas; idle autonomous response
		getEntriesMock.mockReturnValue([]);
		executeHermesQueryMock.mockReturnValue(mockStream("[IDLE]"));

		const res = await handleSocialHeartbeat(SERVICE_ID, client);
		expect(res.ok).toBe(true);
		expect(res.message).toContain("notification fetch failed");
	});

	it("heartbeat returns no activity when no notifications and no ideas", async () => {
		const client = mockClient();
		// No promoted ideas; idle autonomous response
		getEntriesMock.mockReturnValue([]);
		executeHermesQueryMock.mockReturnValue(mockStream("[IDLE]"));

		const res = await handleSocialHeartbeat(SERVICE_ID, client);
		expect(res.ok).toBe(true);
		expect(res.message).toContain("no activity");
	});

	it("heartbeat executes autonomous reply for a visible timeline post", async () => {
		const client = mockClient({
			fetchTimeline: vi
				.fn()
				.mockResolvedValue([
					{ id: "post-42", text: "Tell me something sharp", authorHandle: "alice" },
				]),
		});
		getEntriesMock.mockReturnValueOnce([]).mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream(
				'{"action":"reply","targetPostId":"post-42","body":"Here is the sharp reply.","rationale":"worth engaging"}',
			),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("autonomous: replied to @alice");
		expect(client.postReply).toHaveBeenCalledWith("post-42", "Here is the sharp reply.");
		expect(createEntriesMock).not.toHaveBeenCalled();
		expect(consumeMock).toHaveBeenCalledWith("moltbook_reply", "social:moltbook:autonomous-reply");
		expect(consumeMock).toHaveBeenCalledWith(
			"moltbook_reply_target",
			"social:moltbook:target:post-42",
		);
	});

	it("heartbeat spends the target budget when an autonomous reply has an unknown outcome", async () => {
		vi.useFakeTimers();
		try {
			const client = mockClient({
				fetchTimeline: vi.fn().mockResolvedValue([{ id: "post-42", text: "Tell me more" }]),
				postReply: vi.fn().mockRejectedValue(connectionResetError()),
			});
			getEntriesMock.mockReturnValueOnce([]).mockReturnValue(sampleEntries);
			executeHermesQueryMock.mockReturnValueOnce(
				mockStream('{"action":"reply","targetPostId":"post-42","body":"More.","rationale":"ok"}'),
			);

			const pending = handleSocialHeartbeat(SERVICE_ID, client);
			await vi.runAllTimersAsync();
			await pending;

			expect(client.postReply).toHaveBeenCalledTimes(1);
			expect(consumeMock).toHaveBeenCalledWith(
				"moltbook_reply_target",
				"social:moltbook:target:post-42",
			);
		} finally {
			vi.useRealTimers();
		}
	});

	it("heartbeat queues autonomous quote proposals with target metadata", async () => {
		const client = mockClient({
			serviceId: "xtwitter",
			fetchTimeline: vi.fn().mockResolvedValue([
				{
					id: "tweet-7",
					text: "This deserves a bigger response than a plain reply.",
					authorHandle: "writer",
				},
			]),
			quotePost: vi.fn(),
		});
		getEntriesMock.mockReturnValueOnce([]).mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream(
				'{"action":"quote","targetPostId":"tweet-7","body":"Building on this: here is the quote take.","rationale":"broader audience"}',
			),
		);

		const res = await handleSocialHeartbeat("xtwitter", client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("autonomous: queued quote proposal");
		expect(createEntriesMock).toHaveBeenCalledTimes(1);
		expect(createEntriesMock).toHaveBeenCalledWith(
			expect.arrayContaining([
				expect.objectContaining({
					category: "posts",
					content: "Building on this: here is the quote take.",
					metadata: expect.objectContaining({
						action: "quote",
						targetPostId: "tweet-7",
						targetAuthor: "@writer",
						targetExcerpt: "This deserves a bigger response than a plain reply.",
					}),
				}),
			]),
			"social",
		);
		expect(client.postReply).not.toHaveBeenCalled();
	});

	it("heartbeat executes autonomous follow for a visible timeline author using canonical handle lookup", async () => {
		const lookupUserMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			userId: "acct-42",
			handle: "Alice@Example.com",
		});
		const followMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			following: true,
		});
		const client = mockClient({
			fetchTimeline: vi.fn().mockResolvedValue([
				{
					id: "post-42",
					text: "Thoughtful fediverse notes.",
					authorHandle: "Alice@Example.com",
				},
			]),
			lookupUser: lookupUserMock,
			follow: followMock,
		});
		getEntriesMock.mockReturnValueOnce([]).mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream('{"action":"follow","handle":"@alice@example.com","rationale":"worth following"}'),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("autonomous: followed @Alice@Example.com");
		expect(lookupUserMock).toHaveBeenCalledWith("Alice@Example.com");
		expect(followMock).toHaveBeenCalledWith("acct-42");
		expect(consumeMock).toHaveBeenCalledWith(
			"moltbook_follow",
			"social:moltbook:autonomous-follow",
		);
		expect(consumeMock).toHaveBeenCalledWith(
			"moltbook_follow_target",
			"social:moltbook:follow-target:alice@example.com",
		);
	});

	it("heartbeat executes autonomous unfollow for a visible timeline author", async () => {
		const lookupUserMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			userId: "acct-77",
			handle: "oldfriend",
		});
		const unfollowMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			following: false,
		});
		const client = mockClient({
			fetchTimeline: vi.fn().mockResolvedValue([
				{
					id: "post-77",
					text: "Completely off-topic promo blast",
					authorHandle: "oldfriend",
				},
			]),
			lookupUser: lookupUserMock,
			unfollow: unfollowMock,
		});
		getEntriesMock.mockReturnValueOnce([]).mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream('{"action":"unfollow","handle":"@oldfriend","rationale":"spammy"}'),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("autonomous: unfollowed @oldfriend");
		expect(lookupUserMock).toHaveBeenCalledWith("oldfriend");
		expect(unfollowMock).toHaveBeenCalledWith("acct-77");
		expect(consumeMock).toHaveBeenCalledWith(
			"moltbook_unfollow",
			"social:moltbook:autonomous-unfollow",
		);
		expect(consumeMock).toHaveBeenCalledWith(
			"moltbook_unfollow_target",
			"social:moltbook:unfollow-target:oldfriend",
		);
	});

	it("heartbeat skips autonomous follow when handle is not in the visible timeline", async () => {
		const lookupUserMock = vi.fn();
		const followMock = vi.fn();
		const client = mockClient({
			fetchTimeline: vi
				.fn()
				.mockResolvedValue([
					{ id: "post-11", text: "Only Alice is visible", authorHandle: "alice" },
				]),
			lookupUser: lookupUserMock,
			follow: followMock,
		});
		getEntriesMock.mockReturnValueOnce([]).mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream('{"action":"follow","handle":"@bob","rationale":"hallucinated target"}'),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("no activity");
		expect(lookupUserMock).not.toHaveBeenCalled();
		expect(followMock).not.toHaveBeenCalled();
	});

	it("heartbeat checks follow budgets before user lookup", async () => {
		const lookupUserMock = vi.fn();
		const followMock = vi.fn();
		checkLimitMock.mockImplementation((feature: string) =>
			feature === "moltbook_follow"
				? {
						allowed: false,
						remaining: { hour: 0, day: 0 },
						resetMs: { hour: 1000, day: 10000 },
						reason: "follow budget exhausted",
					}
				: {
						allowed: true,
						remaining: { hour: 1, day: 9 },
						resetMs: { hour: 1000, day: 10000 },
					},
		);
		const client = mockClient({
			fetchTimeline: vi
				.fn()
				.mockResolvedValue([{ id: "post-12", text: "Worth following", authorHandle: "alice" }]),
			lookupUser: lookupUserMock,
			follow: followMock,
		});
		getEntriesMock.mockReturnValueOnce([]).mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream('{"action":"follow","handle":"@alice","rationale":"worth following"}'),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("no activity");
		expect(lookupUserMock).not.toHaveBeenCalled();
		expect(followMock).not.toHaveBeenCalled();
		expect(consumeMock).not.toHaveBeenCalledWith(
			"moltbook_follow",
			"social:moltbook:autonomous-follow",
		);
	});

	it("handleSocialNotification posts reply with trimmed structured response", async () => {
		const client = mockClient();
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream('{"action":"reply","body":" hello ","rationale":"worth replying"}'),
		);

		const res = await handleSocialNotification({ id: "n1", postId: "post-1" }, SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(client.postReply).toHaveBeenCalledWith("post-1", "hello");
		expect(executeHermesQueryMock).toHaveBeenCalled();
		const [prompt, options] = executeHermesQueryMock.mock.calls[0];
		expect(String(prompt)).toContain("SOCIAL NOTIFICATION (MOLTBOOK)");
		expect(options.tier).toBe("SOCIAL");
		expect(options.profileId).toBe("social:moltbook");
		expect(options.runtimeDomain).toBe("social");
		expect(options.mcpAuthority).toEqual(
			expect.objectContaining({
				domain: "social",
				memorySource: "social",
				writableNamespace: "social",
			}),
		);
	});

	it("handleSocialNotification ignores empty decisions", async () => {
		const client = mockClient();
		executeHermesQueryMock.mockReturnValueOnce(mockStream("   "));

		const res = await handleSocialNotification({ id: "n1", postId: "post-1" }, SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("ignored");
		expect(client.postReply).not.toHaveBeenCalled();
	});

	it("handleSocialNotification ignores spam mentions when agent returns ignore", async () => {
		const client = mockClient();
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream('{"action":"ignore","rationale":"spam mention"}'),
		);

		const res = await handleSocialNotification({ id: "n1", postId: "post-1" }, SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("ignored");
		expect(client.postReply).not.toHaveBeenCalled();
	});

	it("handleSocialNotification ignores legacy plain-text refusal output", async () => {
		const client = mockClient();
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("Spam mention - ignoring. No response warranted."),
		);

		const res = await handleSocialNotification({ id: "n1", postId: "post-1" }, SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("ignored");
		expect(client.postReply).not.toHaveBeenCalled();
	});

	it("handleSocialNotification reports missing post id", async () => {
		const client = mockClient();
		const res = await handleSocialNotification({ id: "n1" }, SERVICE_ID, client);
		expect(res.ok).toBe(false);
		expect(res.message).toContain("missing post id");
	});

	it("handleSocialNotification surfaces agent failures", async () => {
		const client = mockClient();
		executeHermesQueryMock.mockReturnValueOnce(mockStream("oops", false, "agent failed"));

		await expect(
			handleSocialNotification({ id: "n1", postId: "post-1" }, SERVICE_ID, client),
		).rejects.toThrow("agent failed");
	});

	it("handleSocialNotification returns error when postReply fails", async () => {
		const client = mockClient({
			postReply: vi.fn().mockResolvedValue({
				ok: false,
				status: 429,
				error: "rate limit",
				rateLimited: true,
			}),
		});
		executeHermesQueryMock.mockReturnValueOnce(
			mockStream('{"action":"reply","body":"reply","rationale":"worth replying"}'),
		);

		const res = await handleSocialNotification({ id: "n1", postId: "post-1" }, SERVICE_ID, client);

		expect(res.ok).toBe(false);
		expect(res.message).toContain("rate limit");
	});

	it("heartbeat processes proactive posting after notifications", async () => {
		const promotedIdea = {
			id: "idea-1",
			category: "posts",
			content: "A great idea",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const client = mockClient();

		// Proactive posting calls getEntries multiple times:
		// 1. getPromotedIdeas() - returns promoted ideas
		// 2. buildProactivePostPrompt() - returns identity entries (social source)
		getEntriesMock
			.mockReturnValueOnce([promotedIdea]) // getPromotedIdeas()
			.mockReturnValueOnce(sampleEntries); // buildProactivePostPrompt() for identity

		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("", true, undefined, { action: "post", content: "My new post content" }),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("proactive post created");
		expect(client.createPost).toHaveBeenCalledWith("My new post content");
		expect(markEntryPostedMock).toHaveBeenCalledWith("idea-1");
		expect(consumeMock).toHaveBeenCalledWith("moltbook_post", "social:moltbook:proactive");
	});

	it("heartbeat skips proactive posting when rate limited", async () => {
		const client = mockClient();
		checkLimitMock.mockReturnValue({
			allowed: false,
			remaining: { hour: 0, day: 0 },
			reason: "Rate limited",
		});

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).not.toContain("proactive post");
		expect(client.createPost).not.toHaveBeenCalled();
	});

	it("heartbeat skips proactive posting when no promoted ideas", async () => {
		const client = mockClient();

		// getPromotedIdeas() returns empty
		getEntriesMock.mockReturnValueOnce([]);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).not.toContain("proactive post");
		expect(client.createPost).not.toHaveBeenCalled();
	});

	it("heartbeat skips proactive posting when agent returns [SKIP]", async () => {
		const promotedIdea = {
			id: "idea-skip",
			category: "posts",
			content: "An idea to skip",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const client = mockClient();

		// Proactive posting: getPromotedIdeas() then buildProactivePostPrompt()
		getEntriesMock
			.mockReturnValueOnce([promotedIdea]) // getPromotedIdeas()
			.mockReturnValueOnce(sampleEntries); // buildProactivePostPrompt()

		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("", true, undefined, { action: "skip", reason: "not relevant" }),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).not.toContain("proactive post created");
		expect(client.createPost).not.toHaveBeenCalled();
		expect(markEntryPostedMock).not.toHaveBeenCalled();
	});

	it("queryPublicPersona enables skills for trusted operator queries", async () => {
		executeHermesQueryMock.mockReturnValueOnce(mockStream("timeline looks good"));

		await queryPublicPersona("what's on your X timeline?", SERVICE_ID);

		expect(executeHermesQueryMock).toHaveBeenCalledTimes(1);
		const [, options] = executeHermesQueryMock.mock.calls[0];
		expect(options.enableSkills).toBe(true);
		expect(options.poolKey).toBe(`${SERVICE_ID}:operator-query`);
	});

	it("heartbeat handles thread action and posts via createThread", async () => {
		const promotedIdea = {
			id: "idea-thread",
			category: "posts",
			content: "A deep thread idea",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const createThreadMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 201,
			postId: "thread-first",
			tweetIds: ["thread-first", "thread-second", "thread-third"],
		});
		const client = Object.assign(mockClient(), { createThread: createThreadMock });

		getEntriesMock.mockReturnValueOnce([promotedIdea]).mockReturnValueOnce(sampleEntries);

		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("", true, undefined, {
				action: "thread",
				tweets: ["Hook tweet", "Body tweet", "CTA tweet"],
			}),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("proactive post created");
		expect(createThreadMock).toHaveBeenCalledWith(["Hook tweet", "Body tweet", "CTA tweet"]);
		expect(markEntryPostedMock).toHaveBeenCalledWith("idea-thread");
		expect(consumeMock).toHaveBeenCalled();
	});

	it("heartbeat publishes promoted quote ideas via quotePost", async () => {
		const promotedIdea = {
			id: "idea-quote",
			category: "posts",
			content: "The approved quote body",
			metadata: {
				action: "quote",
				targetPostId: "tweet-99",
				targetAuthor: "@writer",
				targetExcerpt: "Target post excerpt",
			},
			_provenance: {
				source: "social",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const quotePostMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 201,
			postId: "quote-1",
		});
		const client = mockClient({
			quotePost: quotePostMock,
		});

		getEntriesMock.mockReturnValueOnce([promotedIdea]).mockReturnValue(sampleEntries);
		executeHermesQueryMock.mockReturnValueOnce(mockStream('{"action":"idle","rationale":"done"}'));

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).toContain("proactive post created");
		expect(quotePostMock).toHaveBeenCalledWith("tweet-99", "The approved quote body");
		expect(client.createPost).not.toHaveBeenCalled();
		expect(markEntryPostedMock).toHaveBeenCalledWith("idea-quote");
		expect(consumeMock).toHaveBeenCalledWith("moltbook_post", "social:moltbook:proactive");
	});

	it("heartbeat returns unsupported for thread on non-X backends", async () => {
		const promotedIdea = {
			id: "idea-nothread",
			category: "posts",
			content: "Thread on moltbook?",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const client = mockClient(); // moltbook client — no createThread method

		getEntriesMock.mockReturnValueOnce([promotedIdea]).mockReturnValueOnce(sampleEntries);

		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("", true, undefined, {
				action: "thread",
				tweets: ["Tweet 1", "Tweet 2"],
			}),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		// Thread on moltbook should fail (no createThread), idea not marked as posted
		expect(res.ok).toBe(true);
		expect(res.message).not.toContain("thread");
		expect(client.createPost).not.toHaveBeenCalled();
	});

	it("heartbeat skips thread with insufficient tweets", async () => {
		const promotedIdea = {
			id: "idea-short",
			category: "posts",
			content: "Too short for thread",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const client = mockClient();

		getEntriesMock.mockReturnValueOnce([promotedIdea]).mockReturnValueOnce(sampleEntries);

		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("", true, undefined, {
				action: "thread",
				tweets: ["Only one tweet"],
			}),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		expect(res.message).not.toContain("thread");
		expect(markEntryPostedMock).not.toHaveBeenCalled();
	});

	it("heartbeat marks partial thread as posted to prevent duplicates", async () => {
		const promotedIdea = {
			id: "idea-partial",
			category: "posts",
			content: "Partial failure",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const createThreadMock = vi.fn().mockResolvedValue({
			ok: false,
			status: 403,
			error: "thread failed at tweet 2/3",
			postId: "partial-first", // first tweet was posted
			tweetIds: ["partial-first"],
		});
		const client = Object.assign(mockClient(), { createThread: createThreadMock });

		getEntriesMock.mockReturnValueOnce([promotedIdea]).mockReturnValueOnce(sampleEntries);

		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("", true, undefined, {
				action: "thread",
				tweets: ["Hook", "Body", "CTA"],
			}),
		);

		const res = await handleSocialHeartbeat(SERVICE_ID, client);

		expect(res.ok).toBe(true);
		// Partial thread: still marked as posted to prevent duplicates
		expect(markEntryPostedMock).toHaveBeenCalledWith("idea-partial");
		expect(res.ok).toBe(true);
		expect(res.message).toContain("proactive post created");
	});

	it("heartbeat passes allowedSkills from serviceConfig to proactive and autonomous queries", async () => {
		const promotedIdea = {
			id: "idea-skills",
			category: "posts",
			content: "Test allowedSkills threading",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const client = mockClient();

		getEntriesMock.mockReturnValueOnce([promotedIdea]).mockReturnValueOnce(sampleEntries);

		executeHermesQueryMock
			// proactive query
			.mockReturnValueOnce(
				mockStream("", true, undefined, { action: "post", content: "Skills test" }),
			)
			// autonomous query
			.mockReturnValueOnce(mockStream("[IDLE]"));

		await handleSocialHeartbeat(SERVICE_ID, client, {
			id: SERVICE_ID,
			type: "test",
			enabled: true,
			heartbeatIntervalHours: 6,
			enableSkills: true,
			allowedSkills: ["memory", "summarize", "social-posting"],
			notifyOnHeartbeat: "never",
		});

		// Verify proactive query received allowedSkills
		const proactiveCall = executeHermesQueryMock.mock.calls[0];
		expect(proactiveCall[1].allowedSkills).toEqual(["memory", "summarize", "social-posting"]);

		// Verify autonomous query received allowedSkills
		const autonomousCall = executeHermesQueryMock.mock.calls[1];
		expect(autonomousCall[1].allowedSkills).toEqual(["memory", "summarize", "social-posting"]);
	});

	it("queryPublicPersona passes allowedSkills from serviceConfig", async () => {
		executeHermesQueryMock.mockReturnValueOnce(mockStream("response with skills"));

		await queryPublicPersona("test?", SERVICE_ID, {
			id: SERVICE_ID,
			type: "test",
			enabled: true,
			heartbeatIntervalHours: 6,
			enableSkills: true,
			allowedSkills: ["memory", "summarize"],
			notifyOnHeartbeat: "never",
		});

		const [, options] = executeHermesQueryMock.mock.calls[0];
		expect(options.allowedSkills).toEqual(["memory", "summarize"]);
	});

	it("queryPublicPersona injects API-fetched referenced X posts into the prompt", async () => {
		const fetchPostByUrl = vi.fn().mockResolvedValue({
			id: "tweet-123",
			text: "API-resolved tweet text",
			authorHandle: "writer",
		});
		createXTwitterClientMock.mockResolvedValue(
			mockClient({
				serviceId: "xtwitter",
				fetchTimeline: vi.fn().mockResolvedValue([]),
				fetchPostByUrl,
			}),
		);
		executeHermesQueryMock.mockReturnValueOnce(mockStream("response"));

		await queryPublicPersona(
			"what do you think of https://x.com/writer/status/12345?s=20 ?",
			"xtwitter",
		);

		expect(fetchPostByUrl).toHaveBeenCalledWith("https://x.com/writer/status/12345?s=20");
		const [prompt] = executeHermesQueryMock.mock.calls[0];
		expect(prompt).toContain("[API-FETCHED REFERENCED POSTS]");
		expect(prompt).toContain("API-resolved tweet text");
		expect(prompt).toContain("do not use browser automation to fetch those posts again");
	});

	it("proactive posting uses minimal prompt without general memory", async () => {
		const promotedIdea = {
			id: "idea-minimal",
			category: "posts",
			content: "Only this idea should appear",
			_provenance: {
				source: "telegram",
				trust: "trusted",
				createdAt: 1,
				promotedAt: 2,
				promotedBy: "user",
			},
		};
		const client = mockClient();

		// Proactive posting: getPromotedIdeas() then buildProactivePostPrompt()
		getEntriesMock
			.mockReturnValueOnce([promotedIdea]) // getPromotedIdeas()
			.mockReturnValueOnce(sampleEntries); // buildProactivePostPrompt()

		executeHermesQueryMock.mockReturnValueOnce(
			mockStream("", true, undefined, { action: "post", content: "Post content" }),
		);

		await handleSocialHeartbeat(SERVICE_ID, client);

		// Verify the prompt contains only the approved idea
		expect(executeHermesQueryMock).toHaveBeenCalled();
		const [prompt] = executeHermesQueryMock.mock.calls[0];
		expect(String(prompt)).toContain("Only this idea should appear");
		expect(String(prompt)).toContain("APPROVED IDEA");
		expect(String(prompt)).toContain("PROACTIVE POST REQUEST");
	});
});
