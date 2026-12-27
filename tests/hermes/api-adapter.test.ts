import { describe, expect, it } from "vitest";
import {
	type HermesApiFetch,
	type HermesApiResponse,
	HermesApiRuntimeAdapter,
} from "../../src/hermes/api-adapter.js";
import {
	TELCLAUDE_MCP_AUTHORITY_ENDPOINT_HEADER,
	TELCLAUDE_MCP_AUTHORITY_HEADER,
	TELCLAUDE_MCP_AUTHORITY_NETWORK_NAMESPACE_HEADER,
	TELCLAUDE_MCP_AUTHORITY_PROFILE_HEADER,
	TELCLAUDE_MCP_AUTHORITY_SESSION_KEY_HEADER,
} from "../../src/hermes/mcp/authority-registry.js";
import {
	executeHermesPrivateRuntime,
	type HermesRuntimeRequest,
} from "../../src/hermes/private-runtime.js";
import { HermesSessionMap } from "../../src/hermes/session-map.js";

describe("HermesApiRuntimeAdapter", () => {
	it("starts a Hermes run and maps structured SSE events", async () => {
		const promptCredential = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
		const calls: Array<{ url: string; init: Record<string, unknown> }> = [];
		const fetcher: HermesApiFetch = async (url, init) => {
			calls.push({ url, init });
			if (url === "http://hermes.local/v1/runs") {
				return jsonResponse({ run_id: "run-1", status: "started" }, 202);
			}
			if (url === "http://hermes.local/v1/runs/run-1/events") {
				return sseResponse([
					sse({ event: "message.delta", delta: "hello " }),
					sse({ event: "tool.started", tool: "tc_memory_search", preview: "family" }),
					sse({ event: "tool.completed", tool: "tc_memory_search", duration: 0.25 }),
					sse({ event: "message.delta", delta: "world" }),
					sse({
						event: "run.completed",
						output: "hello world",
						usage: { input_tokens: 10, output_tokens: 2, total_tokens: 12 },
					}),
				]);
			}
			throw new Error(`unexpected fetch: ${url}`);
		};

		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: fetcher,
		});

		await expect(
			collect(
				adapter.run(
					baseRequest({
						prompt: promptCredential,
						resumeHermesSessionId: "hermes-session-1",
					}),
				),
			),
		).resolves.toEqual([
			{ type: "session", hermesSessionId: "hermes-session-1" },
			{ type: "text_delta", text: "hello " },
			{ type: "tool_use", toolName: "tc_memory_search", input: { preview: "family" } },
			{ type: "tool_result", toolName: "tc_memory_search", output: { duration: 0.25 } },
			{ type: "text_delta", text: "world" },
			{
				type: "done",
				response: "hello world",
				success: true,
				numTurns: 1,
			},
		]);

		const [startCall] = calls;
		expect(JSON.stringify({ url: startCall?.url, headers: startCall?.init.headers })).not.toContain(
			promptCredential,
		);
		expect(startCall?.init.headers).toMatchObject({
			Authorization: "Bearer api-key",
			"Content-Type": "application/json",
			"X-Hermes-Session-Key": "tg:123",
		});
		expect(JSON.parse(String(startCall?.init.body))).toMatchObject({
			input: promptCredential,
			session_id: "hermes-session-1",
		});
	});

	it("preserves server-owned approval correlation IDs while redacting ambiguous event content", async () => {
		const requestId = "550e8400-e29b-41d4-a716-123456782abc";
		const runId = "650e8400-e29b-41d4-a716-123456782abc";
		const actionRef = "effect-550e8400-e29b-41d4-a716-123456782abc";
		const telegramToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url) => {
				if (url === "http://hermes.local/v1/runs") {
					return jsonResponse({ run_id: "run-1" }, 202);
				}
				return sseResponse([
					sse({
						event: "approval.request",
						request_id: requestId,
						run_id: runId,
						actionRef,
						body: `approve ${telegramToken}`,
						bodyMetadata: { request_id: requestId },
					}),
					sse({ event: "run.completed", output: "done" }),
				]);
			},
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events[1]).toEqual({
			type: "tool_use",
			toolName: "hermes_approval_request",
			input: {
				event: "approval.request",
				request_id: requestId,
				run_id: runId,
				actionRef: "effect-550e8400-e29b-41d4-a716-[REDACTED:israeli_id]abc",
				body: "approve [REDACTED:telegram_bot_token]",
				bodyMetadata: {
					request_id: "550e8400-e29b-41d4-a716-[REDACTED:israeli_id]abc",
				},
			},
		});
	});

	it("sends MCP authority only via transport headers, never prompt instructions or memory", async () => {
		const calls: Array<{ url: string; init: Record<string, unknown> }> = [];
		const fetcher: HermesApiFetch = async (url, init) => {
			calls.push({ url, init });
			if (url === "http://hermes.local/v1/runs") {
				return jsonResponse({ run_id: "run-1", status: "started" }, 202);
			}
			if (url === "http://hermes.local/v1/runs/run-1/events") {
				return sseResponse([sse({ event: "run.completed", output: "ok" })]);
			}
			throw new Error(`unexpected fetch: ${url}`);
		};
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: fetcher,
		});

		await collect(
			adapter.run(
				baseRequest({
					mcpAuthority: {
						handle: "tc_mcp_secret_handle",
						connection: {
							sessionKey: "tg:123",
							profileId: "ops",
							endpointId: "endpoint-private",
							networkNamespace: "netns-private",
						},
						expiresAtMs: 123_456,
					},
				}),
			),
		);

		const [startCall] = calls;
		expect(startCall?.init.headers).toMatchObject({
			[TELCLAUDE_MCP_AUTHORITY_HEADER]: "tc_mcp_secret_handle",
			[TELCLAUDE_MCP_AUTHORITY_SESSION_KEY_HEADER]: "tg:123",
			[TELCLAUDE_MCP_AUTHORITY_PROFILE_HEADER]: "ops",
			[TELCLAUDE_MCP_AUTHORITY_ENDPOINT_HEADER]: "endpoint-private",
			[TELCLAUDE_MCP_AUTHORITY_NETWORK_NAMESPACE_HEADER]: "netns-private",
		});
		const startBody = JSON.parse(String(startCall?.init.body));
		const serializedBody = JSON.stringify(startBody);
		expect(serializedBody).not.toContain("tc_mcp_secret_handle");
		expect(serializedBody).not.toContain("endpoint-private");
		expect(serializedBody).not.toContain("netns-private");
		expect(serializedBody).not.toContain(TELCLAUDE_MCP_AUTHORITY_HEADER);
	});

	it("redacts secrets split over message deltas on the private-runtime text stream", async () => {
		const filler = Array.from({ length: 40 }, (_, i) => (i * 7919 + 104_729).toString(36)).join("");
		const armor = (edge: string) => `-----${edge} PRIVATE ${"KEY"}-----`;
		const secrets: Array<[name: string, secret: string]> = [
			["anthropic_api_key", `sk-ant-api03-${filler.slice(0, 95)}`],
			["jwt", `eyJ${filler.slice(0, 40)}.eyJ${filler.slice(0, 120)}.${filler.slice(20, 63)}`],
			["env_secret", `PASSWORD = ${filler.slice(0, 24)}`],
			["ssh_private_key", `${armor("BEGIN")}\n${filler}\n${filler}\n${armor("END")}`],
		];
		const before = "Ordinary prose fills the overlap window of the redactor. ".repeat(3);
		const after = `\nDone. ${"More ordinary prose follows the value. ".repeat(3)}`;

		for (const [name, secret] of secrets) {
			const text = `${before}${secret}${after}`;
			for (const size of [4, 20, 80]) {
				for (let offset = 1; offset <= size; offset++) {
					const deltas = [text.slice(0, offset)];
					for (let i = offset; i < text.length; i += size) deltas.push(text.slice(i, i + size));
					const adapter = new HermesApiRuntimeAdapter({
						baseUrl: "http://hermes.local",
						apiKey: "api-key",
						fetch: async (url) =>
							url === "http://hermes.local/v1/runs"
								? jsonResponse({ run_id: "run-1" }, 202)
								: sseResponse([
										...deltas.map((delta) => sse({ event: "message.delta", delta })),
										sse({ event: "run.completed" }),
									]),
					});
					const chunks = await collect(
						executeHermesPrivateRuntime({
							runtime: adapter,
							sessions: new HermesSessionMap(),
							request: { ...baseRequest(), mcpAuthority: false },
						}),
					);

					const streamed = chunks.map((chunk) => (chunk.type === "text" ? chunk.content : ""));
					const expected = `${before}[REDACTED:${name}]${after}`;
					expect(streamed.join("")).toBe(expected);
					expect(chunks.at(-1)).toMatchObject({ type: "done", result: { response: expected } });
				}
			}
		}
	});

	it("redacts failed run-start responses", async () => {
		const telegramToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async () => textResponse(`denied ${telegramToken}`, 401),
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events).toEqual([
			{
				type: "done",
				response: "",
				success: false,
				error:
					"Hermes API POST /v1/runs failed with HTTP 401: denied [REDACTED:telegram_bot_token]",
			},
		]);
	});

	it("fails closed when the event stream ends without a terminal event", async () => {
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url) => {
				if (url === "http://hermes.local/v1/runs") {
					return jsonResponse({ run_id: "run-1" }, 202);
				}
				return sseResponse([sse({ event: "message.delta", delta: "partial" })]);
			},
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events).toEqual([
			{ type: "session", hermesSessionId: "tc-session-1" },
			{ type: "text_delta", text: "partial" },
			{
				type: "done",
				response: "partial",
				success: false,
				error: "Hermes API event stream ended without a terminal run event",
			},
		]);
	});

	it("redacts sensitive text in streamed terminal errors", async () => {
		const telegramToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url) => {
				if (url === "http://hermes.local/v1/runs") {
					return jsonResponse({ run_id: "run-1" }, 202);
				}
				return sseResponse([sse({ event: "run.failed", error: `failed ${telegramToken}` })]);
			},
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events).toEqual([
			{ type: "session", hermesSessionId: "tc-session-1" },
			{
				type: "done",
				response: "",
				success: false,
				error: "failed [REDACTED:telegram_bot_token]",
			},
		]);
	});

	it("redacts sensitive text in completed terminal output", async () => {
		const telegramToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url) => {
				if (url === "http://hermes.local/v1/runs") {
					return jsonResponse({ run_id: "run-1" }, 202);
				}
				return sseResponse([sse({ event: "run.completed", output: `done ${telegramToken}` })]);
			},
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events).toEqual([
			{ type: "session", hermesSessionId: "tc-session-1" },
			{
				type: "done",
				response: "done [REDACTED:telegram_bot_token]",
				success: true,
				numTurns: 1,
			},
		]);
	});

	it("redacts thrown fetch errors", async () => {
		const telegramToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi";
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async () => {
				throw new Error(`network leaked ${telegramToken}`);
			},
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events).toEqual([
			{
				type: "done",
				response: "",
				success: false,
				error: "network leaked [REDACTED:telegram_bot_token]",
			},
		]);
	});

	it("returns a deterministic failed done event when run start omits run_id", async () => {
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async () => jsonResponse({ status: "started" }, 202),
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events).toEqual([
			{
				type: "done",
				response: "",
				success: false,
				error: "Hermes API POST /v1/runs did not return a run_id",
			},
		]);
	});

	it("maps run.cancelled to a terminal failed done event", async () => {
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url) => {
				if (url === "http://hermes.local/v1/runs") {
					return jsonResponse({ run_id: "run-1" }, 202);
				}
				return sseResponse([sse({ event: "run.cancelled" })]);
			},
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events).toEqual([
			{ type: "session", hermesSessionId: "tc-session-1" },
			{
				type: "done",
				response: "",
				success: false,
				error: "Hermes API run cancelled",
			},
		]);
	});

	it("stops the Hermes run when the caller aborts during streaming", async () => {
		const abortController = new AbortController();
		const calls: Array<{ url: string; init: Record<string, unknown> }> = [];
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url, init) => {
				calls.push({ url, init });
				if (url === "http://hermes.local/v1/runs") {
					return jsonResponse({ run_id: "run-1" }, 202);
				}
				if (url === "http://hermes.local/v1/runs/run-1/events") {
					return streamingResponse([
						() => sse({ event: "message.delta", delta: "partial" }),
						() => {
							abortController.abort();
							throw new Error("stream aborted by caller");
						},
					]);
				}
				if (url === "http://hermes.local/v1/runs/run-1/stop") {
					return jsonResponse({ stopped: true }, 200);
				}
				throw new Error(`unexpected fetch: ${url}`);
			},
		});

		const events = await collect(adapter.run(baseRequest({ signal: abortController.signal })));

		expect(events).toEqual([
			{ type: "session", hermesSessionId: "tc-session-1" },
			{ type: "text_delta", text: "partial" },
			{
				type: "done",
				response: "partial",
				success: false,
				error: "stream aborted by caller",
			},
		]);
		expect(calls.map((call) => call.url)).toContain("http://hermes.local/v1/runs/run-1/stop");
	});

	it("stops the Hermes run when its event stream breaks before the run ends", async () => {
		const urls: string[] = [];
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url) => {
				urls.push(url);
				if (url.endsWith("/v1/runs")) return jsonResponse({ run_id: "run-1" }, 202);
				if (url.endsWith("/events")) {
					return streamingResponse([
						() => {
							throw new Error("connection reset");
						},
					]);
				}
				return jsonResponse({ stopped: true }, 200);
			},
		});

		const events = await collect(adapter.run(baseRequest()));

		expect(events.at(-1)).toMatchObject({ success: false, error: "connection reset" });
		expect(urls).toContain("http://hermes.local/v1/runs/run-1/stop");
	});

	it("keeps concurrent runs isolated by run_id and session_id", async () => {
		const startBodies: unknown[] = [];
		const adapter = new HermesApiRuntimeAdapter({
			baseUrl: "http://hermes.local",
			apiKey: "api-key",
			fetch: async (url, init) => {
				if (url === "http://hermes.local/v1/runs") {
					const body = JSON.parse(String(init.body));
					startBodies.push(body);
					return jsonResponse({ run_id: `run-${startBodies.length}` }, 202);
				}
				if (url === "http://hermes.local/v1/runs/run-1/events") {
					return sseResponse([sse({ event: "run.completed", output: "one" })]);
				}
				if (url === "http://hermes.local/v1/runs/run-2/events") {
					return sseResponse([sse({ event: "run.completed", output: "two" })]);
				}
				throw new Error(`unexpected fetch: ${url}`);
			},
		});

		const [first, second] = await Promise.all([
			collect(adapter.run(baseRequest({ telclaudeSessionId: "tc-session-a" }))),
			collect(adapter.run(baseRequest({ telclaudeSessionId: "tc-session-b" }))),
		]);

		expect(startBodies).toEqual([
			expect.objectContaining({ session_id: "tc-session-a" }),
			expect.objectContaining({ session_id: "tc-session-b" }),
		]);
		expect(first).toEqual([
			{ type: "session", hermesSessionId: "tc-session-a" },
			{ type: "done", response: "one", success: true, numTurns: 1 },
		]);
		expect(second).toEqual([
			{ type: "session", hermesSessionId: "tc-session-b" },
			{ type: "done", response: "two", success: true, numTurns: 1 },
		]);
	});
});

function baseRequest(overrides: Partial<HermesRuntimeRequest> = {}): HermesRuntimeRequest {
	return {
		prompt: "hello",
		cwd: "/repo",
		tier: "WRITE_LOCAL",
		sessionKey: "tg:123",
		telclaudeSessionId: "tc-session-1",
		profileId: "ops",
		identity: {
			userId: "operator",
			chatId: 123,
			actorId: 456,
			threadId: 789,
		},
		memory: {
			compiledMemoryMd: "# Memory\n- family prefers WhatsApp",
		},
		model: "anthropic/claude-sonnet",
		systemPromptAppend: "<context />",
		allowedSkills: ["external-provider"],
		isNewSession: true,
		timeoutMs: 60_000,
		signal: new AbortController().signal,
		...overrides,
	};
}

function jsonResponse(body: unknown, status = 200): HermesApiResponse {
	return {
		status,
		ok: status >= 200 && status < 300,
		json: async () => body,
		text: async () => JSON.stringify(body),
		body: null,
	};
}

function textResponse(body: string, status = 200): HermesApiResponse {
	return {
		status,
		ok: status >= 200 && status < 300,
		json: async () => JSON.parse(body),
		text: async () => body,
		body: null,
	};
}

function sseResponse(chunks: string[]): HermesApiResponse {
	return {
		status: 200,
		ok: true,
		json: async () => {
			throw new Error("SSE response has no JSON body");
		},
		text: async () => chunks.join(""),
		body: streamFromChunks(chunks),
	};
}

function streamFromChunks(chunks: string[]): HermesApiResponse["body"] {
	let index = 0;
	return {
		getReader: () => ({
			read: async () => {
				const chunk = chunks[index++];
				if (chunk === undefined) return { done: true };
				return { done: false, value: new TextEncoder().encode(chunk) };
			},
			releaseLock: () => undefined,
		}),
	};
}

function streamingResponse(reads: Array<() => string>): HermesApiResponse {
	let index = 0;
	return {
		status: 200,
		ok: true,
		json: async () => {
			throw new Error("SSE response has no JSON body");
		},
		text: async () => reads.map((read) => read()).join(""),
		body: {
			getReader: () => ({
				read: async () => {
					const read = reads[index++];
					if (!read) return { done: true };
					return { done: false, value: new TextEncoder().encode(read()) };
				},
				releaseLock: () => undefined,
			}),
		},
	};
}

function sse(payload: unknown): string {
	return `data: ${JSON.stringify(payload)}\n\n`;
}

async function collect<T>(iterable: AsyncIterable<T>): Promise<T[]> {
	const values: T[] = [];
	for await (const value of iterable) values.push(value);
	return values;
}
