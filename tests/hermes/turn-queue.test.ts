import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	executeHermesQuery,
	setHermesPrivateRuntimeAdapterForTest,
	setHermesPrivateRuntimeMcpAuthorityActivation,
} from "../../src/hermes/private-execute.js";
import type { StreamChunk } from "../../src/runtime/stream.js";

describe("turns that share the private runtime", () => {
	let liveAuthorities: Set<string>;
	let started: Array<{ prompt: string; liveAuthorities: number }>;
	let finishFirst: () => void;

	beforeEach(() => {
		liveAuthorities = new Set();
		started = [];
		const firstMayFinish = new Promise<void>((resolve) => {
			finishFirst = resolve;
		});
		setHermesPrivateRuntimeMcpAuthorityActivation({
			activate({ authorityHandle }) {
				liveAuthorities.add(authorityHandle);
				return { id: authorityHandle, expiresAtMs: 0 };
			},
			revoke: (id) => liveAuthorities.delete(id),
		});
		setHermesPrivateRuntimeAdapterForTest({
			run: async function* (request) {
				started.push({ prompt: request.prompt, liveAuthorities: liveAuthorities.size });
				if (request.prompt === "first") {
					await firstMayFinish;
					throw new Error("first failed");
				}
				yield { type: "done", response: `${request.prompt} answered` };
			},
		});
	});

	afterEach(() => {
		vi.useRealTimers();
		setHermesPrivateRuntimeMcpAuthorityActivation(null);
		setHermesPrivateRuntimeAdapterForTest(null);
	});

	it("run one after the other, each with the only live authority", async () => {
		const first = runTurn("first");
		const second = runTurn("second");
		const third = runTurn("third");
		await settle();
		expect(started).toEqual([{ prompt: "first", liveAuthorities: 1 }]);

		finishFirst();
		expect(await first).toMatchObject({ success: false, error: "first failed" });
		expect(await second).toMatchObject({ success: true, response: "second answered" });
		expect(await third).toMatchObject({ success: true, response: "third answered" });
		expect(started).toEqual([
			{ prompt: "first", liveAuthorities: 1 },
			{ prompt: "second", liveAuthorities: 1 },
			{ prompt: "third", liveAuthorities: 1 },
		]);
		expect(liveAuthorities.size).toBe(0);
	});

	it("do not start after the caller cancels a waiting turn", async () => {
		const first = runTurn("first");
		const caller = new AbortController();
		const second = runTurn("second", caller.signal);
		await settle();
		caller.abort();
		await settle();

		expect(started.map((turn) => turn.prompt)).toEqual(["first"]);
		expect(await second).toMatchObject({
			success: false,
			error: "Cancelled while it waited for another task to finish.",
		});
		finishFirst();
		await first;
	});

	it("end with a clear message at the wait limit", async () => {
		vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
		const first = runTurn("first");
		const second = runTurn("second");
		await vi.advanceTimersByTimeAsync(16 * 60_000);

		expect(started.map((turn) => turn.prompt)).toEqual(["first"]);
		expect(await second).toMatchObject({
			success: false,
			error:
				"Another task is still running, so this message was not processed. Please send it again later.",
		});
		finishFirst();
		await first;
	});

	it("stop waiting when the relay shuts down", async () => {
		const { TurnQueue } = await import("../../src/hermes/turn-queue.js");
		const queue = new TurnQueue();
		await queue.enter("private", { waitLimitMs: 60_000 });
		const waiting = queue.enter("private", { waitLimitMs: 60_000 });
		queue.close();

		await expect(waiting).rejects.toThrow("Telclaude is shutting down");
		await expect(queue.enter("social", { waitLimitMs: 60_000 })).rejects.toThrow(
			"Telclaude is shutting down",
		);
	});
});

async function runTurn(prompt: string, signal?: AbortSignal) {
	let last: StreamChunk | undefined;
	for await (const chunk of executeHermesQuery(prompt, {
		cwd: "/repo",
		tier: "WRITE_LOCAL",
		poolKey: `tg:${prompt}`,
		telclaudeSessionId: `session-${prompt}`,
		profileId: "ops",
		enableSkills: false,
		timeoutMs: 60 * 60_000,
		signal,
	})) {
		last = chunk;
	}
	return last?.type === "done" ? last.result : undefined;
}

function settle(): Promise<void> {
	return new Promise((resolve) => setImmediate(resolve));
}
