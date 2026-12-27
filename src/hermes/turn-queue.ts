/** Longer than the default limits of a chat turn (10 min) and of a cron job (15 min). */
export const TURN_WAIT_LIMIT_MS = 16 * 60_000;

export type TurnRefusal = "cancelled" | "wait_limit" | "shutdown";

/** The turn never started. The message is written for the user. */
export class TurnNotStartedError extends Error {
	constructor(
		readonly reason: TurnRefusal,
		message: string,
	) {
		super(message);
	}
}

type Waiter = {
	start: () => void;
	refuse: (error: TurnNotStartedError) => void;
};

/** Runs the turns of one lane one at a time, in the order they arrive. */
export class TurnQueue {
	/** A lane has an entry while a turn holds it. */
	private readonly lanes = new Map<string, Waiter[]>();
	private closed = false;

	/** Resolves when the lane is free for the caller, who must call the returned function to leave. */
	async enter(
		lane: string,
		options: { waitLimitMs: number; signal?: AbortSignal },
	): Promise<() => void> {
		if (this.closed) throw shutdownError();
		const waiters = this.lanes.get(lane);
		if (waiters) {
			await this.waitForTurn(waiters, options);
		} else {
			this.lanes.set(lane, []);
		}
		let left = false;
		return () => {
			if (left) return;
			left = true;
			const next = this.lanes.get(lane)?.shift();
			if (next) next.start();
			else this.lanes.delete(lane);
		};
	}

	/** Refuses the turns that wait now or arrive later. Turns that run are not touched. */
	close(): void {
		this.closed = true;
		for (const waiters of this.lanes.values()) {
			for (const waiter of waiters.splice(0)) waiter.refuse(shutdownError());
		}
	}

	private waitForTurn(
		waiters: Waiter[],
		{ waitLimitMs, signal }: { waitLimitMs: number; signal?: AbortSignal },
	): Promise<void> {
		return new Promise((resolve, reject) => {
			const cleanUp = () => {
				clearTimeout(timer);
				signal?.removeEventListener("abort", cancel);
			};
			const waiter: Waiter = {
				start: () => {
					cleanUp();
					resolve();
				},
				refuse: (error) => {
					cleanUp();
					reject(error);
				},
			};
			const giveUp = (reason: TurnRefusal, message: string) => {
				const index = waiters.indexOf(waiter);
				if (index !== -1) waiters.splice(index, 1);
				waiter.refuse(new TurnNotStartedError(reason, message));
			};
			const cancel = () =>
				giveUp("cancelled", "Cancelled while it waited for another task to finish.");
			const timer = setTimeout(
				() =>
					giveUp(
						"wait_limit",
						"Another task is still running, so this message was not processed. Please send it again later.",
					),
				waitLimitMs,
			);
			waiters.push(waiter);
			if (signal?.aborted) cancel();
			else signal?.addEventListener("abort", cancel, { once: true });
		});
	}
}

function shutdownError(): TurnNotStartedError {
	return new TurnNotStartedError(
		"shutdown",
		"Telclaude is shutting down, so this message was not processed. Please send it again when it is back.",
	);
}

export const hermesTurnQueue = new TurnQueue();
