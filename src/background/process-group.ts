import type { ChildProcess } from "node:child_process";

const KILL_GRACE_MS = 5_000;

/**
 * Ends a child that was spawned with `detached: true`, and every program that it started, when the
 * signal aborts or this process exits. The child leads a process group, so `-pid` reaches them all.
 */
export function endProcessGroupOnAbort(child: ChildProcess, signal: AbortSignal): void {
	const { pid } = child;
	if (!pid) return; // the spawn failed; the child reports it as an `error` event
	const send = (name: NodeJS.Signals): void => {
		try {
			process.kill(-pid, name);
		} catch {
			// The group has ended.
		}
	};
	const onAbort = (): void => {
		send("SIGTERM");
		// Not only while the child runs: a program that it started can outlive it and ignore SIGTERM.
		setTimeout(() => send("SIGKILL"), KILL_GRACE_MS).unref();
	};
	const onExit = (): void => send("SIGKILL");

	process.once("exit", onExit);
	child.once("close", () => {
		process.off("exit", onExit);
		signal.removeEventListener("abort", onAbort);
	});
	if (signal.aborted) onAbort();
	else signal.addEventListener("abort", onAbort, { once: true });
}
