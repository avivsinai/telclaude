import { getChildLogger } from "../logging.js";
import { buildRuntimeSnapshot, type RuntimeSnapshot } from "../system-metadata.js";
import { getOctokit } from "./github-app.js";

const logger = getChildLogger({ module: "update-deploy" });

const TELCLAUDE_REPOSITORY_OWNER = "avivsinai";
const TELCLAUDE_REPOSITORY_NAME = "telclaude";
const TELCLAUDE_MAIN_REF = "main";
const TELCLAUDE_REPOSITORY = `${TELCLAUDE_REPOSITORY_OWNER}/${TELCLAUDE_REPOSITORY_NAME}`;

type UpdateErrorCode = "not_configured" | "forbidden" | "upstream_error";

export type UpdateStatusResult =
	| {
			ok: true;
			runtime: RuntimeSnapshot;
			mainSha: string;
			mainShortSha: string;
			relation: "current" | "behind" | "different" | "unknown";
			aheadBy?: number;
	  }
	| {
			ok: false;
			code: UpdateErrorCode;
			message: string;
			runtime: RuntimeSnapshot;
	  };

function runtimeSnapshot(): RuntimeSnapshot {
	const now = Date.now();
	return buildRuntimeSnapshot(now - Math.floor(process.uptime() * 1000), now);
}

function shortSha(sha: string): string {
	return sha.slice(0, 7);
}

function errorStatus(error: unknown): number | undefined {
	if (typeof error !== "object" || error === null) return undefined;
	const status = (error as { status?: unknown }).status;
	return typeof status === "number" ? status : undefined;
}

async function compareMainAhead(
	octokit: NonNullable<Awaited<ReturnType<typeof getOctokit>>>,
	runningRevision: string,
): Promise<number | undefined> {
	if (!runningRevision || runningRevision === "unknown") return undefined;
	try {
		const { data } = await octokit.rest.repos.compareCommitsWithBasehead({
			owner: TELCLAUDE_REPOSITORY_OWNER,
			repo: TELCLAUDE_REPOSITORY_NAME,
			basehead: `${runningRevision}...${TELCLAUDE_MAIN_REF}`,
		});
		return typeof data.ahead_by === "number" ? data.ahead_by : undefined;
	} catch (err) {
		logger.debug(
			{ error: String(err), runningRevision },
			"github compare for update status failed",
		);
		return undefined;
	}
}

export async function collectUpdateStatus(): Promise<UpdateStatusResult> {
	const runtime = runtimeSnapshot();
	const octokit = await getOctokit({
		repository: TELCLAUDE_REPOSITORY,
		permissions: { contents: "read" },
	});
	if (!octokit) {
		return {
			ok: false,
			code: "not_configured",
			message: "GitHub App is not configured. Run telclaude secrets setup-github-app.",
			runtime,
		};
	}

	try {
		const { data } = await octokit.rest.repos.getCommit({
			owner: TELCLAUDE_REPOSITORY_OWNER,
			repo: TELCLAUDE_REPOSITORY_NAME,
			ref: TELCLAUDE_MAIN_REF,
		});
		const mainSha = data.sha;
		const runningRevision = runtime.revision;
		const isCurrent =
			runningRevision !== "unknown" &&
			(mainSha === runningRevision || mainSha.startsWith(runningRevision));
		const aheadBy = isCurrent ? 0 : await compareMainAhead(octokit, runningRevision);
		const relation = isCurrent
			? "current"
			: aheadBy === undefined
				? runningRevision === "unknown"
					? "unknown"
					: "different"
				: aheadBy > 0
					? "behind"
					: "different";
		return {
			ok: true,
			runtime,
			mainSha,
			mainShortSha: shortSha(mainSha),
			relation,
			aheadBy,
		};
	} catch (err) {
		if (errorStatus(err) === 403) {
			return {
				ok: false,
				code: "forbidden",
				message: "GitHub App permission denied while checking main.",
				runtime,
			};
		}
		logger.warn({ error: String(err) }, "failed to collect update status");
		return {
			ok: false,
			code: "upstream_error",
			message: "Could not check GitHub main right now.",
			runtime,
		};
	}
}
