import fs from "node:fs";
import path from "node:path";

import pino, {
	type Bindings,
	type DestinationStream,
	type LevelWithSilent,
	type Logger,
} from "pino";
import { loadConfig } from "./config/config.js";
import { isVerbose } from "./globals.js";
import { CONFIG_DIR } from "./utils.js";

const DEFAULT_LOG_DIR = path.join(CONFIG_DIR, "logs");
export const DEFAULT_LOG_FILE = path.join(DEFAULT_LOG_DIR, "telclaude.log");

const ALLOWED_LEVELS: readonly LevelWithSilent[] = [
	"silent",
	"fatal",
	"error",
	"warn",
	"info",
	"debug",
	"trace",
];

export type LoggerResolvedSettings = {
	level: LevelWithSilent;
	file: string;
};

type LogFile = ReturnType<typeof pino.destination>;

let activeSettings: LoggerResolvedSettings | null = null;
let logFile: LogFile | null = null;
let destination: DestinationStream & { lastLevel?: number };

function normalizeLevel(level?: string): LevelWithSilent {
	if (isVerbose()) return "debug";
	const candidate = level ?? "info";
	return ALLOWED_LEVELS.includes(candidate as LevelWithSilent)
		? (candidate as LevelWithSilent)
		: "info";
}

function resolveSettings(): LoggerResolvedSettings {
	const cfg = loadConfig().logging;
	return { level: normalizeLevel(cfg.level), file: cfg.file ?? DEFAULT_LOG_FILE };
}

function closeFile(file: LogFile | null): void {
	try {
		file?.flushSync();
	} catch {
		// best-effort
	}
	file?.destroy();
}

function applySettings(settings: LoggerResolvedSettings): void {
	if (activeSettings?.file !== settings.file) {
		const previous = logFile;
		openLogFile(settings.file);
		closeFile(previous);
	}
	activeSettings = settings;
}

function openLogFile(file: string): void {
	const logDir = path.dirname(file);
	fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
	try {
		fs.chmodSync(logDir, 0o700);
	} catch {
		// Best effort; continue even if chmod fails (e.g., on some filesystems)
	}

	// Ensure file exists with 0600 to prevent world-readable logs
	// SECURITY: Use O_CREAT to atomically create if not exists (avoids TOCTOU)
	try {
		// Try to create with O_CREAT | O_EXCL (atomic create-if-not-exists)
		const fd = fs.openSync(
			file,
			fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
			0o600,
		);
		fs.closeSync(fd);
	} catch (err) {
		// File already exists (EEXIST) - that's fine, try to fix permissions
		if ((err as NodeJS.ErrnoException).code === "EEXIST") {
			try {
				fs.chmodSync(file, 0o600);
			} catch {
				// Ignore chmod errors; destination below will still open the file
			}
		}
		// Other errors: let pino.destination handle it
	}

	logFile = pino.destination({
		dest: file,
		mkdir: true,
		sync: true, // deterministic for tests; log volume is modest.
	});

	// In Docker mode, also write to stdout so `docker logs` captures structured JSON.
	// 12-factor app: apps emit logs to stdout, orchestration handles persistence.
	// Inline check avoids circular dep with sandbox/mode.ts (which imports logging).
	const inDocker = process.env.TELCLAUDE_DOCKER === "1" || fs.existsSync("/.dockerenv");
	destination = inDocker
		? pino.multistream([{ stream: logFile }, { stream: process.stdout }])
		: logFile;
}

// Modules create their child loggers at import, before --config and --verbose are known, and a
// pino child keeps the level and stream it was created with. So one root serves the whole process:
// it passes every level, and level and file are applied when a line is written.
const sink = {
	// With this symbol pino sets lastLevel, which multistream needs to select its streams.
	[Symbol.for("pino.metadata")]: true,
	lastLevel: 0,
	write(line: string): void {
		destination.lastLevel = sink.lastLevel;
		destination.write(line);
	},
};

const rootLogger = pino(
	{
		level: "trace",
		base: undefined,
		timestamp: pino.stdTimeFunctions.isoTime,
		hooks: {
			logMethod(args, method, level) {
				const minimum = pino.levels.values[settingsForWrite().level] ?? Number.POSITIVE_INFINITY;
				if (level >= minimum) method.apply(this, args);
			},
		},
	},
	sink,
);

function settingsForWrite(): LoggerResolvedSettings {
	if (activeSettings) return activeSettings;
	let settings: LoggerResolvedSettings;
	try {
		settings = resolveSettings();
	} catch {
		// Writing a log line is not the place to refuse a broken config; getLogger() does that.
		settings = { level: normalizeLevel(), file: DEFAULT_LOG_FILE };
	}
	applySettings(settings);
	return settings;
}

/** Apply the level and file of the current config. Throws when the config is broken. */
export function getLogger(): Logger {
	applySettings(resolveSettings());
	return rootLogger;
}

/** Does not read the config, so modules can call it at import. */
export function getChildLogger(bindings: Bindings = {}): Logger {
	return rootLogger.child(bindings);
}

export function getResolvedLoggerSettings(): LoggerResolvedSettings {
	return activeSettings ?? resolveSettings();
}

export function closeLogger(): void {
	closeFile(logFile);
	logFile = null;
	activeSettings = null;
}
