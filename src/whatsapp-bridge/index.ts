import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pino from "pino";
import qrcode from "qrcode-terminal";
import { createWhatsAppAuthWriteTracker, type WhatsAppAuthWriteSnapshot } from "./auth-observe.js";
import {
	openWhatsAppAuthState,
	type WhatsAppAuthStateLike,
	type WhatsAppAuthStore,
	type WhatsAppMigrateAuthStateResult,
	type WhatsAppMultiFileAuthState,
	type WhatsAppSqliteAuthState,
} from "./auth-store.js";
import {
	digestWhatsAppBridgeSendRequest,
	isWhatsAppGroupJid,
	jidToWhatsAppAddressRef,
	parseWhatsAppBridgeAttachments,
	parseWhatsAppDestinationJid,
	signWhatsAppInboundBridgeEvent,
	validateWhatsAppBridgeSend,
	WHATSAPP_BRIDGE_HEALTH_PATH,
	WHATSAPP_BRIDGE_SEND_PATH,
	WHATSAPP_BRIDGE_STATUS_PATH,
	WHATSAPP_INBOUND_BRIDGE_SCHEMA_VERSION,
	WHATSAPP_INBOUND_SIGNATURE_HEADER,
	type WhatsAppBridgeHeaders,
	type WhatsAppBridgeSendRequest,
	type WhatsAppInboundBridgeEvent,
	whatsappBridgeContentForAttachment,
	whatsappInboundBridgeBody,
} from "./contract.js";
import {
	WhatsAppBridgeIdempotencyJournal,
	type WhatsAppBridgeJournalResponse,
} from "./idempotency-journal.js";
import {
	contentFreeWhatsAppErrorClass,
	createContentFreeBaileysLogger,
	createRecentInboundMessageStore,
	logWhatsAppInboundForwardOutcome,
	summarizeWhatsAppUpsert,
} from "./inbound-observe.js";
import { isStaleWhatsAppBridgeGeneration, whatsappBridgeReconnectDelayMs } from "./reconnect.js";
import { forwardWhatsAppInboundWithRetry } from "./relay-forward.js";

const logger = pino({
	level: process.env.LOG_LEVEL ?? process.env.TELCLAUDE_LOG_LEVEL ?? "info",
	name: "whatsapp-bridge",
});

const PORT = Number(process.env.WHATSAPP_BRIDGE_PORT ?? 3004);
const DATA_DIR = process.env.WHATSAPP_BRIDGE_DATA_DIR ?? "/data";
const RELAY_INBOUND_URL =
	process.env.TELCLAUDE_RELAY_INBOUND_URL ?? "http://telclaude:8790/v1/whatsapp/inbound";
const INBOUND_SECRET = process.env.TELCLAUDE_WHATSAPP_INBOUND_SECRET?.trim();
const BRIDGE_SECRET = process.env.TELCLAUDE_WHATSAPP_BRIDGE_SECRET?.trim();
// Longer than the first reconnect delay and a handshake. The relay's request waits much longer.
const SEND_CONNECTION_WAIT_MS = 15_000;
const MAX_BODY_BYTES = 30 * 1024 * 1024;
export const WHATSAPP_INBOUND_FORWARD_TIMEOUT_MS = 30_000;
// The relay refuses a signed event that is older than 5 minutes, and the last attempt needs its time.
const WHATSAPP_INBOUND_RETRY_WINDOW_MS = 5 * 60 * 1000 - WHATSAPP_INBOUND_FORWARD_TIMEOUT_MS;
// Base64 in a JSON body: 22 MiB of media fits the relay's 30 MiB body limit.
const MAX_INBOUND_MEDIA_BYTES = 22 * 1024 * 1024;

export type WhatsAppBridgeBaileysSender = {
	sendMessage(
		jid: string,
		content: Record<string, unknown>,
		options: { readonly messageId: string },
	): Promise<{ key?: { id?: string } }>;
};

type BaileysSocket = WhatsAppBridgeBaileysSender & {
	readonly ev: {
		on(event: string, handler: (...args: unknown[]) => void): void;
	};
	readonly signalRepository: {
		readonly lidMapping: {
			getPNForLID(lid: string): Promise<string | null>;
		};
	};
	end?(error: Error | undefined): void;
};

export type BaileysApi = {
	readonly default: (options: Record<string, unknown>) => BaileysSocket;
	readonly Browsers: {
		readonly macOS: (browser: string) => readonly [string, string, string];
	};
	readonly DisconnectReason: { readonly loggedOut: number };
	readonly fetchLatestBaileysVersion: () => Promise<{ readonly version: readonly number[] }>;
	readonly isHostedLidUser: (jid: string | undefined) => boolean | undefined;
	readonly isHostedPnUser: (jid: string | undefined) => boolean | undefined;
	readonly isLidUser: (jid: string | undefined) => boolean | undefined;
	readonly isPnUser: (jid: string | undefined) => boolean | undefined;
	readonly makeCacheableSignalKeyStore: (keys: unknown, logger: unknown) => unknown;
	readonly useMultiFileAuthState: (folder: string) => Promise<WhatsAppMultiFileAuthState>;
	readonly useSqliteAuthState: (options: {
		readonly dbPath: string;
	}) => Promise<WhatsAppSqliteAuthState>;
	readonly migrateAuthState: (options: {
		readonly from: WhatsAppAuthStateLike;
		readonly to: WhatsAppAuthStateLike;
		readonly logger?: unknown;
	}) => Promise<WhatsAppMigrateAuthStateResult>;
	readonly downloadMediaMessage?: (
		message: unknown,
		type: "buffer",
		options: Record<string, unknown>,
		context: Record<string, unknown>,
	) => Promise<Buffer | Uint8Array>;
};

/** Production loader: the real Baileys module via dynamic import. */
async function defaultBaileysApiLoader(): Promise<BaileysApi> {
	return (await import("@whiskeysockets/baileys")) as unknown as BaileysApi;
}

type BridgeStatus = {
	connected: boolean;
	state: "starting" | "waiting_for_pairing" | "connected" | "disconnected" | "logged_out";
	stopping: boolean;
	lastQrAtMs?: number;
	lastConnectionAtMs?: number;
	lastDisconnectAtMs?: number;
	lastDisconnectReason?: string;
	outboundAuthConfigured: boolean;
	inboundForwardingConfigured: boolean;
};

export class WhatsAppBridgeRuntime {
	private socket: BaileysSocket | null = null;
	private starting: Promise<void> | null = null;
	private shutdownPromise: Promise<void> | null = null;
	private stopping = false;
	private generation = 0;
	private reconnectAttempt = 0;
	private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
	/** Sends that wait for the present connection to open. */
	private readonly connectionWaiters = new Set<() => void>();
	private readonly dataDir: string;
	private authStore: WhatsAppAuthStore | null = null;
	private readonly authWriteTracker = createWhatsAppAuthWriteTracker();
	private readonly idempotencyJournal: WhatsAppBridgeIdempotencyJournal;
	private readonly recentMessages = createRecentInboundMessageStore();
	private readonly sequenceByConversation = new Map<string, number>();
	private readonly inboundForwardAbortController = new AbortController();
	/**
	 * Loads the Baileys module. Overridable via the constructor so tests can
	 * inject a fake without patching the module graph; production always uses
	 * the dynamic import.
	 */
	private readonly apiLoader: () => Promise<BaileysApi>;
	private status: BridgeStatus = {
		connected: false,
		state: "starting",
		stopping: false,
		outboundAuthConfigured: Boolean(BRIDGE_SECRET),
		inboundForwardingConfigured: Boolean(INBOUND_SECRET),
	};

	constructor(dataDir: string, apiLoader?: () => Promise<BaileysApi>) {
		this.dataDir = dataDir;
		this.apiLoader = apiLoader ?? defaultBaileysApiLoader;
		this.idempotencyJournal = new WhatsAppBridgeIdempotencyJournal({ dataDir });
	}

	snapshot(): BridgeStatus & WhatsAppAuthWriteSnapshot {
		return {
			...this.status,
			stopping: this.stopping,
			...this.authWriteTracker.snapshot(),
		};
	}

	start(): Promise<void> {
		if (this.stopping || this.socket) return Promise.resolve();
		if (this.starting) return this.starting;
		this.starting = this.connect()
			.catch((err) => {
				if (!this.stopping) this.scheduleReconnect(null, false);
				throw err;
			})
			.finally(() => {
				this.starting = null;
			});
		return this.starting;
	}

	async send(
		request: WhatsAppBridgeSendRequest,
		requestDigest: `sha256:${string}`,
	): Promise<Record<string, unknown>> {
		await this.waitForConnection();
		if (this.stopping) {
			return {
				ok: false,
				code: "whatsapp_bridge_shutting_down",
				reason: "WhatsApp bridge is shutting down.",
				retryable: true,
			};
		}
		if (!this.socket || !this.status.connected) {
			return {
				ok: false,
				code: "whatsapp_bridge_not_connected",
				reason: "WhatsApp bridge is not paired or not connected.",
				retryable: true,
			};
		}

		const destination = parseWhatsAppDestinationJid(request);
		if (!destination.ok) {
			return { ok: false, code: destination.code, reason: destination.reason, retryable: false };
		}

		const socket = this.socket;
		const messageCount = Math.max(1, request.attachments?.length ?? 0);
		return this.idempotencyJournal.execute(
			{
				idempotencyKey: request.idempotencyKey,
				requestDigest,
				messageCount,
			},
			(messageIds) => sendWhatsAppBridgeRequest(socket, destination.jid, request, messageIds),
		);
	}

	/** Returns at once when no connection is on its way: only the operator can pair the device. */
	private waitForConnection(): Promise<void> {
		const { state } = this.status;
		if (this.stopping || (state !== "starting" && state !== "disconnected")) {
			return Promise.resolve();
		}
		return new Promise((resolve) => {
			const done = (): void => {
				clearTimeout(timer);
				this.connectionWaiters.delete(done);
				resolve();
			};
			const timer = setTimeout(done, SEND_CONNECTION_WAIT_MS);
			this.connectionWaiters.add(done);
		});
	}

	private releaseConnectionWaiters(): void {
		for (const done of this.connectionWaiters) done();
	}

	private async connect(): Promise<void> {
		this.clearReconnectTimer();
		this.generation += 1;
		const generation = this.generation;

		// A reconnect replaces the auth store: close the previous handle first
		// (after draining in-flight auth writes) so repeated reconnects do not
		// leak SQLite file handles.
		await this.closeAuthStore();

		const api = await this.apiLoader();
		if (this.stopping || isStaleWhatsAppBridgeGeneration(generation, this.generation)) return;
		const authStore = await openWhatsAppAuthState({ dataDir: this.dataDir, api, logger });
		if (this.stopping || isStaleWhatsAppBridgeGeneration(generation, this.generation)) {
			authStore.close();
			return;
		}
		this.authStore = authStore;
		const { state, saveCreds } = authStore;
		if (!isRecord(state) || !("creds" in state) || !("keys" in state)) {
			throw new Error("WhatsApp auth state is missing creds or keys");
		}
		const { version } = await api.fetchLatestBaileysVersion();
		if (this.stopping || isStaleWhatsAppBridgeGeneration(generation, this.generation)) return;
		const baileysLogger = createContentFreeBaileysLogger(logger);
		const socket = api.default({
			auth: {
				creds: state.creds,
				keys: api.makeCacheableSignalKeyStore(state.keys, baileysLogger),
			},
			version,
			browser: api.Browsers.macOS("Chrome"),
			logger: baileysLogger,
			syncFullHistory: false,
			// Baileys defaults to announcing "available" on connect. This socket stays
			// up all day, so WhatsApp would treat the owner as active on this device
			// and hold back the alerts on their phone.
			markOnlineOnConnect: false,
			getMessage: (key: {
				readonly remoteJid?: string;
				readonly id?: string;
				readonly fromMe?: boolean;
			}) => this.recentMessages.getMessage(key),
		});

		this.socket = socket;
		socket.ev.on("creds.update", () => {
			if (this.stopping || isStaleWhatsAppBridgeGeneration(generation, this.generation)) return;
			void this.authWriteTracker
				.enqueue(saveCreds)
				.catch((err) =>
					logger.warn(
						{ errorClass: contentFreeWhatsAppErrorClass(err) },
						"WhatsApp auth write failed",
					),
				);
		});
		socket.ev.on("connection.update", (update) => {
			if (isStaleWhatsAppBridgeGeneration(generation, this.generation)) return;
			this.handleConnectionUpdate(api, socket, generation, update);
		});
		socket.ev.on("messages.upsert", (event) => {
			if (isStaleWhatsAppBridgeGeneration(generation, this.generation)) return;
			void this.handleMessages(api, socket, event).catch((err) =>
				logWhatsAppInboundForwardOutcome(logger, {
					kind: "failed",
					error: err,
				}),
			);
		});
	}

	stop(): Promise<void> {
		if (this.shutdownPromise) return this.shutdownPromise;
		this.stopping = true;
		this.inboundForwardAbortController.abort();
		this.clearReconnectTimer();
		this.generation += 1;
		const socket = this.socket;
		this.socket = null;
		this.status = {
			...this.status,
			connected: false,
			state: "disconnected",
			lastDisconnectAtMs: Date.now(),
			lastDisconnectReason: "shutdown",
		};
		this.endSocket(socket);
		this.releaseConnectionWaiters();

		const starting = this.starting;
		this.shutdownPromise = (async () => {
			await starting?.catch(() => undefined);
			await this.closeAuthStore();
		})();
		return this.shutdownPromise;
	}

	/**
	 * Close the current auth store, draining in-flight auth writes first so a
	 * creds write racing the close is persisted rather than cut mid-flight.
	 * Safe to call when no store is open; used by both `connect()` (reconnect
	 * replaces the store) and `stop()` (teardown).
	 */
	private async closeAuthStore(): Promise<void> {
		const authStore = this.authStore;
		if (!authStore) return;
		this.authStore = null;
		try {
			await this.authWriteTracker.drain();
		} catch {
			// a failed drain must not block the close
		}
		try {
			authStore.close();
		} catch {
			// best-effort: the handle is being replaced or torn down anyway
		}
	}

	private handleConnectionUpdate(
		api: BaileysApi,
		socket: BaileysSocket,
		generation: number,
		update: unknown,
	): void {
		if (isStaleWhatsAppBridgeGeneration(generation, this.generation)) return;
		const record = isRecord(update) ? update : {};
		const qr = typeof record.qr === "string" ? record.qr : undefined;
		if (qr) {
			this.status = {
				...this.status,
				connected: false,
				state: "waiting_for_pairing",
				lastQrAtMs: Date.now(),
			};
			logger.info("WhatsApp pairing QR received; scan it with the operator device.");
			qrcode.generate(qr, { small: true });
		}

		const connection = typeof record.connection === "string" ? record.connection : undefined;
		if (connection === "open") {
			this.reconnectAttempt = 0;
			this.clearReconnectTimer();
			this.status = {
				...this.status,
				connected: true,
				state: "connected",
				lastConnectionAtMs: Date.now(),
				lastDisconnectReason: undefined,
			};
			this.releaseConnectionWaiters();
			logger.info("WhatsApp bridge connected.");
			return;
		}
		if (connection !== "close") return;

		const statusCode = readDisconnectStatusCode(record.lastDisconnect);
		const loggedOut = statusCode === api.DisconnectReason.loggedOut;
		this.generation += 1;
		this.endSocket(socket);
		if (this.socket === socket) this.socket = null;
		this.status = {
			...this.status,
			connected: false,
			state: loggedOut ? "logged_out" : "disconnected",
			lastDisconnectAtMs: Date.now(),
			lastDisconnectReason: statusCode ? `status=${statusCode}` : "unknown",
		};
		logger.warn(
			{ statusCode, loggedOut },
			loggedOut ? "WhatsApp bridge logged out." : "WhatsApp bridge disconnected.",
		);
		this.scheduleReconnect(statusCode, loggedOut);
	}

	private scheduleReconnect(statusCode: number | null, loggedOut: boolean): void {
		this.clearReconnectTimer();
		const delayMs = whatsappBridgeReconnectDelayMs({
			loggedOut,
			statusCode,
			attempt: this.reconnectAttempt,
		});
		if (delayMs === null) return;
		this.reconnectAttempt += 1;
		logger.info(
			{ delayMs, statusCode, attempt: this.reconnectAttempt },
			"WhatsApp bridge reconnect scheduled",
		);
		this.reconnectTimer = setTimeout(() => {
			this.reconnectTimer = null;
			void this.start().catch((err) =>
				logger.warn({ err: errorMessage(err) }, "WhatsApp bridge reconnect failed"),
			);
		}, delayMs);
		this.reconnectTimer.unref();
	}

	private clearReconnectTimer(): void {
		if (!this.reconnectTimer) return;
		clearTimeout(this.reconnectTimer);
		this.reconnectTimer = null;
	}

	private endSocket(socket: BaileysSocket | null): void {
		if (!socket) return;
		try {
			socket.end?.(undefined);
		} catch {
			// already closed
		}
	}

	private async handleMessages(
		api: BaileysApi,
		socket: BaileysSocket,
		event: unknown,
	): Promise<void> {
		logger.info(summarizeWhatsAppUpsert(event), "WhatsApp inbound upsert");
		const record = isRecord(event) ? event : {};
		const messages = Array.isArray(record.messages) ? record.messages : [];
		for (const message of messages) {
			if (isRecord(message) && isRecord(message.key)) {
				this.recentMessages.remember(message.key, message.message);
			}
		}
		if (!INBOUND_SECRET) {
			logWhatsAppInboundForwardOutcome(logger, {
				kind: "skipped",
				reason: "inbound_unconfigured",
			});
			return;
		}
		for (const message of messages) {
			await this.forwardMessage(api, socket, message);
		}
	}

	private async forwardMessage(
		api: BaileysApi,
		socket: BaileysSocket,
		message: unknown,
	): Promise<void> {
		const inboundSecret = INBOUND_SECRET;
		if (!inboundSecret) return;

		if (!isRecord(message)) {
			logWhatsAppInboundForwardOutcome(logger, { kind: "skipped", reason: "missing_id" });
			return;
		}
		const key = isRecord(message.key) ? message.key : {};
		if (key.fromMe === true) {
			logWhatsAppInboundForwardOutcome(logger, { kind: "skipped", reason: "from_me" });
			return;
		}
		const remoteJid = typeof key.remoteJid === "string" ? key.remoteJid : undefined;
		const messageId = typeof key.id === "string" ? key.id : undefined;
		if (!remoteJid || !messageId) {
			logWhatsAppInboundForwardOutcome(logger, { kind: "skipped", reason: "missing_id" });
			return;
		}

		const chatKind = isWhatsAppGroupJid(remoteJid) ? "group" : "direct";
		if (chatKind === "group") {
			logWhatsAppInboundForwardOutcome(logger, { kind: "skipped", reason: "group" });
			return;
		}

		const identity = await resolveWhatsAppInboundDirectIdentity(key, {
			isPhoneJid: (jid) => api.isPnUser(jid) === true || api.isHostedPnUser(jid) === true,
			isLidJid: (jid) => api.isLidUser(jid) === true || api.isHostedLidUser(jid) === true,
			getPhoneJidForLid: (lid) => socket.signalRepository.lidMapping.getPNForLID(lid),
		});
		if (!identity) {
			logWhatsAppInboundForwardOutcome(logger, {
				kind: "skipped",
				reason: "unresolved_sender",
			});
			return;
		}

		const content = await extractContent(api, message);
		if (!content) {
			logWhatsAppInboundForwardOutcome(logger, { kind: "skipped", reason: "no_content" });
			return;
		}

		const receivedAtMs = Date.now();
		const relayConversationId = identity.conversationKey;
		const eventPayload: WhatsAppInboundBridgeEvent = {
			schemaVersion: WHATSAPP_INBOUND_BRIDGE_SCHEMA_VERSION,
			eventId: `wa:${remoteJid}:${messageId}`,
			messageId,
			cursorSequence: this.nextSequence(relayConversationId, receivedAtMs),
			chatKind,
			senderAddressRef: identity.senderAddressRef,
			conversationKey: relayConversationId,
			...content,
			receivedAtMs,
		};

		const body = whatsappInboundBridgeBody(eventPayload);
		try {
			const response = await forwardWhatsAppInboundWithRetry(
				RELAY_INBOUND_URL,
				{
					method: "POST",
					headers: {
						"Content-Type": "application/json",
						Accept: "application/json",
						[WHATSAPP_INBOUND_SIGNATURE_HEADER]: signWhatsAppInboundBridgeEvent(
							eventPayload,
							inboundSecret,
						),
					},
					body,
				},
				{
					timeoutMs: WHATSAPP_INBOUND_FORWARD_TIMEOUT_MS,
					signal: this.inboundForwardAbortController.signal,
					deadlineMs: receivedAtMs + WHATSAPP_INBOUND_RETRY_WINDOW_MS,
					onRetry: ({ attempt, delayMs, status }) =>
						logWhatsAppInboundForwardOutcome(logger, {
							kind: "retrying",
							attempt,
							delayMs,
							...(status !== undefined ? { status } : {}),
						}),
				},
			);
			if (!response.ok) {
				logWhatsAppInboundForwardOutcome(logger, {
					kind: "rejected",
					status: response.status,
				});
				return;
			}
			logWhatsAppInboundForwardOutcome(logger, {
				kind: "forwarded",
				status: response.status,
			});
		} catch (error) {
			logWhatsAppInboundForwardOutcome(logger, {
				kind: "failed",
				error,
			});
		}
	}

	private nextSequence(conversationKey: string, receivedAtMs: number): number {
		const previous = this.sequenceByConversation.get(conversationKey) ?? 0;
		const next = Math.max(Math.floor(receivedAtMs), previous + 1);
		this.sequenceByConversation.set(conversationKey, next);
		return next;
	}
}

export type WhatsAppInboundDirectIdentity = {
	readonly senderAddressRef: string;
	readonly conversationKey: string;
};

export async function resolveWhatsAppInboundDirectIdentity(
	key: Record<string, unknown>,
	options: {
		readonly isPhoneJid: (jid: string) => boolean;
		readonly isLidJid: (jid: string) => boolean;
		readonly getPhoneJidForLid: (lid: string) => Promise<string | null>;
	},
): Promise<WhatsAppInboundDirectIdentity | null> {
	const primaryJid = typeof key.remoteJid === "string" ? key.remoteJid : null;
	if (!primaryJid) return null;
	const alternateJid = typeof key.remoteJidAlt === "string" ? key.remoteJidAlt : null;

	let phoneJid = [primaryJid, alternateJid].find((candidate): candidate is string =>
		Boolean(candidate && options.isPhoneJid(candidate)),
	);
	if (!phoneJid && options.isLidJid(primaryJid)) {
		try {
			phoneJid = (await options.getPhoneJidForLid(primaryJid)) ?? undefined;
		} catch {
			return null;
		}
	}
	if (!phoneJid || !options.isPhoneJid(phoneJid)) return null;

	const senderAddressRef = jidToWhatsAppAddressRef(phoneJid);
	if (!senderAddressRef) return null;
	const phoneDigits = senderAddressRef.slice("whatsapp:+".length);
	return {
		senderAddressRef,
		conversationKey: `whatsapp:${phoneDigits}@s.whatsapp.net`,
	};
}

export async function sendWhatsAppBridgeRequest(
	socket: WhatsAppBridgeBaileysSender,
	destinationJid: string,
	request: WhatsAppBridgeSendRequest,
	messageIds: readonly string[],
): Promise<WhatsAppBridgeJournalResponse> {
	try {
		const sentIds: string[] = [];
		const attachments = request.attachments ?? [];
		if (attachments.length === 0) {
			const messageId = requireMessageId(messageIds, 0);
			const sent = await socket.sendMessage(
				destinationJid,
				{ text: request.body.trim() || " " },
				{ messageId },
			);
			sentIds.push(sent.key?.id ?? messageId);
		} else {
			for (const [index, attachment] of attachments.entries()) {
				const content = whatsappBridgeContentForAttachment(
					attachment,
					index === 0 ? request.body : "",
				);
				const messageId = requireMessageId(messageIds, index);
				const sent = await socket.sendMessage(destinationJid, content, { messageId });
				sentIds.push(sent.key?.id ?? messageId);
			}
		}
		return {
			ok: true,
			...(sentIds[0] ? { platformMessageId: sentIds[0] } : {}),
			...(sentIds.at(-1) ? { observedThreadMessageId: sentIds.at(-1) } : {}),
		};
	} catch (err) {
		logger.warn({ err: errorMessage(err), outboundRef: request.outboundRef }, "send failed");
		return {
			ok: false,
			code: "whatsapp_bridge_send_failed",
			reason: "WhatsApp bridge send failed.",
			retryable: true,
		};
	}
}

function requireMessageId(messageIds: readonly string[], index: number): string {
	const messageId = messageIds[index];
	if (!messageId) throw new Error(`missing deterministic WhatsApp message id for part ${index}`);
	return messageId;
}

async function main(): Promise<void> {
	const runtime = new WhatsAppBridgeRuntime(DATA_DIR);
	void runtime
		.start()
		.catch((err) =>
			logger.warn({ err: errorMessage(err) }, "initial WhatsApp bridge start failed"),
		);

	const server = http.createServer((req, res) => {
		void handleRequest(runtime, req, res).catch((err) => {
			logger.error({ err: errorMessage(err) }, "request failed");
			writeJson(res, 500, { ok: false, code: "internal_error", reason: "Internal error." });
		});
	});

	server.listen(PORT, "0.0.0.0", () => {
		logger.info({ port: PORT, dataDir: DATA_DIR }, "WhatsApp bridge listening");
	});

	let shutdownPromise: Promise<void> | null = null;
	const requestShutdown = (signal: string): void => {
		if (shutdownPromise) return;
		shutdownPromise = (async () => {
			logger.info({ signal }, "WhatsApp bridge shutting down");
			await runtime.stop();
			await new Promise<void>((resolve) => {
				server.close((error) => {
					if (error) {
						logger.warn(
							{ errorClass: contentFreeWhatsAppErrorClass(error) },
							"WhatsApp bridge HTTP server close failed",
						);
					}
					resolve();
				});
			});
			process.exit(0);
		})();
		void shutdownPromise.catch((error) => {
			logger.error(
				{ errorClass: contentFreeWhatsAppErrorClass(error) },
				"WhatsApp bridge shutdown failed",
			);
			process.exit(1);
		});
	};
	process.on("SIGTERM", () => requestShutdown("SIGTERM"));
	process.on("SIGINT", () => requestShutdown("SIGINT"));
}

async function handleRequest(
	runtime: WhatsAppBridgeRuntime,
	req: http.IncomingMessage,
	res: http.ServerResponse,
): Promise<void> {
	const pathName = new URL(req.url ?? "/", "http://whatsapp-bridge").pathname;
	if (req.method === "GET" && pathName === WHATSAPP_BRIDGE_HEALTH_PATH) {
		writeJson(res, 200, { ok: true, ...runtime.snapshot() });
		return;
	}
	if (req.method === "GET" && pathName === WHATSAPP_BRIDGE_STATUS_PATH) {
		writeJson(res, 200, { ok: true, ...runtime.snapshot() });
		return;
	}
	if (req.method !== "POST" || pathName !== WHATSAPP_BRIDGE_SEND_PATH) {
		writeJson(res, 404, { ok: false, code: "not_found" });
		return;
	}

	const body = await readBody(req, MAX_BODY_BYTES);
	let parsed: unknown;
	try {
		parsed = JSON.parse(body);
	} catch {
		writeJson(res, 400, { ok: false, code: "invalid_json", reason: "Body must be JSON." });
		return;
	}

	const validation = validateWhatsAppBridgeSend(
		parsed,
		req.headers as WhatsAppBridgeHeaders,
		BRIDGE_SECRET ?? "",
	);
	if (!validation.ok) {
		writeJson(res, validation.status, {
			ok: false,
			code: validation.code,
			reason: validation.reason,
			retryable: false,
		});
		return;
	}

	const request = parseSendRequest(parsed);
	if (!request.ok) {
		writeJson(res, 400, {
			ok: false,
			code: request.code,
			reason: request.reason,
			retryable: false,
		});
		return;
	}

	writeJson(res, 200, await runtime.send(request.request, digestWhatsAppBridgeSendRequest(parsed)));
}

function parseSendRequest(
	value: unknown,
):
	| { readonly ok: true; readonly request: WhatsAppBridgeSendRequest }
	| { readonly ok: false; readonly code: string; readonly reason: string } {
	if (!isRecord(value)) {
		return { ok: false, code: "invalid_request", reason: "Request must be an object." };
	}
	const destination = isRecord(value.destination) ? value.destination : null;
	if (!destination) {
		return { ok: false, code: "invalid_request", reason: "destination is required." };
	}
	const request: WhatsAppBridgeSendRequest = {
		schemaVersion: String(value.schemaVersion ?? ""),
		outboundRef: String(value.outboundRef ?? ""),
		idempotencyKey: String(value.idempotencyKey ?? ""),
		destination: {
			kind: String(destination.kind ?? ""),
			...(typeof destination.addressRef === "string" ? { addressRef: destination.addressRef } : {}),
		},
		body: typeof value.body === "string" ? value.body : "",
		attachments: parseWhatsAppBridgeAttachments(value.attachments),
	};
	return { ok: true, request };
}

type InboundContent = Pick<
	WhatsAppInboundBridgeEvent,
	"text" | "attachments" | "contentUndelivered"
>;

const MEDIA_CONTENT_KEYS = [
	"imageMessage",
	"videoMessage",
	"audioMessage",
	"documentMessage",
	"stickerMessage",
];

// Nothing to answer. The photos of an album follow as messages of their own.
const CONTROL_CONTENT_KEYS = new Set([
	"albumMessage",
	"encReactionMessage",
	"fastRatchetKeySenderKeyDistributionMessage",
	"keepInChatMessage",
	"messageContextInfo",
	"pinInChatMessage",
	"pollUpdateMessage",
	"protocolMessage",
	"reactionMessage",
	"secretEncryptedMessage",
	"senderKeyDistributionMessage",
]);

/** Returns null when the message has nothing that the sender expects an answer to. */
async function extractContent(
	api: BaileysApi,
	message: Record<string, unknown>,
): Promise<InboundContent | null> {
	const content = unwrapMessage(message.message);
	if (!isRecord(content)) return null;
	const text = extractText(content);
	const undelivered: InboundContent = {
		...(text ? { text } : {}),
		attachments: [],
		contentUndelivered: true,
	};
	const media = MEDIA_CONTENT_KEYS.map((key) => content[key]).find(isRecord);
	if (!media) {
		if (text) return { text, attachments: [] };
		const hasUnreadableContent = Object.entries(content).some(
			([key, value]) => isRecord(value) && !CONTROL_CONTENT_KEYS.has(key),
		);
		return hasUnreadableContent ? undelivered : null;
	}
	if (
		typeof media.mimetype !== "string" ||
		!api.downloadMediaMessage ||
		Number(media.fileLength ?? 0) > MAX_INBOUND_MEDIA_BYTES
	) {
		return undelivered;
	}
	try {
		const downloaded = await api.downloadMediaMessage(
			message,
			"buffer",
			{},
			{ logger: pino({ level: "silent" }) },
		);
		const bytes = Buffer.from(downloaded);
		if (bytes.byteLength === 0 || bytes.byteLength > MAX_INBOUND_MEDIA_BYTES) return undelivered;
		return {
			...(text ? { text } : {}),
			attachments: [
				{ mediaType: media.mimetype, bytesBase64: bytes.toString("base64"), scanState: "pending" },
			],
		};
	} catch (err) {
		logger.warn({ err: errorMessage(err) }, "media download failed");
		return undelivered;
	}
}

function extractText(content: Record<string, unknown>): string | undefined {
	if (typeof content.conversation === "string") return content.conversation;
	if (
		isRecord(content.extendedTextMessage) &&
		typeof content.extendedTextMessage.text === "string"
	) {
		return content.extendedTextMessage.text;
	}
	for (const key of ["imageMessage", "videoMessage", "documentMessage"] as const) {
		const entry = content[key];
		if (isRecord(entry) && typeof entry.caption === "string") return entry.caption;
	}
	return undefined;
}

/** WhatsApp wraps content (disappearing, view-once, album photo, edit) as `{ <kind>: { message } }`. */
function unwrapMessage(message: unknown): unknown {
	if (!isRecord(message)) return message;
	const wrapper = Object.values(message).find(
		(value): value is Record<string, unknown> => isRecord(value) && isRecord(value.message),
	);
	return wrapper ? unwrapMessage(wrapper.message) : message;
}

function readDisconnectStatusCode(value: unknown): number | null {
	if (!isRecord(value)) return null;
	const error = isRecord(value.error) ? value.error : {};
	const output = isRecord(error.output) ? error.output : {};
	const statusCode = output.statusCode ?? error.statusCode;
	return typeof statusCode === "number" ? statusCode : null;
}

function readBody(req: http.IncomingMessage, limit: number): Promise<string> {
	return new Promise((resolve, reject) => {
		let size = 0;
		const chunks: Buffer[] = [];
		req.on("data", (chunk: Buffer) => {
			size += chunk.byteLength;
			if (size > limit) {
				reject(new Error("request body too large"));
				req.destroy();
				return;
			}
			chunks.push(chunk);
		});
		req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
		req.on("error", reject);
	});
}

function writeJson(
	res: http.ServerResponse,
	status: number,
	payload: Record<string, unknown>,
): void {
	if (res.headersSent) return;
	res.writeHead(status, { "Content-Type": "application/json" });
	res.end(JSON.stringify(payload));
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorMessage(err: unknown): string {
	return err instanceof Error ? err.message : String(err);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	void main().catch((err) => {
		logger.error({ err: errorMessage(err) }, "WhatsApp bridge failed to start");
		process.exit(1);
	});
}
