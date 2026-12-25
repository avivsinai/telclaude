import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { edgePreparedPayloadHash } from "../../src/hermes/edge-adapter-runtime.js";
import {
	createTelclaudeMcpSideEffectApprovalVerifier,
	generateTelclaudeMcpSideEffectApprovalToken,
	type TelclaudeMcpSideEffectApprovalSignatureVerifier,
	type TelclaudeMcpSideEffectApprovalSigner,
	TelclaudeMcpSideEffectJtiStore,
} from "../../src/hermes/mcp/approval-token.js";
import { createTelclaudeMcpAuthorityRegistry } from "../../src/hermes/mcp/authority-registry.js";
import {
	type CreateTelclaudeMcpLedgerExecuteDependenciesOptions,
	createTelclaudeMcpLedgerExecuteDependencies,
} from "../../src/hermes/mcp/ledger-execute.js";
import { createFailClosedTelclaudeLiveMcpRelayClients } from "../../src/hermes/mcp/live-runtime.js";
import { createTelclaudeLiveMcpRelayHttpServer } from "../../src/hermes/mcp/live-server.js";
import {
	consumeTelclaudeLiveMcpSideEffectApproval,
	requestTelclaudeLiveMcpSideEffectApproval,
	setTelclaudeLiveMcpSideEffectApprovalBinding,
} from "../../src/hermes/mcp/live-side-effect-approvals.js";
import { createSideEffectHumanApprovalController } from "../../src/hermes/mcp/side-effect-human-approval.js";
import {
	createTelclaudeMcpSideEffectLedger,
	type TelclaudeMcpBrowserWriteSideEffectPrepareInput,
	type TelclaudeMcpOutboundSideEffectPrepareInput,
	type TelclaudeMcpProviderSideEffectPrepareInput,
	type TelclaudeMcpScheduledOutboundSideEffectPrepareInput,
	type TelclaudeMcpSideEffectRecord,
} from "../../src/hermes/mcp/side-effect-ledger.js";
import type { RelayConversationInboundTurn } from "../../src/hermes/relay-conversation-store.js";
import {
	collectHouseholdMetricRollups,
	configureHouseholdMetrics,
} from "../../src/household-metrics/store.js";
import {
	type BrowserActEvidencePage,
	type BrowserActJsonValue,
	type BrowserActScreenshotSink,
	captureBrowserActEvidence,
} from "../../src/relay/browser-act-evidence.js";
import { prepareBrowserWrite } from "../../src/relay/browser-write-confirm.js";
import type { ProviderProxyResponse } from "../../src/relay/provider-proxy.js";
import { getPendingApprovalsForChat } from "../../src/security/approvals.js";
import type { StepUpVerificationMetadata } from "../../src/security/totp-session.js";
import { closeDb, getDb, resetDatabase } from "../../src/storage/db.js";

const ORIGINAL_DATA_DIR = process.env.TELCLAUDE_DATA_DIR;

describe("Hermes MCP side-effect human approvals", () => {
	let tempDir: string;
	let jtiStore: TelclaudeMcpSideEffectJtiStore;
	let vault: MockVaultClient;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-mcp-human-approval-"));
		process.env.TELCLAUDE_DATA_DIR = tempDir;
		resetDatabase();
		jtiStore = new TelclaudeMcpSideEffectJtiStore(tempDir);
		vault = new MockVaultClient();
	});

	afterEach(() => {
		configureHouseholdMetrics({ enabled: false });
		setTelclaudeLiveMcpSideEffectApprovalBinding(null);
		jtiStore.close();
		closeDb();
		fs.rmSync(tempDir, { recursive: true, force: true });
		if (ORIGINAL_DATA_DIR === undefined) {
			delete process.env.TELCLAUDE_DATA_DIR;
		} else {
			process.env.TELCLAUDE_DATA_DIR = ORIGINAL_DATA_DIR;
		}
	});

	it("creates a durable approval row bound to WYSIWYG render and the full side-effect binding", async () => {
		const record = prepareProviderRecord();
		const controller = createController();

		const request = await controller.request({ record, chatId: 111, username: "operator" });

		expect(request).toMatchObject({
			ok: true,
			bindingDigest: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
		});
		if (!request.ok) throw new Error(request.reason);
		const [approval] = getPendingApprovalsForChat(111);
		expect(approval).toMatchObject({
			nonce: request.nonce,
			requestId: record.approvalRequestId,
			from: record.actorId,
			to: record.approverActorId,
			messageId: record.ref,
			riskTier: "high",
			sessionKey: record.ref,
		});
		expect(approval?.body).toContain("Hermes MCP provider side-effect approval required");
		expect(approval?.body).toContain("Human-visible render:\nTransfer ILS 100 to saved recipient");
		expect(approval?.body).toContain(`Params hash: ${record.paramsHash}`);
		expect(approval?.body).toContain(`Body hash: ${record.bodyHash}`);
		expect(approval?.body).toContain(`Binding digest: ${request.bindingDigest}`);
		expect(approval?.body).toContain(`"ref":"${record.ref}"`);
	});

	it("excludes scheduled outbound records from human approval and reply auto-grant", async () => {
		const record = prepareScheduledOutboundRecord();
		const controller = createController();

		await expect(controller.request({ record, chatId: 111 })).resolves.toEqual({
			ok: false,
			code: "scheduled_outbound_human_approval_denied",
			reason: "scheduled outbound uses only the server-owned reminder policy authorizer",
			retryable: false,
		});
		expect(() => requestTelclaudeLiveMcpSideEffectApproval(controller, record)).toThrow(
			"scheduled outbound cannot enter the live human approval lane",
		);
		expect(getPendingApprovalsForChat(111)).toEqual([]);
	});

	it("publishes household provider approvals immediately after the durable row exists", async () => {
		const record = prepareProviderRecord({
			actorId: "household:whatsapp:parent-a",
			approverActorId: "telegram:111",
			profileId: "parent-a",
			domain: "household",
			providerId: "clalit",
			service: "clalit",
			action: "prescription_renewal",
			params: { prescriptionId: "synthetic-rx" },
			subjectUserId: "household:parent-a",
			providerAccountRef: "clalit:household:parent-a",
			wysiwysRender: "clalit.clalit.prescription_renewal",
		});
		const controller = createController();
		const published: Array<{ nonce: string; chatId: number; rowExists: boolean }> = [];

		await requestTelclaudeLiveMcpSideEffectApproval(controller, record, async (input) => {
			published.push({
				nonce: input.nonce,
				chatId: input.chatId,
				rowExists: getPendingApprovalsForChat(input.chatId).some(
					(approval) => approval.nonce === input.nonce,
				),
			});
		});

		expect(published).toEqual([
			{ nonce: expect.stringMatching(/^[a-f0-9]{16}$/), chatId: 111, rowExists: true },
		]);
	});

	it("publishes one code with only generic fields for every write that is not auto-granted", async () => {
		const approverActorId = "telegram:111";
		const records = [
			prepareProviderRecord({ approverActorId }),
			await prepareBrowserWriteRecord({
				submittedValues: { recipient: "alice@example.com" },
				approverActorId,
			}),
			prepareOutboundRecord({ approverActorId }),
		];
		const controller = createController();
		const published: Array<{ nonce: string }> = [];
		const nonces: Array<string | undefined> = [];

		for (const record of records) {
			await requestTelclaudeLiveMcpSideEffectApproval(controller, record, async (input) => {
				published.push(input);
			});
			nonces.push(getPendingApprovalsForChat(111)[0]?.nonce);
		}

		expect(published.map((input) => input.nonce)).toEqual(nonces);
		expect(published).toEqual([
			{
				chatId: 111,
				nonce: nonces[0],
				domain: "private",
				service: "bank",
				action: "transfer.prepare",
			},
			{ chatId: 111, nonce: nonces[1], domain: "private", service: "browser", action: "click" },
			{ chatId: 111, nonce: nonces[2], domain: "private", service: "outbound", action: "whatsapp" },
		]);
	});

	it("revokes instead of showing free text from the runtime on the approval card", async () => {
		const record = prepareProviderRecord({
			approverActorId: "telegram:111",
			action: "create_draft\nMessage: the salary is 9000",
		});
		const publish = vi.fn();

		await expect(
			requestTelclaudeLiveMcpSideEffectApproval(createController(), record, publish),
		).rejects.toThrow("side-effect approval notification failed");
		expect(publish).not.toHaveBeenCalled();
		expect(getPendingApprovalsForChat(111)).toEqual([]);
	});

	it("revokes the pending row when immediate household approval notification fails", async () => {
		const record = prepareProviderRecord({
			actorId: "household:whatsapp:parent-a",
			approverActorId: "telegram:111",
			profileId: "parent-a",
			domain: "household",
			providerId: "clalit",
			service: "clalit",
			action: "prescription_renewal",
			subjectUserId: "household:parent-a",
			providerAccountRef: "clalit:primary",
			wysiwysRender: "clalit.clalit.prescription_renewal",
		});
		const controller = createController();

		await expect(
			requestTelclaudeLiveMcpSideEffectApproval(controller, record, async () => {
				throw new Error("synthetic Telegram failure with code 654321");
			}),
		).rejects.toThrow("side-effect approval notification failed");
		expect(getPendingApprovalsForChat(111)).toEqual([]);
	});

	it("renders WhatsApp outbound approvals with exact recipient, body, attachment hashes, ttl, and idempotency key", async () => {
		const attachmentHash =
			"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
		const record = prepareOutboundRecord({
			requestedBody: "Send the gate code.",
			renderedBody: "Send the gate code.",
			destination: "operator phone",
			resolvedDestination: {
				kind: "address",
				addressRef: "whatsapp:+15551234567",
				conversationId: "whatsapp:+15551234567",
			},
			mediaRefs: ["tc-quarantine:front-door-photo"],
			preparedMediaRefs: [
				{
					quarantineId: "tc-quarantine:front-door-photo",
					contentHash: attachmentHash,
				},
			],
			edgePreparedHash: edgePreparedPayloadHash({
				channel: "whatsapp",
				resolvedDestination: {
					kind: "address",
					addressRef: "whatsapp:+15551234567",
					conversationId: "whatsapp:+15551234567",
				},
				body: "Send the gate code.",
				mediaRefs: [
					{
						quarantineId: "tc-quarantine:front-door-photo",
						contentHash: attachmentHash,
					},
				],
			}),
			idempotencyKey: "idem-whatsapp-operator-self",
		});
		const controller = createController();

		const request = await controller.request({ record, chatId: 111, username: "operator" });

		expect(request).toMatchObject({ ok: true });
		const [approval] = getPendingApprovalsForChat(111);
		expect(approval?.body).toContain("Hermes MCP outbound side-effect approval required");
		expect(approval?.body).toContain("Channel: whatsapp");
		expect(approval?.body).toContain("Recipient: whatsapp:+15551234567");
		expect(approval?.body).toContain("Thread: whatsapp:+15551234567");
		expect(approval?.body).toContain("Conversation: conv_11111111111111111111111111111111");
		expect(approval?.body).toContain("Body: Send the gate code.");
		expect(approval?.body).toContain(`Attachment hashes: ${attachmentHash}`);
		expect(approval?.body).toContain("TTL ms: 300000");
		expect(approval?.body).toContain("Idempotency key: idem-whatsapp-operator-self");
		expect(approval?.body).toContain("Human-visible render:\nSend the gate code.");
	});

	it("renders browser-write approvals with the redacted submitted values the operator is signing", async () => {
		const apiKey = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
		const record = await prepareBrowserWriteRecord({
			submittedValues: { apiKey, recipient: "alice@example.com" },
		});
		const controller = createController();

		const request = await controller.request({ record, chatId: 111, username: "operator" });

		expect(request).toMatchObject({ ok: true });
		const [approval] = getPendingApprovalsForChat(111);
		expect(approval?.body).toContain("Hermes MCP browser-write side-effect approval required");
		expect(approval?.body).toContain("Authority domain: private");
		expect(approval?.body).toContain("Host: shop.example.com");
		expect(approval?.body).toContain("Verb: click");
		expect(approval?.body).toContain(`Screenshot hash: ${record.evidenceScreenshotHash}`);
		expect(approval?.body).toContain(`Screenshot ref: ${record.evidenceScreenshotRef}`);
		// The redaction actually fires end-to-end: the operator sees the scrubbed value,
		// never the raw secret, on the card body AND in the WYSIWYS render echo.
		expect(approval?.body).toContain("Submitted values:");
		expect(approval?.body).toContain("• apiKey: [REDACTED:openai_api_key]");
		expect(approval?.body).toContain("• recipient: alice@example.com");
		expect(approval?.body).toContain(
			"values: apiKey: [REDACTED:openai_api_key]; recipient: alice@example.com",
		);
		expect(approval?.body).not.toContain(apiKey);
	});

	it("mints a one-shot server-side token after durable approval and authorizes the exact ledger record", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-human-token",
			defaultTtlMs: 300_000,
			verifyApproval: createTelclaudeMcpSideEffectApprovalVerifier({
				vaultClient: vault,
				jtiStore,
				nowSeconds: () => 100,
			}),
		});
		const record = ledger.prepare(providerPrepareInput());
		const controller = createController();
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		const consumed = await controller.consume({
			record,
			chatId: 111,
			approverActorId: record.approverActorId,
			approvalNonce: request.nonce.toUpperCase(),
			stepUp: freshStepUp(record.approverActorId),
		});

		expect(consumed).toMatchObject({
			ok: true,
			actionRef: record.ref,
			approvalId: request.nonce,
			serverSideApprovalStored: true,
		});
		expect("approvalToken" in consumed).toBe(false);
		const stored = controller.takeServerSideApproval({
			actionRef: record.ref,
			record,
			nowMs: 101_000,
		});
		expect(stored).toMatchObject({ ok: true, approvalId: request.nonce });
		if (!stored.ok) throw new Error(stored.reason);
		await expect(ledger.authorize(record.ref, stored.approvalToken)).resolves.toMatchObject({
			ok: true,
			record: {
				ref: record.ref,
				status: "executed",
				approvalId: request.nonce,
			},
		});
		expect(controller.takeServerSideApproval({ actionRef: record.ref, record })).toMatchObject({
			ok: true,
			approvalId: request.nonce,
		});
		stored.finalize();
		expect(controller.takeServerSideApproval({ actionRef: record.ref, record })).toMatchObject({
			ok: false,
			code: "approval_token_unavailable",
		});
	});

	it("counts household approval latency without making approval depend on metrics", async () => {
		configureHouseholdMetrics({ enabled: true });
		const householdRecord = () =>
			prepareProviderRecord({
				actorId: "household:whatsapp:parent-a",
				approverActorId: "telegram:111",
				profileId: "parent-a",
				domain: "household",
				providerId: "clalit",
				service: "clalit",
				action: "prescription_renewal",
				subjectUserId: "household:parent-a",
				providerAccountRef: "clalit:primary",
				wysiwysRender: "clalit.clalit.prescription_renewal",
			});
		const controller = createController();
		const first = householdRecord();
		const firstRequest = await controller.request({ record: first, chatId: 111 });
		if (!firstRequest.ok) throw new Error(firstRequest.reason);

		await expect(
			controller.consume({
				record: first,
				chatId: 111,
				approverActorId: first.approverActorId,
				approvalNonce: firstRequest.nonce,
				stepUp: freshStepUp(first.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, serverSideApprovalStored: true });
		expect(collectHouseholdMetricRollups()).toEqual([
			{ bindingKey: "parent-a", metricKind: "approval_latency_le_30s", count: 1 },
		]);

		getDb().exec("DROP TABLE household_metrics");
		const second = householdRecord();
		const secondRequest = await controller.request({ record: second, chatId: 111 });
		if (!secondRequest.ok) throw new Error(secondRequest.reason);
		await expect(
			controller.consume({
				record: second,
				chatId: 111,
				approverActorId: second.approverActorId,
				approvalNonce: secondRequest.nonce,
				stepUp: freshStepUp(second.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, serverSideApprovalStored: true });
	});

	it("requires fresh approver-bound step-up metadata before minting provider approval tokens", async () => {
		const record = prepareProviderRecord();
		const controller = createController();
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toEqual({
			ok: false,
			code: "fresh_step_up_required",
			reason: "fresh TOTP step-up verification is required before minting approval tokens",
			retryable: true,
		});
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, approvalId: request.nonce });
	});

	it("rejects stale or wrong-actor provider step-up metadata before token signing", async () => {
		const record = prepareProviderRecord();
		const controller = createController({ stepUpMaxAgeMs: 30_000 });
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp("telegram:someone-else"),
			}),
		).resolves.toMatchObject({ ok: false, code: "fresh_step_up_actor_mismatch" });
		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId, { verifiedAtMs: 1 }),
			}),
		).resolves.toMatchObject({ ok: false, code: "fresh_step_up_stale" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, approvalId: request.nonce });
	});

	it("requires fresh step-up metadata before minting high-risk outbound approval tokens", async () => {
		const record = prepareOutboundRecord({ domain: "social", profileId: "social" });
		const controller = createController();
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);
		expect(request).not.toHaveProperty("autoGranted");

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "fresh_step_up_required" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, approvalId: request.nonce });
		expect(vault.signCalls).toHaveLength(1);
	});

	it("rejects wrong approver before consuming the legitimate pending approval", async () => {
		const record = prepareProviderRecord();
		const controller = createController();
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: "telegram:wrong",
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "approval_wrong_approver" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, approvalId: request.nonce });
	});

	it("rejects self approval before creating a security approval row", async () => {
		const record = prepareProviderRecord({
			actorId: "telegram:actor",
			approverActorId: "telegram:actor",
		});
		const controller = createController();

		await expect(controller.request({ record, chatId: 111 })).resolves.toEqual({
			ok: false,
			code: "approval_self_approval_denied",
			reason: "side effects require approval by a distinct human approver",
			retryable: false,
		});
		expect(getPendingApprovalsForChat(111)).toEqual([]);
	});

	it("rejects wrong chat and durable body drift without consuming or minting", async () => {
		const record = prepareProviderRecord();
		const controller = createController();
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		await expect(
			controller.consume({
				record,
				chatId: 222,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "approval_wrong_chat" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);

		getDb().prepare("UPDATE approvals SET body = ? WHERE nonce = ?").run("tampered", request.nonce);
		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "approval_binding_mismatch" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);
	});

	it("rejects params drift and WYSIWYG render divergence without burning the pending approval", async () => {
		const record = prepareProviderRecord();
		const controller = createController();
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		await expect(
			controller.consume({
				record: { ...record, params: { amount: 200, currency: "ILS" } },
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "effect_integrity_mismatch" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);

		const divergentRenderController = createController({
			renderProviderApproval: () => "Transfer ILS 200 to saved recipient",
		});
		await expect(
			divergentRenderController.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "approval_wysiwyg_mismatch" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, approvalId: request.nonce });
	});

	it("uses the durable approval row across controller restart and fails closed if the token holder is lost", async () => {
		const record = prepareProviderRecord();
		const issuer = createController();
		const request = await issuer.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		const restartedRelay = createController();
		await expect(
			restartedRelay.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, approvalId: request.nonce });

		const lostWaiterRelay = createController();
		expect(lostWaiterRelay.takeServerSideApproval({ actionRef: record.ref, record })).toEqual({
			ok: false,
			code: "approval_token_unavailable",
			reason: "server-side approval token is unavailable",
			retryable: true,
		});
		expect(restartedRelay.takeServerSideApproval({ actionRef: record.ref, record })).toMatchObject({
			ok: true,
			approvalId: request.nonce,
		});
	});

	it("lets live MCP /approve consume the side-effect row into the server-side token holder", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-live-approval",
			defaultTtlMs: 300_000,
			verifyApproval: createTelclaudeMcpSideEffectApprovalVerifier({
				vaultClient: vault,
				jtiStore,
				nowSeconds: () => 100,
			}),
		});
		const record = ledger.prepare(providerPrepareInput({ approverActorId: "telegram:111" }));
		const controller = createController();
		setTelclaudeLiveMcpSideEffectApprovalBinding({ ledger, controller });

		await requestTelclaudeLiveMcpSideEffectApproval(controller, record);
		const [approval] = getPendingApprovalsForChat(111);
		expect(approval).toMatchObject({
			sessionKey: record.ref,
			to: "telegram:111",
			toolKey: expect.stringMatching(/^hermes\.side-effect-human-approval\.v1:sha256:/),
		});
		if (!approval) throw new Error("missing side-effect approval row");

		await expect(
			consumeTelclaudeLiveMcpSideEffectApproval({
				nonce: approval.nonce.toUpperCase(),
				chatId: 111,
				stepUp: freshStepUp("telegram:111"),
			}),
		).resolves.toMatchObject({
			handled: true,
			ok: true,
			actionRef: record.ref,
			approvalId: approval.nonce,
		});
		expect(getPendingApprovalsForChat(111)).toEqual([]);
		const stored = controller.takeServerSideApproval({
			actionRef: record.ref,
			record,
			nowMs: 101_000,
		});
		expect(stored).toMatchObject({ ok: true, approvalId: approval.nonce });
		if (!stored.ok) throw new Error(stored.reason);
		await expect(ledger.authorize(record.ref, stored.approvalToken)).resolves.toMatchObject({
			ok: true,
			record: { ref: record.ref, status: "executed", approvalId: approval.nonce },
		});
		stored.finalize();
		expect(controller.takeServerSideApproval({ actionRef: record.ref, record })).toMatchObject({
			ok: false,
			code: "approval_token_unavailable",
		});
	});

	it("lets live MCP /approve authorize a provider write prepared by a linked operator", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-live-linked-operator",
			defaultTtlMs: 300_000,
			verifyApproval: createTelclaudeMcpSideEffectApprovalVerifier({
				vaultClient: vault,
				jtiStore,
				nowSeconds: () => 100,
			}),
		});
		const record = ledger.prepare(
			providerPrepareInput({ approverActorId: "telegram:111", providerActorId: "admin" }),
		);
		const controller = createController();
		setTelclaudeLiveMcpSideEffectApprovalBinding({ ledger, controller });
		await requestTelclaudeLiveMcpSideEffectApproval(controller, record);
		const [approval] = getPendingApprovalsForChat(111);
		if (!approval) throw new Error("missing side-effect approval row");

		await expect(
			consumeTelclaudeLiveMcpSideEffectApproval({
				nonce: approval.nonce,
				chatId: 111,
				stepUp: freshStepUp("telegram:111"),
			}),
		).resolves.toEqual({
			handled: true,
			ok: true,
			actionRef: record.ref,
			approvalId: approval.nonce,
		});
		const stored = controller.takeServerSideApproval({ actionRef: record.ref, record });
		if (!stored.ok) throw new Error(stored.reason);
		await expect(ledger.authorize(record.ref, stored.approvalToken)).resolves.toMatchObject({
			ok: true,
			record: { status: "executed", providerActorId: "admin" },
		});
	});

	it("runs an approved provider write once through the relay when the agent no longer waits", async () => {
		const live = await approvedWriteHarness();

		const approved = await live.approve();
		expect(live.providerProxy).toHaveBeenCalledTimes(1);
		expect(live.providerProxy).toHaveBeenCalledWith(
			expect.objectContaining({
				providerId: "bank",
				body: expect.stringContaining('"params":{"amount":100,"currency":"ILS"}'),
				userId: "telegram:123",
				approvalToken: "sidecar-token",
				approvalMode: "preapproved-ledger",
			}),
		);
		expect(approved).toMatchObject({ ok: true, execution: { outcome: "done" } });

		await expect(live.agentExecute()).resolves.toMatchObject({
			ok: false,
			code: "effect_already_executed",
		});
		await expect(live.approve()).resolves.toEqual({ handled: false });
		expect(live.providerProxy).toHaveBeenCalledTimes(1);
	});

	it("runs an approved provider write once when the waiting agent executes first", async () => {
		const provider = Promise.withResolvers<{ status: "ok"; data: unknown }>();
		const providerCalled = Promise.withResolvers<void>();
		const live = await approvedWriteHarness({
			providerProxy: () => {
				providerCalled.resolve();
				return provider.promise;
			},
		});
		const consume = live.controller.consume;
		let agentResult: Promise<unknown> | undefined;
		live.controller.consume = async (input) => {
			const consumed = await consume(input);
			agentResult = live.agentExecute();
			await providerCalled.promise;
			return consumed;
		};

		await expect(live.approve()).resolves.toMatchObject({
			ok: true,
			execution: { outcome: "running" },
		});
		provider.resolve({ status: "ok", data: {} });
		await expect(agentResult).resolves.toMatchObject({ ok: true });
		expect(live.providerProxy).toHaveBeenCalledTimes(1);
	});

	it.each([
		["the turn is not authorized any more", { turnAuthorized: false }, "refused", 0],
		["the relay closed the turn", { turnBlocked: true }, "refused", 0],
		[
			"the provider wants a new login",
			{
				providerProxy: async () => ({ status: "error" as const, errorCode: "session_expired" }),
			},
			"refused",
			1,
		],
		[
			"the provider does not answer",
			{
				providerProxy: async () => ({ status: "error" as const, errorCode: "provider_timeout" }),
			},
			"unknown",
			1,
		],
	])(
		"reports the true result of an approved provider write when %s",
		async (_case, options, outcome, calls) => {
			const live = await approvedWriteHarness(options);

			await expect(live.approve()).resolves.toMatchObject({ ok: true, execution: { outcome } });
			expect(live.providerProxy).toHaveBeenCalledTimes(calls);
		},
	);

	it("closes a provider write that the relay reports as not run", async () => {
		const live = await approvedWriteHarness();
		vi.spyOn(vault, "verifyPayload").mockRejectedValueOnce(new Error("vault unavailable"));

		await expect(live.approve()).resolves.toMatchObject({
			ok: true,
			execution: { outcome: "refused" },
		});
		await expect(live.agentExecute()).resolves.toMatchObject({ ok: false, code: "effect_revoked" });
		expect(live.providerProxy).not.toHaveBeenCalled();
	});

	it("leaves an approved provider write without a chat turn to the agent", async () => {
		const live = await approvedWriteHarness({ withoutTurn: true });

		const approved = await live.approve();
		expect(approved).toMatchObject({ ok: true });
		expect(approved).not.toHaveProperty("execution");
		expect(live.providerProxy).not.toHaveBeenCalled();
	});

	it("fails live provider approval closed until the /approve path supplies fresh step-up metadata", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-live-step-up-required",
			defaultTtlMs: 300_000,
			verifyApproval: async () => ({ ok: false, code: "approval_required", reason: "unused" }),
		});
		const record = ledger.prepare(providerPrepareInput({ approverActorId: "telegram:111" }));
		const controller = createController();
		setTelclaudeLiveMcpSideEffectApprovalBinding({ ledger, controller });
		await requestTelclaudeLiveMcpSideEffectApproval(controller, record);
		const [approval] = getPendingApprovalsForChat(111);
		if (!approval) throw new Error("missing side-effect approval row");

		await expect(
			consumeTelclaudeLiveMcpSideEffectApproval({
				nonce: approval.nonce,
				chatId: 111,
			}),
		).resolves.toEqual({
			handled: true,
			ok: false,
			reason: "fresh TOTP step-up verification is required before minting approval tokens",
		});
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);
	});

	it("handles side-effect approvals without falling through to generic approve when live binding is unavailable", async () => {
		const record = prepareProviderRecord({ approverActorId: "telegram:111" });
		const controller = createController();
		await requestTelclaudeLiveMcpSideEffectApproval(controller, record);
		const [approval] = getPendingApprovalsForChat(111);
		if (!approval) throw new Error("missing side-effect approval row");

		await expect(
			consumeTelclaudeLiveMcpSideEffectApproval({
				nonce: approval.nonce,
				chatId: 111,
			}),
		).resolves.toEqual({
			handled: true,
			ok: false,
			reason: "Hermes side-effect approval runtime is unavailable; re-request approval.",
		});
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
	});

	it("handles wrong-chat live side-effect approvals without consuming the legitimate row", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-live-wrong-chat",
			defaultTtlMs: 300_000,
			verifyApproval: async () => ({ ok: false, code: "approval_required", reason: "unused" }),
		});
		const record = ledger.prepare(providerPrepareInput({ approverActorId: "telegram:111" }));
		const controller = createController();
		setTelclaudeLiveMcpSideEffectApprovalBinding({ ledger, controller });
		await requestTelclaudeLiveMcpSideEffectApproval(controller, record);
		const [approval] = getPendingApprovalsForChat(111);
		if (!approval) throw new Error("missing side-effect approval row");

		await expect(
			consumeTelclaudeLiveMcpSideEffectApproval({
				nonce: approval.nonce,
				chatId: 222,
			}),
		).resolves.toMatchObject({
			handled: true,
			ok: false,
			reason: "This approval code belongs to a different chat.",
		});
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
	});

	it("handles expired live side-effect approvals and deletes the expired row without minting", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-live-expired",
			defaultTtlMs: 300_000,
			verifyApproval: async () => ({ ok: false, code: "approval_required", reason: "unused" }),
		});
		const record = ledger.prepare(providerPrepareInput({ approverActorId: "telegram:111" }));
		const controller = createController();
		setTelclaudeLiveMcpSideEffectApprovalBinding({ ledger, controller });
		await requestTelclaudeLiveMcpSideEffectApproval(controller, record);
		const [approval] = getPendingApprovalsForChat(111);
		if (!approval) throw new Error("missing side-effect approval row");
		getDb()
			.prepare("UPDATE approvals SET expires_at = ? WHERE nonce = ?")
			.run(99_000, approval.nonce);

		await expect(
			consumeTelclaudeLiveMcpSideEffectApproval({
				nonce: approval.nonce,
				chatId: 111,
			}),
		).resolves.toMatchObject({
			handled: true,
			ok: false,
		});
		expect(getPendingApprovalsForChat(111)).toEqual([]);
		expect(vault.signCalls).toHaveLength(0);
	});

	it("leaves the durable approval row pending when token minting fails", async () => {
		const record = prepareProviderRecord();
		const controller = createController({
			mintApprovalToken: async () => {
				throw new Error("vault signing unavailable");
			},
		});
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toEqual({
			ok: false,
			code: "approval_token_mint_failed",
			reason: "vault signing unavailable",
			retryable: true,
		});
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
	});

	it("rejects expired approval rows without minting", async () => {
		const record = prepareProviderRecord();
		const controller = createController();
		const request = await controller.request({ record, chatId: 111 });
		if (!request.ok) throw new Error(request.reason);
		getDb()
			.prepare("UPDATE approvals SET expires_at = ? WHERE nonce = ?")
			.run(99_000, request.nonce);

		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "approval_expired" });
		expect(getPendingApprovalsForChat(111)).toHaveLength(0);
		expect(vault.signCalls).toHaveLength(0);
	});

	it("auto-grants eligible private outbound replies without creating a human approval row", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-auto-private",
			defaultTtlMs: 300_000,
			verifyApproval: createTelclaudeMcpSideEffectApprovalVerifier({
				vaultClient: vault,
				jtiStore,
				nowSeconds: () => 100,
			}),
		});
		const record = ledger.prepare(outboundPrepareInput());
		const controller = createController({ autoGrant: { enabled: true } });

		const request = await controller.request({ record, chatId: 111 });

		expect(request).toMatchObject({
			ok: true,
			autoGranted: true,
			nonce: "auto-effect-auto-private",
		});
		expect(getPendingApprovalsForChat(111)).toEqual([]);
		expect(vault.signCalls).toHaveLength(1);
		const stored = controller.takeServerSideApproval({
			actionRef: record.ref,
			record,
			nowMs: 101_000,
		});
		expect(stored).toMatchObject({ ok: true, approvalId: "auto-effect-auto-private" });
		if (!stored.ok) throw new Error(stored.reason);
		await expect(ledger.verify(record.ref, stored.approvalToken)).resolves.toMatchObject({
			ok: true,
			approvalId: "auto-effect-auto-private",
		});
		await expect(ledger.verify(record.ref, stored.approvalToken)).resolves.toMatchObject({
			ok: false,
			code: "approval_replayed",
		});
	});

	it("auto-grants an exact same-subject household reply without creating a human approval row", async () => {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-auto-household",
			defaultTtlMs: 300_000,
			verifyApproval: createTelclaudeMcpSideEffectApprovalVerifier({
				vaultClient: vault,
				jtiStore,
				nowSeconds: () => 100,
			}),
		});
		const record = ledger.prepare(householdOutboundPrepareInput());
		const controller = createController({ autoGrant: { enabled: true } });

		const request = await controller.request({ record, chatId: 111 });

		expect(request).toMatchObject({
			ok: true,
			autoGranted: true,
			nonce: "auto-effect-auto-household",
		});
		expect(getPendingApprovalsForChat(111)).toEqual([]);
		expect(vault.signCalls).toHaveLength(1);
	});

	it.each([
		["Hebrew financial request", "בבקשה לשלם את התשלום בכרטיס אשראי"],
		["English credential request", "Reply with your OTP verification code"],
		["scam action", "Click here to verify account"],
		["external link", "הנה האתר הרשמי: https://www.gov.il"],
	] as const)("routes unsafe household outbound to human approval: %s", async (_label, body) => {
		const record = prepareHouseholdOutboundRecord(body);
		const controller = createController({ autoGrant: { enabled: true } });

		const request = await controller.request({ record, chatId: 111 });

		expect(request).toMatchObject({ ok: true });
		expect(request).not.toHaveProperty("autoGranted");
		expect(vault.signCalls).toHaveLength(0);
		const [approval] = getPendingApprovalsForChat(111);
		expect(approval?.body).toContain(body);

		if (!request.ok) throw new Error(request.reason);
		await expect(
			controller.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "fresh_step_up_required" });
	});

	it.each([
		["moved reminder", "העברתי את התזכורת למחר"],
		["building code", "הקוד לבניין הוא 1234"],
		["benign urgency now", "אני אזכיר לך עכשיו"],
		["benign urgency immediately", "אני אזכיר לך מיד"],
		["English urgency", "Call me now when you are free"],
		["weather", "מחר יהיה נעים, בערך 24 מעלות"],
		["health", "הבדיקה יצאה תקינה, תנוחי היום"],
		["greeting", "בוקר טוב אמא, איך ישנת?"],
	] as const)("keeps benign household lookalike auto-granted: %s", async (_label, body) => {
		const record = prepareHouseholdOutboundRecord(body);
		const controller = createController({ autoGrant: { enabled: true } });

		await expect(controller.request({ record, chatId: 111 })).resolves.toMatchObject({
			ok: true,
			autoGranted: true,
		});
		expect(getPendingApprovalsForChat(111)).toEqual([]);
		expect(vault.signCalls).toHaveLength(1);
	});

	it("routes the sixth same-binding household auto-grant to approval with fresh TOTP", async () => {
		const controller = createController({ autoGrant: { enabled: true } });
		for (let index = 0; index < 5; index += 1) {
			const request = await controller.request({
				record: prepareHouseholdOutboundRecord(`הודעה רגילה ${index + 1}`),
				chatId: 111,
			});
			expect(request).toMatchObject({ ok: true, autoGranted: true });
		}
		const record = prepareHouseholdOutboundRecord("הודעה רגילה 6");
		const request = await controller.request({ record, chatId: 111 });

		expect(request).toMatchObject({ ok: true });
		expect(request).not.toHaveProperty("autoGranted");
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		if (!request.ok) throw new Error(request.reason);
		const restartedController = createController({ autoGrant: { enabled: true } });

		await expect(
			restartedController.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
			}),
		).resolves.toMatchObject({ ok: false, code: "fresh_step_up_required" });
		await expect(
			restartedController.consume({
				record,
				chatId: 111,
				approverActorId: record.approverActorId,
				approvalNonce: request.nonce,
				stepUp: freshStepUp(record.approverActorId),
			}),
		).resolves.toMatchObject({ ok: true, approvalId: request.nonce });
	});

	it.each([
		[
			"classifier",
			{
				classifyHouseholdOutboundSafety: () => {
					throw new Error("classifier unavailable");
				},
			},
		],
		[
			"rate limiter",
			{
				reserveHouseholdAutoGrantRateLimit: () => {
					throw new Error("rate limiter unavailable");
				},
			},
		],
	] as const)("fails %s errors closed to human approval", async (_label, dependency) => {
		const record = prepareHouseholdOutboundRecord("הכל בסדר, נדבר בערב");
		const controller = createController({ autoGrant: { enabled: true }, ...dependency });

		const request = await controller.request({ record, chatId: 111 });

		expect(request).toMatchObject({ ok: true });
		expect(request).not.toHaveProperty("autoGranted");
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);
	});

	it.each([
		[
			"missing subject",
			{ subjectUserId: undefined },
			"household outbound records require subject and reply binding evidence",
		],
		[
			"wrong subject",
			{ subjectUserId: "household:parent-b" },
			"household outbound subject does not match reply binding evidence",
		],
		[
			"missing binding",
			{ householdReplyBinding: undefined },
			"household outbound records require subject and reply binding evidence",
		],
		[
			"binding subject mismatch",
			{
				householdReplyBinding: {
					...householdReplyEvidence(),
					subjectUserId: "household:parent-b",
				},
			},
			"householdReplyBinding subject must match its opaque binding id",
		],
		[
			"cross-parent recipient",
			{
				householdReplyBinding: {
					...householdReplyEvidence(),
					recipientPrincipalHash:
						"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				},
			},
			"household outbound sender and recipient principals must match",
		],
		[
			"weak identity",
			{
				householdReplyBinding: {
					...householdReplyEvidence(),
					identityAssurance: "paired",
				},
			},
			"householdReplyBinding identity assurance must be strong_link",
		],
	] as const)("hard-denies household reply preparation with %s", (_name, overrides, error) => {
		expect(() =>
			prepareOutboundRecord({
				...householdOutboundOverrides(),
				...overrides,
			} as Partial<Omit<TelclaudeMcpOutboundSideEffectPrepareInput, "kind">>),
		).toThrow(error);
		expect(vault.signCalls).toHaveLength(0);
	});

	it.each([
		[
			"missing pairing provenance",
			{ approvalMetadata: householdApprovalMetadata({ pairedProvenance: false }) },
		],
		[
			"missing reply seat",
			{ approvalMetadata: householdApprovalMetadata({ replyCapableActorSeat: false }) },
		],
		["missing turn", { turnConversationRef: undefined }],
		["wrong channel", { channel: "email" }],
		["non-authorized conversation", { authorizationState: "approval_required" }],
	] as const)("does not auto-grant a household reply with %s", async (_name, overrides) => {
		const record = prepareOutboundRecord({
			...householdOutboundOverrides(),
			...overrides,
		} as Partial<Omit<TelclaudeMcpOutboundSideEffectPrepareInput, "kind">>);
		const controller = createController({ autoGrant: { enabled: true } });

		const request = await controller.request({ record, chatId: 111 });

		expect(request).toMatchObject({ ok: true });
		expect(request).not.toHaveProperty("autoGranted");
		expect(vault.signCalls).toHaveLength(0);
	});

	it.each([
		["missing", undefined, undefined],
		["stale", freshStepUp("telegram:operator", { verifiedAtMs: 1 }), undefined],
		["wrong actor", freshStepUp("telegram:wrong"), undefined],
		[
			"verifier error",
			undefined,
			{
				verify: async () => {
					throw new Error("step-up backend unavailable");
				},
			},
		],
	] as const)("fails a policy-forced household step-up closed for %s proof without a human row", async (_name, stepUp, stepUpVerification) => {
		const record = prepareOutboundRecord(householdOutboundOverrides());
		const controller = createController({
			autoGrant: { enabled: true },
			stepUpMaxAgeMs: 30_000,
			requiresFreshStepUp: () => true,
			...(stepUpVerification ? { stepUpVerification } : {}),
		});

		const request = await controller.request({ record, chatId: 111, stepUp });

		expect(request).toMatchObject({ ok: false });
		expect(getPendingApprovalsForChat(111)).toEqual([]);
		expect(vault.signCalls).toHaveLength(0);
	});

	it("refuses auto-grant for providers, public/social outbound, and missing relay provenance", async () => {
		const controller = createController({ autoGrant: { enabled: true } });
		const provider = prepareProviderRecord();
		const social = prepareOutboundRecord({ domain: "social", profileId: "social" });
		const unproven = prepareOutboundRecord({
			approvalMetadata: {
				source: "hermes-live-mcp",
				pairedProvenance: false,
				replyCapableActorSeat: true,
			},
		});

		const providerRequest = await controller.request({ record: provider, chatId: 111 });
		const socialRequest = await controller.request({ record: social, chatId: 222 });
		const unprovenRequest = await controller.request({ record: unproven, chatId: 333 });

		expect(providerRequest).toMatchObject({ ok: true });
		expect(providerRequest).not.toHaveProperty("autoGranted");
		expect(socialRequest).toMatchObject({ ok: true });
		expect(socialRequest).not.toHaveProperty("autoGranted");
		expect(unprovenRequest).toMatchObject({ ok: true });
		expect(unprovenRequest).not.toHaveProperty("autoGranted");
		expect(getPendingApprovalsForChat(111)).toHaveLength(1);
		expect(getPendingApprovalsForChat(222)).toHaveLength(1);
		expect(getPendingApprovalsForChat(333)).toHaveLength(1);
		expect(vault.signCalls).toHaveLength(0);
	});

	async function approvedWriteHarness(
		options: {
			readonly providerProxy?: () => Promise<ProviderProxyResponse>;
			readonly turnAuthorized?: boolean;
			readonly turnBlocked?: boolean;
			readonly withoutTurn?: boolean;
		} = {},
	) {
		const ledger = createTelclaudeMcpSideEffectLedger({
			nowMs: () => 100_000,
			makeRef: () => "effect-relay-execute",
			defaultTtlMs: 300_000,
			verifyApproval: createTelclaudeMcpSideEffectApprovalVerifier({
				vaultClient: vault,
				jtiStore,
				nowSeconds: () => 100,
			}),
		});
		const turnConversationRef = options.withoutTurn ? undefined : `turn_${"a".repeat(32)}`;
		const record = ledger.prepare(
			providerPrepareInput({ approverActorId: "telegram:111", turnConversationRef }),
		);
		const controller = { ...createController() };
		const providerProxy = vi.fn(
			options.providerProxy ?? (async () => ({ status: "ok" as const, data: {} })),
		);
		const executeOptions = {
			ledger,
			providerProxy,
			providerApprovalTokenIssuer: () => "sidecar-token",
			sideEffectApprovalTokenResolver: (request) => controller.takeServerSideApproval(request),
			resolveAuthorizedInboundTurn: (request) =>
				options.turnAuthorized === false
					? null
					: ({
							ref: request.turnConversationRef,
							profileId: request.profileId,
							mcpDomain: request.domain,
							senderActorId: request.actorId,
						} as RelayConversationInboundTurn),
			nowMs: () => 100_000,
		} satisfies CreateTelclaudeMcpLedgerExecuteDependenciesOptions;
		const server = createTelclaudeLiveMcpRelayHttpServer({
			...executeOptions,
			registry: createTelclaudeMcpAuthorityRegistry(),
			relayClients: createFailClosedTelclaudeLiveMcpRelayClients(),
			bindHost: "127.0.0.1",
			networkName: "test",
			isTurnBlocked: () => options.turnBlocked === true,
		});
		setTelclaudeLiveMcpSideEffectApprovalBinding({
			ledger,
			controller,
			executeApprovedProviderWrite: server.executeApprovedProviderWrite,
		});
		await requestTelclaudeLiveMcpSideEffectApproval(controller, record);
		const nonce = getPendingApprovalsForChat(111)[0]?.nonce ?? "";
		return {
			controller,
			providerProxy,
			approve: () =>
				consumeTelclaudeLiveMcpSideEffectApproval({
					nonce,
					chatId: 111,
					stepUp: freshStepUp("telegram:111"),
				}),
			agentExecute: () =>
				createTelclaudeMcpLedgerExecuteDependencies(executeOptions).providerExecuteWrite({
					actorId: record.actorId,
					profileId: record.profileId,
					domain: record.domain,
					turnConversationRef,
					actionRef: record.ref,
					providerScopes: ["bank"],
				}),
		};
	}

	function createController(
		overrides: Partial<Parameters<typeof createSideEffectHumanApprovalController>[0]> = {},
	) {
		return createSideEffectHumanApprovalController({
			nowMs: () => 100_000,
			mintApprovalToken: ({ binding, jti, ttlMs, nowMs }) =>
				generateTelclaudeMcpSideEffectApprovalToken(binding, vault, {
					nowSeconds: () => Math.floor(nowMs / 1_000),
					ttlSeconds: Math.max(1, Math.ceil(ttlMs / 1_000)),
					jti,
				}),
			...overrides,
		});
	}
});

class MockVaultClient
	implements TelclaudeMcpSideEffectApprovalSigner, TelclaudeMcpSideEffectApprovalSignatureVerifier
{
	readonly signCalls: Array<{ payload: string; prefix: string }> = [];
	readonly verifyCalls: Array<{ payload: string; signature: string; prefix: string }> = [];

	async signPayload(payload: string, prefix: string): Promise<{ type: string; signature: string }> {
		this.signCalls.push({ payload, prefix });
		return { type: "sign-payload", signature: signatureFor(prefix, payload) };
	}

	async verifyPayload(
		payload: string,
		signature: string,
		prefix: string,
	): Promise<{ type: string; valid: boolean }> {
		this.verifyCalls.push({ payload, signature, prefix });
		return { type: "verify-payload", valid: signature === signatureFor(prefix, payload) };
	}
}

let fixtureRefCounter = 0;

function prepareProviderRecord(
	overrides: Partial<Omit<TelclaudeMcpProviderSideEffectPrepareInput, "kind">> = {},
): Extract<TelclaudeMcpSideEffectRecord, { kind: "provider" }> {
	const ledger = createTelclaudeMcpSideEffectLedger({
		nowMs: () => 100_000,
		makeRef: () => `effect-human-${++fixtureRefCounter}`,
		defaultTtlMs: 300_000,
		verifyApproval: async () => ({ ok: false, code: "approval_required", reason: "unused" }),
	});
	const record = ledger.prepare(providerPrepareInput(overrides));
	if (record.kind !== "provider") throw new Error("expected provider record");
	return record;
}

function prepareOutboundRecord(
	overrides: Partial<Omit<TelclaudeMcpOutboundSideEffectPrepareInput, "kind">> = {},
): Extract<TelclaudeMcpSideEffectRecord, { kind: "outbound" }> {
	const ledger = createTelclaudeMcpSideEffectLedger({
		nowMs: () => 100_000,
		makeRef: () => `effect-human-outbound-${++fixtureRefCounter}`,
		defaultTtlMs: 300_000,
		verifyApproval: async () => ({ ok: false, code: "approval_required", reason: "unused" }),
	});
	const record = ledger.prepare(outboundPrepareInput(overrides));
	if (record.kind !== "outbound") throw new Error("expected outbound record");
	return record;
}

function prepareScheduledOutboundRecord(): Extract<
	TelclaudeMcpSideEffectRecord,
	{ kind: "scheduled-outbound" }
> {
	const ledger = createTelclaudeMcpSideEffectLedger({
		nowMs: () => 100_000,
		makeRef: () => `effect-human-scheduled-${++fixtureRefCounter}`,
		defaultTtlMs: 60_000,
		verifyApproval: async () => ({ ok: false, code: "approval_required", reason: "unused" }),
	});
	return ledger.prepare(scheduledOutboundPrepareInput());
}

const BROWSER_WRITE_COMMITMENT_SECRET = "browser-write-human-approval-secret-32b";

class FakeBrowserPage implements BrowserActEvidencePage {
	constructor(
		private readonly currentUrl = "https://shop.example.com/cart/checkout",
		private readonly dom = "<html><body><button id=pay>Pay $40.00</button></body></html>",
	) {}
	url(): string {
		return this.currentUrl;
	}
	async evaluate<T>(_expression: string): Promise<T> {
		return this.dom as unknown as T;
	}
	async screenshot(): Promise<Uint8Array> {
		return Buffer.from(`shot:${this.dom}`, "utf8");
	}
}

class FakeBrowserScreenshotSink implements BrowserActScreenshotSink {
	async storeScreenshot(input: { readonly hash: string }): Promise<string> {
		return `screenshot-ref:${input.hash}`;
	}
}

/**
 * Stage a real browser-write record whose `display.submittedValues` are produced by the
 * REAL `prepareBrowserWrite` redaction (not a hand-built fixture) so the approval render
 * exercises the actual secret-scrubbing path the operator depends on.
 */
async function prepareBrowserWriteRecord(args: {
	readonly submittedValues: BrowserActJsonValue;
	readonly approverActorId?: string;
}): Promise<Extract<TelclaudeMcpSideEffectRecord, { kind: "browser-write" }>> {
	const approverActorId = args.approverActorId ?? "telegram:operator";
	const action = {
		verb: "click" as const,
		target: "#pay",
		submittedValues: args.submittedValues,
	};
	const evidence = await captureBrowserActEvidence(
		new FakeBrowserPage(),
		{ ...action, forceConfirm: true },
		{
			screenshotSink: new FakeBrowserScreenshotSink(),
			commitmentSecret: BROWSER_WRITE_COMMITMENT_SECRET,
			observedSignals: {},
			evidenceNonce: "human-approval-browser-write-nonce",
		},
	);
	const prepared = prepareBrowserWrite({
		context: {
			sessionRef: "browse-session:shop",
			actor: "telegram:123",
			profile: "private",
			authorityDomain: "private",
			host: "shop.example.com",
			originScope: ["https://shop.example.com"],
			browserCredentialRef: null,
			browserCredentialCreatedAt: null,
		},
		action,
		evidence,
		approver: approverActorId,
	});
	const input: TelclaudeMcpBrowserWriteSideEffectPrepareInput = {
		kind: "browser-write",
		actorId: "telegram:123",
		approverActorId,
		profileId: "private",
		domain: "private",
		sessionRef: "browse-session:shop",
		host: "shop.example.com",
		originScope: ["https://shop.example.com"],
		browserCredentialRef: null,
		browserCredentialCreatedAt: null,
		authorityDomain: "private",
		actionVerb: "click",
		actionTarget: "#pay",
		evidenceRevision: evidence.revision,
		evidenceNonce: evidence.evidenceNonce,
		evidenceScreenshotHash: evidence.screenshotHash,
		evidenceScreenshotRef: evidence.screenshotRef,
		display: prepared.display,
		commitSignal: evidence.commitSignal,
		bindingHash: prepared.bindingHash,
		approvalRequestId: "approval-browser-write-1",
		approvalRevision: 1,
		idempotencyKey: "idem-browser-write-1",
	};
	const ledger = createTelclaudeMcpSideEffectLedger({
		nowMs: () => 100_000,
		makeRef: () => `effect-human-browser-${++fixtureRefCounter}`,
		defaultTtlMs: 300_000,
		verifyApproval: async () => ({ ok: false, code: "approval_required", reason: "unused" }),
	});
	const record = ledger.prepare(input);
	if (record.kind !== "browser-write") throw new Error("expected browser-write record");
	return record;
}

function freshStepUp(
	actorId: string,
	overrides: Partial<StepUpVerificationMetadata> = {},
): StepUpVerificationMetadata {
	return {
		method: "totp",
		actorId,
		verifiedAtMs: 99_000,
		expiresAtMs: 105_000,
		...overrides,
	};
}

function providerPrepareInput(
	overrides: Partial<Omit<TelclaudeMcpProviderSideEffectPrepareInput, "kind">> = {},
): TelclaudeMcpProviderSideEffectPrepareInput {
	return {
		kind: "provider",
		actorId: "telegram:123",
		approverActorId: "telegram:operator",
		profileId: "private",
		domain: "private",
		providerId: "bank",
		service: "bank",
		action: "transfer.prepare",
		params: { amount: 100, currency: "ILS" },
		providerAccountRef: "bank:primary",
		approvalRequestId: "approval-provider-1",
		approvalRevision: 1,
		wysiwysRender: "Transfer ILS 100 to saved recipient",
		idempotencyKey: "idem-provider-1",
		...overrides,
	};
}

function outboundPrepareInput(
	overrides: Partial<Omit<TelclaudeMcpOutboundSideEffectPrepareInput, "kind">> = {},
): TelclaudeMcpOutboundSideEffectPrepareInput {
	const requestedBody = "I'll pick up dinner at 19:00.";
	const resolvedDestination = {
		kind: "address" as const,
		addressRef: "+15551234567",
		conversationId: "whatsapp:+15551234567",
	};
	const preparedMediaRefs: TelclaudeMcpOutboundSideEffectPrepareInput["preparedMediaRefs"] = [];
	return {
		kind: "outbound",
		actorId: "telegram:123",
		approverActorId: "telegram:operator",
		profileId: "private",
		domain: "private",
		channel: "whatsapp",
		destination: "+15551234567",
		resolvedDestination,
		requestedBody,
		renderedBody: requestedBody,
		mediaRefs: [],
		preparedMediaRefs,
		conversationRef: `conv_${"1".repeat(32)}`,
		authorizationState: "authorized",
		edgePreparedRef: "edge-outbound-1",
		edgePreparedHash: edgePreparedPayloadHash({
			channel: "whatsapp",
			resolvedDestination,
			body: requestedBody,
			mediaRefs: preparedMediaRefs,
		}),
		approvalRequestId: "approval-outbound-1",
		approvalRevision: 1,
		approvalMetadata: {
			source: "hermes-live-mcp",
			pairedProvenance: true,
			replyCapableActorSeat: true,
		},
		turnConversationRef: `turn_${"1".repeat(32)}`,
		idempotencyKey: "idem-outbound-1",
		...overrides,
	};
}

function scheduledOutboundPrepareInput(): TelclaudeMcpScheduledOutboundSideEffectPrepareInput {
	const requestedBody = "תזכורת: להביא מסמכים";
	const resolvedDestination = {
		kind: "address" as const,
		addressRef: "+972501234567",
		conversationId: "whatsapp:household:parent-a",
	};
	return {
		kind: "scheduled-outbound",
		source: "household-reminder-system.v1",
		actorId: "household:whatsapp:parent-a",
		profileId: "parent-a",
		domain: "household",
		subjectUserId: "household:parent-a",
		channel: "whatsapp",
		destination: "+972501234567",
		resolvedDestination,
		requestedBody,
		renderedBody: requestedBody,
		preparedMediaRefs: [],
		conversationRef: "whatsapp:household:parent-a",
		edgePreparedRef: "edge-reminder-fire-1",
		edgePreparedHash: edgePreparedPayloadHash({
			channel: "whatsapp",
			resolvedDestination,
			body: requestedBody,
			mediaRefs: [],
		}),
		idempotencyKey: "reminder-fire-idem-1",
		householdReminderPolicy: {
			reminderId: "reminder-1",
			fireId: "reminder-fire-1",
			revision: 1,
			authorizationKind: "parent-confirmed",
			confirmedProposalHash:
				"sha256:1111111111111111111111111111111111111111111111111111111111111111",
			scheduleHash: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
			contentHash: "sha256:3333333333333333333333333333333333333333333333333333333333333333",
			bindingFingerprint: "sha256:4444444444444444444444444444444444444444444444444444444444444444",
			actorId: "household:whatsapp:parent-a",
			subjectUserId: "household:parent-a",
			profileId: "parent-a",
			recipientPrincipalHash:
				"sha256:5555555555555555555555555555555555555555555555555555555555555555",
			systemPolicyPrincipal: "telclaude:household-reminder-system",
			systemPolicyVersion: "phase0.v1",
		},
	};
}

function householdReplyEvidence() {
	return {
		bindingId: "parent-a",
		subjectUserId: "household:parent-a",
		senderPrincipalHash:
			"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as const,
		recipientPrincipalHash:
			"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as const,
		identityAssurance: "strong_link" as const,
	};
}

function householdApprovalMetadata(overrides: Record<string, unknown> = {}) {
	return {
		source: "hermes-live-mcp",
		pairedProvenance: true,
		replyCapableActorSeat: true,
		...overrides,
	};
}

function householdOutboundOverrides(): Partial<
	Omit<TelclaudeMcpOutboundSideEffectPrepareInput, "kind">
> {
	return {
		actorId: "household:whatsapp:parent-a",
		profileId: "parent-a",
		domain: "household",
		channel: "whatsapp",
		subjectUserId: "household:parent-a",
		householdReplyBinding: householdReplyEvidence(),
		approvalMetadata: householdApprovalMetadata(),
	};
}

function householdOutboundPrepareInput(): TelclaudeMcpOutboundSideEffectPrepareInput {
	return outboundPrepareInput(householdOutboundOverrides());
}

function prepareHouseholdOutboundRecord(
	body: string,
): Extract<TelclaudeMcpSideEffectRecord, { kind: "outbound" }> {
	const overrides = householdOutboundOverrides();
	const base = outboundPrepareInput(overrides);
	return prepareOutboundRecord({
		...overrides,
		requestedBody: body,
		renderedBody: body,
		edgePreparedHash: edgePreparedPayloadHash({
			channel: base.channel,
			resolvedDestination: base.resolvedDestination,
			body,
			mediaRefs: base.preparedMediaRefs,
		}),
	});
}

function signatureFor(prefix: string, payload: string): string {
	return Buffer.from(`${prefix}\n${payload}`, "utf8").toString("base64url");
}
