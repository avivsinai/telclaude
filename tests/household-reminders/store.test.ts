import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const ORIGINAL_DATA_DIR = process.env.TELCLAUDE_DATA_DIR;
const NOW_MS = Date.parse("2026-07-17T00:00:00.000Z");
const HASH_A = `sha256:${"a".repeat(64)}` as const;
const HASH_B = `sha256:${"b".repeat(64)}` as const;

const AUTHORITY_A = {
	actorId: "household:whatsapp:parent-a",
	subjectUserId: "household:parent-a",
	profileId: "parent-a",
};
const AUTHORITY_B = {
	actorId: "household:whatsapp:parent-b",
	subjectUserId: "household:parent-b",
	profileId: "parent-b",
};
const BINDING_A = {
	bindingId: "parent-a",
	conversationId: "whatsapp:household:parent-a",
	senderPrincipalHash: HASH_A,
	recipientPrincipalHash: HASH_A,
};
const BINDING_B = {
	bindingId: "parent-b",
	conversationId: "whatsapp:household:parent-b",
	senderPrincipalHash: HASH_B,
	recipientPrincipalHash: HASH_B,
};
const CONSENT_A = {
	state: "granted",
	ceremonyVersion: "phase0.v1",
	ceremonyHash: `sha256:${"c".repeat(64)}`,
	verifiedChannelHash: HASH_A,
	categories: {
		proactiveDelivery: true,
		scheduleManagement: true,
		retentionDisclosure: true,
	},
	recordedAt: "2026-07-17T09:00:00.000Z",
	operatorId: "operator:phase0-admin",
} as const;
const CONSENT_B = {
	...CONSENT_A,
	ceremonyHash: `sha256:${"e".repeat(64)}` as const,
	verifiedChannelHash: HASH_B,
};
const CONSENT_A_CHANGED = {
	...CONSENT_A,
	ceremonyHash: `sha256:${"f".repeat(64)}` as const,
};

describe("household reminder store", () => {
	let tempDir: string;

	beforeEach(async () => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-household-reminders-"));
		process.env.TELCLAUDE_DATA_DIR = tempDir;
		vi.resetModules();
		const { resetDatabase } = await import("../../src/storage/db.js");
		resetDatabase();
	});

	afterEach(async () => {
		const { closeDb } = await import("../../src/storage/db.js");
		closeDb();
		fs.rmSync(tempDir, { recursive: true, force: true });
		if (ORIGINAL_DATA_DIR === undefined) delete process.env.TELCLAUDE_DATA_DIR;
		else process.env.TELCLAUDE_DATA_DIR = ORIGINAL_DATA_DIR;
	});

	it("creates a pending proposal and schedules only after same-binding confirmation", async () => {
		const metrics = await import("../../src/household-metrics/store.js");
		const { getDb } = await import("../../src/storage/db.js");
		metrics.configureHouseholdMetrics({ enabled: true });
		const store = await import("../../src/household-reminders/store.js");
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "  לקחת\r\nמסמכים  ",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
		});

		expect(created.reminder).toMatchObject({
			revision: 1,
			status: "pending_confirmation",
			text: "לקחת\nמסמכים",
			authority: AUTHORITY_A,
			consentHash: created.proposal.consentHash,
		});
		expect(store.listHouseholdReminders(AUTHORITY_A)).toHaveLength(1);
		expect(store.listHouseholdReminders(AUTHORITY_B)).toEqual([]);

		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: created.proposal.ref,
				authority: AUTHORITY_B,
				binding: BINDING_B,
				consent: CONSENT_B,
				nowMs: NOW_MS + 1_000,
			}),
		).toEqual({ ok: false, code: "proposal_not_found" });
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: created.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A_CHANGED,
				nowMs: NOW_MS + 200,
			}),
		).toEqual({ ok: false, code: "consent_changed" });

		const confirmed = store.confirmHouseholdReminderProposal({
			proposalRef: created.proposal.ref,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 1_000,
		});
		expect(confirmed).toMatchObject({
			ok: true,
			reminder: { revision: 1, status: "scheduled", confirmedAtMs: NOW_MS + 1_000 },
		});
		expect(metrics.collectHouseholdMetricRollups()).toEqual([
			{ bindingKey: "parent-a", metricKind: "proposal_confirmed", count: 1 },
		]);
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: created.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 1_001,
			}),
		).toEqual({ ok: false, code: "proposal_not_found" });

		getDb().exec("DROP TABLE household_metrics");
		const second = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "לקחת תרופה",
			schedule: schedule("2026-08-02T09:00", "2026-08-02T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS + 2_000,
		});
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: second.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 3_000,
			}),
		).toMatchObject({ ok: true, reminder: { status: "scheduled" } });
	});

	it("auto-creates an appointment-derived reminder and cancels it without a proposal", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const { listCronJobs } = await import("../../src/cron/store.js");
		const observationHash = `sha256:${"9".repeat(64)}` as const;
		const input = {
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "תור אצל רופאת המשפחה",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			observationHash,
			addresseeGender: "f",
			nowMs: NOW_MS,
		} as const;
		const {
			reminder: created,
			notice,
			created: wasCreated,
		} = store.createAppointmentDerivedHouseholdReminder(input);

		expect(wasCreated).toBe(true);
		expect(notice).toBe("אזכיר לך יום לפני התור. לביטול כתבי לי.");
		expect(created).toMatchObject({
			revision: 1,
			status: "scheduled",
			source: { kind: "clalit-appointment", observationHash },
		});
		expect(store.getPendingHouseholdReminderProposal(AUTHORITY_A, BINDING_A)).toBeNull();
		expect(
			store.getHouseholdReminderPolicySnapshot(created.id, created.revision, AUTHORITY_A),
		).toEqual({
			reminder: created,
			authorization: { kind: "appointment-derived", observationHash },
		});
		expect(
			store.getHouseholdReminderPolicySnapshot(created.id, created.revision, AUTHORITY_B),
		).toBeNull();
		expect(listCronJobs({ includeDisabled: true })).toEqual([
			expect.objectContaining({
				id: `household-reminder:${created.id}`,
				enabled: true,
				action: { kind: "household-reminder", reminderId: created.id, revision: 1 },
			}),
		]);
		expect(store.createAppointmentDerivedHouseholdReminder(input)).toEqual({
			reminder: created,
			created: false,
		});
		expect(store.listHouseholdReminders(AUTHORITY_A)).toEqual([created]);
		expect(listCronJobs({ includeDisabled: true })).toHaveLength(1);

		expect(() =>
			store.cancelAppointmentDerivedHouseholdReminder({
				reminderId: created.id,
				authority: AUTHORITY_B,
				binding: BINDING_B,
				consent: CONSENT_B,
				nowMs: NOW_MS + 500,
			}),
		).toThrow(/not found/i);
		expect(
			store.cancelAppointmentDerivedHouseholdReminder({
				reminderId: created.id,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 1_000,
			}),
		).toMatchObject({ status: "cancelled" });
		expect(store.getPendingHouseholdReminderProposal(AUTHORITY_A, BINDING_A)).toBeNull();
		expect(listCronJobs({ includeDisabled: true })[0]).toMatchObject({
			enabled: false,
			nextRunAtMs: null,
		});
	});

	it("does not auto-create an appointment reminder without bound proactive consent", async () => {
		const store = await import("../../src/household-reminders/store.js");
		expect(() =>
			store.createAppointmentDerivedHouseholdReminder({
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: undefined as never,
				text: "תור אצל רופאת המשפחה",
				schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
				observationHash: `sha256:${"9".repeat(64)}`,
				addresseeGender: "f",
				nowMs: NOW_MS,
			}),
		).toThrow(/consent/i);
		expect(store.listHouseholdReminders(AUTHORITY_A)).toEqual([]);
	});

	it("requires reminder consent to match the bound WhatsApp channel", async () => {
		const store = await import("../../src/household-reminders/store.js");
		expect(() =>
			store.prepareHouseholdReminderCreate({
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_B,
				text: "להביא מסמכים",
				schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
				source: { kind: "parent" },
				nowMs: NOW_MS,
			}),
		).toThrow(/consent does not match/i);
	});

	it("reads an authority-scoped confirmed revision and its confirmation evidence", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
		});
		const confirmed = store.confirmHouseholdReminderProposal({
			proposalRef: created.proposal.ref,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 1_000,
		});
		if (!confirmed.ok) throw new Error(confirmed.code);

		expect(
			store.getConfirmedHouseholdReminderPolicySnapshot(
				confirmed.reminder.id,
				confirmed.reminder.revision,
				AUTHORITY_A,
			),
		).toEqual({
			reminder: confirmed.reminder,
			confirmation: {
				proposalRef: created.proposal.ref,
				proposalHash: created.proposal.proposalHash,
				action: "create",
			},
		});
		expect(
			store.getConfirmedHouseholdReminderPolicySnapshot(
				confirmed.reminder.id,
				confirmed.reminder.revision,
				AUTHORITY_B,
			),
		).toBeNull();
		expect(
			store.getConfirmedHouseholdReminderPolicySnapshot(
				"reminder-absent",
				confirmed.reminder.revision,
				AUTHORITY_A,
			),
		).toBeNull();
	});

	it("rejects schedules that are already due at prepare or confirmation time", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const reminderSchedule = schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180);
		expect(() =>
			store.prepareHouseholdReminderCreate({
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				text: "להביא מסמכים",
				schedule: reminderSchedule,
				source: { kind: "parent" },
				nowMs: reminderSchedule.resolvedAtMs,
			}),
		).toThrow(/future/i);

		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: reminderSchedule,
			source: { kind: "parent" },
			nowMs: NOW_MS,
		});
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: created.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: reminderSchedule.resolvedAtMs,
			}),
		).toEqual({ ok: false, code: "proposal_expired" });
	});

	it("rejects confirmation after binding drift or expiry", async () => {
		const metrics = await import("../../src/household-metrics/store.js");
		metrics.configureHouseholdMetrics({ enabled: true });
		const store = await import("../../src/household-reminders/store.js");
		const drifted = { ...BINDING_A, conversationId: "whatsapp:household:changed" };
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
			proposalTtlMs: 500,
		});

		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: created.proposal.ref,
				authority: AUTHORITY_A,
				binding: drifted,
				consent: CONSENT_A,
				nowMs: NOW_MS + 100,
			}),
		).toEqual({ ok: false, code: "binding_changed" });
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: created.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 501,
			}),
		).toEqual({ ok: false, code: "proposal_expired" });
		expect(store.getHouseholdReminderForAuthority(created.reminder.id, AUTHORITY_A)?.status).toBe(
			"cancelled",
		);
		expect(metrics.collectHouseholdMetricRollups()).toEqual([
			{ bindingKey: "parent-a", metricKind: "proposal_expired", count: 1 },
		]);
	});

	it("allows only one pending confirmation per conversation and rejects forged schedule tuples", async () => {
		const store = await import("../../src/household-reminders/store.js");
		store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
		});
		expect(() =>
			store.prepareHouseholdReminderCreate({
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				text: "תזכורת שנייה",
				schedule: schedule("2026-08-02T09:00", "2026-08-02T06:00:00.000Z", 180),
				source: { kind: "parent" },
				nowMs: NOW_MS + 100,
			}),
		).toThrow(/already pending/i);

		expect(() =>
			store.prepareHouseholdReminderCreate({
				authority: AUTHORITY_B,
				binding: BINDING_B,
				consent: CONSENT_B,
				text: "תזכורת נפרדת",
				schedule: schedule("2026-08-01T09:00", "2026-08-01T07:00:00.000Z", 180),
				source: { kind: "parent" },
				nowMs: NOW_MS + 100,
			}),
		).toThrow(/do not match/i);
	});

	it("keeps the reminder-only result and one-pending error byte-equivalent through the shared lease", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const leaseStore = await import("../../src/relay/interactive-choice-lease.js");
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
		});

		expect(created).toEqual({
			reminder: {
				id: expect.stringMatching(/^reminder-/),
				revision: 1,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				bindingFingerprint: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
				consentHash: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
				text: "להביא מסמכים",
				locale: "he-IL",
				source: { kind: "parent" },
				schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
				contentHash: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
				scheduleHash: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
				status: "pending_confirmation",
				createdAtMs: NOW_MS,
				updatedAtMs: NOW_MS,
			},
			proposal: {
				ref: expect.stringMatching(/^reminder-proposal-/),
				action: "create",
				reminderId: created.reminder.id,
				baseRevision: 1,
				proposedRevision: 1,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				bindingFingerprint: created.reminder.bindingFingerprint,
				consentHash: created.reminder.consentHash,
				proposalHash: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
				status: "pending",
				createdAtMs: NOW_MS,
				expiresAtMs: NOW_MS + 10 * 60_000,
			},
		});
		expect(leaseStore.getInteractiveChoiceLease(BINDING_A.conversationId, NOW_MS)).toMatchObject({
			kind: "reminder",
			ownerRef: created.proposal.ref,
			actorId: AUTHORITY_A.actorId,
			subjectUserId: AUTHORITY_A.subjectUserId,
			profileId: AUTHORITY_A.profileId,
			bindingId: BINDING_A.bindingId,
		});
		expect(() =>
			store.prepareHouseholdReminderCreate({
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				text: "תזכורת שנייה",
				schedule: schedule("2026-08-02T09:00", "2026-08-02T06:00:00.000Z", 180),
				source: { kind: "parent" },
				nowMs: NOW_MS + 1,
			}),
		).toThrow("household reminder confirmation is already pending");
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: created.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 2,
			}),
		).toMatchObject({ ok: true, reminder: { status: "scheduled" } });
		expect(leaseStore.getInteractiveChoiceLease(BINDING_A.conversationId, NOW_MS + 2)).toBeNull();
	});

	it("rolls reminder creation back when a media confirmation owns the shared lease", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const leaseStore = await import("../../src/relay/interactive-choice-lease.js");
		const { getDb } = await import("../../src/storage/db.js");
		const mediaLease = leaseStore.claimInteractiveChoiceLease({
			actorId: AUTHORITY_A.actorId,
			subjectUserId: AUTHORITY_A.subjectUserId,
			profileId: AUTHORITY_A.profileId,
			bindingId: BINDING_A.bindingId,
			conversationId: BINDING_A.conversationId,
			kind: "media_confirmation",
			ownerRef: "media-confirmation-1",
			createdAtMs: NOW_MS,
			expiresAtMs: NOW_MS + 10 * 60_000,
		});

		expect(() =>
			store.prepareHouseholdReminderCreate({
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				text: "לא אמור להישמר",
				schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
				source: { kind: "parent" },
				nowMs: NOW_MS + 1,
			}),
		).toThrowError(expect.objectContaining({ code: "interactive_choice_busy" }));
		expect(getDb().prepare("SELECT COUNT(*) AS count FROM household_reminders").get()).toEqual({
			count: 0,
		});
		expect(
			getDb().prepare("SELECT COUNT(*) AS count FROM household_reminder_proposals").get(),
		).toEqual({ count: 0 });
		expect(leaseStore.getInteractiveChoiceLease(BINDING_A.conversationId, NOW_MS + 1)).toEqual(
			mediaLease,
		);
	});

	it("keeps the reminder on a rejected change and supersedes or cancels it on a confirmed one", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const initial = confirmedReminder(store);
		const metrics = await import("../../src/household-metrics/store.js");
		metrics.configureHouseholdMetrics({ enabled: true });
		const update = store.prepareHouseholdReminderUpdate({
			reminderId: initial.id,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא גם הפניה",
			schedule: schedule("2026-08-01T10:00", "2026-08-01T07:00:00.000Z", 180),
			nowMs: NOW_MS + 2_000,
		});
		expect(store.getHouseholdReminderForAuthority(initial.id, AUTHORITY_A)?.status).toBe(
			"scheduled",
		);
		expect(
			store.rejectHouseholdReminderProposal({
				proposalRef: update.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 2_100,
			}),
		).toMatchObject({ ok: true, reminder: { revision: 1, status: "scheduled" } });
		expect(metrics.collectHouseholdMetricRollups()).toEqual([
			{ bindingKey: "parent-a", metricKind: "proposal_rejected", count: 1 },
		]);

		const secondUpdate = store.prepareHouseholdReminderUpdate({
			reminderId: initial.id,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא גם הפניה",
			schedule: schedule("2026-08-01T10:00", "2026-08-01T07:00:00.000Z", 180),
			nowMs: NOW_MS + 3_000,
		});
		const updated = store.confirmHouseholdReminderProposal({
			proposalRef: secondUpdate.proposal.ref,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 3_100,
		});
		expect(updated).toMatchObject({
			ok: true,
			reminder: { revision: 2, text: "להביא גם הפניה", status: "scheduled" },
		});

		const cancellation = store.prepareHouseholdReminderCancellation({
			reminderId: initial.id,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 4_000,
		});
		expect(store.getHouseholdReminderForAuthority(initial.id, AUTHORITY_A)?.status).toBe(
			"scheduled",
		);
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: cancellation.proposal.ref,
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 4_100,
			}),
		).toMatchObject({ ok: true, reminder: { revision: 2, status: "cancelled" } });
	});

	it("claims each scheduled occurrence with one durable deterministic fire", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const reminder = confirmedReminder(store);
		const first = store.claimHouseholdReminderFire({
			reminderId: reminder.id,
			revision: reminder.revision,
			scheduledForMs: reminder.schedule.resolvedAtMs,
			nowMs: NOW_MS + 10_000,
			leaseMs: 1_000,
		});
		const duplicate = store.claimHouseholdReminderFire({
			reminderId: reminder.id,
			revision: reminder.revision,
			scheduledForMs: reminder.schedule.resolvedAtMs,
			nowMs: NOW_MS + 11_000,
			leaseMs: 1_000,
		});

		expect(first.created).toBe(true);
		expect(duplicate.created).toBe(false);
		expect(first).toMatchObject({ created: true, acquired: true });
		expect(duplicate).toMatchObject({ created: false, acquired: false, fire: first.fire });
		expect(first.fire).toMatchObject({
			state: "claimed",
			attemptCount: 1,
			leaseExpiresAtMs: NOW_MS + 11_000,
		});

		const resumed = store.claimHouseholdReminderFire({
			reminderId: reminder.id,
			revision: reminder.revision,
			scheduledForMs: reminder.schedule.resolvedAtMs,
			nowMs: NOW_MS + 11_001,
			leaseMs: 1_000,
		});
		expect(resumed).toMatchObject({
			created: false,
			acquired: true,
			fire: { attemptCount: 2, state: "claimed" },
		});
		const prepared = store.markHouseholdReminderFirePrepared({
			fireId: resumed.fire.fireId,
			attemptCount: 2,
			outboundRef: "scheduled-effect:fire-1",
			edgePreparedHash: `sha256:${"d".repeat(64)}`,
			idempotencyKey: `sha256:${"e".repeat(64)}`,
			whatsappMessageId: "TC-REMINDER-1",
			nowMs: NOW_MS + 11_100,
		});
		expect(prepared).toMatchObject({ state: "prepared", outboundRef: "scheduled-effect:fire-1" });
		expect(
			store.markHouseholdReminderFireDispatched({
				fireId: resumed.fire.fireId,
				attemptCount: 2,
				nowMs: NOW_MS + 11_200,
			}),
		).toMatchObject({ state: "dispatched" });
		const completed = store.completeHouseholdReminderFire({
			fireId: resumed.fire.fireId,
			attemptCount: 2,
			receiptStatus: "sent",
			platformMessageIdHash: `sha256:${"f".repeat(64)}`,
			nowMs: NOW_MS + 11_300,
		});
		expect(completed).toMatchObject({ state: "delivered" });
		expect(completed).not.toHaveProperty("leaseExpiresAtMs");
		expect(store.getHouseholdReminderForAuthority(reminder.id, AUTHORITY_A)?.status).toBe(
			"completed",
		);
	});

	it("atomically installs and replaces the typed reminder wake-up", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const { getCronJob } = await import("../../src/cron/store.js");
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "לקחת מסמכים",
			source: { kind: "parent" },
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			nowMs: NOW_MS,
		});
		const jobId = `household-reminder:${created.reminder.id}`;
		expect(getCronJob(jobId)).toBeNull();

		store.confirmHouseholdReminderProposal({
			proposalRef: created.proposal.ref,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 1_000,
		});
		expect(getCronJob(jobId)).toMatchObject({
			enabled: true,
			nextRunAtMs: Date.parse("2026-08-01T06:00:00.000Z"),
			action: { kind: "household-reminder", reminderId: created.reminder.id, revision: 1 },
		});

		const update = store.prepareHouseholdReminderUpdate({
			reminderId: created.reminder.id,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "לקחת גם הפניה",
			schedule: schedule("2026-08-01T10:00", "2026-08-01T07:00:00.000Z", 180),
			nowMs: NOW_MS + 2_000,
		});
		expect(getCronJob(jobId)).toMatchObject({ enabled: true, action: { revision: 1 } });
		store.rejectHouseholdReminderProposal({
			proposalRef: update.proposal.ref,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 3_000,
		});
		expect(getCronJob(jobId)).toMatchObject({ enabled: true, action: { revision: 1 } });

		const replacement = store.prepareHouseholdReminderUpdate({
			reminderId: created.reminder.id,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "לקחת גם הפניה",
			schedule: schedule("2026-08-01T10:00", "2026-08-01T07:00:00.000Z", 180),
			nowMs: NOW_MS + 4_000,
		});
		store.confirmHouseholdReminderProposal({
			proposalRef: replacement.proposal.ref,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 5_000,
		});
		expect(getCronJob(jobId)).toMatchObject({
			enabled: true,
			nextRunAtMs: Date.parse("2026-08-01T07:00:00.000Z"),
			action: { revision: 2 },
		});
	});

	it("keeps the reminder active while a change is unanswered and lets a new question replace an expired one", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const { getCronJob } = await import("../../src/cron/store.js");
		const metrics = await import("../../src/household-metrics/store.js");
		const { getDb } = await import("../../src/storage/db.js");
		const initial = confirmedReminder(store);
		metrics.configureHouseholdMetrics({ enabled: true });
		const context = { authority: AUTHORITY_A, binding: BINDING_A, consent: CONSENT_A };

		const update = store.prepareHouseholdReminderUpdate({
			reminderId: initial.id,
			...context,
			text: "להביא גם הפניה",
			schedule: schedule("2026-08-01T10:00", "2026-08-01T07:00:00.000Z", 180),
			nowMs: NOW_MS + 2_000,
			proposalTtlMs: 1_000,
		});
		expect(update.reminder.status).toBe("scheduled");
		expect(getCronJob(`household-reminder:${initial.id}`)).toMatchObject({
			enabled: true,
			nextRunAtMs: initial.schedule.resolvedAtMs,
			action: { revision: 1 },
		});

		const cancellation = store.prepareHouseholdReminderCancellation({
			reminderId: initial.id,
			...context,
			nowMs: NOW_MS + 3_000,
		});
		expect(store.getPendingHouseholdReminderProposal(AUTHORITY_A, BINDING_A)?.ref).toBe(
			cancellation.proposal.ref,
		);
		expect(
			getDb()
				.prepare("SELECT status FROM household_reminder_proposals WHERE ref = ?")
				.get(update.proposal.ref),
		).toEqual({ status: "expired" });
		expect(metrics.collectHouseholdMetricRollups()).toEqual([
			{ bindingKey: "parent-a", metricKind: "proposal_expired", count: 1 },
		]);
	});

	it("sends the old reminder while a change is open and then refuses the late change", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const initial = confirmedReminder(store);
		const context = { authority: AUTHORITY_A, binding: BINDING_A, consent: CONSENT_A };
		const fireAtMs = initial.schedule.resolvedAtMs;
		const change = {
			reminderId: initial.id,
			...context,
			text: "להביא גם הפניה",
			schedule: schedule("2026-08-01T10:00", "2026-08-01T07:00:00.000Z", 180),
			nowMs: fireAtMs - 60_000,
		};
		const declined = store.prepareHouseholdReminderUpdate(change);
		const answerNo = () =>
			store.rejectHouseholdReminderProposal({
				proposalRef: declined.proposal.ref,
				...context,
				nowMs: fireAtMs + 1,
			});
		expect(answerNo).not.toThrow();

		const accepted = store.prepareHouseholdReminderUpdate({ ...change, nowMs: fireAtMs + 2 });
		deliverFire(store, initial, fireAtMs + 3);
		expect(
			store.confirmHouseholdReminderProposal({
				proposalRef: accepted.proposal.ref,
				...context,
				nowMs: fireAtMs + 10,
			}),
		).toEqual({ ok: false, code: "invalid_state" });
		expect(store.getPendingHouseholdReminderProposal(AUTHORITY_A, BINDING_A)).toBeNull();
	});

	it("keeps the new wake-up when the fire of the replaced revision fails, and reports a failed current one", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const { getCronJob, listDueCronAlerts } = await import("../../src/cron/store.js");
		const initial = confirmedReminder(store);
		const context = { authority: AUTHORITY_A, binding: BINDING_A, consent: CONSENT_A };
		const fireAtMs = initial.schedule.resolvedAtMs;
		const { fire } = store.claimHouseholdReminderFire({
			reminderId: initial.id,
			revision: 1,
			scheduledForMs: fireAtMs,
			nowMs: fireAtMs,
		});
		const update = store.prepareHouseholdReminderUpdate({
			reminderId: initial.id,
			...context,
			text: "להביא גם הפניה",
			schedule: schedule("2026-08-01T10:00", "2026-08-01T07:00:00.000Z", 180),
			nowMs: fireAtMs + 1,
		});
		store.confirmHouseholdReminderProposal({
			proposalRef: update.proposal.ref,
			...context,
			nowMs: fireAtMs + 2,
		});

		store.failHouseholdReminderFire({
			fireId: fire.fireId,
			attemptCount: 1,
			failureClass: "reminder_prepare_failed",
			retryable: false,
			nowMs: fireAtMs + 3,
		});

		expect(getCronJob(`household-reminder:${initial.id}`)).toMatchObject({
			enabled: true,
			nextRunAtMs: Date.parse("2026-08-01T07:00:00.000Z"),
			action: { revision: 2 },
		});
		expect(listDueCronAlerts(fireAtMs + 4)).toEqual([]);

		const current = store.claimHouseholdReminderFire({
			reminderId: initial.id,
			revision: 2,
			scheduledForMs: Date.parse("2026-08-01T07:00:00.000Z"),
			nowMs: fireAtMs + 5,
		});
		store.failHouseholdReminderFire({
			fireId: current.fire.fireId,
			attemptCount: 1,
			failureClass: "reminder_prepare_failed",
			retryable: false,
			nowMs: fireAtMs + 6,
		});
		expect(listDueCronAlerts(fireAtMs + 6)).toMatchObject([
			{
				job: { id: `household-reminder:${initial.id}`, enabled: false },
				reason: "reminder_prepare_failed",
			},
		]);
	});

	it("expires an unanswered reminder question when a media confirmation takes the chat", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const leaseStore = await import("../../src/relay/interactive-choice-lease.js");
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
			proposalTtlMs: 500,
		});

		leaseStore.claimInteractiveChoiceLease({
			...AUTHORITY_A,
			bindingId: BINDING_A.bindingId,
			conversationId: BINDING_A.conversationId,
			kind: "media_confirmation",
			ownerRef: "media-confirmation-1",
			createdAtMs: NOW_MS + 500,
			expiresAtMs: NOW_MS + 60_000,
		});

		expect(store.getPendingHouseholdReminderProposal(AUTHORITY_A, BINDING_A)).toBeNull();
		expect(store.getHouseholdReminderForAuthority(created.reminder.id, AUTHORITY_A)?.status).toBe(
			"cancelled",
		);
	});

	it("restores reminders that an earlier version left paused by an unanswered question", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const { getCronJob, listDueCronAlerts } = await import("../../src/cron/store.js");
		const { closeDb, getDb } = await import("../../src/storage/db.js");
		const pause = (reminderId: string) => {
			getDb()
				.prepare("UPDATE household_reminders SET status = 'paused_confirmation' WHERE id = ?")
				.run(reminderId);
			getDb()
				.prepare("UPDATE cron_jobs SET enabled = 0, next_run_at = NULL WHERE id = ?")
				.run(`household-reminder:${reminderId}`);
		};
		const missed = confirmedReminder(store);
		const upcoming = confirmedReminder(
			store,
			schedule("2026-08-02T09:00", "2026-08-02T06:00:00.000Z", 180),
		);
		pause(missed.id);
		pause(upcoming.id);
		closeDb();
		vi.spyOn(Date, "now").mockReturnValue(missed.schedule.resolvedAtMs + 60_000);
		getDb();
		vi.restoreAllMocks();

		expect(store.getHouseholdReminderForAuthority(upcoming.id, AUTHORITY_A)?.status).toBe(
			"scheduled",
		);
		expect(getCronJob(`household-reminder:${upcoming.id}`)).toMatchObject({
			enabled: true,
			nextRunAtMs: upcoming.schedule.resolvedAtMs,
		});
		expect(store.getHouseholdReminderForAuthority(missed.id, AUTHORITY_A)?.status).toBe(
			"failed_terminal",
		);
		expect(getCronJob(`household-reminder:${missed.id}`)).toMatchObject({
			enabled: false,
			lastStatus: "error",
			lastError: expect.stringContaining("paused by an unanswered question"),
		});
		const migratedAtMs = missed.schedule.resolvedAtMs + 60_000;
		expect(listDueCronAlerts(migratedAtMs)).toMatchObject([
			{
				job: { id: `household-reminder:${missed.id}` },
				reason: expect.stringContaining("paused by an unanswered question"),
				raisedAtMs: migratedAtMs,
			},
		]);
	});

	it("atomically resolves one inbound choice with a content-minimal pending ACK receipt", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const { getDb } = await import("../../src/storage/db.js");
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
		});
		const input = {
			eventId: "wa:event:choice-1",
			messageId: "wa-message-choice-1",
			proposalRef: created.proposal.ref,
			choice: "confirm" as const,
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			nowMs: NOW_MS + 1_000,
		};

		const receipt = store.resolveHouseholdReminderProposalWithInterceptionReceipt(input);
		expect(receipt).toMatchObject({
			receiptId: expect.stringMatching(/^reminder-interception:[a-f0-9]{64}$/),
			templateId: "confirmed",
			status: "pending_ack",
			proposalRef: created.proposal.ref,
			proposalHash: created.proposal.proposalHash,
		});
		expect(store.getHouseholdReminderForAuthority(created.reminder.id, AUTHORITY_A)?.status).toBe(
			"scheduled",
		);
		expect(store.resolveHouseholdReminderProposalWithInterceptionReceipt(input)).toEqual(receipt);
		expect(
			store.getHouseholdReminderInterceptionReceipt({
				eventId: input.eventId,
				messageId: input.messageId,
				authority: AUTHORITY_A,
				binding: BINDING_A,
			}),
		).toEqual(receipt);

		const raw = getDb()
			.prepare("SELECT * FROM household_reminder_interception_receipts WHERE receipt_id = ?")
			.get(receipt?.receiptId) as Record<string, unknown>;
		expect(JSON.stringify(raw)).not.toMatch(/להביא|text|body|destination|address|recipient/);
		expect(Object.keys(raw).sort()).toEqual(
			[
				"actor_id",
				"binding_id",
				"conversation_id",
				"created_at_ms",
				"event_id_hash",
				"message_id_hash",
				"profile_id",
				"proposal_hash",
				"proposal_ref",
				"receipt_id",
				"status",
				"subject_user_id",
				"template_id",
				"updated_at_ms",
			].sort(),
		);
		if (!receipt) throw new Error("test interception receipt missing");
		expect(
			store.markHouseholdReminderInterceptionReceiptAcked(receipt.receiptId, NOW_MS + 2_000),
		).toMatchObject({ status: "acked", updatedAtMs: NOW_MS + 2_000 });
	});

	it("rolls proposal mutation back when the interception receipt cannot persist", async () => {
		const store = await import("../../src/household-reminders/store.js");
		const { getDb } = await import("../../src/storage/db.js");
		const created = store.prepareHouseholdReminderCreate({
			authority: AUTHORITY_A,
			binding: BINDING_A,
			consent: CONSENT_A,
			text: "להביא מסמכים",
			schedule: schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
			source: { kind: "parent" },
			nowMs: NOW_MS,
		});
		getDb().exec(`CREATE TRIGGER block_reminder_interception_receipt
			BEFORE INSERT ON household_reminder_interception_receipts
			BEGIN SELECT RAISE(ABORT, 'receipt blocked'); END`);

		expect(() =>
			store.resolveHouseholdReminderProposalWithInterceptionReceipt({
				eventId: "wa:event:rollback",
				messageId: "wa-message-rollback",
				proposalRef: created.proposal.ref,
				choice: "confirm",
				authority: AUTHORITY_A,
				binding: BINDING_A,
				consent: CONSENT_A,
				nowMs: NOW_MS + 1_000,
			}),
		).toThrow(/receipt blocked/);
		expect(store.getHouseholdReminderForAuthority(created.reminder.id, AUTHORITY_A)?.status).toBe(
			"pending_confirmation",
		);
		expect(store.getPendingHouseholdReminderProposal(AUTHORITY_A, BINDING_A)).not.toBeNull();
	});

	it("adds consent and fire-ledger columns to an earlier Wave 1 database", async () => {
		const { closeDb, getDb } = await import("../../src/storage/db.js");
		closeDb();
		const databasePath = path.join(tempDir, "telclaude.db");
		const legacyDb = new Database(databasePath);
		legacyDb.exec(`
			DROP INDEX idx_household_reminder_fires_idempotency;
			ALTER TABLE household_reminders DROP COLUMN consent_hash;
			ALTER TABLE household_reminder_proposals DROP COLUMN consent_hash;
			ALTER TABLE household_reminder_fires DROP COLUMN lease_expires_at_ms;
			ALTER TABLE household_reminder_fires DROP COLUMN outbound_ref;
			ALTER TABLE household_reminder_fires DROP COLUMN edge_prepared_hash;
			ALTER TABLE household_reminder_fires DROP COLUMN idempotency_key;
			ALTER TABLE household_reminder_fires DROP COLUMN whatsapp_message_id;
			ALTER TABLE household_reminder_fires DROP COLUMN receipt_status;
			ALTER TABLE household_reminder_fires DROP COLUMN platform_message_id_hash;
			ALTER TABLE household_reminder_fires DROP COLUMN failure_class;
		`);
		legacyDb.close();

		const migratedDb = getDb();
		const reminderColumns = migratedDb
			.prepare("PRAGMA table_info(household_reminders)")
			.all() as Array<{ name: string }>;
		const proposalColumns = migratedDb
			.prepare("PRAGMA table_info(household_reminder_proposals)")
			.all() as Array<{ name: string }>;
		const fireColumns = migratedDb
			.prepare("PRAGMA table_info(household_reminder_fires)")
			.all() as Array<{ name: string }>;

		expect(reminderColumns.map(({ name }) => name)).toContain("consent_hash");
		expect(proposalColumns.map(({ name }) => name)).toContain("consent_hash");
		expect(fireColumns.map(({ name }) => name)).toEqual(
			expect.arrayContaining([
				"lease_expires_at_ms",
				"outbound_ref",
				"edge_prepared_hash",
				"idempotency_key",
				"whatsapp_message_id",
				"receipt_status",
				"platform_message_id_hash",
				"failure_class",
			]),
		);
		expect(
			migratedDb
				.prepare(
					"SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_household_reminder_fires_idempotency'",
				)
				.get(),
		).toEqual({ name: "idx_household_reminder_fires_idempotency" });
	});
});

function schedule(localDateTime: string, resolvedAt: string, offsetMinutes: number) {
	return {
		timeZone: "Asia/Jerusalem" as const,
		localDateTime,
		resolvedAtMs: Date.parse(resolvedAt),
		resolvedAt,
		offsetMinutes,
	};
}

function deliverFire(
	store: typeof import("../../src/household-reminders/store.js"),
	reminder: ReturnType<typeof confirmedReminder>,
	nowMs: number,
) {
	const { fire } = store.claimHouseholdReminderFire({
		reminderId: reminder.id,
		revision: reminder.revision,
		scheduledForMs: reminder.schedule.resolvedAtMs,
		nowMs,
	});
	const attempt = { fireId: fire.fireId, attemptCount: fire.attemptCount, nowMs };
	store.markHouseholdReminderFirePrepared({
		...attempt,
		outboundRef: "scheduled-effect:fire-1",
		edgePreparedHash: HASH_A,
		idempotencyKey: HASH_B,
		whatsappMessageId: "TC-REMINDER-1",
	});
	store.markHouseholdReminderFireDispatched(attempt);
	if (!store.completeHouseholdReminderFire({ ...attempt, receiptStatus: "sent" })) {
		throw new Error("test reminder fire was not delivered");
	}
}

function confirmedReminder(
	store: typeof import("../../src/household-reminders/store.js"),
	reminderSchedule = schedule("2026-08-01T09:00", "2026-08-01T06:00:00.000Z", 180),
) {
	const created = store.prepareHouseholdReminderCreate({
		authority: AUTHORITY_A,
		binding: BINDING_A,
		consent: CONSENT_A,
		text: "להביא מסמכים",
		schedule: reminderSchedule,
		source: { kind: "parent" },
		nowMs: NOW_MS,
	});
	const confirmed = store.confirmHouseholdReminderProposal({
		proposalRef: created.proposal.ref,
		authority: AUTHORITY_A,
		binding: BINDING_A,
		consent: CONSENT_A,
		nowMs: NOW_MS + 1_000,
	});
	if (!confirmed.ok) throw new Error(confirmed.code);
	return confirmed.reminder;
}
