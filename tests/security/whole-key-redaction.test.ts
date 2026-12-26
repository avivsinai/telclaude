import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { filterOutput, redactSecrets } from "../../src/security/output-filter.js";
import { StreamingRedactor } from "../../src/security/streaming-redactor.js";

/** Deterministic key-shaped filler, built at runtime so no literal looks like a secret. */
function keyBody(length: number): string {
	let body = "";
	for (let i = 0; body.length < length; i++) {
		body += createHash("sha256").update(`fake-${i}`).digest("base64").slice(0, 43);
	}
	return body.slice(0, length);
}

function armored(label: string, bodyLength: number): string {
	const lines = keyBody(bodyLength).match(/.{1,64}/g) ?? [];
	return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`].join("\n");
}

const PRIVATE_KEY = ["PRIVATE", "KEY"].join(" ");

describe("whole-secret redaction", () => {
	it.each([
		["RSA", armored(`RSA ${PRIVATE_KEY}`, 1600), "ssh_private_key"],
		["ENCRYPTED", armored(`ENCRYPTED ${PRIVATE_KEY}`, 1600), "ssh_private_key"],
		["PGP", armored(`PGP ${PRIVATE_KEY} BLOCK`, 1600), "pgp_private_key"],
	])("removes the body of a %s private key and keeps the text around it", (_label, key, name) => {
		expect(redactSecrets(`before\n${key}\nafter`)).toBe(`before\n[REDACTED:${name}]\nafter`);
	});

	it("removes a private key that has no END line up to the end of the text", () => {
		const key = armored(PRIVATE_KEY, 1600).split("\n").slice(0, -1).join("\n");

		expect(redactSecrets(`before\n${key}`)).toBe("before\n[REDACTED:ssh_private_key]");
	});

	it("removes the private_key value of GCP service-account JSON", () => {
		const text = JSON.stringify({
			type: "service_account",
			project_id: "demo",
			private_key: `${keyBody(800)}\n"quoted"\n${keyBody(800)}`,
			client_email: "demo@example.test",
		});

		expect(redactSecrets(text)).toBe(
			'{[REDACTED:gcp_service_account],"client_email":"demo@example.test"}',
		);
	});

	it("finds a token that a hidden character splits, and keeps joined emoji", () => {
		const token = `ghp_${"a1B2".repeat(4)}\u200b${"a1B2".repeat(5)}`;
		const family = "\u{1f468}\u200d\u{1f469}\u200d\u{1f467}";

		expect(filterOutput(`key ${token}`).blocked).toBe(true);
		expect(redactSecrets(`key ${token}`)).toBe("key [REDACTED:github_pat]");
		expect(redactSecrets(family)).toBe(family);
	});

	it("finds a connection-string password but not a URL that has only a user", () => {
		const url = (credentials: string) => `postgres://${credentials}@`;

		expect(redactSecrets(`${url("app:pw:")}db`)).toBe("[REDACTED:connection_string_password]db");
		expect(redactSecrets(url("app"))).toBe(url("app"));
	});

	it.each([
		["jwt", "eyJ-".repeat(12_500)],
		["connection string", "postgres://".repeat(12_000)],
		["gcp", '"type":"service_account"'.repeat(16_000)],
	])("scans a repeated %s prefix without quadratic CPU time", (_name, text) => {
		const started = process.cpuUsage();
		const redacted = redactSecrets(text);
		const { user, system } = process.cpuUsage(started);

		expect(redacted).toBe(text);
		expect((user + system) / 1000).toBeLessThan(200);
	});
});

describe("StreamingRedactor", () => {
	it("releases nothing of a key longer than the live-hold limit and keeps the text after it", () => {
		const key = armored(PRIVATE_KEY, 20_000);
		const text = `The file is:\n${key}\nThat is all of it.`;
		const redactor = new StreamingRedactor(100, {});

		let live = "";
		for (let i = 0; i < text.length; i += 80) live += redactor.processChunk(text.slice(i, i + 80));
		const output = live + redactor.flush();

		expect(output).toBe("The file is:\n[REDACTED:ssh_private_key]\nThat is all of it.");
		expect(filterOutput(live).blocked).toBe(false);
	});
});
