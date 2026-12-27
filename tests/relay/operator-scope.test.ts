import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { afterEach, expect, it, vi } from "vitest";
import { buildInternalAuthHeaders, generateKeyPair } from "../../src/internal-auth.js";
import { startCapabilityServer } from "../../src/relay/capabilities.js";

afterEach(() => vi.unstubAllEnvs());

it("lets only the operator scope change providers", async () => {
	for (const scope of ["operator", "telegram", "social"]) {
		const keys = generateKeyPair();
		vi.stubEnv(`${scope.toUpperCase()}_RPC_AGENT_PRIVATE_KEY`, keys.privateKey);
		vi.stubEnv(`${scope.toUpperCase()}_RPC_AGENT_PUBLIC_KEY`, keys.publicKey);
	}
	const server = startCapabilityServer({ port: 0, host: "127.0.0.1" });
	try {
		await once(server, "listening");
		const { port } = server.address() as AddressInfo;
		const requestPath = "/v1/config.providers.remove";
		const status = async (scope?: string) => {
			const response = await fetch(`http://127.0.0.1:${port}${requestPath}`, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					...(scope ? buildInternalAuthHeaders("POST", requestPath, "{}", { scope }) : {}),
				},
				body: "{}",
			});
			return response.status;
		};

		expect(await status()).toBe(401);
		expect(await status("telegram")).toBe(403);
		expect(await status("social")).toBe(403);
		// The operator passes the scope check and fails on the empty body.
		expect(await status("operator")).toBe(400);
	} finally {
		server.close();
	}
});
