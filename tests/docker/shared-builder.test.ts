import fs from "node:fs";
import path from "node:path";
import { expect, it } from "vitest";

// Each image can be built on its own. A different instruction before tsc
// forks the BuildKit graph and can repeat a full install on a cold builder.
function compileSteps(file: string) {
	const lines = fs
		.readFileSync(path.join(import.meta.dirname, "../../docker", file), "utf8")
		.split("\n")
		.map((line) => line.trim())
		.filter((line) => line && !line.startsWith("#"));
	const end = lines.findIndex((step) => /^RUN pnpm rebuild(?:\s|$)/.test(step));
	expect(end, file).toBeGreaterThan(0);
	return lines.slice(0, end + 1);
}

it("shares dependency installation and compilation across Node images", () => {
	const relay = compileSteps("Dockerfile");
	for (const image of ["google-services", "totp", "vault", "whatsapp-bridge"]) {
		expect(compileSteps(`Dockerfile.${image}`), image).toEqual(relay);
	}
});
