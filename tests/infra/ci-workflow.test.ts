import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const repoRoot = path.resolve(import.meta.dirname, "../..");

function readWorkflow(): string {
	return fs.readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8");
}

describe("CI workflow", () => {
	it("runs Verify on ubuntu-latest and delegates production deploys to william GitOps", () => {
		const workflow = readWorkflow();

		expect(workflow).toContain("  workflow_dispatch:");
		expect(workflow).toContain("  verify:");
		expect(workflow).toContain("    runs-on: ubuntu-latest");
		expect(workflow).toContain("telclaude-gitops-deploy.timer");
		expect(workflow).not.toContain("  deploy:");
		expect(workflow).not.toContain("self-hosted");
	});
});
