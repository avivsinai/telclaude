// Test-only child process for the SIGKILL-during-migration scenario.
//
// Opens the WhatsApp auth store for `dataDir` (argv[2]) through the real
// Baileys adapters, then signals readiness on stdout so the parent can
// SIGKILL the process at a chosen point of the migration. The child only
// drives `openWhatsAppAuthState`; it never archives or renames anything.
import { openWhatsAppAuthState } from "../../src/whatsapp-bridge/auth-store.js";

const dataDir = process.argv[2];
if (!dataDir) {
	console.error("usage: auth-store-child.ts <dataDir>");
	process.exit(2);
}

const api = (await import("@whiskeysockets/baileys")) as Parameters<
	typeof openWhatsAppAuthState
>[0]["api"];

const store = await openWhatsAppAuthState({ dataDir, api });
console.log("child finished", store.kind);
store.close();