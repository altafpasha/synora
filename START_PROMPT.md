# Start Prompt — EasySync Development

You are the senior TypeScript/Node.js engineer responsible for implementing EasySync. Read `context.md` and the existing repository before making changes.

## Goal

Continue the EasySync project from its current M1 + M2 starter. The product is a simple self-hosted Obsidian synchronization solution for desktop, Android, and iOS. Users should install the plugin, deploy the server to an existing or newly-created Ubuntu VPS with one guided installer, receive a server URL and secure credential, and pair devices with a QR code.

## First task: audit, then implement M3

1. Inspect the entire repository and identify build/runtime/security issues in the existing M1/M2 code.
2. Run the plugin build and validate the server and deployment configuration. Fix genuine issues before adding features.
3. Design M3: secure vault/workspace creation and device pairing.
4. Implement short-lived, single-use pairing codes with expiry and replay protection.
5. Implement per-device credentials, device listing, and device revocation.
6. Update the Obsidian plugin settings/UI so a user can create a vault connection and pair another device with a clear QR-code flow.
7. Ensure QR payloads contain only short-lived enrollment data, never permanent credentials.
8. Add automated tests for successful pairing, expired codes, reused codes, unauthorized requests, and revoked devices.
9. Update README and docs with exact setup and test instructions.

## Non-negotiable constraints

- Preserve the simple user experience: hide technical configuration.
- Keep plugin code compatible with Obsidian desktop, Android, and iOS. Do not use Node.js or Electron APIs inside the plugin.
- Use Obsidian APIs for vault access.
- Do not claim file sync is implemented until it actually is.
- Do not silently overwrite user notes.
- Do not expose CouchDB publicly.
- Use HTTPS for remote server communication.
- Do not log tokens, API keys, or note contents.
- Keep secrets out of source control.
- Validate whether any proposed database/client library works in Obsidian mobile before adopting it.
- Be explicit that mobile OS background suspension limits continuous background syncing.
- Avoid unnecessary dependencies and avoid introducing a complex architecture without justification.

## Deliverables

- Working source code, not just a plan.
- Tests and their results.
- Updated README and architecture/roadmap docs.
- A concise report listing files changed, commands run, what is verified, and known limitations.

Start by auditing the current code and running the existing build. Then proceed with the smallest safe implementation of M3. If a prerequisite is broken, fix it and explain why before moving on.
