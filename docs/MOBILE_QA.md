# Synora Android & iOS Lifecycle QA Checklist (M6)

Mobile operating systems (Android Doze/App Standby and iOS Background App Suspension) suspend background WebViews and sockets. Synora is designed around reliable **foreground sync**, **persisted offline queuing**, and **automatic resume/reconnect** rather than uninterrupted background sync.

## Test Matrix (Desktop ↔ Android ↔ iOS)

1. **Plugin Load & Bundle Compatibility**
   - Install `main.js`, `manifest.json`, and `styles.css` into `<Vault>/.obsidian/plugins/synora/`.
   - Confirm plugin enables cleanly on Android and iOS without console errors (`no Node.js / Electron APIs`).
2. **QR Pairing & Passphrase Unlock**
   - Generate QR code on Desktop.
   - Scan with Android/iOS Camera (`obsidian://synora-pair?...`) and confirm Obsidian opens the pairing confirmation modal.
   - If vault uses E2EE, verify prompt asks for the vault passphrase and rejects an incorrect passphrase without syncing garbage.
3. **Foreground Bidirectional Sync & Attachments**
   - Create/edit a Markdown note and attach an image on Desktop; verify Android/iOS pulls while active.
   - Rename and delete a note on mobile; verify Desktop reflects the rename and trash deletion.
4. **OS Background Suspension & Offline Queue Recovery**
   - Enable Airplane Mode on Android/iOS, edit 3 notes, background/force-close Obsidian, reopen, then re-enable Wi-Fi/Cellular.
   - Verify `pageshow` / `visibilitychange` / `online` triggers flush the persisted `pendingQueue` without duplicates or lost edits.
5. **Concurrent Edit Conflict Preservation**
   - Edit the same note offline on Desktop and Android/iOS, then bring both online.
   - Verify no silent overwrite occurs, a `.conflict-<timestamp>-<device>` copy is created, and **Synora: Review sync conflicts** can inspect/restore/discard it.
6. **Device Revocation**
   - Revoke the mobile device from Desktop; verify the mobile WebSocket closes immediately (`4001`) and subsequent API sync requests show `Revoked`.
