# Agentic Workstation & Android Setup Prompt

- **Parent Guide:** [../../README.md](../../README.md#one-line-agentic-setup-prompt) | **Documentation Index:** [../INDEX.md](../INDEX.md) | **Security Runbook:** [../../SECURITY.md](../../SECURITY.md)

Copy and paste the prompt below into your local AI coding agent (`agy`, Claude Code, Codex, Gemini CLI, Grok CLI, OpenCode, GitHub Copilot CLI, Cursor, Cline, or Windsurf) on the target workstation to execute end-to-end interactive pairing, OAuth client setup, cryptographic sealing, staged APK signing, and user-level daemon autostart.

```text
You are setting up Chaos Pocket Terminal (https://github.com/ShaftHQ/chaos-pocket-terminal)
on this workstation for my Android phone; execute this end-to-end safely and interactively:

1. Inspect this workstation (OS, hostname, LAN IPv4, active physical NIC, Java 17+, Maven,
   Python 3.10+, tmux, Android SDK android-35 + build-tools 35.0.0, and cloudflared),
   install or report any missing prerequisites, and clone or update
   https://github.com/ShaftHQ/chaos-pocket-terminal.git (or use the current checkout).

2. Ask me interactively for:
   - My Android Wi-Fi MAC address (or phone LAN IPv4 so you can list neighbors via
     `python3 scripts/rog_phone_fingerprint.py --list-neighbors`),
   - My factory device serial number (Settings -> About phone -> Status information),
   - My explicit Google account email (`--google-email`) and numeric OIDC `sub`
     (`--google-sub`), and
   - My preferred connectivity mode (Cloudflare Quick Tunnel `--internet-tunnel`,
     zero-argv `--cloudflared-token-file` / `ROGTERM_CLOUDFLARED_TOKEN`, or direct mTLS
     `--port 9443` / `--lan-only`).

3. Run `python3 scripts/rog_phone_fingerprint.py` with explicit `--google-email` and
   `--google-sub` flags to produce a `0600` zero-PII `lock-bundle.json`, then run
   `python3 scripts/provision_and_lock.py --bundle lock-bundle.json --skip-build` first so
   it initializes `.rogterm-secrets/` (`0700`) and prints my persistent Android release
   keystore SHA-1 fingerprint.

4. Guide me step-by-step to create my Google Cloud OAuth 2.0 Android Client ID at
   https://console.cloud.google.com/auth/overview/personal and
   https://console.cloud.google.com/auth/clients/create
   (Application type: Android, Package name: `io.shafthq.rogterm.android`, SHA-1: the
   exact fingerprint printed in step 3), wait for me to paste back the
   `<YOUR_CLIENT_ID>.apps.googleusercontent.com` value, and confirm PKCE redirect readiness.

5. Re-run `python3 scripts/provision_and_lock.py --bundle lock-bundle.json --oauth-client-id <CLIENT_ID>`
   to mint 1-to-1 ECDSA P-256 mTLS 1.3 keystores, cross-pinned leaf SPKI SHA-256 digests,
   `0600` sealed `rogterm-lock.properties`, the shaded workstation daemon JAR
   (`rog-server/target/rog-pocket-term-daemon.jar`), and the signed APK built via the
   staged manifest overlay in `android-app/build-apk.sh`
   (`android-app/build/standalone/rogterm-android-release-signed.apk`), then run
   `python3 scripts/test_provisioning_parity.py` to verify cryptographic parity.

6. Run `java -jar rog-server/target/rog-pocket-term-daemon.jar --doctor` to verify all
   local security gates, configure user-level autostart (`python3 scripts/install_autostart.py`
   or `systemctl --user` / macOS `LaunchAgents` / Windows `schtasks`), confirm the daemon
   is healthy (and capture the active `wss://` endpoint if using `--internet-tunnel`), and
   share the signed APK path plus first-launch Hardware Keystore activation instructions.

7. HARD SECURITY RULE: Never commit, stage, or push `.rogterm-secrets/`,
   `lock-bundle*.json`, `rogterm-lock.properties`, `pairing.yaml`, `devices.json`,
   `.p12`/`.pfx`/`.jks`/`.keystore` files, raw MACs/serials, or live OAuth Client IDs, and
   verify `git status --short` shows zero modified tracked files (including immutable
   `android-app/src/main/AndroidManifest.xml`).
```
