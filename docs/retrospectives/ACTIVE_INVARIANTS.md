<!-- DO NOT EDIT MANUALLY: rendered by scripts/retro_ledger.py -->
<!-- LEDGER-SHA256: b7a2d70b24cddd6e0d55398389eaa35fef30f6e25ea3bc14b9cd0012f0d32727 -->
# Active Engineering Invariants

Digested from [ledger.jsonl](ledger.jsonl) | Hub: [docs/INDEX.md](../INDEX.md)

## protocol-core
- `ADV1-01`: Replay reset clears CSI/UTF-8; keep reflow & ?1049h slots
- `ADV1-11`: Resolve ZWJ, skin-tone, VS16, flag & Arabic clusters
- `ADV2-10`: ED 2 erases in-place; clamp DECSTBM & hide ?2026h cursor
- `ADV1-KEY-06`: Kitty >1u keys, fling unpin, partialReplay & bullet guard
- `RETRO-CARBON-01`: No VT100 row growth on CUP/VPA/DECSTBM; resize() only
- `RETRO-CARBON-02`: Reset CSI/OSC to GROUND on overflow; chunk OSC 99 d=0/1
- `RETRO-CARBON-03`: Keep contractions, CSI 27u Esc & 8s OSC finish cooldown
- `RETRO-CARBON-04`: Close socket on TLS fail; E2EE skew, nonce & seq guards
- `RETRO-CARBON-05`: Unified 5..200x20..240 bounds & Auto-Follow OFF jump pill
- `RETRO-CARBON-06`: Single RFC 8259 StrictJson parser with depth & char caps

## rog-server
- `ADV1-03`: Keep desktop tmux width/mouse; priority PONG under flood
- `ADV2-04a`: Emit AUTH_OK at frame 0, fair multi-tab & orphan reaping
- `ADV2-SRV-01`: Non-blocking PTY stdin, root-pane exit & Quiet Watch tail
- `RETRO-CARBON-07`: Locked AUTH_HELLO requires HMAC, >=32-hex nonce & cache
- `RETRO-CARBON-08`: Drain output before SESSION_EXITED; watermarked deltas
- `RETRO-CARBON-09`: Scan all /proc/<pid>/task/<tid>/children & starttime key
- `RETRO-CARBON-10`: Open hooks with O_NOFOLLOW, fileKey cache & 10-digit sec
- `RETRO-CARBON-11`: Unlocked 256KiB JWKS fetch, azp check & stdout drain
- `RETRO-CARBON-12`: 0600 external config, env TUNNEL_TOKEN, bridges & --doctor
- `RETRO-CARBON-17`: Loopback 0600 desktop mirror & atomic tmux exit

## android-app
- `ADV1-AND-01`: Guard FGS tokens, zero Activity leak, fsync & UTF-8 chunks
- `ADV1-KEY-01`: Scroll-safe key dock, paste Ctrl guard, FIFO & Esc dismiss
- `ADV1-UX-02A`: Lock font during replay, coalesce pinch & top HUD overlay
- `RETRO-CARBON-13`: Shared ciphertext-checked PhoneDeviceGuard & OAuth retain
- `RETRO-CARBON-14`: Watch clock offset, dual LAN/WSS slots & sync onStop save
- `RETRO-CARBON-15`: Zero-copy submitLines, plain-String rows & span LruCache

## scripts & ci
- `ADV2-03.1`: Desktop hook falls back to bash on non-zero tmux exit
- `RETRO-CARBON-16`: Staged build-dir OAuth manifest, env: pass & CI gov gate
