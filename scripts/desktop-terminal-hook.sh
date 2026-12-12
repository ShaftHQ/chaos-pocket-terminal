#!/usr/bin/env bash
# Auto-mirror interactive desktop terminal windows/tabs to Chaos Pocket Terminal.
# Uses safe `if tmux new-session ...; then exit 0; fi` fallback (NEVER bare `exec tmux`)
# so any non-zero tmux startup failure drops cleanly into interactive bash instead of
# crashing the host terminal emulator (ADV2-03.1, RETRO-CARBON-16).
if [[ $- == *i* ]] \
   && [ -z "${TMUX:-}" ] \
   && [ -z "${STY:-}" ] \
   && [ -z "${ZELLIJ:-}" ] \
   && [ -z "${ASCIINEMA_REC:-}" ] \
   && [ -z "${VIMRUNTIME:-}" ] \
   && [ -z "${NVIM:-}" ] \
   && [ -z "${ROGTERM_MANAGED_PTY:-}" ] \
   && [ -z "${ROGTERM_HOOK_ACTIVE:-}" ] \
   && [ -z "${SSH_CONNECTION:-}" ] \
   && [ -z "${VSCODE_INJECTION:-}" ] \
   && [ -z "${CURSOR_TRACE_ID:-}" ] \
   && [ -z "${TERMINAL_EMULATOR:-}" ] \
   && [ "${TERM_PROGRAM:-}" != "vscode" ] \
   && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } \
   && command -v tmux >/dev/null 2>&1; then
  export ROGTERM_HOOK_ACTIVE=1
  printf -v _rogterm_hms '%(%H%M%S)T' -1
  if tmux new-session -s "rog-desk-${_rogterm_hms}-$$-${RANDOM:-0}"; then
    exit 0
  fi
  unset _rogterm_hms
  unset ROGTERM_HOOK_ACTIVE
fi
