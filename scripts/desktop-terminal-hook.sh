#!/usr/bin/env bash
# Auto-mirror interactive ROG desktop terminal windows/tabs to ROG Pocket Term.
# Uses safe `if tmux new-session ...; then exit 0; fi` fallback (NEVER bare `exec tmux`)
# so any non-zero tmux startup failure drops cleanly into interactive bash instead of
# crashing gnome-terminal (ADV2-03.1).
if [[ $- == *i* ]] \
   && [ -z "${TMUX:-}" ] \
   && [ -z "${ROGTERM_MANAGED_PTY:-}" ] \
   && [ -z "${ROGTERM_HOOK_ACTIVE:-}" ] \
   && [ -z "${SSH_CONNECTION:-}" ] \
   && [ -z "${VSCODE_INJECTION:-}" ] \
   && [ "${TERM_PROGRAM:-}" != "vscode" ] \
   && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; } \
   && command -v tmux >/dev/null 2>&1; then
  export ROGTERM_HOOK_ACTIVE=1
  if tmux new-session -s "rog-desk-$(date +%H%M%S)-$$-${RANDOM:-0}"; then
    exit 0
  fi
  unset ROGTERM_HOOK_ACTIVE
fi
