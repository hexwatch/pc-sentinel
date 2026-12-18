# Changelog

## 0.1.0 — 2026-12-18

First release.

- Checks: antivirus (Defender status and detections, plus third-party
  antivirus through Windows Security Center), frozen apps, crashes and
  unexpected restarts, disk errors, WHEA hardware errors, disk space, memory,
  CPU, pending restart and uptime.
- Alerts to ntfy, Telegram and Windows desktop notifications, with
  severity-based phone priority.
- No spam: sustained-condition checks, cooldown per problem, escalation when
  something gets worse, one "cleared" message when it's fixed.
- Optional plain-language explanation from a local model (any
  OpenAI-compatible endpoint; Ollama by default). Thinking is switched off for
  reasoning models such as Qwen3, which otherwise return an empty answer.
  Tested with Qwen3.5-2B on llama.cpp: about 8 s per explanation on a laptop CPU.
- `pc-sentinel check | run | init | test-notify`, plus a script that starts it
  at sign-in without admin rights.
- Accepts settings files saved with a UTF-8 BOM, as Notepad and PowerShell 5
  write them.
- 32 unit tests; CI on Windows with Python 3.11-3.13.
