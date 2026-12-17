# Development handoff

Canonical status: [README](../../README.md), [production pin](../../release-channel.json), [roadmap](../../docs/PROJECT-ROADMAP.md), [active handoff](../../ai/ACTIVE-HANDOFF.md). README baseline v1.0.8; verify production pin before deployment.

## Outstanding user requirements to reconcile against source
- Dashboard: matching UPS/node tile sizing, compact equal-width controls, adjacent monitoring/protection controls, no redundant legends.
- UPS detail: graphs, connected clusters, model-specific rear-panel information and outlet telemetry where supported; never invent mappings.
- Read-only readiness checks without disabling protection. One-click enable when ready; disabling requires administrator authentication. Preserve backend safety gates and configuration-change disarming.
- Keep main-only approved updates, restricted SSH, 20 UPS and 14-day history baseline. Each merged PR must follow the project version policy.

These are requirements, not claims of missing implementation. Check PR 50 and current main before changing code. Physical acceptance remains separate from CI.
