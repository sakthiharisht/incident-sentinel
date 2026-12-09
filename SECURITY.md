# Security policy

incident-sentinel decides what an AI agent may do in production, so security reports are welcome
and taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub:
**Security → Report a vulnerability** on this repository (private vulnerability reporting).

Include what you found, how to reproduce it, and the impact you expect. You'll get an
acknowledgement within a few days and a fix or mitigation plan once the issue is confirmed.

## Scope

Especially interesting:

* bypassing the MCP tier checks (running a Tier 1 tool without a valid approval, or reaching any
  Tier 2 action);
* forging, replaying, or re-scoping approval tokens;
* authentication bypasses on the API or the approval console;
* tampering with the audit log without detection;
* prompt injection that leads to an executed write without human approval.

Out of scope: findings that require already holding the approval signing key, an approver token,
or write access to the database, and the documented trade-offs in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (for example, the per-process rate limiter).

## Supported versions

Only the latest `main` is supported.
