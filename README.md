# ACXT-207 — Zero Trust Validation on Google Cloud

**From configuration to proof.**

---

Most security documentation stops at setup. This project does not.

ACXT-207 is a security validation framework built to answer a specific question that most Zero Trust implementations never ask:

> *Do our controls actually enforce what we believe they enforce — under real conditions, including failure?*

Instead of verifying that controls are configured, this project proves that they **enforce**, **observe**, and **fail secure** when stressed. Every experiment in this repository was run on a live Google Cloud Platform environment, not a simulation.

---

## What This Project Demonstrates

A complete Zero Trust validation model across five security domains — the ACXT-207 pillars:

- **Identity** — IAM least privilege, workload identity, service-to-service trust, time-bound conditions, session token expiration
- **Device** — Endpoint posture evaluation, deny-by-default for unmanaged contexts
- **Network** — Ingress restriction, identity-aware east-west traffic, micro-segmentation
- **Application** — Per-request enforcement, audit telemetry, behavioral anomaly detection
- **Data** — Immutable versioning, destructive action recovery, full audit attribution

---

## The Validation Model

Every control in this project is evaluated against the same three-part test:

| Component | What it means |
|---|---|
| **Enforce** | The control correctly allows or denies access under the stated conditions |
| **Observe** | The decision is visible — logged, attributed, and independently verifiable |
| **Fail-Secure** | When conditions degrade, the system denies by default with no fallback path |

A control that passes configuration checks but fails any one of these is not validated. This distinction is the core of the ACXT-207 approach.

---

## Architecture

```
                    Identity
                (Primary Trust Anchor)
                        │
        ┌───────────────┼───────────────┐
        │               │               │
     Device          Network        Application
    Posture         Isolation        Monitoring
        │               │               │
        └───────────────┼───────────────┘
                        │
                      Data
                    Recovery
```

No layer grants implicit trust. Every request — including internal service calls — must be explicitly authorized by a verified identity.

---

## Validation Coverage

| Step | What Was Tested | Proof Signal |
|---|---|---|
| IAM Least Privilege | Scoped permissions only | `PERMISSION_DENIED` outside declared scope |
| Workload Identity | Keyless, credential-free authentication | `403` for unauthenticated requests |
| Service-to-Service | Explicit machine trust, no assumed trust | `200` authorized vs `403` all others |
| Context-Aware IAM | Time-bound policy conditions | Same identity → `200` then `403` after expiry |
| Session Token Expiry | Credential-level session enforcement | Expired token denied immediately |
| Network Restriction | No implicit trust from network position | Identity required even inside the project |
| Application Monitoring | Runtime observability and anomaly detection | Alert fires on sustained unauthorized access |
| Data Recovery | Recoverability after destructive action | Previous version restored after overwrite/delete |

---

## How Controls Were Tested

This is what the validation workflow looks like in practice, using service-to-service trust as an example:

**Baseline — authorized identity:**
```
Authenticated request with correct IAM binding → 200 OK
```

**Valid identity, wrong permissions:**
```
Authenticated request, no run.invoker role → 403 Forbidden
```

**Token expired, same identity:**
```
Previously valid token, past expiration → 403 Forbidden
```

**Key insight:** Access is not tied to identity alone. It depends on context, session state, and policy — all three must be satisfied simultaneously.

---

## Detection and Monitoring

Enforcement is only half the picture. This project also validates that unauthorized access is **detectable and actionable**, not just blocked.

- A log-based metric was created to count `403` responses on the application service
- A threshold alert was configured to fire when unauthorized requests exceed ~5 per minute
- Simulated attack traffic triggered the alert successfully

What this confirms: a breach attempt does not have to be silent. Observable enforcement means the system tells you when something is wrong, not just stops it.

---

## Data Security: Failure Does Not Equal Loss

Two destructive scenarios were simulated:

- **File overwrite** — simulating ransomware or a corrupted application write
- **File deletion** — simulating accidental or malicious removal

In both cases, the original data was recovered from an immutable object version with no elevated privileges required and full audit attribution intact.

The principle this validates: encryption protects data from external access. Versioning protects data from authenticated misuse. Both are necessary. Neither is sufficient alone.

---

## A Real Constraint, Honestly Documented

Full device posture enforcement via Access Context Manager requires a GCP Organization and org-level policy. That infrastructure was not available in this validation environment.

Rather than skipping the Device pillar or staging a false result, the constraint was documented and the deny-by-default boundary was confirmed directly. Unmanaged device contexts were denied. The enforcement model is correct — the environment scope is the limiting factor.

This matters because understanding *where* a control stops working is part of validation too.

---

## What This Project Actually Shows

This is not about knowing the right commands.

It demonstrates the ability to think in **security guarantees**, not configurations — to ask not "is this enabled?" but "can I prove this works, and can I prove it fails correctly?"

Specifically:

- The difference between identity trust and session trust
- The difference between network security and identity security
- The difference between prevention and recovery
- How to build security systems that are observable, not opaque

These distinctions matter in production. This project validates them under real conditions.

---

## Repository Structure

```
├── README.md
├── ACXT-207-Validation-Walkthrough.md   ← Full step-by-step lab with screenshots
└── images/
    └── image1.png ... image50.png        ← Terminal output and console screenshots
```

---

## Full Walkthrough

The complete validation document — with exact commands, expected outputs, screenshots, and per-step triad mapping — is here:

**[ACXT-207-Validation-Walkthrough.md](./ACXT-207-Validation-Walkthrough.md)**

---

## Whitepaper

This repository is the technical companion to the ACXT-207 whitepaper:
*A Cloud-Agnostic Framework for Adaptive Zero Trust Security Validation.*

For correspondence and framework updates: [acxt-207framework@proton.me](mailto:acxt-207framework@proton.me)
