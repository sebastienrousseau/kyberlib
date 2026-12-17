# `docs/audits/`

This directory holds materials prepared for **third-party security
audits** of kyberlib.

## What's here

| File | Purpose |
|------|---------|
| `RFP-v1.0.md` | Request-for-proposal template ready to send to candidate audit vendors. Covers scope, deliverables, timeline, budget. |
| `MATERIALS.md` | The audit packet — commits, test corpora, ADRs, threat model excerpt — that ships to a vendor once a contract is signed. |
| `READINESS.md` | Authoritative capability, evidence, and audit-readiness matrix — single source of truth for current claims and limitations. |
| `reports/` | Final audit reports land here, **with vendor permission** to publish. Empty until the audit closes. |

## Why this directory exists pre-audit

* **Reduces audit lead time.** When the maintainer pings a vendor,
  the materials package is ready. The vendor reads the scope, the
  threat model, and the readiness checklist in their first
  half-day — they don't bill for that time.
* **Forces alignment** between marketing claims and what the
  audit will actually look at. If the README says "FIPS 203
  conformant" and the scope doc says "audit verifies the FIPS
  203 implementation against ACVP", they say the same thing.
* **Surfaces gaps** that a 6-figure audit would otherwise discover
  on the maintainer's dime. The readiness checklist is a free
  trial run.

## Status

* **RFP draft:** ready (`RFP-v1.0.md`).
* **Audit:** not yet commissioned. It gates `v1.0.0` (item 6 of
  [`RELEASE-1.0-CHECKLIST.md`](../RELEASE-1.0-CHECKLIST.md)) and the
  publication of `kyberlib-hybrid` and `kyberlib-pkcs8` (D2 in
  [`IMPLEMENTATION-PLAN.md`](../IMPLEMENTATION-PLAN.md)). Pre-1.0
  releases ship without it.
* **Scope:** the API surface, FIPS 203 conformance, constant-time
  behaviour, side-channel resistance and the supply chain. Budget
  guidance: USD 40,000 to 80,000 for about three weeks of
  cryptographer time.
* **Tracking:** this checklist, since 0.0.26. It was issue #280
  (which replaced #177); keeping it here, next to the RFP, lets the
  repository hold zero open issues between releases while the audit
  is pending.

Steps, in order:

- [ ] The maintainer confirms the `[ADJUST]` fields in
  `RFP-v1.0.md` (target version, budget cap, start date, point of
  contact, payment terms).
- [ ] Send the RFP with `MATERIALS.md` to two or three of the
  vendors listed in RFP §7.
- [ ] Sign a statement of work.
- [ ] Fix the findings; each fix lands in a `0.0.x` release.
- [ ] Re-verification round.
- [ ] Publish the report (with the vendor's permission) under
  `reports/` and link it from the README.
