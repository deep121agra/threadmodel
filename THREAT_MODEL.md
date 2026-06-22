# Threat Model — Vulnerable Owasp-Juice-App Web Application

> **Target:** Deliberately vulnerable web application (OWASP Juice Shop / lab environment)
> **Methodology:** STRIDE + Data Flow Diagram (DFD) + CVSS v3.1
> **Author:** Deepanshu
> **Purpose:** ortfolio. All testing performed against an intentionally vulnerable lab target in an isolated environment.

---

## 1. Overview

This document is a structured threat model of a typical e-commerce web application. The system is decomposed into its core functional flows, each flow is analysed against the six STRIDE threat categories, and every identified threat is scored with CVSS v3.1 and mapped to one or more mitigations.

The four flows analysed are:

1. **Authentication** (login)
2. **File Upload**
3. **Product Search**
4. **Payment / Checkout**

---

## 2. Scope

**In scope**

- Server-side application logic for the four flows above
- Authentication and session handling (JWT-based)
- File upload handling and storage
- Search query handling against the product database
- Order and payment processing logic

**Out of scope**

- Underlying OS / network infrastructure hardening
- Third-party payment processor internals
- Physical security and social engineering
- Denial-of-service at the network layer (only application-layer DoS is considered)

---

## 3. Methodology

### 3.1 STRIDE

Each component is examined against the six categories:

| STRIDE | Property violated |
|--------|-------------------|
| **S**poofing | Authentication |
| **T**ampering | Integrity |
| **R**epudiation | Non-repudiation |
| **I**nformation Disclosure | Confidentiality |
| **D**enial of Service | Availability |
| **E**levation of Privilege | Authorization |

### 3.2 CVSS v3.1

Every threat is scored using the CVSS v3.1 Base metric group. Scores were calculated independently and can be reproduced with the [FIRST.org CVSS v3.1 calculator](https://www.first.org/cvss/calculator/3.1).

**Severity bands (CVSS v3.1):**

| Band | Range |
|------|-------|
| Critical | 9.0 – 10.0 |
| High | 7.0 – 8.9 |
| Medium | 4.0 – 6.9 |
| Low | 0.1 – 3.9 |

**Metric abbreviations:** AV = Attack Vector, AC = Attack Complexity, PR = Privileges Required, UI = User Interaction, S = Scope, C = Confidentiality, I = Integrity, A = Availability.

### 3.3 DFD

A Data Flow Diagram identifies external entities, processes, data stores, and the trust boundaries data crosses. Threats are concentrated at the points where data crosses a trust boundary. *(DFD diagram to be added — see Section 9.)*

---

## 4. System Decomposition & Trust Boundaries

| Element | Type | Notes |
|---------|------|-------|
| User / Attacker | External entity | Untrusted |
| Web application | Process | Handles auth, search, upload |
| Authentication service | Process | Issues / validates JWTs |
| Product database | Data store | Holds product + user data |
| File storage | Data store | Holds uploaded files |
![Data Flow Diagram](dfd.png)

**Key trust boundaries**

- Browser → Web application (every request from an untrusted client)
- Web application → Database (injection surface)
- Web application → File storage (upload / traversal surface)
- Authenticated session → Privileged (admin) functions

---

## 5. Assumptions

- The application is internet-facing; attack vector is Network (AV:N) unless stated otherwise.
- The attacker may hold a low-privilege account where noted (PR:L).
- TLS is in place; threats assume application-layer weaknesses, not transport interception.
- The database is shared across the application (relevant to scope changes).

---

## 6. Threat Catalog

> Scores reflect corrected CVSS v3.1 calculations. Where the corrected vector or category differs from the initial draft, it is noted in the *Remediation Priorities* and reviewer notes.

### 6.1 Authentication

| ID | STRIDE | Threat | CVSS v3.1 Vector | Score | Severity | Mitigations |
|----|--------|--------|------------------|-------|----------|-------------|
| AUTH-1 | Spoofing | SQL injection authentication bypass — log in as another user / admin | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | **10.0** | Critical | Parameterised queries / ORM; MFA; input validation |
| AUTH-2 | Tampering | JWT stolen or tampered to assume another identity | `AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:L` | **7.9** | High | Server-side session validation; strong signing key; short token lifetime; verify signature + algorithm |
| AUTH-3 | Repudiation | Login attempts (esp. failures) are not logged — actions cannot be attributed | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **5.3** | Medium | Centralised tamper-evident logging; record IP, timestamp, success/failure |
| AUTH-4 | Information Disclosure | Verbose / differential error messages enable username enumeration | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **5.3** | Medium | Generic error messages; uniform response timing; rate limiting |
| AUTH-5 | Denial of Service | Login flooding / brute-force exhausts the auth endpoint | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | **7.5** | High | Rate limiting; IP throttling; account lockout / CAPTCHA |
| AUTH-6 | Elevation of Privilege | Vertical privilege escalation via tampered token / role claim | `AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H` | **8.0** | High | Server-side authorisation on every privileged action; re-validate role on each request |

### 6.2 File Upload

| ID | STRIDE | Threat | CVSS v3.1 Vector | Score | Severity | Mitigations |
|----|--------|--------|------------------|-------|----------|-------------|
| FILE-1 | Tampering | Malicious file (stored XSS / script) leads to admin compromise / info leak | `AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H` | **8.0** | High | Strict file-type allowlist; content inspection; output encoding; sandboxed storage |
| FILE-2 | Tampering | Path traversal grants access to internal files | `AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H` | **8.5** | High | Canonicalise paths; reject `../`; least-privilege filesystem permissions |
| FILE-3 | Repudiation | Useful data deleted with no audit trail | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` | **6.5** | Medium | Log uploads/deletes (user, file, IP, hash, time); tamper-proof centralised storage |
| FILE-4 | Information Disclosure | Access to other users' uploaded files (IDOR) | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5** | Medium | Random unguessable IDs; access-controlled endpoint; authorise every request |
| FILE-5 | Denial of Service | Oversized / zip-bomb uploads exhaust resources | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` | **6.5** | Medium | Enforce size limits; scan archives; sandbox processing |
| FILE-6 | Elevation of Privilege | Malicious upload → RCE → full server compromise | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | **10.0** | Critical | Disallow executable types; execute nothing from upload dir; least-privilege app user |

### 6.3 Product Search

| ID | STRIDE | Threat | CVSS v3.1 Vector | Score | Severity | Mitigations |
|----|--------|--------|------------------|-------|----------|-------------|
| SRCH-1 | Spoofing | Session theft via XSS in search reflection | `AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:N` | **6.9** | Medium | Framework auto-escaping; output encoding; CSP |
| SRCH-2 | Tampering | SQL injection on product list modifies data | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** | Critical | Parameterised queries; least-privilege DB account |
| SRCH-3 | Repudiation | Search / activity not logged — actions unattributable | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **5.3** | Medium | Centralised logging of search activity with user + timestamp |
| SRCH-4 | Information Disclosure | SQL injection reads data from other tables | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | **7.5** | High | Parameterised queries; least privilege; generic errors |
| SRCH-5 | Denial of Service | Expensive wildcard / malicious query scans entire DB | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | **7.5** | High | Rate limiting; restrict leading wildcards; query timeouts |

### 6.4 Payment / Checkout

| ID | STRIDE | Threat | CVSS v3.1 Vector | Score | Severity | Mitigations |
|----|--------|--------|------------------|-------|----------|-------------|
| PAY-1 | Spoofing | Session hijack to place orders as another user | `AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N` | **8.7** | High | Secure session management; MFA on sensitive actions; re-authenticate for payment |
| PAY-2 | Tampering | Price / quantity manipulated in the order request | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` | **6.5** | Medium | Server-side integrity checks; never trust client-supplied price |
| PAY-3 | Information Disclosure | IDOR exposes another user's payment details | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5** | Medium | Server-side authorisation per order; random IDs; PCI-compliant handling |

---

## 7. Attack Tree — "Become Administrator"

The following attack tree decomposes the attacker goal of gaining administrative control. **OR** = any one child achieves the parent; **AND** = all children are required.

![Attack Tree Diagram](become_admin_attack_tree.png)

**Notes on the logic**

- `G3` is a genuine **AND** chain: RCE via upload requires all three steps (upload + validation bypass + execution context).
- Account takeover (`G1`) is an **OR**: any single method (e.g. stealing a session cookie alone) is sufficient — these are *not* combined with AND.

---

## 8. Risk Summary

| Severity | Count | Threat IDs |
|----------|-------|------------|
| Critical (9.0–10.0) | 3 | AUTH-1, FILE-6, SRCH-2 |
| High (7.0–8.9) | 8 | AUTH-2, AUTH-5, AUTH-6, FILE-1, FILE-2, SRCH-4, SRCH-5, PAY-1 |
| Medium (4.0–6.9) | 9 | AUTH-3, AUTH-4, FILE-3, FILE-4, FILE-5, SRCH-1, SRCH-3, PAY-2, PAY-3 |
| Low (0.1–3.9) | 0 | — |
| **Total** | **20** | |

The dominant risk theme is **injection** (SQLi appears in AUTH-1, SRCH-2, SRCH-4, SRCH-5) and **unsafe file handling** (FILE-1, FILE-2, FILE-6). Parameterised queries and a strict upload pipeline address the majority of Critical/High findings.

---

## 9. Prioritized Remediation

1. **Eliminate SQL injection** (AUTH-1, SRCH-2, SRCH-4, SRCH-5) — parameterised queries / ORM, least-privilege DB account. Closes two Criticals.
2. **Lock down the upload pipeline** (FILE-1, FILE-2, FILE-6) — allowlist types, content inspection, no execution from the upload directory, canonicalised paths. Closes a Critical and two Highs.
3. **Harden session / token handling** (AUTH-2, AUTH-6, PAY-1) — server-side validation, strong signing keys, re-authentication for sensitive actions.
4. **Add authorisation checks for object access** (FILE-4, PAY-3) — fix IDOR with per-request server-side authorisation.
5. **Add rate limiting + audit logging** (AUTH-3, AUTH-4, AUTH-5, FILE-3, SRCH-3) — addresses repudiation and application-layer DoS together.

---

## 10. Limitations & Next Steps

- **DFD pending:** a formal Data Flow Diagram (with trust boundaries drawn) should accompany this document. The diagram in the repository is the *attack tree*, not the DFD.
- Scores are **Base** metrics only; Temporal/Environmental metrics were not applied.
- Threats should be cross-referenced with hands-on exploitation evidence (challenge write-ups) where available.
- Repudiation findings (AUTH-3, SRCH-3) are modelled with low confidentiality impact; some teams model these with low integrity impact on the audit trail instead — either is defensible if stated.

---

*This threat model targets an intentionally vulnerable application for learning purposes and must not be applied to systems without authorisation.*
