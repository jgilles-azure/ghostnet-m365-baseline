# GhostNet: M365 Business Premium Security Baseline as Code

PowerShell 7 + Microsoft Graph scripts that take a fresh Microsoft 365 Business Premium tenant to a
hardened, Zero Trust–style baseline: identity protection with Conditional Access, and Windows
endpoint hardening with Intune and Microsoft Defender for Business.

Built and run against my own lab tenant (`GhostNet`) to secure the workstation I work from every day.

```mermaid
flowchart LR
    subgraph Identity["Entra ID"]
        A[Daily user<br/>licensed, no admin]:::u
        B[Admin account<br/>Global Admin, MFA]:::a
        C[Break-glass<br/>excluded from CA]:::b
        CA1[CA001 Require MFA]
        CA2[CA002 Block legacy auth]
    end
    subgraph Intune["Intune"]
        G[sg-lab-windows<br/>dynamic device group]
        P1[Defender AV]
        P2[Firewall]
        P3[BitLocker]
        P4[LAPS]
        P5[Security hardening]
        P6[ASR rules]
        P7[Update ring]
        P8[Compliance]
        P9[EDR onboarding]
    end
    MDE[Defender for Endpoint]
    PC[Windows 11 Pro<br/>workstation]
    A --> CA1
    A --> CA2
    G --> P1 & P2 & P3 & P4 & P5 & P6 & P7 & P8 & P9
    P9 --> MDE
    PC --> G
    PC --> MDE
    classDef u fill:#e8f1fb,stroke:#2b6cb0;
    classDef a fill:#fdf2e9,stroke:#c05621;
    classDef b fill:#fde8e8,stroke:#c53030;
```

## What it deploys

### Identity: `GhostNet-CA-Baseline.ps1`

| Policy | What it does |
|---|---|
| CA001 – Require MFA – All Users | MFA on every sign-in to every resource; break-glass excluded |
| CA002 – Block Legacy Auth – All Users | Blocks Exchange ActiveSync and other legacy protocols that can't do MFA |
| Security Defaults → off | Replaced by the CA policies above, switched over with no unprotected gap |

Modes: `Status` · `ReportOnly` · `Enforce` (with `-WhatIf`).

### Endpoint: `GhostNet-Intune-Baseline.ps1`

| Item | Highlights |
|---|---|
| Tenant settings | MDM auto-enrollment for all users, Entra LAPS on, joining user is **not** made local admin, Defender ↔ Intune connector enabled for Windows |
| `GN-AV-Defender` | Real-time + behavior monitoring, cloud protection (High), PUA blocking, network protection, archive/email/script scanning, signature updates every 4 h, Controlled Folder Access (audit) |
| `GN-FW-AllProfiles` | Firewall on for Domain/Private/Public: inbound **block**, outbound **allow**, dropped-packet logging |
| `GN-BL-OSDrive` | BitLocker required on the OS drive, recovery password rotation |
| `GN-LAPS` | Local admin password backed up to Entra, 20 chars, max complexity |
| `GN-SEC-Hardening` | LSA protection, SmartScreen, 15-min screen lock, NTLMv2 only, no LM hashes, LLMNR off, AutoPlay off, Remote Assistance off |
| `GN-ASR-Rules` | 12 Attack Surface Reduction rules (Audit by default, `-AsrMode Block` later) |
| `GN-WUfB-Ring` | Security updates immediately (7-day deadline), feature updates deferred 30 days |
| `GN-Compliance-Windows` | BitLocker, Secure Boot, code integrity, Defender + RTP, firewall, minimum OS |
| `GN-EDR-Onboarding` | Defender for Endpoint onboarding ("auto from connector"). See *Lessons learned* |

Modes: `Status` · `Deploy` (with `-WhatIf`, `-UpdateExisting`) · `Devices` (per-device compliance,
Defender state, BitLocker key escrow).

## Design decisions

- **Least-privilege admin model.** Licensed daily account with no admin roles; an unlicensed admin
  account for administration; a break-glass Global Admin excluded from CA with its credentials kept offline.
- **Report-only first.** CA policies are created in report-only, then enforced in one step that
  disables Security Defaults and immediately turns the policies on, after a lockout check.
- **Settings validated live.** Every Settings Catalog setting ID and option is checked against Intune's
  own definitions (`/deviceManagement/configurationSettings`) before use. Unknown settings are skipped
  and reported, never guessed, so one bad ID can't break a whole policy.
- **Idempotent and safe to re-run.** Existing policies are left alone unless `-UpdateExisting` is
  passed; every change supports `-WhatIf` and asks for confirmation.
- **Tenant guard.** Each script verifies the signed-in tenant ID and account before doing anything, and
  refuses to run if Graph is signed in to a different tenant.
- **Never disconnects.** The Graph SDK's `CurrentUser` token cache is shared across windows;
  `Disconnect-MgGraph` would sign out every other session, so the scripts leave it alone.
- **Protect without restricting.** Built for a workstation I use for real work: warnings can be
  overridden, my own firewall rules still apply, ASR and Controlled Folder Access start in audit, and the
  device can be disconnected from management at any time.
- **No secrets in the repo.** Tenant details live in `ghostnet.config.json`, which is git-ignored.
  No passwords, tokens, certificates or onboarding packages are stored anywhere.

## Usage

Requirements: PowerShell 7, the `Microsoft.Graph.Authentication`, `Microsoft.Graph.Identity.SignIns`
and `Microsoft.Graph.Users` modules, a Business Premium tenant, and a Global Admin account with MFA.

```powershell
cd scripts
Copy-Item ghostnet.config.example.json ghostnet.config.json   # then fill in your tenant
# Identity
.\GhostNet-CA-Baseline.ps1 -Mode Status
.\GhostNet-CA-Baseline.ps1 -Mode ReportOnly
.\GhostNet-CA-Baseline.ps1 -Mode Enforce -WhatIf
.\GhostNet-CA-Baseline.ps1 -Mode Enforce
# Endpoint
.\GhostNet-Intune-Baseline.ps1 -Mode Status
.\GhostNet-Intune-Baseline.ps1 -Mode Deploy -WhatIf
.\GhostNet-Intune-Baseline.ps1 -Mode Deploy
.\GhostNet-Intune-Baseline.ps1 -Mode Devices
```

Two steps are portal-only (no supported API): the **Microsoft Intune connection** toggle in the
Defender portal, and the **EDR onboarding** policy (see below).

Devices must run **Windows 11 Pro or higher**. Home can't join or enroll.

## Lessons learned

See [docs/lessons-learned.md](docs/lessons-learned.md) for the real problems hit while building this
and how each was diagnosed: Security Defaults propagation delay, required child settings, the EDR
onboarding secret, and the missing SENSE Feature on Demand after a Home → Pro upgrade.

## Disclaimer

Lab project. Review and test with `-WhatIf` before running against any tenant you care about.

---

© 2026 [Jeff Jean Gilles](https://github.com/jgilles-azure) · [LinkedIn](https://www.linkedin.com/in/jeff-jean-gilles-965297183) · [MIT License](LICENSE): you may reuse this, but keep my copyright notice.

Independent project, not affiliated with or endorsed by Microsoft or any other company named here. Product names belong to their owners.
