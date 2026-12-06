# Lessons learned

Real problems hit while building this baseline, how each was diagnosed, and the fix.

## 1. Security Defaults takes time to switch off

**Symptom.** `Enforce` disabled Security Defaults, then immediately tried to turn the CA policies on.
Graph returned `400: Security Defaults is enabled in the tenant`, even though the disable call had
succeeded. An early version of the script printed "Enforced" anyway.

**Cause.** The change propagates asynchronously. Reading it back right away still returns `true`.

**Fix.** After disabling, poll `identitySecurityDefaultsEnforcementPolicy` until it reports `false`
(up to 10 minutes), then enable each policy with retries, and confirm each policy's real state
before reporting success. The tenant stayed protected throughout: Security Defaults remained on until
the CA policies could take over.

## 2. Intune requires child settings that the portal adds silently

**Symptom.** `400 BadRequest` with a JSON body nested inside the error message, which the first error
handler printed as a single `{`.

**Diagnosis.** PowerShell keeps caught errors in `$Error`. Reading `$Error[0].ErrorDetails.Message`
showed the real cause:

> Selected option `..._turnoffautoplay_1` doesn't contain required dependent settings.
> Required dependent settings are `..._turnoffautoplay_autorun_box`

**Fix.** The settings builder now supports a `Children` list per setting, validated the same way as
parents. The error handler unescapes the nested JSON and prints the service's own message.

## 3. EDR "auto from connector" needs a secret that Graph won't accept empty

**Symptom.** The EDR onboarding policy failed with a plain Settings Catalog body, and again from the
Endpoint security EDR template:

> Required dependent settings are `..._onboarding_fromconnector`
> Expected value type Secret does not match actual value type String

**Cause.** The portal fetches the onboarding package from the Defender connector and submits it as a
secret value. An empty secret isn't accepted through Graph, and there's no documented Graph call that
returns the package.

**Decision.** Create this one policy in the portal (same name, `GN-EDR-Onboarding`). The script detects
it by name and never modifies it. Next step: read the portal-built policy back through Graph to see
exactly how Intune stores it.

## 4. "A Microsoft Intune license was not found" in Defender

**Symptom.** The Defender portal's *Microsoft Intune connection* toggle said no Intune license was
found, in a tenant with Business Premium (which includes Intune) and with Intune policies already
created through Graph.

**Cause.** Service-to-service license sync lag in a brand-new tenant.

**Fix.** The toggle saved anyway. The Intune side of the connector (`windowsEnabled`) was then switched
on through Graph (`mobileThreatDefenseConnectors`), after which the connector reported `enabled`.

## 5. Windows 11 Home can't join, enroll or onboard

`dsregcmd` and enrollment aren't available on Home, and Home can't host RDP either. After an in-place
Home → Pro edition upgrade, the device enrolled fine (registered + MDM, keeping the existing profile).

## 6. SENSE Feature on Demand missing after the Home → Pro upgrade

**Symptom.** The EDR policy was assigned, but the device never onboarded. `Get-Service Sense` →
*service not found*.

**Cause.** On Windows 11 24H2+, the Defender for Endpoint sensor ships as a Feature on Demand. A device
that started as Home never had it.

**Fix.**

```powershell
DISM.EXE /Online /Get-CapabilityInfo /CapabilityName:Microsoft.Windows.Sense.Client~~~~
DISM.EXE /Online /Add-Capability     /CapabilityName:Microsoft.Windows.Sense.Client~~~~
```

Restart, sync: `Sense` running, `OnboardingState = 1`.

## 7. Verifying firewall policy on the device

`Get-NetFirewallProfile` shows the **local** store, which reports `NotConfigured` for MDM-managed
values. The effective configuration is in the active store:

```powershell
Get-NetFirewallProfile -PolicyStore ActiveStore |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked
```

## 8. Registered vs. joined devices

An Entra **registered** device (personal PC, *Access work or school → Connect*) gets MDM policies, but
BitLocker key escrow to Entra and Windows LAPS apply to **joined** devices. Expect `0` keys in Entra for
a registered PC; the key stays in the user's Microsoft account.
