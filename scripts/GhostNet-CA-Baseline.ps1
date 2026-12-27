<#
.SYNOPSIS
    GhostNet Conditional Access baseline: Require MFA + Block legacy auth, Break-Glass excluded.

.DESCRIPTION
    Two-phase, re-runnable script (PowerShell 7 + Microsoft Graph PowerShell SDK).

    Phase 1  -Mode ReportOnly : creates (or updates) CA001 and CA002 in Report-only.
    Phase 2  -Mode Enforce    : disables Security Defaults, then turns both policies On
                                immediately so there is no unprotected gap.
    -Mode Status              : read-only check of Security Defaults and both policies.

    Supports -WhatIf. Run as your tenant admin account (AdminUpn in ghostnet.config.json). Keep an admin browser session open while enforcing.

.EXAMPLE
    .\GhostNet-CA-Baseline.ps1 -Mode Status
    .\GhostNet-CA-Baseline.ps1 -Mode ReportOnly
    .\GhostNet-CA-Baseline.ps1 -Mode Enforce -WhatIf
    .\GhostNet-CA-Baseline.ps1 -Mode Enforce
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostnet-m365-baseline

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Status', 'ReportOnly', 'Enforce')]
    [string]$Mode,

    [string]$BreakGlassUpn   # default: BreakGlassUpn from ghostnet.config.json
)

$ErrorActionPreference = 'Stop'

# ---------- Modules ----------
$modules = 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Users'
foreach ($m in $modules) {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        Write-Host "Installing $m (CurrentUser)..." -ForegroundColor Yellow
        Install-Module $m -Scope CurrentUser -Force -AllowClobber
    }
    Import-Module $m
}

# ---------- Connect ----------
$scopes = @(
    'Policy.Read.All'
    'Policy.ReadWrite.ConditionalAccess'
    'Policy.ReadWrite.SecurityDefaults'
    'User.Read.All'
)
# ---------- Tenant config (ghostnet.config.json next to this script; not committed) ----------
$cfgPath = Join-Path $PSScriptRoot 'ghostnet.config.json'
if (-not (Test-Path $cfgPath)) {
    throw "Missing $cfgPath. Copy ghostnet.config.example.json to ghostnet.config.json and fill in your tenant."
}
$Cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
foreach ($k in 'Name', 'TenantId', 'AdminUpn', 'BreakGlassUpn', 'DeviceGroupName') {
    if (-not $Cfg.$k) { throw "ghostnet.config.json is missing '$k'." }
}

# ---------- Connect (reuses an existing session for this tenant; never disconnects) ----------
# Graph's CurrentUser sign-in cache is shared with other tools/windows. Disconnect-MgGraph would
# wipe every client's cached sign-in, so this script never calls it.
$GhostTenantId = $Cfg.TenantId
$GhostAdmin    = $Cfg.AdminUpn
$ctx = Get-MgContext
$missingScopes = @(if ($ctx) { $scopes | Where-Object { $_ -notin $ctx.Scopes } } else { $scopes })
if ($ctx -and $ctx.TenantId -eq $GhostTenantId -and $ctx.Account -eq $GhostAdmin -and $missingScopes.Count -eq 0) {
    Write-Host "Reusing the current $($Cfg.Name) sign-in." -ForegroundColor DarkGray
} else {
    if ($ctx -and $ctx.TenantId -ne $GhostTenantId) {
        throw "Graph is signed in to another tenant ($($ctx.TenantId)). Disconnect or switch to your $($Cfg.Name) session first."
    }
    if ($missingScopes.Count -gt 0) { Write-Host "Requesting extra scopes (one-time consent): $($missingScopes -join ', ')" -ForegroundColor Yellow }
    Connect-MgGraph -TenantId $GhostTenantId -Scopes $scopes -LoginHint $GhostAdmin -ContextScope CurrentUser -NoWelcome
    $ctx = Get-MgContext
}
if ($ctx.TenantId -ne $GhostTenantId -or $ctx.Account -ne $GhostAdmin) {
    throw "Connected as $($ctx.Account) to $($ctx.TenantId) - expected $GhostAdmin in $($Cfg.Name). Stopping."
}
Write-Host "Connected as $($ctx.Account) to $($Cfg.Name) ($($ctx.TenantId))" -ForegroundColor Cyan

# ---------- Break-Glass lookup (lockout guard) ----------
if (-not $BreakGlassUpn) { $BreakGlassUpn = $Cfg.BreakGlassUpn }
$bg = Get-MgUser -UserId $BreakGlassUpn -Property Id, UserPrincipalName -ErrorAction SilentlyContinue
if (-not $bg) { throw "Break-Glass account '$BreakGlassUpn' not found. Aborting - will not create policies without an exclusion." }
Write-Host "Break-Glass excluded: $($bg.UserPrincipalName) ($($bg.Id))" -ForegroundColor Green

# ---------- Policy definitions ----------
$policies = @(
    @{
        displayName   = 'CA001 - Require MFA - All Users'
        conditions    = @{
            users          = @{ includeUsers = @('All'); excludeUsers = @($bg.Id) }
            applications   = @{ includeApplications = @('All') }
            clientAppTypes = @('all')
        }
        grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
    }
    @{
        displayName   = 'CA002 - Block Legacy Auth - All Users'
        conditions    = @{
            users          = @{ includeUsers = @('All'); excludeUsers = @($bg.Id) }
            applications   = @{ includeApplications = @('All') }
            clientAppTypes = @('exchangeActiveSync', 'other')
        }
        grantControls = @{ operator = 'OR'; builtInControls = @('block') }
    }
)

function Get-CaPolicyByName([string]$Name) {
    Get-MgIdentityConditionalAccessPolicy -All | Where-Object DisplayName -eq $Name
}

function Show-Status {
    $sd = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy
    Write-Host "`nSecurity Defaults enabled: $($sd.IsEnabled)" -ForegroundColor Cyan
    foreach ($p in $policies) {
        $existing = Get-CaPolicyByName $p.displayName
        if ($existing) {
            $excluded = $existing.Conditions.Users.ExcludeUsers -contains $bg.Id
            Write-Host ("{0,-42} State: {1,-36} BreakGlassExcluded: {2}" -f $existing.DisplayName, $existing.State, $excluded)
        } else {
            Write-Host ("{0,-42} NOT FOUND" -f $p.displayName) -ForegroundColor Yellow
        }
    }
}

switch ($Mode) {

    'Status' { Show-Status }

    'ReportOnly' {
        foreach ($p in $policies) {
            $body = $p.Clone()
            $body.state = 'enabledForReportingButNotEnforced'
            $existing = Get-CaPolicyByName $p.displayName
            if ($existing) {
                if ($PSCmdlet.ShouldProcess($p.displayName, 'Update policy (Report-only)')) {
                    Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $existing.Id -BodyParameter $body
                    Write-Host "Updated: $($p.displayName) -> Report-only" -ForegroundColor Green
                }
            } else {
                if ($PSCmdlet.ShouldProcess($p.displayName, 'Create policy (Report-only)')) {
                    New-MgIdentityConditionalAccessPolicy -BodyParameter $body | Out-Null
                    Write-Host "Created: $($p.displayName) (Report-only)" -ForegroundColor Green
                }
            }
        }
        Show-Status
    }

    'Enforce' {
        # Pre-flight: both policies must exist and exclude Break-Glass
        $found = foreach ($p in $policies) {
            $e = Get-CaPolicyByName $p.displayName
            if (-not $e) { throw "$($p.displayName) not found. Run -Mode ReportOnly first." }
            if ($e.Conditions.Users.ExcludeUsers -notcontains $bg.Id) { throw "$($p.displayName) does not exclude Break-Glass. Aborting." }
            $e
        }

        $sd = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy
        if ($sd.IsEnabled) {
            if ($PSCmdlet.ShouldProcess('Security Defaults', 'Disable (replaced by Conditional Access)')) {
                Update-MgPolicyIdentitySecurityDefaultEnforcementPolicy -BodyParameter @{ isEnabled = $false } -ErrorAction Stop
                Write-Host 'Security Defaults disable requested. Waiting for it to take effect...' -ForegroundColor Yellow

                # The change takes time to replicate; CA can't be enabled until Graph reports it off.
                $deadline = (Get-Date).AddMinutes(10)
                do {
                    Start-Sleep -Seconds 20
                    $sd = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy
                    Write-Host ("  {0:HH:mm:ss}  Security Defaults enabled: {1}" -f (Get-Date), $sd.IsEnabled)
                } while ($sd.IsEnabled -and (Get-Date) -lt $deadline)

                if ($sd.IsEnabled) {
                    throw 'Security Defaults still reports enabled after 10 minutes. Nothing else changed - wait a bit and re-run -Mode Enforce.'
                }
                Write-Host 'Security Defaults confirmed disabled.' -ForegroundColor Yellow
            }
        } else {
            Write-Host 'Security Defaults already disabled.'
        }

        foreach ($e in $found) {
            if ($PSCmdlet.ShouldProcess($e.DisplayName, 'Set state to On')) {
                $ok = $false
                for ($i = 1; $i -le 5 -and -not $ok; $i++) {
                    try {
                        Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $e.Id -BodyParameter @{ state = 'enabled' } -ErrorAction Stop
                        $ok = $true
                    } catch {
                        Write-Host "  Attempt $i failed for $($e.DisplayName): $($_.Exception.Message.Split("`n")[0])" -ForegroundColor DarkYellow
                        Start-Sleep -Seconds 30
                    }
                }
                $check = Get-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $e.Id
                if ($check.State -eq 'enabled') {
                    Write-Host "Enforced: $($e.DisplayName)" -ForegroundColor Green
                } else {
                    Write-Host "NOT enforced: $($e.DisplayName) (state: $($check.State)) - re-run -Mode Enforce in a few minutes." -ForegroundColor Red
                }
            }
        }
        Show-Status
        Write-Host "`nNow test: InPrivate sign-in as JGilles should prompt MFA. Keep this admin session open until confirmed." -ForegroundColor Cyan
    }
}

# Session left connected on purpose (shared Graph cache with other sessions).
