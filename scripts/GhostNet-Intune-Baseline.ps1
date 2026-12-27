<#
.SYNOPSIS
    GhostNet Intune + Defender baseline (Phase 1 prep + Phase 2 policies), via Microsoft Graph.

.DESCRIPTION
    Creates, if missing (never overwrites anything that already exists):
      - MDM auto-enrollment scope = All
      - Entra LAPS enabled at tenant level
      - Dynamic device group  sg-ghostnet-windows  (all Windows devices)
      - GN-AV-Defender          Settings Catalog: real-time, cloud (High), behavior monitoring, PUA, network protection
      - GN-FW-AllProfiles       Settings Catalog: firewall on for Domain/Private/Public
      - GN-BL-OSDrive           Settings Catalog: require BitLocker, recovery password rotation
      - GN-LAPS                 Settings Catalog: LAPS backup to Entra, 20 chars, max complexity
      - GN-EDR-Onboarding       Settings Catalog: Defender onboarding "auto from connector"
      - GN-ASR-Rules            Custom OMA-URI: ASR rules (Audit by default)
      - GN-Compliance-Windows   Compliance: BitLocker, Secure Boot, code integrity, Defender, firewall, min OS
    Every policy is assigned to sg-ghostnet-windows.

    Settings Catalog settings are validated live against Intune's own definitions before use:
    an unknown setting or option is skipped and reported instead of breaking the policy.

    Reuses an existing sign-in to this tenant; asks once for the extra Intune scopes.
    Signs in as AdminUpn (ghostnet.config.json) only if needed. Never disconnects. Supports -WhatIf.

.EXAMPLE
    .\GhostNet-Intune-Baseline.ps1 -Mode Status
    .\GhostNet-Intune-Baseline.ps1 -Mode Devices
    .\GhostNet-Intune-Baseline.ps1 -Mode Deploy -WhatIf
    .\GhostNet-Intune-Baseline.ps1 -Mode Deploy
    .\GhostNet-Intune-Baseline.ps1 -Mode Deploy -AsrMode Block     # later, after reviewing audit events
    .\GhostNet-Intune-Baseline.ps1 -Mode Deploy -UpdateExisting -WhatIf   # preview re-applying changed GN-* settings
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostnet-m365-baseline

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Status', 'Deploy', 'Devices')]
    [string]$Mode,

    [ValidateSet('Audit', 'Block')]
    [string]$AsrMode = 'Audit',

    [string]$GroupName,                    # default: DeviceGroupName from ghostnet.config.json
    [string]$MinOSVersion = '10.0.19045',  # Win10 22H2 floor; raise to 10.0.22631+ once all devices are Win11

    [switch]$UpdateExisting                # re-apply the current settings to existing GN-* Settings Catalog policies
)

$ErrorActionPreference = 'Stop'
$G = 'https://graph.microsoft.com'

# ---------------- Connect ----------------
if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force
}
Import-Module Microsoft.Graph.Authentication

$scopes = @(
    'DeviceManagementConfiguration.ReadWrite.All'
    'DeviceManagementServiceConfig.ReadWrite.All'
    'Group.ReadWrite.All'
    'Policy.Read.All'
    'Policy.ReadWrite.MobilityManagement'
    'Policy.ReadWrite.DeviceConfiguration'
    'DeviceManagementManagedDevices.Read.All'
    'BitLockerKey.ReadBasic.All'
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

if (-not $GroupName) { $GroupName = $Cfg.DeviceGroupName }

# ---------------- Helpers ----------------
function Invoke-G {
    param([string]$Method, [string]$Uri, $Body)
    $p = @{ Method = $Method; Uri = $Uri; OutputType = 'Hashtable' }
    if ($null -ne $Body) { $p.Body = ($Body | ConvertTo-Json -Depth 30); $p.ContentType = 'application/json' }
    Invoke-MgGraphRequest @p
}

function Get-GAll([string]$Uri) {
    $items = @()
    do {
        $r = Invoke-G GET $Uri
        if ($r.value) { $items += $r.value }
        $Uri = $r.'@odata.nextLink'
    } while ($Uri)
    $items
}

function Show-GraphError($err) {
    $msg = $err.ErrorDetails.Message
    if (-not $msg) { $msg = $err.Exception.Message }
    # Graph often nests the real error as escaped JSON; unescape, then pull every "message" value
    $flat = $msg -replace '\\r\\n', ' ' -replace '\\"', '"' -replace '\\\\', '\'
    $m = [regex]::Matches($flat, '"[Mm]essage"\s*:\s*"([^"{][^"]{2,})"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
    if ($m) { $m | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkYellow } }
    else    { ($msg -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 6) | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkYellow } }
}

function Get-GroupTarget($groupId) {
    @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $groupId }
}

# Build a validated Settings Catalog setting. Spec: @{ Id = '...'; Value = 'suffix-or-int' }
function New-SCInstance($spec, [bool]$IsChild = $false) {
    try {
        $def = Invoke-G GET "$G/beta/deviceManagement/configurationSettings/$($spec.Id)"
    } catch {
        Write-Host "    SKIP $($spec.Id): not a known Intune setting in this tenant" -ForegroundColor DarkYellow
        return $null
    }
    if (-not $IsChild -and $def.dependentOn -and $def.dependentOn.Count -gt 0) {
        Write-Host "    SKIP $($spec.Id): child setting, list it under its parent's Children" -ForegroundColor DarkYellow
        return $null
    }
    $pad  = if ($IsChild) { '      ' } else { '    ' }
    $type = $def.'@odata.type'
    if ($type -like '*ChoiceSettingDefinition') {
        $itemId = "$($spec.Id)_$($spec.Value)"
        $opt = $def.options | Where-Object { $_.itemId -ieq $itemId }
        if (-not $opt) {
            Write-Host "${pad}SKIP $($spec.Id): option '$($spec.Value)' not found. Valid: $(($def.options.itemId | ForEach-Object { $_ -replace "^$([regex]::Escape($spec.Id))_", '' }) -join ', ')" -ForegroundColor DarkYellow
            return $null
        }
        Write-Host "${pad}ok   $($spec.Id) = $($spec.Value)"
        $children = @()
        foreach ($c in @($spec.Children)) {
            if (-not $c) { continue }
            $ci = New-SCInstance $c $true
            if ($ci) { $children += $ci }
        }
        return @{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            settingDefinitionId = $def.id
            choiceSettingValue  = @{
                '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'
                value         = $opt.itemId
                children      = @($children)
            }
        }
    } elseif ($type -like '*SimpleSettingDefinition') {
        Write-Host "${pad}ok   $($spec.Id) = $($spec.Value)"
        return @{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
            settingDefinitionId = $def.id
            simpleSettingValue  = @{
                '@odata.type' = '#microsoft.graph.deviceManagementConfigurationIntegerSettingValue'
                value         = [int]$spec.Value
            }
        }
    }
    Write-Host "${pad}SKIP $($spec.Id): unsupported definition type $type" -ForegroundColor DarkYellow
    return $null
}

function New-SCSetting($spec) {
    $inst = New-SCInstance $spec $false
    if (-not $inst) { return $null }
    @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSetting'; settingInstance = $inst }
}

function Deploy-SCPolicy($name, $description, $specs, $groupId, $existingNames) {
    $exists = $existingNames -contains $name
    if ($exists -and $name -eq 'GN-EDR-Onboarding') { Write-Host "EXISTS  $name (portal-built; never updated by this script)"; return }
    if ($exists -and -not $UpdateExisting) { Write-Host "EXISTS  $name (left unchanged; -UpdateExisting re-applies settings)"; return }
    Write-Host "Building $name"
    $settings = @($specs | ForEach-Object { New-SCSetting $_ } | Where-Object { $_ })
    if ($settings.Count -eq 0) { Write-Host "  No valid settings - $name not created." -ForegroundColor Red; return }
    if ($exists) {
        $id = (Get-GAll "$G/beta/deviceManagement/configurationPolicies?`$select=id,name" | Where-Object { $_.name -eq $name } | Select-Object -First 1).id
        if (-not $PSCmdlet.ShouldProcess($name, "UPDATE existing policy to $($settings.Count) settings (assignments kept)")) { return }
        try {
            Invoke-G PUT "$G/beta/deviceManagement/configurationPolicies/$id" @{
                name = $name; description = $description; platforms = 'windows10'; technologies = 'mdm'
                roleScopeTagIds = @('0'); settings = $settings
            } | Out-Null
            Write-Host "UPDATED $name" -ForegroundColor Green
        } catch { Write-Host "FAILED  $name (update)" -ForegroundColor Red; Show-GraphError $_ }
        return
    }
    if (-not $PSCmdlet.ShouldProcess($name, "Create Settings Catalog policy ($($settings.Count) settings) and assign to $GroupName")) { return }
    try {
        $p = Invoke-G POST "$G/beta/deviceManagement/configurationPolicies" @{
            name            = $name
            description     = $description
            platforms       = 'windows10'
            technologies    = 'mdm'
            roleScopeTagIds = @('0')
            settings        = $settings
        }
        Invoke-G POST "$G/beta/deviceManagement/configurationPolicies/$($p.id)/assign" @{
            assignments = @(@{ target = (Get-GroupTarget $groupId) })
        } | Out-Null
        Write-Host "CREATED $name" -ForegroundColor Green
    } catch {
        Write-Host "FAILED  $name" -ForegroundColor Red; Show-GraphError $_
        if ($name -eq 'GN-EDR-Onboarding') { New-EdrTemplatePolicy $name $description $specs[0] $groupId }
    }
}

# EDR onboarding sometimes has to be created from the Endpoint security EDR template.
# Template IDs and setting-template references are read live from Intune, not hard-coded.
function New-EdrTemplatePolicy($name, $description, $spec, $groupId) {
    Write-Host "  Retrying $name from the Endpoint security EDR template..." -ForegroundColor Yellow
    try {
        $tpls = Get-GAll "$G/beta/deviceManagement/configurationPolicyTemplates?`$filter=templateFamily eq 'endpointSecurityEndpointDetectionAndResponse'"
        $tpl  = $tpls | Where-Object { $_.platforms -match 'windows10' -and $_.lifecycleState -eq 'active' } |
                Sort-Object { [int]$_.version } -Descending | Select-Object -First 1
        if (-not $tpl) { $tpl = $tpls | Where-Object { $_.platforms -match 'windows10' } | Select-Object -First 1 }
        if (-not $tpl) { throw 'No Windows EDR template found in this tenant.' }
        Write-Host "    template: $($tpl.displayName) [$($tpl.id)]"

        $st = Get-GAll "$G/beta/deviceManagement/configurationPolicyTemplates/$($tpl.id)/settingTemplates?`$expand=settingDefinitions"
        $it = ($st | Where-Object { $_.settingInstanceTemplate.settingDefinitionId -eq $spec.Id } | Select-Object -First 1).settingInstanceTemplate
        if (-not $it) { throw "Template has no setting $($spec.Id)." }
        $def = ($st | Where-Object { $_.settingInstanceTemplate.settingDefinitionId -eq $spec.Id } | Select-Object -First 1).settingDefinitions |
               Where-Object { $_.id -eq $spec.Id } | Select-Object -First 1
        $opt = $def.options | Where-Object { $_.itemId -ieq "$($spec.Id)_$($spec.Value)" }
        if (-not $opt) { throw "Option '$($spec.Value)' not offered by the template." }

        # 'Auto from connector' requires the child setting ..._onboarding_fromconnector.
        # Intune fills the onboarding blob from the connector; we send an empty value and try
        # the two value types Intune uses for it (secret first, as the portal does).
        $childId = 'device_vendor_msft_windowsadvancedthreatprotection_onboarding_fromconnector'
        $childValues = @(
            @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSecretSettingValue'; value = ''; valueState = 'notEncrypted' }
            @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = '' }
        )
        if (-not $PSCmdlet.ShouldProcess($name, 'Create EDR policy from template and assign')) { return }
        $p = $null; $lastErr = $null
        foreach ($cv in $childValues) {
            $setting = @{
                '@odata.type'   = '#microsoft.graph.deviceManagementConfigurationSetting'
                settingInstance = @{
                    '@odata.type'                    = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                    settingDefinitionId              = $spec.Id
                    settingInstanceTemplateReference = @{ settingInstanceTemplateId = $it.settingInstanceTemplateId }
                    choiceSettingValue               = @{
                        '@odata.type'                 = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'
                        value                         = $opt.itemId
                        settingValueTemplateReference = @{ settingValueTemplateId = $it.choiceSettingValueTemplate.settingValueTemplateId; useTemplateDefault = $false }
                        children                      = @(@{
                            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
                            settingDefinitionId = $childId
                            simpleSettingValue  = $cv
                        })
                    }
                }
            }
            try {
                $p = Invoke-G POST "$G/beta/deviceManagement/configurationPolicies" @{
                    name              = $name
                    description       = $description
                    platforms         = 'windows10'
                    technologies      = 'mdm,microsoftSense'
                    roleScopeTagIds   = @('0')
                    templateReference = @{ templateId = $tpl.id }
                    settings          = @($setting)
                }
                Write-Host "    accepted with child value type $($cv.'@odata.type'.Split('.')[-1])"
                break
            } catch {
                $lastErr = $_
                Write-Host "    child value type $($cv.'@odata.type'.Split('.')[-1]) rejected" -ForegroundColor DarkYellow
            }
        }
        if (-not $p) { throw $lastErr }
        Invoke-G POST "$G/beta/deviceManagement/configurationPolicies/$($p.id)/assign" @{
            assignments = @(@{ target = (Get-GroupTarget $groupId) })
        } | Out-Null
        Write-Host "CREATED $name (from EDR template)" -ForegroundColor Green
    } catch {
        Write-Host "FAILED  $name (template retry)" -ForegroundColor Red; Show-GraphError $_
    }
}

# ---------------- Definitions ----------------
$scPolicies = [ordered]@{
    'GN-AV-Defender' = @{
        Desc  = 'Defender AV: real-time, cloud protection High, behavior monitoring, PUA block, network protection'
        Specs = @(
            @{ Id = 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_allowbehaviormonitoring'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_allowcloudprotection';    Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_cloudblocklevel';         Value = '2' }
            @{ Id = 'device_vendor_msft_policy_config_defender_submitsamplesconsent';    Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_puaprotection';           Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_enablenetworkprotection'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_allowarchivescanning';    Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_allowemailscanning';      Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_allowscriptscanning';     Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_allowioavprotection';     Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_checkforsignaturesbeforerunningscan'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_defender_signatureupdateinterval'; Value = '4' }
            @{ Id = 'device_vendor_msft_policy_config_defender_enablecontrolledfolderaccess'; Value = '2' }   # 2 = audit (ransomware folder guard)
        )
    }
    'GN-FW-AllProfiles' = @{
        Desc  = 'Firewall on for all profiles: inbound block, outbound allow, dropped-packet logging; your own local rules still apply'
        Specs = @(
            @{ Id = 'vendor_msft_firewall_mdmstore_domainprofile_enablefirewall'; Value = 'true'; Children = @(
                @{ Id = 'vendor_msft_firewall_mdmstore_domainprofile_defaultinboundaction';  Value = '1' }
                @{ Id = 'vendor_msft_firewall_mdmstore_domainprofile_defaultoutboundaction'; Value = '0' }
                @{ Id = 'vendor_msft_firewall_mdmstore_domainprofile_enablelogdroppedpackets'; Value = 'true' }
            ) }
            @{ Id = 'vendor_msft_firewall_mdmstore_privateprofile_enablefirewall'; Value = 'true'; Children = @(
                @{ Id = 'vendor_msft_firewall_mdmstore_privateprofile_defaultinboundaction';  Value = '1' }
                @{ Id = 'vendor_msft_firewall_mdmstore_privateprofile_defaultoutboundaction'; Value = '0' }
                @{ Id = 'vendor_msft_firewall_mdmstore_privateprofile_enablelogdroppedpackets'; Value = 'true' }
            ) }
            @{ Id = 'vendor_msft_firewall_mdmstore_publicprofile_enablefirewall'; Value = 'true'; Children = @(
                @{ Id = 'vendor_msft_firewall_mdmstore_publicprofile_defaultinboundaction';  Value = '1' }
                @{ Id = 'vendor_msft_firewall_mdmstore_publicprofile_defaultoutboundaction'; Value = '0' }
                @{ Id = 'vendor_msft_firewall_mdmstore_publicprofile_enablelogdroppedpackets'; Value = 'true' }
            ) }
        )
    }
    'GN-BL-OSDrive' = @{
        Desc  = 'Require BitLocker; rotate recovery password after use (key escrowed to Entra)'
        Specs = @(
            @{ Id = 'device_vendor_msft_bitlocker_requiredeviceencryption';            Value = '1' }
            @{ Id = 'device_vendor_msft_bitlocker_configurerecoverypasswordrotation'; Value = '1' }
        )
    }
    'GN-LAPS' = @{
        Desc  = 'Windows LAPS: back up local admin password to Entra, 20 chars, max complexity'
        Specs = @(
            @{ Id = 'device_vendor_msft_laps_policies_backupdirectory';   Value = '1' }
            @{ Id = 'device_vendor_msft_laps_policies_passwordcomplexity'; Value = '4' }
            @{ Id = 'device_vendor_msft_laps_policies_passwordlength';     Value = '20' }
        )
    }
    'GN-SEC-Hardening' = @{
        Desc  = 'Workstation hardening: LSA protection, SmartScreen on (warn, you can override), screen lock 15 min, NTLMv2 only, no LM hashes, LLMNR off, AutoPlay off, Remote Assistance off'
        Specs = @(
            @{ Id = 'device_vendor_msft_policy_config_localsecurityauthority_configurelsaprotectedprocess'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_smartscreen_enablesmartscreeninshell'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_localpoliciessecurityoptions_interactivelogon_machineinactivitylimit_v2'; Value = '900' }
            @{ Id = 'device_vendor_msft_policy_config_localpoliciessecurityoptions_networksecurity_lanmanagerauthenticationlevel'; Value = '5' }
            @{ Id = 'device_vendor_msft_policy_config_localpoliciessecurityoptions_networksecurity_donotstorelanmanagerhashvalueonnextpasswordchange'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_admx_dnsclient_turn_off_multicast'; Value = '1' }
            @{ Id = 'device_vendor_msft_policy_config_autoplay_turnoffautoplay'; Value = '1'; Children = @(
                @{ Id = 'device_vendor_msft_policy_config_autoplay_turnoffautoplay_autorun_box'; Value = '255' }   # 255 = all drives
            ) }
            @{ Id = 'device_vendor_msft_policy_config_remoteassistance_solicitedremoteassistance'; Value = '0' }
        )
    }
    'GN-EDR-Onboarding' = @{
        Desc  = 'Onboard to Defender for Business using the Intune connector package'
        Specs = @(
            @{ Id = 'device_vendor_msft_windowsadvancedthreatprotection_configurationtype'; Value = 'autofromconnector' }
        )
    }
}

# ASR rule GUIDs (Microsoft standard rules). 2 = Audit, 1 = Block.
$asrRules = [ordered]@{
    'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550' = 'Block executable content from email client and webmail'
    'D4F940AB-401B-4EFC-AADC-AD5F3C50688A' = 'Block Office apps from creating child processes'
    '3B576869-A4EC-4529-8536-B80A7769E899' = 'Block Office apps from creating executable content'
    '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84' = 'Block Office apps from injecting code into other processes'
    'D3E037E1-3EB8-44C8-A917-57927947596D' = 'Block JS/VBS from launching downloaded executable content'
    '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC' = 'Block execution of potentially obfuscated scripts'
    '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B' = 'Block Win32 API calls from Office macros'
    '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2' = 'Block credential stealing from LSASS'
    'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4' = 'Block untrusted/unsigned processes from USB'
    'E6DB77E5-3DF2-4CF1-B95A-636979351E5B' = 'Block persistence through WMI event subscription'
    '56A863A9-875E-4185-98A7-B882C64B5CE5' = 'Block abuse of exploited vulnerable signed drivers'
    'C1DB55AB-C21A-4637-BB3F-A12568109D35' = 'Use advanced protection against ransomware'
}
$asrValue = if ($AsrMode -eq 'Block') { 1 } else { 2 }

$asrName        = 'GN-ASR-Rules'
$complianceName = 'GN-Compliance-Windows'
$intuneAppId    = '0000000a-0000-0000-c000-000000000000'

# ---------------- Read current state ----------------
$group       = Get-GAll "$G/v1.0/groups?`$filter=displayName eq '$GroupName'" | Select-Object -First 1
$scExisting  = @(Get-GAll "$G/beta/deviceManagement/configurationPolicies?`$select=id,name").name
$dcExisting  = @(Get-GAll "$G/v1.0/deviceManagement/deviceConfigurations?`$select=id,displayName").displayName
$cpExisting  = @(Get-GAll "$G/v1.0/deviceManagement/deviceCompliancePolicies?`$select=id,displayName").displayName

function Show-Status {
    Write-Host "`n=== GhostNet Intune status ===" -ForegroundColor Cyan
    try {
        $mdm = Invoke-G GET "$G/beta/policies/mobileDeviceManagementPolicies/$intuneAppId"
        Write-Host ("MDM auto-enrollment scope : {0}" -f $mdm.appliesTo)
    } catch { Write-Host 'MDM auto-enrollment scope : (could not read - check Entra > Mobility)' }
    try {
        $drp = Invoke-G GET "$G/beta/policies/deviceRegistrationPolicy"
        Write-Host ("Entra LAPS enabled        : {0}" -f $drp.localAdminPassword.isEnabled)
        $ru = $drp.azureADJoin.localAdmins.registeringUsers.'@odata.type' -replace '#microsoft.graph.', '' -replace 'DeviceRegistrationMembership', ''
        Write-Host ("Joiner = local admin      : {0}" -f $(if ($ru -eq 'no') { 'No (good)' } else { "$ru (should be no)" }))
    } catch { Write-Host 'Entra LAPS enabled        : (could not read)' }
    try {
        $mtd = Get-GAll "$G/beta/deviceManagement/mobileThreatDefenseConnectors"
        if ($mtd) { $mtd | ForEach-Object { Write-Host ("Threat connector          : {0}  state={1}" -f $_.id, $_.partnerState) } }
        else      { Write-Host 'Threat connector          : none - turn on the Intune connection in the Defender portal' -ForegroundColor Yellow }
    } catch { Write-Host 'Threat connector          : (could not read)' }
    Write-Host ("Group {0,-20}: {1}" -f $GroupName, $(if ($group) { 'exists' } else { 'MISSING' }))
    foreach ($n in $scPolicies.Keys) { Write-Host ("{0,-26}: {1}" -f $n, $(if ($scExisting -contains $n) { 'exists' } else { 'MISSING' })) }
    Write-Host ("{0,-26}: {1}" -f $asrName,        $(if ($dcExisting -contains $asrName)        { 'exists' } else { 'MISSING' }))
    Write-Host ("{0,-26}: {1}" -f 'GN-WUfB-Ring',  $(if ($dcExisting -contains 'GN-WUfB-Ring')  { 'exists' } else { 'MISSING' }))
    Write-Host ("{0,-26}: {1}" -f $complianceName, $(if ($cpExisting -contains $complianceName) { 'exists' } else { 'MISSING' }))
}

if ($Mode -eq 'Status') { Show-Status; return }

if ($Mode -eq 'Devices') {
    $devs = Get-GAll "$G/beta/deviceManagement/managedDevices?`$select=id,deviceName,operatingSystem,osVersion,complianceState,managementState,lastSyncDateTime,isEncrypted,userPrincipalName,joinType,managedDeviceOwnerType,azureADDeviceId"
    if (-not $devs) { Write-Host 'No managed devices yet. Enrollment can take 15-30 minutes to show up.' -ForegroundColor Yellow; return }
    foreach ($d in $devs) {
        Write-Host "`n=== $($d.deviceName) ===" -ForegroundColor Cyan
        Write-Host ("OS / join        : {0} {1} · {2} · owner {3}" -f $d.operatingSystem, $d.osVersion, $d.joinType, $d.managedDeviceOwnerType)
        Write-Host ("User             : {0}" -f $d.userPrincipalName)
        Write-Host ("Last sync        : {0}" -f $d.lastSyncDateTime)
        $cc = switch ($d.complianceState) { 'compliant' { 'Green' } 'inGracePeriod' { 'Yellow' } default { 'Red' } }
        Write-Host ("Compliance       : {0}" -f $d.complianceState) -ForegroundColor $cc
        Write-Host ("Encrypted        : {0}" -f $d.isEncrypted)
        try {
            $ps = Invoke-G GET "$G/beta/deviceManagement/managedDevices/$($d.id)/windowsProtectionState"
            Write-Host ("Defender         : RTP {0} · tamper {1} · signatures {2} · state {3}" -f $ps.realTimeProtectionEnabled, $ps.tamperProtectionEnabled, $ps.antiMalwareVersion, $ps.deviceState)
        } catch { Write-Host 'Defender         : (no protection state reported yet)' -ForegroundColor DarkYellow }
        if ($d.azureADDeviceId) {
            try {
                $keys = Get-GAll "$G/v1.0/informationProtection/bitlocker/recoveryKeys?`$filter=deviceId eq '$($d.azureADDeviceId)'"
                Write-Host ("BitLocker in Entra: {0} key(s)" -f @($keys).Count)
            } catch { Write-Host 'BitLocker in Entra: (could not read)' -ForegroundColor DarkYellow }
        }
        try {
            $states = Get-GAll "$G/beta/deviceManagement/managedDevices/$($d.id)/deviceConfigurationStates"
            $cfg = Get-GAll "$G/beta/deviceManagement/configurationPolicies?`$select=id,name"
            Write-Host 'Policies:'
            foreach ($st in ($states | Where-Object { $_.displayName -like 'GN-*' })) {
                Write-Host ("  {0,-24} {1}" -f $st.displayName, $st.state)
            }
            if (-not ($states | Where-Object { $_.displayName -like 'GN-*' })) { Write-Host '  (no GN-* policy results yet - check again after the next sync)' -ForegroundColor DarkYellow }
        } catch { Write-Host '  (policy states not available yet)' -ForegroundColor DarkYellow }
    }
    return
}

# ================= Deploy =================

# 1. MDM auto-enrollment scope
try {
    $mdm = Invoke-G GET "$G/beta/policies/mobileDeviceManagementPolicies/$intuneAppId"
    if ($mdm.appliesTo -eq 'all') { Write-Host 'MDM scope already All.' }
    elseif ($PSCmdlet.ShouldProcess('Intune MDM user scope', "Change '$($mdm.appliesTo)' -> 'all'")) {
        Invoke-G PATCH "$G/beta/policies/mobileDeviceManagementPolicies/$intuneAppId" @{ appliesTo = 'all' } | Out-Null
        Write-Host 'MDM scope set to All.' -ForegroundColor Green
    }
} catch {
    Write-Host 'Could not set MDM scope by Graph. Set it manually: Entra > Mobility (MDM and WIP) > Microsoft Intune > MDM user scope = All.' -ForegroundColor Yellow
    Show-GraphError $_
}

# 2. Entra LAPS tenant switch
try {
    $drp = Invoke-G GET "$G/beta/policies/deviceRegistrationPolicy"
    if ($drp.localAdminPassword.isEnabled) { Write-Host 'Entra LAPS already enabled.' }
    elseif ($PSCmdlet.ShouldProcess('Entra device settings', 'Enable LAPS')) {
        $drp.localAdminPassword = @{ isEnabled = $true }
        $drp.Remove('@odata.context')
        Invoke-G PUT "$G/beta/policies/deviceRegistrationPolicy" $drp | Out-Null
        Write-Host 'Entra LAPS enabled.' -ForegroundColor Green
    }
} catch {
    Write-Host 'Could not enable Entra LAPS by Graph. Set manually: Entra > Devices > Device settings > Enable Microsoft Entra LAPS = Yes.' -ForegroundColor Yellow
    Show-GraphError $_
}

# 2b. Entra join: registering user is NOT added as local administrator
#     (Global Admins stay local admins; LAPS covers the built-in admin account)
try {
    $drp = Invoke-G GET "$G/beta/policies/deviceRegistrationPolicy"
    $ru  = $drp.azureADJoin.localAdmins.registeringUsers.'@odata.type'
    if ($ru -eq '#microsoft.graph.noDeviceRegistrationMembership') {
        Write-Host 'Registering users already NOT local admins.'
    } elseif ($PSCmdlet.ShouldProcess('Entra device settings', "Registering user added as local admin: '$ru' -> None")) {
        $drp.azureADJoin.localAdmins.registeringUsers = @{ '@odata.type' = '#microsoft.graph.noDeviceRegistrationMembership' }
        $drp.Remove('@odata.context')
        Invoke-G PUT "$G/beta/policies/deviceRegistrationPolicy" $drp | Out-Null
        Write-Host 'Registering users will no longer be local admins on joined devices.' -ForegroundColor Green
    }
} catch {
    Write-Host 'Could not change local-admin setting by Graph. Set manually: Entra > Devices > Device settings > Registering user is added as local administrator = None.' -ForegroundColor Yellow
    Show-GraphError $_
}

# 3. Dynamic device group
if ($group) {
    Write-Host "Group $GroupName exists."
} elseif ($PSCmdlet.ShouldProcess($GroupName, 'Create dynamic device group (all Windows devices)')) {
    $group = Invoke-G POST "$G/v1.0/groups" @{
        displayName                   = $GroupName
        description                   = 'All Windows devices in GhostNet - target for Intune/Defender baseline'
        mailEnabled                   = $false
        mailNickname                  = $GroupName
        securityEnabled               = $true
        groupTypes                    = @('DynamicMembership')
        membershipRule                = '(device.deviceOSType -eq "Windows")'
        membershipRuleProcessingState = 'On'
    }
    Write-Host "CREATED group $GroupName" -ForegroundColor Green
}
$groupId = if ($group) { $group.id } else { '00000000-0000-0000-0000-000000000000' }   # placeholder only used under -WhatIf

# 3b. Defender for Endpoint connector: Intune side for Windows
#     (Defender side is the 'Microsoft Intune connection' toggle in the Defender portal)
$mdeConnectorId = 'fc780465-2017-40d4-a0c5-307022471b92'
try {
    $conn = Invoke-G GET "$G/beta/deviceManagement/mobileThreatDefenseConnectors/$mdeConnectorId"
    Write-Host ("Defender connector: partnerState={0} windowsEnabled={1}" -f $conn.partnerState, $conn.windowsEnabled)
    if (-not $conn.windowsEnabled -and $PSCmdlet.ShouldProcess('Defender for Endpoint connector', 'Connect Windows devices (windowsEnabled = true)')) {
        Invoke-G PATCH "$G/beta/deviceManagement/mobileThreatDefenseConnectors/$mdeConnectorId" @{ windowsEnabled = $true } | Out-Null
        Write-Host 'Windows devices connected to Defender for Endpoint (Intune side).' -ForegroundColor Green
    }
} catch {
    Write-Host 'Defender connector not found yet - turn on the Intune connection in the Defender portal, wait ~15 min, re-run.' -ForegroundColor Yellow
    Show-GraphError $_
}

# 4. Settings Catalog policies
foreach ($n in $scPolicies.Keys) {
    Deploy-SCPolicy $n $scPolicies[$n].Desc $scPolicies[$n].Specs $groupId $scExisting
}

# 5. ASR rules (custom OMA-URI)
if ($dcExisting -contains $asrName) {
    Write-Host "EXISTS  $asrName (left unchanged - delete it in Intune to redeploy with a different -AsrMode)"
} elseif ($PSCmdlet.ShouldProcess($asrName, "Create ASR policy ($AsrMode, $($asrRules.Count) rules) and assign")) {
    try {
        $value = ($asrRules.Keys | ForEach-Object { "$_=$asrValue" }) -join '|'
        $dc = Invoke-G POST "$G/v1.0/deviceManagement/deviceConfigurations" @{
            '@odata.type' = '#microsoft.graph.windows10CustomConfiguration'
            displayName   = $asrName
            description   = "Attack Surface Reduction rules - $AsrMode mode"
            omaSettings   = @(@{
                '@odata.type' = '#microsoft.graph.omaSettingString'
                displayName   = 'ASR Rules'
                omaUri        = './Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionRules'
                value         = $value
            })
        }
        Invoke-G POST "$G/v1.0/deviceManagement/deviceConfigurations/$($dc.id)/assign" @{
            assignments = @(@{ target = (Get-GroupTarget $groupId) })
        } | Out-Null
        Write-Host "CREATED $asrName ($AsrMode)" -ForegroundColor Green
    } catch { Write-Host "FAILED  $asrName" -ForegroundColor Red; Show-GraphError $_ }
}

# 5b. Windows Update ring (security updates install fast, feature updates after 30 days)
$wuName = 'GN-WUfB-Ring'
if ($dcExisting -contains $wuName) {
    Write-Host "EXISTS  $wuName (left unchanged)"
} elseif ($PSCmdlet.ShouldProcess($wuName, 'Create Windows Update ring and assign')) {
    try {
        $wu = Invoke-G POST "$G/v1.0/deviceManagement/deviceConfigurations" @{
            '@odata.type'                        = '#microsoft.graph.windowsUpdateForBusinessConfiguration'
            displayName                          = $wuName
            description                          = 'Quality updates: no deferral, 7-day deadline. Feature updates: 30-day deferral, 14-day deadline. User can pause.'
            automaticUpdateMode                  = 'autoInstallAtMaintenanceTime'
            microsoftUpdateServiceAllowed        = $true
            driversExcluded                      = $false
            qualityUpdatesDeferralPeriodInDays   = 0
            featureUpdatesDeferralPeriodInDays   = 30
            qualityUpdatesPaused                 = $false
            featureUpdatesPaused                 = $false
            businessReadyUpdatesOnly             = 'userDefined'
            skipChecksBeforeRestart              = $false
            deadlineForQualityUpdatesInDays      = 7
            deadlineForFeatureUpdatesInDays      = 14
            deadlineGracePeriodInDays            = 3
            postponeRebootUntilAfterDeadline     = $false
            userPauseAccess                      = 'enabled'
            userWindowsUpdateScanAccess          = 'enabled'
        }
        Invoke-G POST "$G/v1.0/deviceManagement/deviceConfigurations/$($wu.id)/assign" @{
            assignments = @(@{ target = (Get-GroupTarget $groupId) })
        } | Out-Null
        Write-Host "CREATED $wuName" -ForegroundColor Green
    } catch { Write-Host "FAILED  $wuName" -ForegroundColor Red; Show-GraphError $_ }
}

# 6. Compliance policy
if ($cpExisting -contains $complianceName) {
    Write-Host "EXISTS  $complianceName (left unchanged)"
} elseif ($PSCmdlet.ShouldProcess($complianceName, 'Create Windows compliance policy and assign')) {
    try {
        $cp = Invoke-G POST "$G/v1.0/deviceManagement/deviceCompliancePolicies" @{
            '@odata.type'            = '#microsoft.graph.windows10CompliancePolicy'
            displayName              = $complianceName
            description              = 'BitLocker, Secure Boot, code integrity, Defender + RTP, firewall, minimum OS'
            bitLockerEnabled         = $true
            secureBootEnabled        = $true
            codeIntegrityEnabled     = $true
            storageRequireEncryption = $true
            activeFirewallRequired   = $true
            defenderEnabled          = $true
            rtpEnabled               = $true
            antivirusRequired        = $true
            antiSpywareRequired      = $true
            signatureOutOfDate       = $true
            osMinimumVersion         = $MinOSVersion
            scheduledActionsForRule  = @(@{
                ruleName                      = 'PasswordRequired'
                scheduledActionConfigurations = @(@{
                    actionType                = 'block'
                    gracePeriodHours          = 24
                    notificationTemplateId    = ''
                    notificationMessageCCList = @()
                })
            })
        }
        Invoke-G POST "$G/v1.0/deviceManagement/deviceCompliancePolicies/$($cp.id)/assign" @{
            assignments = @(@{ target = (Get-GroupTarget $groupId) })
        } | Out-Null
        Write-Host "CREATED $complianceName (24h grace before non-compliant)" -ForegroundColor Green
    } catch { Write-Host "FAILED  $complianceName" -ForegroundColor Red; Show-GraphError $_ }
}

# Refresh and report
$group      = Get-GAll "$G/v1.0/groups?`$filter=displayName eq '$GroupName'" | Select-Object -First 1
$scExisting = @(Get-GAll "$G/beta/deviceManagement/configurationPolicies?`$select=id,name").name
$dcExisting = @(Get-GAll "$G/v1.0/deviceManagement/deviceConfigurations?`$select=id,displayName").displayName
$cpExisting = @(Get-GAll "$G/v1.0/deviceManagement/deviceCompliancePolicies?`$select=id,displayName").displayName
Show-Status

Write-Host @"

Manual steps this script can't do:
  1. Defender portal (security.microsoft.com) > Settings > Endpoints > Advanced features:
     turn ON 'Microsoft Intune connection' and 'Tamper protection'. Then re-run -Mode Deploy
     if GN-EDR-Onboarding failed.
  2. Don't add a 'require compliant device' CA policy until the laptop shows Compliant.
"@ -ForegroundColor Cyan

# Session left connected on purpose (shared Graph cache with other sessions).
