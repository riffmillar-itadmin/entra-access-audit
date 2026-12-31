# Entra access audit

[![Mentioned in Awesome PowerShell Modules](https://awesome.re/mentioned-badge.svg)](https://github.com/markwragg/awesome-powershell-modules#readme)

A read-only PowerShell audit of who can get into a Microsoft Entra ID tenant,
and how. It reads the tenant through Microsoft Graph and reports on eight areas:

- **Privileged roles:** how many Global Administrators there are, roles held
  permanently or eligible with no end date, roles people granted themselves,
  weak PIM activation rules, roles assigned outside PIM, owners who can add
  themselves to a role-holding group, guests, on-premises synced accounts and
  personal or external accounts in admin roles, and admins without
  phishing-resistant MFA. A role held through a group counts for each
  member of the group.
- **Stale accounts:** enabled members and guests that haven't signed in for 90
  days, accounts that never signed in, and guest invitations nobody accepted.
- **MFA coverage:** members with no MFA registered, accounts that rely on SMS or
  voice alone, and admins without MFA.
- **Apps:** client secrets and certificates that have expired or are about to,
  long-lived secrets, high-risk Microsoft Graph application permissions, app
  registrations with no owner, and high-risk delegated permissions consented
  for every user or by users themselves.
- **Service accounts:** secrets and certificates added to enterprise apps, apps
  in privileged roles, apps from other organizations with high-risk
  permissions, disabled apps that still hold access, and owners who could take
  over an app with high-risk access.
- **Conditional Access:** whether MFA is required for everyone and for admins,
  whether legacy authentication is blocked, policies left in report-only mode,
  and who is excluded from them, directly or through a group.
- **Tenant settings:** whether users can consent to apps, register apps or
  create tenants, what guests can see and who can invite them, whether text
  message and voice call are allowed for sign-in, cross-tenant defaults open
  to every organization, whether the break-glass accounts would work, and
  whether a P1 or P2 trial is about to end.
- **Devices:** devices that haven't signed in for 90 days, whether joining or
  registering a device needs MFA, whether users become local administrator on
  the devices they join, whether Windows LAPS is on, and whether users can read
  their own devices' BitLocker keys.

It writes an HTML report, a CSV with one row per finding, and a JSON file. It
runs on Windows PowerShell 5.1 and PowerShell 7, needs only the
`Microsoft.Graph.Authentication` module, and changes nothing in the tenant.

## Getting started

Install it from the PowerShell Gallery, or download it from GitHub. Either
way, it needs the Graph authentication module to sign in:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

**From the PowerShell Gallery**, as the `EntraAccessAudit` module:

```powershell
Install-Module EntraAccessAudit -Scope CurrentUser
Invoke-EntraAccessAudit
```

The command runs the same script with the same parameters and help; see
[The module](#the-module). This README shows the script form,
`.\Invoke-EntraAccessAudit.ps1`; with the module, drop the `.\` and `.ps1`.

**From GitHub**: download the latest
[Release](https://github.com/riffmillar-itadmin/entra-access-audit/releases/latest)
(**Source code (zip)**) and extract it, or `git clone` the repository. Unblock
the extracted files, so Windows doesn't stop them as downloaded scripts, and
run it:

```powershell
Get-ChildItem -Recurse | Unblock-File
.\Invoke-EntraAccessAudit.ps1
```

Either way, a browser window asks you to sign in and to consent to the
read-only scopes.

The reports go to a `Reports` folder in the current folder. To see what a
report looks like without a tenant, run it on the fictional tenant the tests
use:

```powershell
.\Invoke-EntraAccessAudit.ps1 -FromSnapshot .\tests\fixtures\westmark.snapshot.json -ProfilePath .\tests\fixtures\westmark.psd1
```

## What it changes

Nothing in the tenant. Every request to Microsoft Graph is a GET, sent through
one function, and the tests fail if the script gains another kind of request,
a Graph cmdlet that changes anything, or a scope that isn't read-only. It
writes only its report files, and a snapshot when you ask for one.

## Permissions

| Scope | What it reads |
| --- | --- |
| `User.Read.All` | Users and guests, enabled state, creation date, on-premises sync, invitation state, and where each signs in from (its identities) |
| `AuditLog.Read.All` | Sign-in activity, each break-glass account's latest sign-ins from the sign-in log, the MFA registration report, and role changes in the directory audit log |
| `RoleManagement.Read.Directory` | Directory role definitions, assignments, PIM eligibility and schedules, and PIM's activation settings for each role |
| `Application.Read.All` | App registrations and enterprise apps (service principals): their secrets, certificates, owners, publisher and state, and Graph permissions granted to apps |
| `Policy.Read.All` | Conditional Access policies and the authentication strengths they can require, security defaults, the authorization policy (user consent, default user permissions, guest settings), the authentication methods policy, the default cross-tenant access settings, and the device registration settings (who can join or register devices, MFA to do so, local administrators, Windows LAPS) |
| `DelegatedPermissionGrant.Read.All` | Delegated permissions that admins or users consented to for apps |
| `GroupMember.Read.All` | Members and owners of the groups that hold a directory role, and of the groups Conditional Access policies include or exclude |
| `Organization.Read.All` | The tenant's subscriptions: each one's product, state, whether it is a trial, when it next changes state, and the service plans it carries |
| `Device.Read.All` | Devices: name, operating system, how each is joined, whether it is enabled, and when it last signed in and was registered |

`Application.Read.All` also reads the owners of the enterprise apps that hold a
Microsoft Graph permission or a role. For PIM's activation settings Microsoft
lists `RoleManagementPolicy.Read.Directory` as the least privileged scope, but
`RoleManagement.Read.Directory`, which the audit already needs, covers them, so
no scope was added for them.

These are delegated scopes, and the account that signs in also needs a role
that can read this data. **Global Reader** is enough, and is the least
privileged role that covers all of it. An admin may need to consent to the
scopes the first time.

## Licences

Some of this data needs a premium licence:

| Data | Needs | Checks that use it |
| --- | --- | --- |
| Sign-in activity | Microsoft Entra ID P1 | STALE-01, STALE-02, STALE-03, and TEN-06's test sign-in |
| Sign-in log | Microsoft Entra ID P1 | TEN-06's test sign-in (Microsoft keeps 30 days) |
| MFA registration report | Microsoft Entra ID P1 | ROLE-05, MFA-01, MFA-02, MFA-03 |
| Conditional Access policies | Microsoft Entra ID P1 | CA-01 to CA-11, and TEN-06's exclusion check |
| Risk conditions in Conditional Access | Microsoft Entra ID P2 | CA-10 (Skipped when no active subscription carries P2) |
| PIM eligibility and schedules | Microsoft Entra ID P2 | ROLE-01, ROLE-02, ROLE-07 (see below), ROLE-08, ROLE-10 |
| PIM activation settings | Microsoft Entra ID P2 | ROLE-10 |
| PIM assignment schedules | Microsoft Entra ID P2 | ROLE-12 (without PIM, every assignment is made outside it) |

The directory audit log needs no licence, but Microsoft keeps it for 7 days
without P1 and 30 days with it, so ROLE-09 and ROLE-12 see only that far back and say so.

When the tenant hasn't got the licence, those checks are **Skipped**, and the
report says why. TEN-07 warns before that happens: when a trial is the only
subscription carrying P1 or P2 and ends within `LicenceExpiryDays` (30), it
names the checks that will then be Skipped. It fails when that subscription has
expired or been suspended. Two cases are different:

- Without PIM (P2), ROLE-01 counts active Global Administrators only, and
  ROLE-02 and ROLE-07 count every active assignment as permanent. Each says
  so.
- Without Conditional Access (no P1) and with security defaults off, CA-01 to
  CA-03 **fail**: nothing in the tenant requires MFA or blocks legacy
  authentication. With security defaults on, they pass.

## Checks

| Id | Area | Severity | Title | Reports |
| --- | --- | --- | --- | --- |
| ROLE-01 | Privileged roles | High | Number of Global Administrators | Fail above `MaxGlobalAdmins` (4); Warn below `MinGlobalAdmins` (2). Active and PIM-eligible holders count, break-glass included. |
| ROLE-02 | Privileged roles | High | Standing Global Administrator assignments | Fail for a permanently active Global Administrator that isn't a break-glass account. |
| ROLE-03 | Privileged roles | High | Guests in privileged roles | Fail for a guest holding a privileged role. |
| ROLE-04 | Privileged roles | Medium | Accounts synced from on-premises in privileged roles | Fail for a synced account holding a privileged role. |
| ROLE-05 | Privileged roles | Medium | Privileged accounts without phishing-resistant MFA | Fail for a privileged account with no passkey, security key, Windows Hello or certificate registered. |
| ROLE-06 | Privileged roles | Low | Privileged roles held by groups and service principals | Warn for each, so you can review who controls them. |
| ROLE-07 | Privileged roles | Medium | Other privileged roles held permanently | Fail for a permanently active privileged role other than Global Administrator (ROLE-02), held by a user or through a group, outside break-glass. |
| ROLE-08 | Privileged roles | Low | Eligible privileged roles that never expire | Warn for a PIM-eligible privileged assignment with no end date, outside break-glass. |
| ROLE-09 | Privileged roles | High | Roles granted to oneself | Fail for a role an account added to itself, directly or through PIM, in the directory audit log. PIM activations of one's own eligibility don't count. |
| ROLE-10 | Privileged roles | Medium | Weak PIM activation rules for privileged roles | Warn for a privileged role with eligible accounts whose activation needs no MFA or authentication context, lasts longer than `MaxActivationHours` (8), or, for Global and Privileged Role Administrator, needs no approval. |
| ROLE-11 | Privileged roles | High | Owners of groups that hold privileged roles | Fail for an owner of a role-holding group, who can add themselves to it, unless they are a Global or Privileged Role Administrator or break-glass. |
| ROLE-12 | Privileged roles | Medium | Privileged roles assigned outside PIM | Warn for a privileged role assigned directly, outside PIM, in the directory audit log, leaving out break-glass accounts. |
| ROLE-13 | Privileged roles | Medium | Privileged roles held by personal or external accounts | Fail for a member account holding a privileged role that signs in with a personal Microsoft account or an account from another organization, such as the personal account that created the tenant. Guests are ROLE-03's. |
| STALE-01 | Stale accounts | Medium | Enabled members with no recent sign-in | Fail for an enabled member whose last sign-in is older than `StaleDays` (90). |
| STALE-02 | Stale accounts | Low | Enabled members that never signed in | Fail for an enabled member older than `StaleDays` with no sign-in. |
| STALE-03 | Stale accounts | Medium | Enabled guests with no recent sign-in | Fail for an enabled guest with no sign-in in `StaleDays`. |
| STALE-04 | Stale accounts | Low | Guest invitations never accepted | Warn for an invitation pending longer than `StaleDays`. |
| MFA-01 | MFA coverage | High | Enabled members without MFA registered | Fail for an enabled member with no MFA method registered. |
| MFA-02 | MFA coverage | Medium | Users whose only MFA is a phone call or text | Warn for an enabled account whose only second factor is a phone. |
| MFA-03 | MFA coverage | High | Privileged accounts without MFA registered | Fail for a privileged account with no MFA method registered. |
| APP-01 | Apps | Low | Expired app secrets and certificates | Warn for an expired credential still on an app registration. |
| APP-02 | Apps | Medium | App secrets and certificates about to expire | Warn for a credential expiring within `CredentialExpiryDays` (30). |
| APP-03 | Apps | Low | Long-lived client secrets | Warn for a current secret valid longer than `MaxSecretLifetimeDays` (365). |
| APP-04 | Apps | High | High-risk Microsoft Graph application permissions | Fail for an app granted a permission in `HighRiskPermissions`, unless it is in `AcceptedApps`. |
| APP-05 | Apps | Low | App registrations without an owner | Warn for an app registration with no owner. |
| APP-06 | Apps | Medium | High-risk delegated permissions consented for every user | Fail for an app with tenant-wide consent to a Microsoft Graph permission in `HighRiskPermissions`, unless it is in `AcceptedApps`. |
| APP-07 | Apps | Low | High-risk delegated permissions consented by users | Warn for an app that users consented to a Microsoft Graph permission in `HighRiskPermissions`, naming the users. |
| SVC-01 | Service accounts | Medium | Secrets and certificates on enterprise apps | Warn for a current secret or certificate on an enterprise app, which lets someone sign in as it outside its app registration. SAML signing certificates and managed identities are left out. |
| SVC-02 | Service accounts | High | Service principals in privileged roles | Fail for an app holding a privileged role, directly or through a group, unless it is in `AcceptedApps`. |
| SVC-03 | Service accounts | High | Apps from other organizations with high-risk permissions | Fail for an app published by another tenant (not Microsoft) holding a `HighRiskPermissions` application permission or tenant-wide delegated consent, unless it is in `AcceptedApps`. |
| SVC-04 | Service accounts | Low | Disabled apps that still hold permissions or roles | Warn for a disabled enterprise app that still holds an application permission, a delegated grant or a role. |
| SVC-05 | Service accounts | High | Owners of apps with high-risk access | Fail for an owner of an enterprise app or its app registration, when the app holds a `HighRiskPermissions` application permission or a privileged role, unless the owner is a Global, Privileged Role, Application or Cloud Application Administrator, or break-glass, or the app is in `AcceptedApps`. |
| CA-01 | Conditional Access | High | MFA required for all users | Fail unless security defaults are on, or an enabled policy requires MFA or an authentication strength for all users on all apps. |
| CA-02 | Conditional Access | High | MFA required for administrators | Fail unless security defaults are on, or an enabled policy requires MFA for all users or for Global Administrators on all apps. |
| CA-03 | Conditional Access | High | Legacy authentication blocked | Fail unless security defaults are on, or an enabled policy blocks Exchange ActiveSync and other clients for all users. |
| CA-04 | Conditional Access | Low | Policies left in report-only mode | Warn for each report-only policy. |
| CA-05 | Conditional Access | Medium | Exclusions from enabled policies | Warn for excluded accounts that aren't break-glass, and for excluded roles. For an excluded group, Warn for members that aren't break-glass, a group that isn't role-assignable (Groups, User and Intune Administrators can add anyone to it), owners who can add members, and a group that no longer exists. A role-assignable, ownerless group of break-glass accounts only passes. |
| CA-06 | Conditional Access | High | Phishing-resistant MFA required for administrators | Fail unless an enabled policy on all apps requires a phishing-resistant authentication strength (only passkeys or FIDO2 keys, Windows Hello for Business, or certificate MFA) for Global Administrators. Warn for other privileged roles held in the tenant that no such policy covers. A custom strength is judged by the methods it allows. |
| CA-07 | Conditional Access | Medium | Device code flow blocked | Warn unless an enabled policy blocks device code flow for all users on all apps, naming a block that is report-only or covers only some users or apps. |
| CA-08 | Conditional Access | Medium | Sign-in frequency for administrators | Warn unless an enabled policy on all apps that covers Global Administrators sets a sign-in frequency. |
| CA-09 | Conditional Access | Medium | Policies that name deleted users, groups or roles | Warn for each enabled or report-only policy that includes or excludes a user, group or role that no longer exists. An included one means the policy covers fewer people than it was written for. |
| CA-10 | Conditional Access | Medium | Risk-based policies | Needs P2, Skipped without it. Warn unless enabled policies for all users act on user risk and on sign-in risk, naming policies that cover only some users. |
| CA-11 | Conditional Access | Medium | High-impact apps excluded from policies | Warn for an enabled policy that excludes the admin portals, Azure management, Microsoft Graph, Office 365, Azure CLI or PowerShell, Graph Command Line Tools or Graph Explorer. Other excluded apps are counted. |
| TEN-01 | Tenant settings | High | Users can consent to apps | Fail when users can consent to any app, or to apps Microsoft flags as risky; Warn for a custom consent policy. Consent for verified publishers and low-impact permissions only, and Microsoft's managed recommended and mail-app policies, pass. |
| TEN-02 | Tenant settings | Medium | Users can register apps or create tenants | Warn for each of these default user permissions that is on. |
| TEN-03 | Tenant settings | Medium | Guest access and invitations | Warn when guests have the same directory access as members, anyone including guests can invite guests, or anyone with a verified email can join. |
| TEN-04 | Tenant settings | Medium | Text message and voice call sign-in methods | Warn for each enabled in the authentication methods policy, and notes when the legacy MFA and SSPR settings still apply. |
| TEN-05 | Tenant settings | Low | Cross-tenant access defaults | Warn when the defaults allow B2B direct connect, or redeem invitations automatically, for every other organization. |
| TEN-06 | Tenant settings | High | Break-glass accounts | Fail for a `BreakGlassAccounts` account that is missing, disabled, synced from on-premises, not an active Global Administrator, or reached by an enforced Conditional Access policy. Warn when one hasn't signed in successfully within 90 days, by its sign-in activity or the sign-in log (a failed attempt isn't a test), when it can't be told whether a policy reaches one, and when none or only one is listed. |
| TEN-07 | Tenant settings | Medium | Entra ID P1 or P2 ending | Warn when the only subscriptions carrying P1 or P2 are trials ending within `LicenceExpiryDays` (30), naming the checks that will be Skipped. Fail when they have expired (grace period) or been suspended. A paid subscription's renewal date doesn't count. |
| DEV-01 | Devices | Low | Stale devices | Warn for an enabled device with no sign-in for `StaleDays` (90), or none recorded since it was registered that long ago. Hybrid joined devices are disabled in Active Directory. Graph updates a device's sign-in time only every few days. |
| DEV-02 | Devices | Medium | MFA to join or register a device | Warn unless the device settings require MFA, or an enabled Conditional Access policy for all users on the Register or join devices action does. |
| DEV-03 | Devices | Medium | Local administrators on Entra-joined devices | Warn when every user who joins a device becomes its local administrator. Names who holds the Device Local Administrator role, and whether Global Administrators are local administrators. |
| DEV-04 | Devices | Medium | Windows LAPS | Warn when Microsoft Entra LAPS is off, so joined devices can't back up a rotating local administrator password. |
| DEV-05 | Devices | Low | Users can read BitLocker keys of their devices | Warn when users can read the BitLocker recovery keys of the devices they own. Skipped on snapshots from before 1.4.0. |

Privileged roles are Global Administrator and the other built-in roles that
can take over the tenant or its security, such as Privileged Role
Administrator, Security Administrator and User Administrator, plus any role
Graph marks privileged. The full list is `$PrivilegedRoles` in the script.

A role assigned to a group counts for each member of the group, so the role
checks and MFA-03 judge each member as if the role were theirs, and name the
group it comes through. ROLE-06 lists the group itself. If the members can't
be read, the group counts as one holder, and ROLE-01 and ROLE-06 say so.
Membership that PIM for Groups makes eligible isn't read yet.

## Usage

```powershell
# Audit the tenant and keep the snapshot, to evaluate again later
.\Invoke-EntraAccessAudit.ps1 -SnapshotPath .\tenant.snapshot.json

# Evaluate a saved snapshot, on any machine, with no sign-in
.\Invoke-EntraAccessAudit.ps1 -FromSnapshot .\tenant.snapshot.json

# Reports somewhere else, and your own thresholds
.\Invoke-EntraAccessAudit.ps1 -OutputPath D:\Audits -ProfilePath .\EntraAccessAudit.local.psd1
```

### The module

The `EntraAccessAudit` module holds the same script, with one command,
`Invoke-EntraAccessAudit`, that takes the same parameters and has the same
help. It sets `$LASTEXITCODE` to the script's exit code. It is on the
PowerShell Gallery:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module EntraAccessAudit -Scope CurrentUser
Update-Module EntraAccessAudit          # later, for a new release
Invoke-EntraAccessAudit -OutputPath D:\Audits -ProfilePath D:\Audits\EntraAccessAudit.local.psd1
```

The module doesn't install `Microsoft.Graph.Authentication` itself, because
evaluating a snapshot needs no Graph module. Each update replaces the module's
folder, so keep your thresholds file somewhere else and name it with
`-ProfilePath`; the example is in the module's folder, at
`(Get-Module EntraAccessAudit -ListAvailable)[0].ModuleBase`.

### Unattended runs

For a scheduled audit, sign in as an app instead of a person. Register an app
in the tenant, grant it the nine permissions above as **Application**
permissions with admin consent, add a certificate to it, and run:

```powershell
.\Invoke-EntraAccessAudit.ps1 -TenantId <tenant ID> -ClientId <app ID> -CertificateThumbprint <thumbprint>
```

The certificate must be in the current user's or the local machine's
certificate store.

An app can't read the device registration settings with `Policy.Read.All`:
Microsoft allows only `Policy.Read.DeviceConfiguration` for that. Grant it too
if you want DEV-02, DEV-03 and DEV-04 in unattended runs. Without it, the
dataset is recorded as Denied, those checks are Skipped, and the run exits
with code 2, as it does for any refused read.

## Thresholds

Copy `EntraAccessAudit.example.psd1` to `EntraAccessAudit.local.psd1` beside the
script (git ignores it) and change what you need; the script uses it when it is
there, or the file named by `-ProfilePath`. The example documents each setting:

| Setting | Default | Used by |
| --- | --- | --- |
| `StaleDays` | 90 | STALE-01 to STALE-04, DEV-01 |
| `CredentialExpiryDays` | 30 | APP-02 |
| `MaxSecretLifetimeDays` | 365 | APP-03 |
| `MinGlobalAdmins`, `MaxGlobalAdmins` | 2, 4 | ROLE-01 |
| `MaxActivationHours` | 8 | ROLE-10 |
| `LicenceExpiryDays` | 30 | TEN-07 |
| `BreakGlassAccounts` | none | ROLE-02, ROLE-07, ROLE-08, ROLE-11, ROLE-12, SVC-05, STALE-01, STALE-02, CA-05 leave them out; TEN-06 checks them |
| `AcceptedApps` | none | APP-04, APP-06, APP-07, SVC-01 to SVC-03 and SVC-05 count them but don't list them |
| `HighRiskPermissions` | 16 permissions | APP-04, APP-06, APP-07, SVC-03, SVC-05 |

Name your emergency access (break-glass) accounts in `BreakGlassAccounts`.
They are meant to hold Global Administrator permanently, stay out of
Conditional Access and sign in rarely, so without this they show up as
findings. They still count toward ROLE-01 and still need MFA. TEN-06 checks
them against Microsoft's guidance for emergency access accounts: each exists,
is enabled and cloud-only, holds Global Administrator actively (not only
eligible through PIM), is outside every enforced Conditional Access policy,
directly or through an excluded group or role, and has signed in successfully
within 90 days, so you know it works. A failed sign-in attempt doesn't count.
It warns when fewer than two are listed.

For the test sign-in, TEN-06 reads two sources. The users' `signInActivity`
covers 90 days and more, but in testing it took more than a day to show a
sign-in, and it isn't updated for every sign-in. The sign-in log is near real
time, but Microsoft keeps only 30 days of it. TEN-06 takes the latest success
from either. Without the sign-in log (it needs P1 or P2), a test from the last
day or two may not show yet: run the audit again later before testing again.

A setting the script doesn't know stops the run, so a misspelt one can't be
silently ignored.

## Results

| Result | Meaning |
| --- | --- |
| Fail | The data was collected, and it shows a gap. |
| Warn | The data was collected, and it shows something to review. |
| Pass | The data was collected, and it shows no gap. |
| Skipped | The data the check needs wasn't collected. The reason says why, usually a licence. |
| Error | The check itself failed. The message is in the report. |

Nothing passes by default: a check whose data is missing is Skipped and
counted, never passed. An MFA registration report with no records, in a tenant
that has users, counts as missing: Microsoft fills it in the background, which
can take a day in a new tenant. An account the report has no record for makes
ROLE-05, MFA-01 or MFA-03 Warn, naming it, rather than being left out. Dates are judged against the time the snapshot was
collected, so evaluating an old snapshot gives the same results it did then.

Exit codes: **0** no Fail and no Error; **1** at least one Fail; **2** at least
one Error, a dataset that couldn't be read for a reason other than licensing
(such as a missing scope), or the audit couldn't start.

## Reports

Each run writes three files, named by collection time (UTC):

| File | Contents |
| --- | --- |
| `entra-access-audit-<time>.html` | A self-contained page: counts, every check by area with its findings, the data collected and the thresholds. The count tiles filter the checks by result; the first tile reads Show all while a filter is on and clears it. No scripts, light and dark themes. |
| `entra-access-audit-<time>.csv` | One row per finding, with the check, its result and severity. A check with no findings has one row. |
| `entra-access-audit-<time>.json` | The tenant ID, counts, each dataset's status, the thresholds and every result. The Power BI template reads these. |

![The HTML report for the fictional Westmark tenant](docs/images/report-overview.png)

The reports name real accounts, guests and apps. Keep them somewhere private.

### Power BI

Keep the JSON reports from each run in one folder, for one tenant or several.
The Power BI template reads every `entra-access-audit-*.json` report in it,
subfolders included, and needs nothing else: no snapshot, no Graph access and
no account. [Power BI Desktop](https://powerbi.microsoft.com/desktop/) is free
and works without signing in.

Download `EntraAccessAudit.pbit` (or `EntraAccessAudit-Dark.pbit` for the dark theme)
from the [latest release](../../releases/latest)
and open it. Power BI asks for three parameters. The boxes start empty, so
fill in all three:

| Parameter | Suggested value | What it does |
| --- | --- | --- |
| `ReportFolder` | your folder, such as `\\fileserver\entra-audit` | The folder that holds the JSON reports. |
| `StaleDays` | 30 | A tenant's latest run older than this is flagged Stale. |
| `TrendDays` | 180 | Days of runs the Trends page shows. |

The template ships without parameter values, so it can't fill these in. To
change them later, choose Transform data, then Edit parameters. If `ReportFolder`
is left at the example `\\fileserver\entra-audit`, the pages load empty. Any
other folder that can't be read, or that holds no reports, stops the refresh
with a message that says so.

The template has three pages, plus Finding detail to drill through to:

- **Overview.** Each tenant's latest run. Status tiles give the number and
  share of checks with each result; choose one to filter the page, and the
  reset tile beside them clears every slicer (in Power BI Desktop, Ctrl+click
  a button; a click is enough in the service). Slicers for run date, tenant,
  area, severity and result sit under the title band; each page keeps its own. Below:
  the pass rate by run date (Pass out of Pass, Fail, Warn and Error, across
  every run, not only the latest; a click on a point leaves the rest of the
  page alone), open checks by area, a row per tenant with its age, version,
  Fail, Warn and Error counts and flags (Stale, Errors, datasets not
  collected), and the high-severity checks not passing (or those of the
  severity chosen). Choose a status tile,
  Pass or Skipped included, and the chart and the list show the checks with
  that status instead.
  **Fails only** sets the Status slicer and tiles to Fail; **Reset filters**
  clears the slicers.
- **Trends.** Pick a tenant. Fail, Warn, Skipped and Error for each run in the
  trend window, and a grid of every check by run (F Fail, W Warn, P Pass, S
  Skipped, E Error). A new release adds checks, and a lapsed licence turns
  checks Skipped, so counts from such runs don't compare one for one; the grid
  shows which checks changed.
- **Findings.** Its own slicers and tiles, failing checks by area, the data
  each tenant's latest run couldn't collect and why, and every check to act on (Fail, Warn or
  Error) in the latest runs, worst severity first. A status tile switches the
  ring and the list to the checks with that status. Select a row and choose
  **Finding detail ›** for its Finding detail: the check's result and summary on
  each tenant's latest run, the accounts, apps, policies or settings it named,
  and its result in every run.

A table or chart with nothing to show says why in its place: no reports
loaded, no run matching the filters, no check with the status chosen, or
nothing failing (and how many tenants had data that wasn't collected, so a
"none" isn't read as a clean bill).

![Power BI template: the Overview page for the fictional Westmark tenant](docs/images/powerbi-overview.png)

Like the audit's own reports, the template shows counts and results and never
grades a tenant; the pass-rate trend shows how the share of passing checks
moves from run to run. Refresh after new runs. The template keeps no data, but a `.pbix` saved
from it does, and it names real accounts and apps, so treat that file like the
reports. Reports from before 0.8.0 have no tenant ID; they show as one tenant,
"(not recorded)".

#### Light and dark

Every page starts with a navy title band that holds the page title, the page
tabs, the buttons and, on Overview and Findings, the status tiles, each filled
with its result's bright colour. The band stays navy in both themes.

The template uses `audit-report-light.json`, the theme the audit tools share.
Every result has a glyph and its name (`✕ Fail`, `▲ Warn`, `! Error`, `✓ Pass`,
`○ Skipped`), and each status colour has a contrast of at least 4.5:1 on the
cards and table rows. For the dark version, choose Import theme on the Design
ribbon (View, then Themes, then Browse for themes in older Desktop), and pick `powerbi/themes/audit-report-dark.json`. Then
change the one value in the `Report mode` table from `Light` to `Dark` (it's a
calculated table, so edit its formula), so the status colours switch with the
theme.

The template's source is the Power BI project in [powerbi/](powerbi/), plain text
that Power BI Desktop opens directly (`EntraAccessAudit.pbip`).

## Break-glass alerts

TEN-06 checks your break-glass accounts each time the audit runs. To hear
about them between runs, [`monitoring/`](monitoring/README.md) has a Bicep
template, and the same template built as ARM JSON. It deploys Azure Monitor
alerts that email you within minutes when a break-glass account signs in,
when one or its group is changed, or when a Conditional Access policy changes.
An optional third alert covers any Global Administrator assignment change.
The alerts need a Log Analytics workspace that receives Entra ID's sign-in and
audit logs, which needs Entra ID P1 or P2. The audit itself doesn't use them.

## Compatibility

- Windows PowerShell 5.1 and PowerShell 7. The tests run on both.
- `Microsoft.Graph.Authentication` 2.x for a live audit. Evaluating a snapshot
  needs no module and runs on any operating system.
- Microsoft Graph v1.0 endpoints only.

## Testing

```powershell
.\Test-EntraAccessAudit.ps1 -BothEditions
.\Test-EntraAccessAuditLint.ps1 -BothEditions
```

The suite needs no tenant and no network. Every check runs against the
fictional Westmark tenant in `tests/fixtures`, with a Fail or Warn case, a Pass
case and a Skipped case each; the collector runs against a fake Microsoft
Graph that pages, refuses licences and denies scopes. A skipped or unrun test
fails the run.

Both scripts end with the same summary block as the JobSweep and endpoint scan
suites, easy to find and to copy: a full-width banner with the script name,
status and pass, fail and skip counts (green when all passed, dark yellow with
skips, red on any failure), the target, run time and PowerShell version, a
table with a row per edition, and a RESULT bar. The test table shows the
fixtures and the passed, failed, skipped and not-run counts; the lint table
shows files linted, findings and blocking findings. A Notes column appears only when a row has
something to explain, such as the tests that failed. A missing edition, or a run
that stops with an error, still prints the summary and counts as a failure.

Pester 6.2.0 and PSScriptAnalyzer 1.25.0 are pinned, and installed for the
current user if missing: from the PowerShell Gallery, then from a second
download site checked against a pinned SHA-256, then from `-PackagePath`.

### Publishing the module

`tools/Build-Module.ps1` builds the Gallery module in `out\EntraAccessAudit`.
It takes the version from the script, the author from `LICENSE` and the
release notes from this changelog, and stops if any is missing.

```powershell
.\tools\Build-Module.ps1
Publish-PSResource -Path .\out\EntraAccessAudit\EntraAccessAudit.psd1 -Repository PSGallery -ApiKey $key
```

Give `Publish-PSResource` the manifest file, not the folder: given the
folder, it reads `EntraAccessAudit.example.psd1`, the first `.psd1` by name,
and stops with "No author was provided". The tests build the module, import it
and run an audit through it on both editions, and the lint script lints the
built module too.

## How this is built

I build this tool with Claude Code as a pair programmer, under the rules in
[`CLAUDE.md`](CLAUDE.md), and I review every change before it is committed. The
Pester suite runs on Windows PowerShell 5.1 and PowerShell 7, and CI runs it and
PSScriptAnalyzer lint on both editions on every pull request and every push to
`main`. Every release is a signed tag. The audit is read-only (see
[What it changes](#what-it-changes)), and no model runs during an audit: each
result comes from data read from Microsoft Graph. The AI writes drafts; the
tests and I decide what ships.

## Changelog

| Version | Date | Changes |
| --- | --- | --- |
| 1.6.6 | 2026-12-30 | Power BI template fixes found in the file share audit's template. Data not collected on Findings lists each tenant's latest run, as its page says, not every run. Checks to see first follows the severity chosen: with Low chosen it showed nothing. A filter that leaves no check, such as an area with no high-severity check, says "No check matches the filters." rather than that every check was skipped. A report with no datasets no longer adds a blank row. Each page keeps its own slicers and tiles: a slicer set on Overview no longer narrows Findings. Regression tests for each. No audit changes. |
| 1.6.5 | 2026-12-30 | Power BI template fixes. A status tile that is chosen, pointed at or pressed keeps its own colour and dark text, so it stays readable in the dark theme. A run where nothing passed draws its pass rate at 0% instead of leaving a gap, and the line charts leave a little room below 0 (and above 100%), so those points aren't cut in half. Every table and chart that has nothing to show says why, such as no reports loaded, no run matching the filters or no check with the status chosen. A click in a table filters Checks by area and the Findings ring, rather than only dimming their bars. Regression tests for each. No audit changes. |
| 1.6.4 | 2026-12-28 | Power BI template fix: a click on a row or bar in Overview's latest-run visuals (checks by area, the tenant table, checks to see first) no longer cuts the pass rate trend to one or two dates; slicers still narrow it. On Finding detail, choosing an older run in the history shows that run's result and findings, which stayed empty before. The README's Power BI screenshot is retaken from the current template, so its tiles count the latest runs. No audit changes. |
| 1.6.3 | 2026-12-28 | Power BI template fixes. The status tiles count each tenant's latest run, not every run. Choosing the Pass or Skipped tile no longer empties the Overview and Findings lists and charts: they show the checks with the statuses chosen. A click on a pass rate point no longer filters the rest of Overview. Finding detail shows the check's result in every run, not only the run of the row it was opened from. Checks to see first lists only checks that occur in a tenant. Tables fit their cards without scrolling sideways, and the area bar counts are white inside the bars. Regression tests for each. The README shows the Awesome PowerShell Modules badge. No audit changes. |
| 1.6.2 | 2026-12-27 | The README screenshot of the HTML report is retaken from the current version, so it shows all 55 checks and the result tiles that filter them. No audit changes. |
| 1.6.1 | 2026-12-27 | The Release carries the dark template, `EntraAccessAudit-Dark.pbit`, beside the light one. No audit changes. |
| 1.6.0 | 2026-12-27 | The Power BI template has a new look, shared by the audit tools. Every page opens with a navy title band: the title in white over a short line saying what the page reads, the page tabs and the Fails only and Reset filters buttons as pills, and on Overview and Findings the status tiles, each filled with its own bright colour. The slicers sit under the band. Cards have rounded corners, a thin border and a tinted title strip, and big numbers are bold. The status colours change with it (Fail crimson, Warn amber, Error violet, Pass green, Skipped slate), still at least 4.5:1 on cards and rows in both themes, and the HTML report uses the same ones. No audit changes. |
| 1.5.0 | 2026-12-14 | The Power BI template takes the design shared by the audit tools. A light theme (a dark one ships beside it in `powerbi/themes`), status tiles with the count and share of each result that filter the page, and a reset tile that appears while a slicer is on. Run date, Tenant, Area, Severity and Status slicers, synced across pages. Overview adds a pass rate by run date (Pass out of Pass, Fail, Warn and Error) and the high-severity checks not passing; Findings lists the checks to act on, with a Finding detail button to a new Finding detail page (Overview has one too): the check's result and findings on each tenant's latest run, and its result in every run. Fails only bookmarks and Reset filters buttons. Every result shows a glyph and its name, so colour is never the only cue. The HTML report uses the same colours. No audit changes. |
| 1.4.1 | 2026-12-14 | The HTML report's result tiles are filters. Choose Fail, Warn, Pass, Skipped or Error to show only those checks, with areas that have none hidden; the first tile, All checks, reads Show all while a filter is on and clears it. A tile with a count of 0 isn't clickable. The page still has no script: the tiles are hidden radio buttons and CSS `:has()`, and a browser without `:has()` shows every check. No audit changes. The summary that the test and lint scripts end with prints one blank line after the closing RESULT bar, and the next script's first edition header adds none, so test and lint summaries are spaced the same. The ASCII test skips `out/`, the gitignored module build, which failed it on a PC with a leftover Gallery build. |
| 1.4.0 | 2026-12-02 | Now with 55 checks. New Devices area: DEV-01 stale devices, DEV-02 MFA to join or register a device (from the device settings or a Conditional Access policy on Register or join devices), DEV-03 local administrators on Entra-joined devices, DEV-04 Windows LAPS, DEV-05 users who can read their own devices' BitLocker keys. New scope `Device.Read.All` for the device list; the device registration settings and the BitLocker setting are read with `Policy.Read.All` (an app needs `Policy.Read.DeviceConfiguration` for the registration settings). Snapshot schema 10; on older snapshots DEV-01 to DEV-05 are Skipped. |
| 1.3.1 | 2026-12-01 | Break-glass alerts, from a lab deploy test: the rules no longer resolve automatically, so they don't send a Resolved email after each alert, and a real repeat isn't held back until the first alert resolves. `bg-ga-assignment-change` keeps only the completed row of a PIM change, so one change sends one email, not three; a PIM role that ends on schedule sends none. Redeploy the template to update existing rules. No audit changes. |
| 1.3.0 | 2026-12-01 | Now with 50 checks: deeper Conditional Access. CA-06 phishing-resistant MFA for administrators, judging a custom authentication strength by the methods it allows. CA-07 device code flow blocked. CA-08 sign-in frequency for administrators. CA-09 policies that name deleted users, groups or roles. CA-10 risk-based policies (P2; Skipped without it). CA-11 high-impact apps, such as Azure management and the admin portals, excluded from policies. No new scope: the authentication strengths are read with `Policy.Read.All`. Snapshot schema 9; on older snapshots CA-06 knows only Microsoft's built-in phishing-resistant strength, and says so for a custom one. |
| 1.2.1 | 2026-11-30 | Break-glass alerts: `bg-signin`'s results show `SignInTime`, when the sign-in happened, from `CreatedDateTime`, and `Ingested`, when it reached the workspace, because in a lab drill some results (50074, 50140) were logged 20 to 40 minutes after the sign-in. The monitoring README says so, and that a check Azure runs late can send a second email for the same row, with a different Alert ID; muting repeats would hide a real second sign-in, so the templates accept it. The test steps no longer blame a leftover private window for a late sign-in email, which was the drill's own row logged late, and say how to tell the two apart. No changes to the audit. |
| 1.2.0 | 2026-11-30 | TEN-06 confirms a break-glass test sign-in from the sign-in log too, not only from `signInActivity`, which in a live drill took more than a day to show a sign-in. The collector reads each listed break-glass account's latest sign-in and latest successful sign-in, keeping only the date, app and result. When the log shows a success `signInActivity` hasn't caught up with, the summary says so. Warnings say "no sign-in recorded by Microsoft Graph" rather than "never tested", and no longer promise 24 hours. No new scope: the sign-in log is read with `AuditLog.Read.All`, and needs P1 or P2. Snapshot schema 8; on older snapshots TEN-06 says the sign-in log wasn't collected. |
| 1.1.0 | 2026-11-29 | Break-glass alerts in `monitoring/`: a Bicep template (and the ARM JSON built from it) for an email action group and two Azure Monitor log search alerts, any break-glass sign-in (Sev 0) and any change to or by a break-glass account, its group or a Conditional Access policy (Sev 1), plus an optional alert on any Global Administrator assignment change. The KQL queries, example parameters for the fictional Westmark tenant and a README with prerequisites, cost and test steps. Tests check the template against the queries and that the built JSON is current. |
| 1.0.2 | 2026-11-27 | Fix: TEN-06 counted a failed sign-in attempt as a test of a break-glass account, so an account that had never signed in successfully stopped being flagged once someone tried it. It now counts only a successful sign-in, and says when there were attempts but none succeeded. Found in a live break-glass drill. TEN-06's warnings say Microsoft Graph can take up to 24 hours to show a sign-in (they said a few hours). Regression tests, including one for dates that arrive as DateTime on PowerShell 7. |
| 1.0.1 | 2026-11-25 | Fix: a relative `-OutputPath`, such as `.\Audits`, was resolved against the folder PowerShell started in rather than the current folder, so the reports failed to write ("Could not find a part of the path") or went to the wrong place. Regression tests for the script and the module. |
| 1.0.0 | 2026-11-25 | First public release, and on the PowerShell Gallery as `EntraAccessAudit`: `Install-Module EntraAccessAudit`. Getting started covers the Gallery and GitHub. Dependabot keeps the workflow's GitHub Actions up to date. |
| 0.9.0 | 2026-11-25 | The audit is also a PowerShell module, `EntraAccessAudit`, built by `tools/Build-Module.ps1` for the PowerShell Gallery (published from 1.0.0): `Invoke-EntraAccessAudit` runs the same script with the same parameters and help, and sets `$LASTEXITCODE`. The tests build and import it on both editions, and lint checks the built module. README: The module, Publishing the module. Fix: Unattended runs said to grant seven permissions; there are eight since 0.7.0. |
| 0.8.0 | 2026-11-24 | Power BI template. `EntraAccessAudit.pbit` on the Release, built from the Power BI project in `powerbi/`, reads every JSON report in a folder: an Overview of each tenant's latest run, Trends across runs with a grid of every check by run, and every Finding with the data that wasn't collected. No account needed. The JSON report now names the tenant. README screenshots of the HTML report and the template, from the fictional Westmark tenant. Fix: SVC-03 failed Microsoft Graph Command Line Tools as another organization's app when its service principal showed an owner tenant the audit didn't know; Microsoft's documented app IDs for it and Graph Explorer now count as Microsoft's. |
| 0.7.0 | 2026-11-24 | Now with 44 checks. TEN-07 Entra ID P1 or P2 ending: warns before a trial that is the only source of P1 or P2 ends, so a lab or pilot tenant doesn't find out from a report full of Skipped checks, and fails on one that has expired or been suspended. New `LicenceExpiryDays` setting. New scope `Organization.Read.All`, to read the subscriptions; Global Reader still covers it. Snapshot schema 7; on older snapshots TEN-07 is Skipped. |
| 0.6.0 | 2026-11-23 | Now with 43 checks, from testing two break-glass accounts in a lab tenant. TEN-06 fails a break-glass account that an enforced Conditional Access policy reaches, and warns when one hasn't signed in within 90 days. CA-05 names who an excluded group lets through, and flags a group that isn't role-assignable or has owners, or no longer exists. ROLE-13 privileged roles held by personal or external accounts, such as the personal account that created the tenant. Fix: TEN-01 warned that Microsoft's managed consent policies, the default in a new tenant, were custom. No new scope: the groups are read with `GroupMember.Read.All`, and identities with `User.Read.All`. Snapshot schema 6; on older snapshots, TEN-06 and CA-05 say when a group's members weren't collected, and ROLE-13 reads `#EXT#` in the name. |
| 0.5.1 | 2026-11-16 | The test and lint scripts' summary uses the same layout as the JobSweep and endpoint scan suites: one banner line with the script name, status and counts, the target, run time and PowerShell version on their own lines, and a RESULT bar. The table keeps its Suite and Fixtures columns, and shows Notes only when a row has something to explain. Tests for the summary block added. |
| 0.5.0 | 2026-11-16 | Now with 42 checks. New Tenant settings area: TEN-01 user consent to apps, TEN-02 users who can register apps or create tenants, TEN-03 guest access and invitations, TEN-04 text message and voice call sign-in, TEN-05 cross-tenant defaults, TEN-06 break-glass accounts that would fail in an emergency. ROLE-12 privileged roles assigned outside PIM. Fix: ROLE-09 listed a self-grant made outside PIM twice, because PIM logs it a second time. No new scope: the settings are read with `Policy.Read.All`. Snapshot schema 5; on older snapshots TEN-01 to TEN-05 are Skipped. |
| 0.4.1 | 2026-11-13 | Snapshots keep only the four PIM activation rules ROLE-10 reads, with only the fields it reads, so a live snapshot is about a third of the size. |
| 0.4.0 | 2026-11-13 | Now with 35 checks. ROLE-07 other privileged roles held permanently, ROLE-08 eligible privileged roles that never expire, ROLE-09 roles granted to oneself (from the directory audit log), ROLE-10 weak PIM activation rules (no MFA, too long, no approval for Global and Privileged Role Administrator; new `MaxActivationHours` setting), ROLE-11 owners of groups that hold privileged roles, SVC-05 owners of apps with high-risk access. No new scope: the audit log, PIM settings and owners are read with scopes the audit already has. Snapshot schema 4; on older snapshots ROLE-09 to ROLE-11 and SVC-05 are Skipped. |
| 0.3.1 | 2026-11-13 | Writing the CSV report no longer shows a warning that `-NoTypeInformation` is obsolete on newer PowerShell 7 releases. The parameter is passed only on 5.1, which needs it. The test and lint scripts end with a coloured summary banner, table and RESULT bar that copy as plain text, and still print it, as a failure, when a run stops with an error. |
| 0.3.0 | 2026-11-12 | Now with 29 checks. New Service accounts area: SVC-01 secrets and certificates on enterprise apps, SVC-02 apps in privileged roles, SVC-03 apps from other organizations with high-risk permissions, SVC-04 disabled apps that still hold access. No new scope: service principal credentials, publisher and state are read with `Application.Read.All`. Snapshot schema 3; on older snapshots SVC-01, SVC-03 and SVC-04 are Skipped. The HTML report lists areas in check order, so a new area can't be left out. |
| 0.2.0 | 2026-11-10 | Now with 25 checks. Roles held through a group count for each member, read with the new `GroupMember.Read.All` scope. APP-06 and APP-07 report high-risk delegated permissions consented for every user or by users, read with the new `DelegatedPermissionGrant.Read.All` scope. Snapshot schema 2; schema 1 snapshots still evaluate, with the new checks Skipped. Fixes from the first live run: an empty MFA registration report (a new tenant's, before Microsoft fills it) now skips ROLE-05 and MFA-01 to MFA-03 instead of passing them, and accounts with no registration record make those checks Warn, naming them, instead of being left out. |
| 0.1.0 | 2026-11-10 | First release. Read-only audit on Microsoft Graph with 23 checks across privileged roles, stale accounts, MFA coverage, apps and Conditional Access; HTML, CSV and JSON reports; snapshots evaluated offline with `-FromSnapshot`; app-only sign-in with a certificate; thresholds and break-glass accounts in a local profile. Pester suite on a fictional tenant and a fake Graph, on 5.1 and 7. |

## License

Apache-2.0. See [LICENSE](LICENSE).
