# Break-glass alerts

The audit checks once a run that your break-glass accounts are ready (TEN-06).
These alerts cover the time in between: they email you within minutes when a
break-glass account signs in, or when someone changes one. Microsoft
recommends both for emergency access accounts.

They're Azure Monitor log search alerts on a Log Analytics workspace that
receives Entra ID's logs. The audit doesn't need them, and doesn't deploy or
read them.

| Rule | Severity | Fires on |
| --- | --- | --- |
| `bg-signin` | 0 (Critical) | Any sign-in by a break-glass account: interactive or not, successful or failed. |
| `bg-config-change` | 1 (Error) | A change to a break-glass account or the emergency access group, a change made by a break-glass account, or any Conditional Access policy change. |
| `bg-ga-assignment-change` | 1 (Error) | Optional, off by default. Any account added to or removed from Global Administrator, directly or through PIM. `bg-config-change` misses this for an account that isn't a break-glass account. |

## Files

| File | What it is |
| --- | --- |
| `bicep/breakglass-alerts.bicep` | The action group and the rules. The queries come from `kql/` when it's built. |
| `bicep/breakglass-alerts.json` | The same template built as ARM JSON, for the portal's **Deploy a custom template**. |
| `bicep/breakglass-alerts.example.bicepparam` | Example parameters for the fictional Westmark tenant. |
| `kql/*.kql` | The queries, one per rule, for reading or running by hand. |

## Prerequisites

- **Entra ID P1 or P2.** Sign-in logs can be exported only with a P1 or P2
  licence. Without one, `bg-signin` goes quiet without an error, so check that
  rows still arrive (see [Test the alerts](#test-the-alerts)) after any licence
  change.
- **An Entra diagnostic setting** that sends `SignInLogs`,
  `NonInteractiveUserSignInLogs` and `AuditLogs` to the workspace. Setting it
  up needs at least Security Administrator in Entra ID.
- **An Azure subscription and resource group** for the rules and the action
  group, with Contributor on that resource group and read access to the
  workspace.
- **The object IDs** of the break-glass accounts and, if you use one, the
  group that holds them.

## Deploy

Copy the example parameters to `breakglass-alerts.local.bicepparam`, which git
ignores, and fill in your values:

| Parameter | Value |
| --- | --- |
| `workspaceResourceId` | The workspace's resource ID: `/subscriptions/.../workspaces/<name>`. |
| `breakGlassObjectIds` | The break-glass accounts' object IDs. |
| `emergencyAccessGroupId` | The group's object ID, or leave it empty. |
| `notificationEmails` | Where the emails go. Use a list someone reads at any hour, not only one person's inbox. |
| `subjectPrefix` | Text before every subject, such as `[LAB] `. Empty by default. |
| `enableGaAssignmentAlert` | `true` to add `bg-ga-assignment-change`. |
| `location`, `actionGroupName`, `actionGroupShortName`, `ruleNamePrefix` | Optional. |

Then deploy with the Azure CLI:

```powershell
az deployment group create --resource-group <resource group> --template-file monitoring\bicep\breakglass-alerts.bicep --parameters monitoring\bicep\breakglass-alerts.local.bicepparam
```

Or, in the portal, open **Deploy a custom template**, load
`bicep/breakglass-alerts.json` and enter the same values.

To update rules deployed from an earlier version, deploy again with the same
names. The rules and the action group are updated in place.

## What the emails say

Each rule is split by three dimensions, so each distinct combination of
values gets its own alert and email. The subject shows the three values, in
alphabetical order of the dimension's name, because that's the order the alert
payload gives them:

| Rule | Subject |
| --- | --- |
| `bg-signin` | `CRITICAL: Break-glass sign-in: <Kind> \| <ResultType> \| <UserPrincipalName>` |
| `bg-config-change` | `Break-glass configuration change: <Initiator> \| <OperationName> \| <Target>` |
| `bg-ga-assignment-change` | `Global Administrator assignment change: <Initiator> \| <Member> \| <OperationName>` |

A `ResultType` of 0 is a successful sign-in; anything else is a failure or an
interrupt, such as 50074 (strong authentication required).

Only these dimensions are used. Splitting on an IP address, app, time or ID
would send one email per value, and each split is charged as a separate time
series. Custom properties aren't included in emails, so the subject is the
place for the details.

## Timing and repeats

- **About 5 minutes from event to email**, as tested: the rules run every
  5 minutes, and log ingestion adds a few minutes.
- **Some sign-in results arrive late.** Entra ID logs some results 20 to
  40 minutes after the sign-in (in testing, 50074 and 50140), so their email
  comes that late and can look like a new sign-in. The query results show
  `SignInTime`, when the sign-in happened, beside `Ingested`, when the row
  reached the workspace. Read `SignInTime`, not `TimeGenerated`, as the time
  of the sign-in.
- **Usually one email per event.** A query keeps only rows ingested in the
  last 5 minutes, although its window is an hour, so a row isn't counted
  twice by checks that run on time. Azure sometimes runs a check late, and
  the 5 minutes count from when the query runs, so a late check and the next
  one can both match a row. That sends two emails with different Alert IDs,
  for evaluation windows 5 minutes apart. In testing it happened with a row
  logged 30 minutes late. The templates accept the occasional duplicate:
  muting repeats would also hide a real second sign-in.
- **No Resolved emails.** The rules don't resolve automatically
  (`autoMitigate` is false), which makes them stateless: each check that
  finds new rows sends an email, and the alert stays Fired until you close it
  in Azure Monitor. A stateful rule would also send a Resolved email with the
  same subject about 15 minutes later, and wouldn't fire again for the same
  combination of dimension values until then, so a real second sign-in could
  go unreported. Close fired alerts in Azure Monitor once you've looked at
  them; Azure deletes them after 30 days.
- **One PIM change, one email.** A Global Administrator change made in PIM
  writes three audit rows: `... requested` and `... completed` by the person
  who made it, and the directory change by the MS-PIM service.
  `bg-ga-assignment-change` keeps only the `completed` row, so it names the
  person. A PIM role that ends on its own schedule is logged only by MS-PIM,
  so it sends no email.
- **One action can write two audit events.** Revoking a user's sessions, for
  example, writes `Update StsRefreshTokenValidFrom Timestamp` and
  `Update user`, so it sends two `bg-config-change` emails.

## Cost

About $1.50 a month per rule at a 5-minute frequency (the Azure portal's
estimate when tested), plus a small charge for each time series the dimensions
create. Log Analytics charges separately for the logs the diagnostic setting
sends to the workspace.

## Test the alerts

Do this after deploying and after any licence change. Use a separate browser
profile, or a different browser, for the break-glass account, and revoke its
sessions when you're done (step 4), so no session is left signed in.

1. **Sign-in:** make a failed sign-in with a break-glass account, for example
   with a wrong password. Expect one `CRITICAL: Break-glass sign-in` email
   within about 5 to 10 minutes. Each new result for the same account, such
   as 50074 after a failed password, sends its own email.
2. **Configuration change:** make a harmless change to that account, such as
   its job title. Expect one `Break-glass configuration change` email. Revert
   the change, and expect one more.
3. **Global Administrator** (if enabled): give a test account Global
   Administrator and then remove it. Expect one email for each change, PIM or
   not.
4. **Clean up:** revoke the account's sessions (Entra admin center, the user,
   **Revoke sessions**, or `Revoke-MgUserSignInSession`). Expect two more
   `Break-glass configuration change` emails, one for
   `Update StsRefreshTokenValidFrom Timestamp` and one for `Update user`.
5. **Watch for about 40 minutes.** Late results from your test can still send
   emails (see [Timing and repeats](#timing-and-repeats)). Check the
   `SignInTime` in the alert's query results: a sign-in from before you
   revoked the sessions is your test, logged late. One after it means a
   session survived; revoke the sessions again.

To see whether the rows are arriving, run this in the workspace:

```kusto
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1h)
| summarize Rows = count(), Last = max(TimeGenerated) by Type
```
