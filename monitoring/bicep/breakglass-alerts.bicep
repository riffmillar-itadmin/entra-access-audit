// Break-glass alerts for Microsoft Entra ID, on a Log Analytics workspace that
// receives the Entra sign-in and audit logs. Deploys an action group that
// emails, and two or three scheduled log search alert rules:
//   bg-signin             Sev 0  any sign-in by a break-glass account
//   bg-config-change      Sev 1  a change to or by a break-glass account, to
//                                the emergency access group, or to any
//                                Conditional Access policy
//   ga-assignment-change  Sev 1  optional: any Global Administrator
//                                assignment change
// The queries are the files in ../kql, read at build time, so the rules and
// the files can't drift apart. See ../README.md for prerequisites, cost and
// how to test the alerts.
//
// Build the ARM template beside this file after any change:
//   bicep build breakglass-alerts.bicep

targetScope = 'resourceGroup'

@description('Resource ID of the Log Analytics workspace that receives SignInLogs, NonInteractiveUserSignInLogs and AuditLogs from Entra ID.')
param workspaceResourceId string

@description('Object IDs of the break-glass accounts.')
@minLength(1)
param breakGlassObjectIds array

@description('Object ID of the group that holds the break-glass accounts, if there is one. Changes to it raise bg-config-change.')
param emergencyAccessGroupId string = ''

@description('Email addresses the alerts go to.')
@minLength(1)
param notificationEmails array

@description('Region for the alert rules. The workspace region is a good choice.')
param location string = resourceGroup().location

@description('Name of the action group.')
param actionGroupName string = 'ag-break-glass'

@description('Short name of the action group, shown in emails and texts. At most 12 characters.')
@maxLength(12)
param actionGroupShortName string = 'breakglass'

@description('Prefix for the rule names.')
param ruleNamePrefix string = 'bg'

@description('Text put before every email subject, such as "[LAB] ". Empty by default.')
param subjectPrefix string = ''

@description('Also alert on any Global Administrator assignment change, not only changes that touch a break-glass account.')
param enableGaAssignmentAlert bool = false

// '"id1", "id2"' for the queries' dynamic([...]) lists.
var quotedBreakGlassIds = join(map(breakGlassObjectIds, id => '"${id}"'), ', ')
var watchedIds = empty(emergencyAccessGroupId) ? quotedBreakGlassIds : '${quotedBreakGlassIds}, "${emergencyAccessGroupId}"'

var signInQuery = replace(loadTextContent('../kql/bg-signin.kql'), '__BREAK_GLASS_OBJECT_IDS__', quotedBreakGlassIds)
var configChangeQuery = replace(loadTextContent('../kql/bg-config-change.kql'), '__WATCHED_OBJECT_IDS__', watchedIds)
var gaAssignmentQuery = loadTextContent('../kql/ga-assignment-change.kql')

// Evaluated every 5 minutes. Each query keeps only rows ingested in the last
// 5 minutes, although the window is an hour, so an event usually alerts once.
// ago() counts from when the query runs, not from the check's window, so a
// check that Azure runs late can match a row the next check matches too.
var timing = {
  evaluationFrequency: 'PT5M'
  windowSize: 'PT1H'
}

// Split into one alert per value of each dimension. Every value is a separate
// time series, which is charged, so split only on values with few distinct
// values: never on IP addresses, apps, times or IDs. The alert payload lists
// dimensions in alphabetical order of name, whatever the order here, so they
// are listed alphabetically to match the email subjects below.
func dimensions(names array) array => map(names, n => {
  name: n
  operator: 'Include'
  values: [
    '*'
  ]
})

// The first three dimensions' values, in alphabetical order of name.
var subjectValues = '\${data.alertContext.condition.allOf[0].dimensions[0].value} | \${data.alertContext.condition.allOf[0].dimensions[1].value} | \${data.alertContext.condition.allOf[0].dimensions[2].value}'

resource actionGroup 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: actionGroupName
  location: 'global'
  properties: {
    groupShortName: actionGroupShortName
    enabled: true
    emailReceivers: [for (email, i) in notificationEmails: {
      name: 'email-${i + 1}'
      emailAddress: email
      useCommonAlertSchema: true
    }]
  }
}

// Kind | ResultType | UserPrincipalName
resource signInRule 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = {
  name: '${ruleNamePrefix}-signin'
  location: location
  kind: 'LogAlert'
  properties: {
    displayName: '${ruleNamePrefix}-signin'
    description: 'Any sign-in by a break-glass account, interactive or not, successful or not.'
    severity: 0
    enabled: true
    scopes: [
      workspaceResourceId
    ]
    evaluationFrequency: timing.evaluationFrequency
    windowSize: timing.windowSize
    criteria: {
      allOf: [
        {
          query: signInQuery
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          dimensions: dimensions([
            'Kind'
            'ResultType'
            'UserPrincipalName'
          ])
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: false
    actions: {
      actionGroups: [
        actionGroup.id
      ]
      actionProperties: {
        'Email.Subject': '${subjectPrefix}CRITICAL: Break-glass sign-in: ${subjectValues}'
      }
    }
  }
}

// Initiator | OperationName | Target
resource configChangeRule 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = {
  name: '${ruleNamePrefix}-config-change'
  location: location
  kind: 'LogAlert'
  properties: {
    displayName: '${ruleNamePrefix}-config-change'
    description: 'A change to or by a break-glass account, to the emergency access group, or to any Conditional Access policy.'
    severity: 1
    enabled: true
    scopes: [
      workspaceResourceId
    ]
    evaluationFrequency: timing.evaluationFrequency
    windowSize: timing.windowSize
    criteria: {
      allOf: [
        {
          query: configChangeQuery
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          dimensions: dimensions([
            'Initiator'
            'OperationName'
            'Target'
          ])
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: false
    actions: {
      actionGroups: [
        actionGroup.id
      ]
      actionProperties: {
        'Email.Subject': '${subjectPrefix}Break-glass configuration change: ${subjectValues}'
      }
    }
  }
}

// Initiator | Member | OperationName
resource gaAssignmentRule 'Microsoft.Insights/scheduledQueryRules@2023-12-01' = if (enableGaAssignmentAlert) {
  name: '${ruleNamePrefix}-ga-assignment-change'
  location: location
  kind: 'LogAlert'
  properties: {
    displayName: '${ruleNamePrefix}-ga-assignment-change'
    description: 'Any account added to or removed from Global Administrator, directly or through PIM.'
    severity: 1
    enabled: true
    scopes: [
      workspaceResourceId
    ]
    evaluationFrequency: timing.evaluationFrequency
    windowSize: timing.windowSize
    criteria: {
      allOf: [
        {
          query: gaAssignmentQuery
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          dimensions: dimensions([
            'Initiator'
            'Member'
            'OperationName'
          ])
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: false
    actions: {
      actionGroups: [
        actionGroup.id
      ]
      actionProperties: {
        'Email.Subject': '${subjectPrefix}Global Administrator assignment change: ${subjectValues}'
      }
    }
  }
}

output actionGroupId string = actionGroup.id
output ruleIds array = concat([
  signInRule.id
  configChangeRule.id
], enableGaAssignmentAlert ? [
  resourceId('Microsoft.Insights/scheduledQueryRules', '${ruleNamePrefix}-ga-assignment-change')
] : [])
