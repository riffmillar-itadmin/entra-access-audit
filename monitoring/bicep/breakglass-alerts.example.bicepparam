// Example parameters for the fictional Westmark tenant. Copy this file to
// breakglass-alerts.local.bicepparam (gitignored), put in your own values and
// deploy with:
//   az deployment group create --resource-group <rg> --template-file breakglass-alerts.bicep --parameters breakglass-alerts.local.bicepparam
using './breakglass-alerts.bicep'

param workspaceResourceId = '/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/rg-monitoring/providers/Microsoft.OperationalInsights/workspaces/law-westmark'
param breakGlassObjectIds = [
  '00000000-0000-4000-8000-000000000101'
  '00000000-0000-4000-8000-000000000102'
]
param emergencyAccessGroupId = '00000000-0000-4000-8000-000000000103'
param notificationEmails = [
  'security-alerts@westmark.example'
]
param subjectPrefix = ''
param enableGaAssignmentAlert = false
