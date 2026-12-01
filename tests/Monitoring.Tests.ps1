# Pester tests for the break-glass alert templates in monitoring/: the Bicep
# file, the ARM JSON built from it, and the KQL queries it reads. They can't
# deploy anything, so they check what a deploy would rely on: the queries are
# the ones in kql/, the email subjects match the dimension order, the JSON is
# built from the current Bicep, and no real tenant's values are in them.

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:Monitoring = Join-Path $Root 'monitoring'
    $script:BicepPath = Join-Path $Monitoring 'bicep/breakglass-alerts.bicep'
    $script:JsonPath = Join-Path $Monitoring 'bicep/breakglass-alerts.json'
    $script:Bicep = [IO.File]::ReadAllText($BicepPath)
    $script:Queries = [ordered]@{
        'bg-signin'            = [IO.File]::ReadAllText((Join-Path $Monitoring 'kql/bg-signin.kql'))
        'bg-config-change'     = [IO.File]::ReadAllText((Join-Path $Monitoring 'kql/bg-config-change.kql'))
        'ga-assignment-change' = [IO.File]::ReadAllText((Join-Path $Monitoring 'kql/ga-assignment-change.kql'))
    }

    function Get-RuleBlock {
        # The text of one scheduledQueryRules resource in the Bicep file.
        param([string]$Symbol)
        $m = [regex]::Match($Bicep, "(?ms)^resource $Symbol 'Microsoft\.Insights/scheduledQueryRules@[^']+'.*?^}")
        if (-not $m.Success) { throw "No resource $Symbol in the Bicep file." }
        $m.Value
    }

    function Find-Bicep {
        # The command line for the Bicep CLI, on its own or through the Azure
        # CLI, or nothing. Callers wrap the result in @(...).
        $bicep = Get-Command bicep -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($bicep) { return $bicep.Source }
        $az = Get-Command az -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($az) {
            & $az.Source bicep version *> $null
            if ($LASTEXITCODE -eq 0) { return $az.Source, 'bicep' }
            Write-Verbose 'The Azure CLI is installed, but its Bicep isn''t.'
        }
    }

    $script:Rules = [ordered]@{
        signInRule       = @{ Name = 'signin'; Query = 'bg-signin'; Severity = 0; Dimensions = @('Kind', 'ResultType', 'UserPrincipalName') }
        configChangeRule = @{ Name = 'config-change'; Query = 'bg-config-change'; Severity = 1; Dimensions = @('Initiator', 'OperationName', 'Target') }
        gaAssignmentRule = @{ Name = 'ga-assignment-change'; Query = 'ga-assignment-change'; Severity = 1; Dimensions = @('Initiator', 'Member', 'OperationName') }
    }
}

Describe 'Break-glass alert queries' {
    It 'keeps only rows ingested in the last 5 minutes, so a check that runs on time counts a row once' {
        foreach ($name in $Queries.Keys) {
            $Queries[$name] | Should -Match '(?m)^\| where ingestion_time\(\) > ago\(5m\)$' -Because $name
        }
    }

    It 'returns a column for every dimension a rule splits on' {
        foreach ($r in $Rules.Values) {
            $q = $Queries[$r.Query]
            foreach ($d in $r.Dimensions) {
                $q | Should -Match "(?m)\b$d\b" -Because "$($r.Query) splits on $d"
            }
        }
    }

    It 'reports when a sign-in happened, not when it was logged' {
        # Regression from the lab: some results were logged 20 to 40 minutes
        # after the sign-in, and TimeGenerated was read as the sign-in time.
        $Queries['bg-signin'] | Should -Match '(?m)^\| project SignInTime = todatetime\(CreatedDateTime\), Ingested = ingestion_time\(\),'
    }

    It 'leaves the account IDs as placeholders for the template to fill in' {
        $Queries['bg-signin'] | Should -Match 'dynamic\(\[__BREAK_GLASS_OBJECT_IDS__\]\)'
        $Queries['bg-config-change'] | Should -Match 'dynamic\(\[__WATCHED_OBJECT_IDS__\]\)'
    }

    It 'falls back to the UPN and then the ID for the target of a change, since a user update has no display name' {
        # Regression from the lab: Target was empty for a user's job title edit.
        $Queries['bg-config-change'] | Should -Match 'Target = coalesce\(tostring\(TargetResources\[0\]\.displayName\), tostring\(TargetResources\[0\]\.userPrincipalName\), tostring\(TargetResources\[0\]\.id\)\)'
    }

    It 'finds Global Administrator by its name or its template ID' {
        $Queries['ga-assignment-change'] | Should -Match '"62e90394-69f5-4237-9190-012177145e10"'
        $Queries['ga-assignment-change'] | Should -Match '"Global Administrator"'
    }

    It 'keeps one row for a Global Administrator change made in PIM' {
        # Regression from the lab deploy test: one PIM add sent three emails,
        # for the requested row, the completed row and MS-PIM's directory change.
        $Queries['ga-assignment-change'] | Should -Match '(?m)^\| where OperationName !has "requested"$'
        $Queries['ga-assignment-change'] | Should -Match '(?m)^\| where tostring\(InitiatedBy\.app\.displayName\) != "MS-PIM"$'
    }

}

Describe 'Break-glass alert template' {
    It 'reads each query from kql/ and fills in its placeholder' {
        $Bicep | Should -Match "replace\(loadTextContent\('\.\./kql/bg-signin\.kql'\), '__BREAK_GLASS_OBJECT_IDS__', quotedBreakGlassIds\)"
        $Bicep | Should -Match "replace\(loadTextContent\('\.\./kql/bg-config-change\.kql'\), '__WATCHED_OBJECT_IDS__', watchedIds\)"
        $Bicep | Should -Match "loadTextContent\('\.\./kql/ga-assignment-change\.kql'\)"
    }

    It 'uses an alert rule API that supports a custom email subject' {
        $versions = @([regex]::Matches($Bicep, "Microsoft\.Insights/scheduledQueryRules@(\d{4}-\d{2}-\d{2})") | ForEach-Object { $_.Groups[1].Value })
        $versions.Count | Should -Be 3
        foreach ($v in $versions) { $v | Should -BeGreaterOrEqual '2023-12-01' }
    }

    It 'gives each rule its severity, timing and query, and no automatic resolve' {
        # Regression from the lab deploy test: stateful rules sent a Resolved
        # email with the same subject, and hold back a repeat until resolved.
        foreach ($symbol in $Rules.Keys) {
            $r = $Rules[$symbol]
            $block = Get-RuleBlock $symbol
            $block | Should -Match "name: '\`$\{ruleNamePrefix\}-$($r.Name)'" -Because $symbol
            $block | Should -Match "(?m)^\s*severity: $($r.Severity)$" -Because $symbol
            $block | Should -Match 'evaluationFrequency: timing\.evaluationFrequency' -Because $symbol
            $block | Should -Match 'windowSize: timing\.windowSize' -Because $symbol
            $block | Should -Match '(?m)^\s*autoMitigate: false$' -Because $symbol
            $block | Should -Match "timeAggregation: 'Count'" -Because $symbol
        }
        $Bicep | Should -Match "evaluationFrequency: 'PT5M'"
        $Bicep | Should -Match "windowSize: 'PT1H'"
    }

    It 'splits each rule on three dimensions, in alphabetical order to match the email subject' {
        foreach ($symbol in $Rules.Keys) {
            $block = Get-RuleBlock $symbol
            $m = [regex]::Match($block, "(?s)dimensions: dimensions\(\[(.*?)\]\)")
            $m.Success | Should -BeTrue -Because $symbol
            $names = @([regex]::Matches($m.Groups[1].Value, "'(\w+)'") | ForEach-Object { $_.Groups[1].Value })
            $names | Should -Be $Rules[$symbol].Dimensions -Because $symbol
            $names | Should -Be @($names | Sort-Object) -Because "$symbol's subject reads the values in alphabetical order"
        }
    }

    It 'never splits on a value with many distinct values, which sends an email for each and is charged for each' {
        foreach ($symbol in $Rules.Keys) {
            foreach ($d in $Rules[$symbol].Dimensions) {
                $d | Should -Not -BeIn @('AppDisplayName', 'IPAddress', 'TimeGenerated', 'UserId', 'CorrelationId', 'ResultDescription') -Because $symbol
            }
        }
    }

    It 'puts the three dimension values and the optional prefix in every email subject' {
        $Bicep | Should -Match ([regex]::Escape("var subjectValues = '\`${data.alertContext.condition.allOf[0].dimensions[0].value} | \`${data.alertContext.condition.allOf[0].dimensions[1].value} | \`${data.alertContext.condition.allOf[0].dimensions[2].value}'"))
        foreach ($symbol in $Rules.Keys) {
            Get-RuleBlock $symbol | Should -Match "'Email\.Subject': '\`$\{subjectPrefix\}[^']+: \`$\{subjectValues\}'" -Because $symbol
        }
        $Bicep | Should -Match "param subjectPrefix string = ''"
    }

    It 'deploys the Global Administrator rule only when asked' {
        $Bicep | Should -Match "resource gaAssignmentRule '[^']+' = if \(enableGaAssignmentAlert\)"
        $Bicep | Should -Match 'param enableGaAssignmentAlert bool = false'
    }

    It 'has no default for the values that identify a tenant' {
        foreach ($p in 'workspaceResourceId', 'breakGlassObjectIds', 'notificationEmails') {
            $Bicep | Should -Match "(?m)^param $p (string|array)$" -Because $p
        }
        $Bicep | Should -Match "(?m)^param emergencyAccessGroupId string = ''$"
    }
}

Describe 'Built ARM template' {
    It 'is in the repository' {
        Test-Path -LiteralPath $JsonPath -PathType Leaf | Should -BeTrue
    }

    It 'holds the current queries, so it was built after the last change to kql/' {
        $json = [IO.File]::ReadAllText($JsonPath) | ConvertFrom-Json
        $text = ($json.resources | ConvertTo-Json -Depth 30 -Compress) + ($json.variables | ConvertTo-Json -Depth 30 -Compress)
        foreach ($name in $Queries.Keys) {
            $query = $Queries[$name] -replace "`r`n", "`n"
            # A query the template edits sits in an ARM string expression,
            # which doubles its single quotes; one used as is doesn't.
            $found = foreach ($form in $query, ($query -replace "'", "''")) {
                $text.Contains((($form | ConvertTo-Json -Compress).Trim('"')))
            }
            $found | Should -Contain $true -Because "$name.kql isn't in the built template; run bicep build"
        }
    }

    It 'builds every rule without an automatic resolve' {
        $json = [IO.File]::ReadAllText($JsonPath) | ConvertFrom-Json
        # Symbolic-name resources: an object keyed by the Bicep symbol, not an array.
        $rules = @($json.resources.PSObject.Properties | ForEach-Object Value | Where-Object type -eq 'Microsoft.Insights/scheduledQueryRules')
        $rules.Count | Should -Be 3
        foreach ($rule in $rules) { $rule.properties.autoMitigate | Should -Be $false -Because $rule.name }
    }

    It 'matches what the Bicep file builds today' {
        # Wrapped: a one-item array unwraps on return, and $cli[0] would be 'C'.
        $cli = @(Find-Bicep)
        if ($cli.Count -eq 0) {
            Set-ItResult -Skipped -Because 'neither the Bicep CLI nor the Azure CLI with Bicep is installed'
            return
        }
        $out = Join-Path ([IO.Path]::GetTempPath()) "breakglass-alerts-$([guid]::NewGuid().ToString('N')).json"
        try {
            $exe = $cli[0]
            $buildArgs = @($cli | Select-Object -Skip 1) + @('build', $BicepPath, '--outfile', $out)
            & $exe @buildArgs 2>&1 | Write-Verbose
            $LASTEXITCODE | Should -Be 0
            $built = [IO.File]::ReadAllText($out) | ConvertFrom-Json
            $kept = [IO.File]::ReadAllText($JsonPath) | ConvertFrom-Json
            # The generator's version and hash differ from one Bicep release to the next.
            foreach ($t in $built, $kept) { $t.metadata.PSObject.Properties.Remove('_generator') }
            ($kept | ConvertTo-Json -Depth 40 -Compress) | Should -Be ($built | ConvertTo-Json -Depth 40 -Compress)
        } finally {
            Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Break-glass alert privacy' {
    It 'uses only fictional IDs and addresses, apart from Global Administrator''s template ID' {
        $files = @(Get-ChildItem -LiteralPath $Monitoring -Recurse -File | Where-Object { $_.Name -notlike '*.local*' })
        $files.Count | Should -BeGreaterThan 5
        foreach ($f in $files) {
            $text = [IO.File]::ReadAllText($f.FullName)
            foreach ($g in @([regex]::Matches($text, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}') | ForEach-Object Value | Sort-Object -Unique)) {
                ($g -like '00000000-0000-4000-8000-*' -or $g -eq '62e90394-69f5-4237-9190-012177145e10') | Should -BeTrue -Because "$($f.Name): $g"
            }
            foreach ($d in @([regex]::Matches($text, '[\w.-]@([\w-]+(?:\.[\w-]+)+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)) {
                $d | Should -Be 'westmark.example' -Because $f.Name
            }
        }
    }

    It 'ignores local parameter files, but not the example' {
        $ignore = [IO.File]::ReadAllText((Join-Path $Root '.gitignore'))
        $ignore | Should -Match ([regex]::Escape('*.local*.bicepparam'))
        Test-Path -LiteralPath (Join-Path $Monitoring 'bicep/breakglass-alerts.example.bicepparam') -PathType Leaf | Should -BeTrue
    }
}
