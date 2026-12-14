# Pester tests for the reports, the exit code, the thresholds file and the
# script run end to end on the Westmark fixture.

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:ScriptPath = Join-Path $Root 'Invoke-EntraAccessAudit.ps1'
    . $ScriptPath
    $script:FixturePath = Join-Path $PSScriptRoot 'fixtures/westmark.snapshot.json'
    $script:ProfileFixture = Join-Path $PSScriptRoot 'fixtures/westmark.psd1'
    $script:Westmark = Get-AuditProfile -Path $ProfileFixture
    # The edition running the tests, to run the script in a child process.
    $script:Exe = (Get-Process -Id $PID).Path
}

Describe 'Write-AuditReport' {
    BeforeAll {
        $script:Snapshot = Read-Snapshot -Path $FixturePath
        $script:Results = @(Invoke-AuditCheck -Snapshot $Snapshot -AuditProfile $Westmark)
        $script:Out = Join-Path $TestDrive 'reports'
        $script:Files = @(Write-AuditReport -Results $Results -Snapshot $Snapshot -AuditProfile $Westmark -Path $Out -WarningVariable script:ReportWarnings -WarningAction SilentlyContinue)
    }

    It 'writes the reports without a warning' {
        # Regression: PowerShell 7.7 warned that -NoTypeInformation is obsolete.
        @($ReportWarnings) | Should -HaveCount 0
    }

    It 'writes the HTML, CSV and JSON reports, named by collection time' {
        @($Files | ForEach-Object { Split-Path $_ -Leaf }) | Should -Be @(
            'entra-access-audit-20261101T120000Z.html', 'entra-access-audit-20261101T120000Z.csv', 'entra-access-audit-20261101T120000Z.json')
        foreach ($f in $Files) { Test-Path -LiteralPath $f | Should -BeTrue }
    }

    It 'writes one CSV row per finding, and one for each check without findings' {
        $rows = @(Import-Csv -LiteralPath $Files[1])
        $expected = 0
        foreach ($r in $Results) { $expected += [math]::Max(1, @($r.Findings).Count) }
        $rows.Count | Should -Be $expected
        @($rows | Where-Object CheckId -eq 'STALE-01').Subject | Should -Be 'jo.park@westmark.example'
        @($rows | Where-Object CheckId -eq 'CA-02').Subject | Should -Be ''
    }

    It 'writes JSON with the counts, dataset status and every result' {
        $text = [IO.File]::ReadAllText($Files[2])
        # Checked in the text: PowerShell 7's ConvertFrom-Json would turn it into a DateTime.
        $text | Should -Match '"CollectedAt":\s*"2026-11-01T12:00:00Z"'
        $json = $text | ConvertFrom-Json
        $json.Version | Should -Be $EntraAccessAuditVersion
        $json.Tool | Should -Be 'entra-access-audit'
        # The Power BI template tells tenants apart by this.
        $json.TenantId | Should -Be '00000000-0000-4000-8000-000000000999'
        $json.Counts.Fail | Should -Be @($Results | Where-Object Status -eq 'Fail').Count
        $json.Datasets.Users.Status | Should -Be 'Collected'
        @($json.Results).Count | Should -Be $AuditChecks.Count
        @($json.Thresholds.BreakGlassAccounts) | Should -Be @('bg.one@westmark.example', 'bg.two@westmark.example')
    }

    It 'writes an HTML page with every check and no script or external file' {
        $html = [IO.File]::ReadAllText($Files[0])
        foreach ($c in $AuditChecks) { $html | Should -Match ([regex]::Escape("<b>$($c.Id)</b>")) }
        $html | Should -Not -Match '<script'
        $html | Should -Not -Match '(src|href)="https?:'
        $html | Should -Match 'prefers-color-scheme: dark'
    }

    It 'escapes names in the HTML' {
        $s = Read-Snapshot -Path $FixturePath
        @($s.Datasets.Applications.Items | Where-Object displayName -eq 'Westmark Payroll Connector')[0].displayName = '<img src=x onerror=alert(1)>'
        $r = @(Invoke-AuditCheck -Snapshot $s -AuditProfile $Westmark)
        $html = ConvertTo-AuditHtml -Results $r -Snapshot $s -AuditProfile $Westmark
        $html | Should -Not -Match '<img'
        $html | Should -Match '&lt;img src=x onerror=alert\(1\)&gt;'
    }
}

Describe 'Write-AuditReport with a relative path' {
    It 'writes under PowerShell''s current folder, not the process''s' {
        # Regression: a relative -OutputPath went to the folder PowerShell
        # started in, and failed when no such folder existed there.
        $here = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $other = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $null = New-Item -ItemType Directory -Path $here, $other
        $snapshot = Read-Snapshot -Path (Join-Path $PSScriptRoot 'fixtures/westmark.snapshot.json')
        $westmark = Get-AuditProfile -Path (Join-Path $PSScriptRoot 'fixtures/westmark.psd1')
        $results = @(Invoke-AuditCheck -Snapshot $snapshot -AuditProfile $westmark)
        $saved = [Environment]::CurrentDirectory
        Push-Location -LiteralPath $here
        try {
            [Environment]::CurrentDirectory = $other
            $files = @(Write-AuditReport -Results $results -Snapshot $snapshot -AuditProfile $westmark -Path (Join-Path '.' 'nested') -WarningAction SilentlyContinue)
        } finally {
            [Environment]::CurrentDirectory = $saved
            Pop-Location
        }
        $files.Count | Should -Be 3
        foreach ($f in $files) { [IO.Path]::IsPathRooted("$f") | Should -BeTrue -Because "$f" }
        @(Get-ChildItem -LiteralPath (Join-Path $here 'nested')).Count | Should -Be 3
        Test-Path -LiteralPath (Join-Path $other 'nested') | Should -BeFalse
    }
}

Describe 'Get-AuditExitCode' {
    BeforeAll {
        function Get-Code {
            param($Snapshot)
            Get-AuditExitCode -Results @(Invoke-AuditCheck -Snapshot $Snapshot -AuditProfile $Westmark) -Snapshot $Snapshot
        }
    }

    It 'is 1 when a check fails' {
        Get-Code (Read-Snapshot -Path $FixturePath) | Should -Be 1
    }

    It 'is 2 when a dataset was denied, even though licensing gaps are not' {
        $s = Read-Snapshot -Path $FixturePath
        $s.Datasets.RoleEligibility.Status = 'NotLicensed'
        Get-Code $s | Should -Be 1
        $s.Datasets.ConditionalAccess.Status = 'Denied'
        Get-Code $s | Should -Be 2
    }

    It 'is 2 when a check errors' {
        $s = Read-Snapshot -Path $FixturePath
        $s.Datasets.Applications.Items[0].passwordCredentials[0].endDateTime = 'not a date'
        Get-Code $s | Should -Be 2
    }

    It 'is 0 with nothing failed' {
        $results = @([pscustomobject]@{ Status = 'Pass' }, [pscustomobject]@{ Status = 'Warn' }, [pscustomobject]@{ Status = 'Skipped' })
        Get-AuditExitCode -Results $results -Snapshot (Read-Snapshot -Path $FixturePath) | Should -Be 0
    }
}

Describe 'Get-AuditProfile' {
    It 'matches the defaults with no file, and with the example file' {
        $defaults = Get-AuditProfile
        $example = Get-AuditProfile -Path (Join-Path $Root 'EntraAccessAudit.example.psd1')
        foreach ($k in $defaults.Keys) { @($example[$k]) | Should -Be @($defaults[$k]) -Because $k }
        @($example.Keys) | Should -Be @($defaults.Keys)
    }

    It 'stops on a setting it does not know' {
        $f = Join-Path $TestDrive 'typo.psd1'
        Set-Content -LiteralPath $f -Value "@{ StaleDay = 30 }"
        { Get-AuditProfile -Path $f } | Should -Throw "*unknown setting 'StaleDay'*"
    }

    It 'stops on a number that is not a whole number' {
        $f = Join-Path $TestDrive 'bad.psd1'
        Set-Content -LiteralPath $f -Value "@{ StaleDays = 'ninety' }"
        { Get-AuditProfile -Path $f } | Should -Throw '*whole number*'
    }

    It 'stops when MinGlobalAdmins is above MaxGlobalAdmins' {
        $f = Join-Path $TestDrive 'minmax.psd1'
        Set-Content -LiteralPath $f -Value "@{ MinGlobalAdmins = 5; MaxGlobalAdmins = 3 }"
        { Get-AuditProfile -Path $f } | Should -Throw '*MinGlobalAdmins*'
    }

    It 'keeps a one-item list as a list' {
        , $Westmark.BreakGlassAccounts | Should -BeOfType [object[]]
        $f = Join-Path $TestDrive 'one.psd1'
        Set-Content -LiteralPath $f -Value "@{ AcceptedApps = 'Westmark Backup' }"
        $p = Get-AuditProfile -Path $f
        , $p.AcceptedApps | Should -BeOfType [object[]]
        $p.AcceptedApps.Count | Should -Be 1
    }
}

Describe 'Read-Snapshot' {
    It 'refuses a snapshot from another schema version' {
        $f = Join-Path $TestDrive 'old.json'
        Set-Content -LiteralPath $f -Value '{"SchemaVersion":0,"Datasets":{}}'
        { Read-Snapshot -Path $f } | Should -Throw '*schema version*'
    }

    It 'refuses a file that does not exist' {
        { Read-Snapshot -Path (Join-Path $TestDrive 'missing.json') } | Should -Throw '*not found*'
    }
}

Describe 'The script, run on the Westmark fixture' {
    It 'writes the reports and exits 1 for the fixture''s failures' {
        $out = Join-Path $TestDrive 'run'
        $log = & $Exe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -FromSnapshot $FixturePath -ProfilePath $ProfileFixture -OutputPath $out *>&1
        $LASTEXITCODE | Should -Be 1 -Because ($log -join "`n")
        @(Get-ChildItem -LiteralPath $out -File).Count | Should -Be 3
        ($log -join "`n") | Should -Match 'Fail 21  Warn 30  Pass 4  Skipped 0  Error 0'
    }

    It 'exits 2 when it cannot start' {
        $null = & $Exe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -FromSnapshot (Join-Path $TestDrive 'missing.json') -OutputPath (Join-Path $TestDrive 'none') *>&1
        $LASTEXITCODE | Should -Be 2
    }
}

Describe 'HTML report filter tiles' {
    # The result tiles filter the check tables with no script: hidden radio
    # buttons and CSS :has(). These pin the markup the CSS depends on.
    BeforeAll {
        $s = Read-Snapshot -Path $FixturePath
        $script:TileResults = @(Invoke-AuditCheck -Snapshot $s -AuditProfile $Westmark)
        $script:TileHtml = ConvertTo-AuditHtml -Results $TileResults -Snapshot $s -AuditProfile $Westmark
        $script:TileCounts = Get-StatusCount $TileResults
    }

    It 'makes each result tile with checks a filter, and a tile with none plain text' {
        foreach ($k in $TileCounts.Keys) {
            if ($TileCounts[$k] -gt 0) {
                $TileHtml | Should -Match ([regex]::Escape("<input type=""radio"" class=""fr fr-st"" name=""st"" id=""st-$k""")) -Because $k
                $TileHtml | Should -Match ([regex]::Escape("<label class=""tile"" for=""st-$k"" title=""Show only $k""><b class=""$k"">$($TileCounts[$k])</b>$k</label>")) -Because $k
                $TileHtml | Should -Match ([regex]::Escape("main:has(#st-$k`:checked) [data-st]:not([data-st=""$k""]){display:none}")) -Because $k
            } else {
                $TileHtml | Should -Not -Match "id=""st-$k""" -Because $k
                $TileHtml | Should -Match ([regex]::Escape("<div class=""tile zero""><b class=""$k"">0</b>$k</div>")) -Because $k
            }
        }
        # The fixture has both kinds, so neither branch passes vacuously.
        @($TileCounts.Values | Where-Object { $_ -gt 0 }).Count | Should -BeGreaterThan 0
        @($TileCounts.Values | Where-Object { $_ -eq 0 }).Count | Should -BeGreaterThan 0
    }

    It 'opens unfiltered, with a reset tile that counts every check and reads Show all while filtered' {
        $TileHtml | Should -Match '<input type="radio" class="fr fr-st" name="st" id="st-all" checked'
        $TileHtml | Should -Match ('<label class="tile reset reset-st" for="st-all"[^>]*><b>{0}</b><span class="ra">All checks</span><span class="rx">Show all</span></label>' -f $TileResults.Count)
        $TileHtml | Should -Match ([regex]::Escape('main:has(.fr-st:not(#st-all):checked) .reset-st .rx{display:inline}'))
        $TileHtml | Should -Match ([regex]::Escape('main:has(.fr-st:not(#st-all):checked) .reset-st .ra{display:none}'))
    }

    It 'tags every check row with its result, and wraps each area so one with no match hides' {
        ([regex]::Matches($TileHtml, '<tr data-st="')).Count | Should -Be $TileResults.Count
        foreach ($r in $TileResults) { $TileHtml | Should -Match ('<tr data-st="{0}"><td><b>{1}</b>' -f $r.Status, [regex]::Escape($r.Id)) -Because $r.Id }
        ([regex]::Matches($TileHtml, '<section class="fg-st">')).Count | Should -Be @($TileResults | ForEach-Object Area | Select-Object -Unique).Count
        $TileHtml | Should -Not -Match '<script'
    }

    It 'makes no filter when every count is 0' {
        $t = ConvertTo-FilterTile -Group 'st' -Counts ([ordered]@{ Fail = 0; Pass = 0 }) -AllLabel 'All checks'
        $t.Html | Should -Not -Match '<label class="tile" for'
        $t.Html | Should -Match '<b>0</b><span class="ra">All checks</span>'
        $t.Css | Should -Not -Match 'data-st='
    }
}
