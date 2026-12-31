# Pester tests for the Power BI project in powerbi\. Power BI Desktop is what
# opens it, so these check what can be checked without it: the files parse,
# every field a visual or filter uses exists in the model, the model reads the
# fields the audit writes to its JSON report, and nothing local is in the files.
#
# Run through ..\Test-EntraAccessAudit.ps1, which pins the Pester version and can
# run both PowerShell editions.

BeforeDiscovery {
    $discoveryRoot = Split-Path $PSScriptRoot -Parent
    # Desktop leaves its own settings in .pbi\localSettings.json; git ignores them.
    $script:JsonFiles = @(Get-ChildItem -LiteralPath (Join-Path $discoveryRoot 'powerbi') -Recurse -File -Force |
        Where-Object { $_.Extension -in '.json', '.pbir', '.pbism', '.pbip', '.platform' -and $_.Name -ne 'localSettings.json' } |
        ForEach-Object {
            $name = $_.FullName.Substring($discoveryRoot.Length + 1)
            $doc = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
            # Desktop writes .pbip, .pbir, .pbism and its layout and editor
            # settings without a $schema. Report definition files always have one.
            $needsSchema = [bool]$doc.PSObject.Properties['$schema'] -or $name -match '[\\/]definition[\\/]'
            @{ Path = $_.FullName; Name = $name; NeedsSchema = $needsSchema }
        })
    $script:SchemaFiles = @($JsonFiles | Where-Object { $_.NeedsSchema })
}

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:Project = Join-Path $Root 'powerbi'
    $script:Model = Join-Path $Project 'EntraAccessAudit.SemanticModel/definition'
    $script:Report = Join-Path $Project 'EntraAccessAudit.Report/definition'
    . (Join-Path $Root 'Invoke-EntraAccessAudit.ps1')

    function ConvertFrom-TmdlName {
        # 'Fail checks' -> Fail checks; 'it''s' -> it's
        param([string]$Name)
        $Name = $Name.Trim()
        if ($Name.StartsWith("'")) { return $Name.Substring(1, $Name.Length - 2).Replace("''", "'") }
        $Name
    }

    function Get-ModelTable {
        # Each table file: its name, column names and measure names.
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $Model 'tables') -Filter '*.tmdl') {
            $lines = [IO.File]::ReadAllLines($file.FullName)
            $name = ConvertFrom-TmdlName (@($lines | Where-Object { $_ -match '^table ' })[0] -replace '^table ', '')
            [pscustomobject]@{
                Name     = $name
                File     = $file.FullName
                Text     = [IO.File]::ReadAllText($file.FullName)
                # A calculated column is `column Name = expression`.
                Columns  = @($lines | Where-Object { $_ -match '^\tcolumn ' } | ForEach-Object { ConvertFrom-TmdlName (($_ -replace '^\tcolumn ', '') -replace '\s*=.*$', '') })
                Measures = @($lines | Where-Object { $_ -match '^\tmeasure ' } | ForEach-Object { ConvertFrom-TmdlName (($_ -replace '^\tmeasure ', '') -replace '\s*=.*$', '') })
            }
        }
    }

    function Get-FieldReference {
        # Every Column and Measure reference in a report JSON object, as
        # Kind / Entity / Property. Filters name their table through an alias in
        # From, so the aliases are carried down.
        param($Node, [hashtable]$Alias = @{})
        if ($null -eq $Node -or $Node -is [string] -or $Node -is [ValueType]) { return }
        if ($Node -is [Collections.IEnumerable]) {
            foreach ($item in $Node) { Get-FieldReference $item $Alias }
            return
        }
        $props = @($Node.PSObject.Properties | ForEach-Object { $_.Name })
        if ($props -contains 'From' -and $props -contains 'Where') {
            $Alias = $Alias.Clone()
            foreach ($f in @($Node.From)) { $Alias[$f.Name] = $f.Entity }
        }
        foreach ($kind in 'Column', 'Measure') {
            if ($props -contains $kind) {
                $ref = $Node.$kind.Expression.SourceRef
                $entity = if ($ref.PSObject.Properties['Entity']) { $ref.Entity } else { $Alias[$ref.Source] }
                [pscustomobject]@{ Kind = $kind; Entity = $entity; Property = $Node.$kind.Property }
            }
        }
        foreach ($p in $Node.PSObject.Properties) { Get-FieldReference $p.Value $Alias }
    }

    function Get-CommittedProjectFile {
        # The project files git would commit: tracked, or new and not ignored.
        # Desktop keeps a data cache and local settings beside them, which a
        # plain folder listing would include. Without git, such as in a copy of
        # the repository with no .git folder, it lists the folder itself and
        # leaves out what the .gitignore patterns match, so these tests still
        # run there rather than skip.
        param([string] $Path, [switch] $NoGit)
        if (-not $NoGit -and (Get-Command git -ErrorAction SilentlyContinue) -and
            (Test-Path -LiteralPath (Join-Path $Path '.git'))) {
            $listed = @(& git -C $Path ls-files --cached --others --exclude-standard -- powerbi 2>$null)
            if ($LASTEXITCODE -eq 0) {
                return @($listed | ForEach-Object { Join-Path $Path $_ } | Where-Object { Test-Path -LiteralPath $_ })
            }
            Write-Verbose "git could not list $Path, so the .gitignore patterns are applied instead."
        }
        $patterns = @([IO.File]::ReadAllLines((Join-Path $Path '.gitignore')) |
                ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^[#!]' })
        @(Get-ChildItem -LiteralPath (Join-Path $Path 'powerbi') -Recurse -File -Force | Where-Object {
                $rel = $_.FullName.Substring($Path.Length + 1).Replace('\', '/')
                $ignored = $false
                foreach ($p in $patterns) {
                    if ($p.EndsWith('/')) { $p += '*' }
                    if ($p.Contains('/')) {
                        $p = $p.TrimStart('/')
                        if ($p.StartsWith('**/')) {
                            # '**/' matches any number of folders, or none.
                            $p = $p.Substring(3)
                            if ($rel -like $p -or $rel -like "*/$p") { $ignored = $true }
                        } elseif ($rel -like $p) { $ignored = $true }
                    } elseif ($_.Name -like $p) { $ignored = $true }
                }
                -not $ignored
            } | ForEach-Object FullName)
    }

    function Read-JsonFile {
        param([string]$Path)
        Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    }

    function Get-ExpandedField {
        # The field names one Table.ExpandRecordColumn call in a query reads.
        param([string]$Text, [string]$Column)
        $m = [regex]::Match($Text, "Table\.ExpandRecordColumn\(\w+, ""$Column"", \{([^}]*)\}\)")
        if (-not $m.Success) { return $null }
        @([regex]::Matches($m.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
    }

    # A real JSON report from the Westmark fixture, for the field checks.
    $snapshot = Read-Snapshot -Path (Join-Path $PSScriptRoot 'fixtures/westmark.snapshot.json')
    $auditProfile = Get-AuditProfile -Path (Join-Path $PSScriptRoot 'fixtures/westmark.psd1')
    $results = @(Invoke-AuditCheck -Snapshot $snapshot -AuditProfile $auditProfile)
    $files = @(Write-AuditReport -Results $results -Snapshot $snapshot -AuditProfile $auditProfile -Path (Join-Path $TestDrive 'pbi'))
    $script:ReportJson = [IO.File]::ReadAllText(($files | Where-Object { $_ -like '*.json' })) | ConvertFrom-Json
    $script:ReportName = Split-Path ($files | Where-Object { $_ -like '*.json' }) -Leaf
}

Describe 'Power BI project files' {
    It '<Name> is JSON' -ForEach $JsonFiles {
        { Read-JsonFile $Path } | Should -Not -Throw
    }

    It '<Name> names a Fabric schema' -ForEach $SchemaFiles {
        (Read-JsonFile $Path).'$schema' | Should -Match '^https://developer\.microsoft\.com/json-schemas/fabric/'
    }

    It 'lists every model table it has a file for' {
        # Not $model: names aren't case-sensitive, and $Model is the folder.
        $modelText = [IO.File]::ReadAllText((Join-Path $Model 'model.tmdl'))
        $listed = @([regex]::Matches($modelText, '(?m)^ref table (.+)$') | ForEach-Object { ConvertFrom-TmdlName $_.Groups[1].Value })
        @(Get-ModelTable | ForEach-Object Name | Sort-Object) | Should -Be @($listed | Sort-Object)
    }

    It 'puts every doc comment directly above a table, column, measure or expression (regression: a stray /// line stopped Desktop opening the model)' {
        $files = @(Get-ChildItem -LiteralPath $Model -Recurse -Filter '*.tmdl')
        $files.Count | Should -BeGreaterThan 3
        foreach ($file in $files) {
            $lines = [IO.File]::ReadAllLines($file.FullName)
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -match '^\t*///') {
                    $next = if ($i + 1 -lt $lines.Count) { $lines[$i + 1] } else { '' }
                    $next | Should -Match '^\t*(///|table |column |measure |expression |relationship |partition )' -Because "$($file.Name) line $($i + 1)"
                }
            }
        }
    }

    It 'quotes the Status table in every DAX expression (regression: Status is a DAX keyword, so Status[Label] and REMOVEFILTERS(Status) broke every visual that used them)' {
        $bare = foreach ($file in Get-ChildItem -LiteralPath $Model -Recurse -Filter '*.tmdl') {
            $n = 0
            foreach ($line in [IO.File]::ReadAllLines($file.FullName)) {
                $n++
                # Skip doc comments and the relationship lines, which name tables without DAX.
                if ($line -match '^\s*///' -or $line -match '^\s*(from|to)Column:') { continue }
                if ($line -match "(?<!['\w])Status\s*\[" -or $line -match "\(\s*Status\s*\)") { '{0}:{1}: {2}' -f $file.Name, $n, $line.Trim() }
            }
        }
        @($bare) | Should -BeNullOrEmpty
    }

    It 'names every measure apart from every other measure and every column (regression: a Checks measure beside the Checks column stopped Desktop opening the model)' {
        $tables = @(Get-ModelTable)
        $measures = @($tables | ForEach-Object Measures)
        $columns = @($tables | ForEach-Object Columns)
        $measures.Count | Should -BeGreaterThan 10
        # Names aren't case-sensitive.
        $twice = @($measures | Group-Object { $_.ToLowerInvariant() } | Where-Object Count -gt 1 | ForEach-Object Name)
        $twice | Should -BeNullOrEmpty
        $lower = @($columns | ForEach-Object { $_.ToLowerInvariant() })
        @($measures | Where-Object { $lower -contains $_.ToLowerInvariant() }) | Should -BeNullOrEmpty
    }

    It 'relates columns that exist' {
        $tables = @(Get-ModelTable)
        $text = [IO.File]::ReadAllText((Join-Path $Model 'relationships.tmdl'))
        $ends = @([regex]::Matches($text, '(?m)^\t(?:fromColumn|toColumn): (\w+)\.(.+)$'))
        $ends.Count | Should -Be 8
        foreach ($e in $ends) {
            $t = $tables | Where-Object Name -eq $e.Groups[1].Value
            $t | Should -Not -BeNullOrEmpty -Because $e.Value
            $t.Columns | Should -Contain (ConvertFrom-TmdlName $e.Groups[2].Value) -Because $e.Value
        }
    }

    It 'opens the report on the semantic model in the project, by relative path' {
        $pbir = Read-JsonFile (Join-Path $Project 'EntraAccessAudit.Report/definition.pbir')
        $pbir.datasetReference.byPath.path | Should -Be '../EntraAccessAudit.SemanticModel'
        Test-Path -LiteralPath (Join-Path $Project 'EntraAccessAudit.SemanticModel/definition.pbism') | Should -BeTrue
    }

    It 'orders pages that exist, and names each page and visual after its folder' {
        $pages = Read-JsonFile (Join-Path $Report 'pages/pages.json')
        $folders = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Directory | ForEach-Object Name)
        @($pages.pageOrder | Sort-Object) | Should -Be @($folders | Sort-Object)
        foreach ($folder in $folders) {
            (Read-JsonFile (Join-Path $Report "pages/$folder/page.json")).name | Should -Be $folder
            foreach ($v in @(Get-ChildItem -LiteralPath (Join-Path $Report "pages/$folder/visuals") -Directory)) {
                (Read-JsonFile (Join-Path $v.FullName 'visual.json')).name | Should -Be $v.Name
            }
        }
    }
}

Describe 'Power BI readability' {
    BeforeAll {
        $script:Visuals = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Recurse -Filter 'visual.json' |
            ForEach-Object { Read-JsonFile $_.FullName })
    }

    It 'sets grid text to at least 11pt in every table and matrix' {
        $grids = @($Visuals | Where-Object { $_.visual.visualType -in 'tableEx', 'pivotTable' })
        $grids.Count | Should -BeGreaterThan 0
        foreach ($v in $grids) {
            foreach ($card in 'values', 'columnHeaders') {
                $size = $v.visual.objects.$card[0].properties.fontSize.expr.Literal.Value
                $size | Should -Not -BeNullOrEmpty -Because "$($v.name) $card"
                [double]($size -replace 'D$', '') | Should -BeGreaterOrEqual 11 -Because "$($v.name) $card"
            }
        }
    }

    It 'draws every line chart with lines thicker than the default' {
        $lines = @($Visuals | Where-Object { $_.visual.visualType -eq 'lineChart' })
        $lines.Count | Should -BeGreaterThan 0
        foreach ($v in $lines) {
            $width = $v.visual.objects.lineStyles[0].properties.strokeWidth.expr.Literal.Value
            $width | Should -Not -BeNullOrEmpty -Because $v.name
            [int]($width -replace 'L$', '') | Should -BeGreaterOrEqual 3 -Because $v.name
        }
    }
}

Describe 'Power BI fields' {
    BeforeAll {
        $script:Tables = @(Get-ModelTable)
        $script:Refs = @(Get-ChildItem -LiteralPath $Report -Recurse -Filter '*.json' |
            ForEach-Object { Get-FieldReference (Read-JsonFile $_.FullName) })
        $script:Expressions = [IO.File]::ReadAllText((Join-Path $Model 'expressions.tmdl'))
    }

    It 'finds the fields the report uses' {
        # A silent pass if the walk found nothing.
        @($Refs | Where-Object Kind -eq 'Column').Count | Should -BeGreaterThan 20
        @($Refs | Where-Object Kind -eq 'Measure').Count | Should -BeGreaterThan 10
    }

    It 'uses only columns and measures the model has' {
        $missing = @(foreach ($r in $Refs) {
                $t = $Tables | Where-Object Name -eq $r.Entity
                $names = if ($null -eq $t) { @() } elseif ($r.Kind -eq 'Column') { $t.Columns } else { $t.Measures }
                if ($names -notcontains $r.Property) { "$($r.Kind) $($r.Entity)[$($r.Property)]" }
            })
        $missing | Should -BeNullOrEmpty
    }

    It 'picks out the audit''s JSON report by its name and Tool field' {
        $ReportName | Should -BeLike 'entra-access-audit-*.json'
        $Expressions | Should -Match ([regex]::Escape('Text.StartsWith(Text.Lower([Name]), "entra-access-audit-")'))
        $Expressions | Should -Match ([regex]::Escape("""Tool"", null) = ""$($ReportJson.Tool)"""))
    }

    It 'reads top-level fields the JSON report has' {
        $top = @($ReportJson.PSObject.Properties.Name)
        $all = ($Expressions + ($Tables | ForEach-Object Text)) -join "`n"
        $read = @([regex]::Matches($all, '(?:Record\.FieldOrDefault\((?:d|\[Doc\]), "(\w+)"|\[Doc\]\[(\w+)\])') |
            ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } } | Sort-Object -Unique)
        $read.Count | Should -BeGreaterThan 5
        foreach ($f in $read) { $top | Should -Contain $f -Because "the model reads $f" }
        foreach ($f in 'TenantId', 'CollectedAt', 'Counts', 'Datasets', 'Results', 'Version') { $read | Should -Contain $f }
    }

    It 'reads every field of a result, and of a finding' {
        $resultsText = ($Tables | Where-Object Name -eq 'Results').Text
        Get-ExpandedField $resultsText 'Rows' | Should -Be @($ReportJson.Results[0].PSObject.Properties.Name)
        $withFinding = @($ReportJson.Results | Where-Object { @($_.Findings).Count -gt 0 })[0]
        $findingsText = ($Tables | Where-Object Name -eq 'Findings').Text
        Get-ExpandedField $findingsText 'Findings' | Should -Be @($withFinding.Findings[0].PSObject.Properties.Name)
    }

    It 'reads every field of a dataset''s status' {
        $datasetsText = ($Tables | Where-Object Name -eq 'Datasets').Text
        Get-ExpandedField $datasetsText 'Value' | Should -Be @($ReportJson.Datasets.Users.PSObject.Properties.Name)
    }

    It 'reads every count the report gives' {
        $runsText = ($Tables | Where-Object Name -eq 'Runs').Text
        foreach ($s in $ReportJson.Counts.PSObject.Properties.Name) { $runsText | Should -Match "Record\.FieldOrDefault\(c, ""$s"", 0\)" }
    }

    It 'counts and codes every result a check can have' {
        $resultsText = ($Tables | Where-Object Name -eq 'Results').Text
        foreach ($s in 'Fail', 'Warn', 'Pass', 'Skipped', 'Error') {
            ($Tables | Where-Object Name -eq 'Results').Measures | Should -Contain "$s checks"
            $resultsText | Should -Match """$s"", ""[A-Z]"""
            $resultsText | Should -Match "\[Status\] = ""$s"" then \d"
        }
    }

    It 'ranks every severity a check can have' {
        $resultsText = ($Tables | Where-Object Name -eq 'Results').Text
        foreach ($sev in @($AuditChecks | ForEach-Object Severity | Sort-Object -Unique)) {
            $resultsText | Should -Match "\[Severity\] = ""$sev"" then \d"
        }
    }
}

Describe 'Power BI privacy' {
    It 'holds no local paths, accounts or email addresses' {
        $files = Get-CommittedProjectFile -Path $Root
        $files.Count | Should -BeGreaterThan 30
        $hits = @(Select-String -LiteralPath $files -Pattern @(
                '[A-Za-z]:\\', '\\Users\\', '/Users/', '/home/', '[\w.+-]+@[\w-]+\.[\w.]+') |
                ForEach-Object { "$($_.Path):$($_.LineNumber)" })
        $hits | Should -BeNullOrEmpty
    }

    It 'ships the example share as the report folder, not a real one' {
        $expr = [IO.File]::ReadAllText((Join-Path $Model 'expressions.tmdl'))
        $expr | Should -Match 'expression ReportFolder = "\\\\fileserver\\entra-audit" meta'
    }

    It 'loads empty with the example share, so Desktop can export the template' {
        # Regression: Desktop refreshes before it exports, and the example
        # share doesn't exist, so the export stopped on IO error 53.
        $expr = [IO.File]::ReadAllText((Join-Path $Model 'expressions.tmdl'))
        $expr | Should -Match 'Example = "\\\\fileserver\\entra-audit",'
        $expr | Should -Match 'else if ReportFolder = Example then #table\(type table \[Name = text, Content = binary\], \{\}\)'
        $expr | Should -Match 'Checked = if Table\.IsEmpty\(Audit\) and ReportFolder <> Example'
        # With no runs, Table.FromRecords needs the column names to keep the
        # table's shape for the steps after it.
        $runs = [IO.File]::ReadAllText((Join-Path $Model 'tables/Runs.tmdl'))
        $runs | Should -Match 'Table\.FromRecords\(Rows\[R\], \{"RunKey", "TenantId", "CollectedUtc", "ToolVersion", "Checks",\s+"Fail", "Warn", "Pass", "Skipped", "Error", "NotCollected", "ReportFile"\}\)'
    }

    It 'commits no Power BI cache, local settings or saved report' {
        $files = Get-CommittedProjectFile -Path $Root
        @($files | Where-Object { (Split-Path $_ -Leaf) -in 'cache.abf', 'localSettings.json' -or [IO.Path]::GetExtension($_) -in '.pbix', '.pbit' }) |
            Should -BeNullOrEmpty
    }

    It 'lists the same files without git, by the .gitignore patterns' {
        # Regression: in a copy with no .git folder both tests above skipped,
        # and a skipped test fails the run.
        $copy = Join-Path $TestDrive 'nogit'
        $null = New-Item -ItemType Directory -Path $copy
        Copy-Item -LiteralPath (Join-Path $Root 'powerbi') -Destination $copy -Recurse
        Copy-Item -LiteralPath (Join-Path $Root '.gitignore') -Destination $copy
        $copy = (Get-Item -LiteralPath $copy).FullName
        $pbi = Join-Path $copy 'powerbi/EntraAccessAudit.SemanticModel/.pbi'
        $null = New-Item -ItemType Directory -Path $pbi -Force
        foreach ($f in (Join-Path $pbi 'localSettings.json'), (Join-Path $pbi 'cache.abf'),
            (Join-Path $copy 'powerbi/EntraAccessAudit.pbit'), (Join-Path $copy 'powerbi/EntraAccessAudit.pbix')) {
            Set-Content -LiteralPath $f -Value 'Desktop data'
        }
        $files = @(Get-CommittedProjectFile -Path $copy -NoGit)
        $leaves = @($files | ForEach-Object { Split-Path $_ -Leaf })
        foreach ($leaf in 'localSettings.json', 'cache.abf', 'EntraAccessAudit.pbit', 'EntraAccessAudit.pbix') {
            $leaves | Should -Not -Contain $leaf
        }
        $leaves | Should -Contain 'EntraAccessAudit.pbip'
        $files.Count | Should -Be @(Get-ChildItem -LiteralPath (Join-Path $Root 'powerbi') -Recurse -File -Force |
                Where-Object { $_.FullName -notmatch '[\\/]\.pbi[\\/]' -and $_.Extension -notin '.pbix', '.pbit' }).Count
    }

    It 'keeps them out of git' {
        $ignore = [IO.File]::ReadAllLines((Join-Path $Root '.gitignore'))
        foreach ($p in '**/.pbi/localSettings.json', '**/.pbi/cache.abf', '*.pbix', '*.pbit') {
            $ignore | Should -Contain $p
        }
    }
}

Describe 'Power BI design' {
    # The shared audit-report design: one light and one dark theme for every
    # audit tool, a Status table for the colours the theme can't set by value,
    # status tiles with a reset tile, Fails only bookmarks and a Finding detail
    # drill-through.
    BeforeAll {
        $script:Themes = Join-Path $Project 'themes'
        $script:StatusText = [IO.File]::ReadAllText((Join-Path $Model 'tables/Status.tmdl'))
        $script:StatusRows = @([regex]::Matches($StatusText, '\{ "(\w+)", (\d+), "(#[0-9a-f]{6})", "(#[0-9a-f]{6})" \}') | ForEach-Object {
                [pscustomobject]@{ Status = $_.Groups[1].Value; Sort = [int]$_.Groups[2].Value; Light = $_.Groups[3].Value; Dark = $_.Groups[4].Value }
            })
        $script:LightTheme = Read-JsonFile (Join-Path $Themes 'audit-report-light.json')
        $script:DarkTheme = Read-JsonFile (Join-Path $Themes 'audit-report-dark.json')
        $script:DesignVisuals = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Recurse -Filter 'visual.json' | ForEach-Object {
                [pscustomobject]@{ Page = $_.Directory.Parent.Parent.Name; Doc = (Read-JsonFile $_.FullName) }
            })
        $script:Bookmarks = @(Get-ChildItem -LiteralPath (Join-Path $Report 'bookmarks') -Filter '*.bookmark.json' | ForEach-Object { Read-JsonFile $_.FullName })

        function Get-ContrastRatio {
            # WCAG 2 contrast ratio of two #rrggbb colours.
            param([string]$A, [string]$B)
            $lum = foreach ($hex in $A, $B) {
                $c = foreach ($i in 1, 3, 5) {
                    $v = [Convert]::ToInt32($hex.Substring($i, 2), 16) / 255
                    if ($v -le 0.03928) { $v / 12.92 } else { [math]::Pow(($v + 0.055) / 1.055, 2.4) }
                }
                0.2126 * $c[0] + 0.7152 * $c[1] + 0.0722 * $c[2]
            }
            $hi = [math]::Max($lum[0], $lum[1]); $lo = [math]::Min($lum[0], $lum[1])
            ($hi + 0.05) / ($lo + 0.05)
        }

        function Get-LinkValue {
            # A button's action property, such as type or bookmark, without its quotes.
            param($Visual, [string]$Property)
            # Strict mode: most visuals have no visualContainerObjects or no link.
            $vco = $Visual.visual.PSObject.Properties['visualContainerObjects']
            if ($null -eq $vco -or -not $vco.Value.PSObject.Properties['visualLink']) { return $null }
            $link = @($vco.Value.visualLink)[0]
            if (-not $link.properties.PSObject.Properties[$Property]) { return $null }
            $link.properties.$Property.expr.Literal.Value.Trim("'")
        }
    }

    It 'ships the shared light and dark themes unchanged' {
        # The same two files are in every audit tool's powerbi\themes folder. A
        # change to one goes to all of them, with these hashes.
        $expected = @{
            'audit-report-light.json' = 'D461B71C367586103E3EE1EFCF3F07FBD34E54B17887832F422161E4273CC337'
            'audit-report-dark.json'  = '9803DD9FF4DFCE2F1CEC88EF751FE4E447F506DD08A9703391FCB9DEE2F35F68'
        }
        foreach ($name in $expected.Keys) {
            (Get-FileHash -LiteralPath (Join-Path $Themes $name) -Algorithm SHA256).Hash | Should -Be $expected[$name] -Because $name
        }
    }

    It 'applies the light theme, registered with the report' {
        $rj = Read-JsonFile (Join-Path $Report 'report.json')
        $rj.themeCollection.customTheme.name | Should -Be 'audit-report-light.json'
        $rj.themeCollection.customTheme.type | Should -Be 'RegisteredResources'
        $item = @(@($rj.resourcePackages | Where-Object name -eq 'RegisteredResources').items | Where-Object name -eq 'audit-report-light.json')
        $item.Count | Should -Be 1
        $item[0].type | Should -Be 'CustomTheme'
        $registered = Join-Path (Split-Path $Report -Parent) "StaticResources/RegisteredResources/$($item[0].path)"
        (Get-FileHash -LiteralPath $registered).Hash | Should -Be (Get-FileHash -LiteralPath (Join-Path $Themes 'audit-report-light.json')).Hash
    }

    It 'has a Status row, in order, for every status the audit reports' {
        $StatusRows.Status | Should -Be @('Fail', 'Warn', 'Error', 'Pass', 'Skipped')
        @($StatusRows.Sort) | Should -Be @($StatusRows.Sort | Sort-Object)
        $StatusText | Should -Match '(?m)^\tcolumn Label = '
        $StatusText | Should -Match '(?m)^\t\tsortByColumn: Sort$'
    }

    It 'gives every status a glyph, so colour is never the only cue' {
        foreach ($row in $StatusRows) { $StatusText | Should -Match ('"{0}", UNICHAR\(\d+\)' -f $row.Status) -Because $row.Status }
    }

    It 'colours each status as the light and dark themes do' {
        # dataColors 8 to 12 are the status colours, after seven for categories.
        $index = @{ Fail = 7; Warn = 8; Pass = 9; Skipped = 10; Error = 11 }
        $checked = 0
        foreach ($row in @($StatusRows | Where-Object { $index.ContainsKey($_.Status) })) {
            $row.Light | Should -Be $LightTheme.dataColors[$index[$row.Status]] -Because $row.Status
            $row.Dark | Should -Be $DarkTheme.dataColors[$index[$row.Status]] -Because $row.Status
            $checked++
        }
        $checked | Should -BeGreaterThan 2
    }

    It 'keeps every status colour at 4.5:1 or more on the cards and table rows, light and dark' {
        foreach ($row in $StatusRows) {
            foreach ($bg in '#ffffff', '#f1f5f9') { Get-ContrastRatio $row.Light $bg | Should -BeGreaterOrEqual 4.5 -Because "$($row.Status) on $bg" }
            foreach ($bg in '#141e29', '#1a2532', '#0b1219') { Get-ContrastRatio $row.Dark $bg | Should -BeGreaterOrEqual 4.5 -Because "$($row.Status) on $bg" }
        }
    }

    It 'relates Status to the results, and starts in light mode' {
        [IO.File]::ReadAllText((Join-Path $Model 'relationships.tmdl')) | Should -Match '(?m)^\tfromColumn: Results\.Status\r?\n\ttoColumn: Status\.Status$'
        [IO.File]::ReadAllText((Join-Path $Model 'tables/Report mode.tmdl')) | Should -Match 'DATATABLE\("Mode", STRING, \{ \{ "Light" \} \}\)'
    }

    It 'leaves status filters out of the pass rate' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        $m = [regex]::Match($fact, "(?ms)^\tmeasure 'Pass rate' =(.*?)^\t\tformatString")
        $m.Success | Should -BeTrue
        ([regex]::Matches($m.Groups[1].Value, "REMOVEFILTERS\('Status'\)")).Count | Should -Be 2
        $overview = Read-JsonFile (Join-Path $Report 'pages/Overview/page.json')
        foreach ($source in 'OverviewStatusTiles', 'OverviewStatusSlicer') {
            @($overview.visualInteractions | Where-Object { $_.source -eq $source -and $_.target -eq 'OverviewPassRate' -and $_.type -eq 'NoFilter' }).Count |
                Should -Be 1 -Because $source
        }
    }

    It 'shows the text of every button and gives header controls no padding (regression: show inside the default state hid button text, and the theme padding squeezed the page tabs to blank bars)' {
        $buttons = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -eq 'actionButton' } | ForEach-Object Doc)
        $buttons.Count | Should -BeGreaterThan 4
        foreach ($btn in $buttons) {
            $plain = @(@($btn.visual.objects.text) | Where-Object { -not $_.PSObject.Properties['selector'] })
            $plain.Count | Should -Be 1 -Because $btn.name
            $plain[0].properties.show.expr.Literal.Value | Should -Be 'true' -Because $btn.name
            foreach ($entry in @($btn.visual.objects.text) | Where-Object { $_.PSObject.Properties['selector'] }) {
                $entry.properties.PSObject.Properties['show'] | Should -BeNullOrEmpty -Because $btn.name
            }
        }
        $padded = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in 'actionButton', 'pageNavigator' } | ForEach-Object Doc)
        foreach ($v in $padded) {
            $v.visual.visualContainerObjects.padding[0].properties.top.expr.Literal.Value | Should -BeIn @('0D', '2D') -Because $v.name
        }
    }

    It 'draws the navy title band behind the header of every page' {
        $pages = @(Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Directory)
        $pages.Count | Should -BeGreaterThan 2
        foreach ($p in $pages) {
            $onPage = @($DesignVisuals | Where-Object Page -eq $p.Name | ForEach-Object Doc)
            $band = @($onPage | Where-Object { $_.visual.visualType -eq 'shape' -and $_.name -like '*Band' })
            $band.Count | Should -Be 1 -Because $p.Name
            $band[0].position.x | Should -Be 0 -Because $p.Name
            $band[0].position.y | Should -Be 0 -Because $p.Name
            $band[0].position.width | Should -Be 1280 -Because $p.Name
            @($band[0].visual.objects.fill)[1].properties.fillColor.solid.color.expr.Literal.Value | Should -Be "'#003b6f'" -Because $p.Name
            foreach ($v in @($onPage | Where-Object name -ne $band[0].name)) {
                $v.position.z | Should -BeGreaterThan $band[0].position.z -Because "$($v.name) sits on the band"
            }
        }
    }

    It 'fills each status tile with its bright colour and keeps the tile text dark enough to read' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        $fact | Should -Match "(?m)^\tmeasure 'Tile colour' = SELECTEDVALUE\('Status'\[Dark\]\)$"
        foreach ($row in $StatusRows) { Get-ContrastRatio $row.Dark '#10201a' | Should -BeGreaterOrEqual 4.5 -Because "$($row.Status) tile" }
        $tiles = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'advancedSlicerVisual' })
        $tiles.Count | Should -Be 2
        foreach ($t in $tiles) {
            $fills = @($t.visual.objects.fillCustom | Where-Object { $_.PSObject.Properties['selector'] })
            # At rest, chosen, pointed at and pressed.
            $fills.Count | Should -Be 4 -Because $t.name
            foreach ($f in $fills) { $f.properties.fillColor.solid.color.expr.Measure.Property | Should -Be 'Tile colour' -Because $t.name }
            @($t.visual.objects.value)[0].properties.fontColor.solid.color.expr.Literal.Value | Should -Be "'#10201a'" -Because $t.name
            @($t.visual.objects.label)[0].properties.fontColor.solid.color.expr.Literal.Value | Should -Be "'#10201a'" -Because $t.name
        }
    }

    It 'draws every button as a pill' {
        $buttons = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'actionButton' })
        $buttons.Count | Should -BeGreaterThan 4
        foreach ($btn in $buttons) {
            [int](@($btn.visual.objects.shape)[0].properties.roundEdge.expr.Literal.Value.TrimEnd('L')) | Should -BeGreaterOrEqual 12 -Because $btn.name
        }
    }

    It 'keeps the band controls readable (regression: tile text was clipped and the page tabs lost their top outline)' {
        foreach ($t in @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'advancedSlicerVisual' })) {
            $t.position.height | Should -BeGreaterOrEqual 70 -Because $t.name
            [double](@($t.visual.objects.label)[0].properties.fontSize.expr.Literal.Value.TrimEnd('D')) | Should -BeLessOrEqual 14 -Because $t.name
        }
        foreach ($n in @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.visual.visualType -eq 'pageNavigator' })) {
            $n.visual.visualContainerObjects.padding[0].properties.top.expr.Literal.Value | Should -Be '2D' -Because $n.name
        }
    }

    It 'shows the drill buttons apart from the page, enabled or not (regression: an enabled button took the background colour)' {
        $drills = @($DesignVisuals | Where-Object { (Get-LinkValue $_.Doc 'type') -eq 'Drillthrough' } | ForEach-Object Doc)
        $drills.Count | Should -BeGreaterThan 0
        foreach ($btn in $drills) {
            $fill = @($btn.visual.objects.fill | Where-Object { $_.PSObject.Properties['selector'] })
            @($fill | Where-Object { $_.selector.id -eq 'default' })[0].properties.fillColor.solid.color.expr.Literal.Value | Should -Be "'#003b6f'" -Because $btn.name
            @($fill | Where-Object { $_.selector.id -eq 'disabled' }).Count | Should -Be 1 -Because $btn.name
        }
    }

    It 'gives the Overview tables room for several rows (regression: they showed two rows)' {
        foreach ($name in 'OverviewHosts', 'OverviewNotPassing') {
            @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq $name)[0].position.height | Should -BeGreaterOrEqual 200 -Because $name
        }
    }

    It 'puts each drill button in a title strip that no table reaches (regression: Desktop drew a selected table over the button, even with Maintain layer order)' {
        foreach ($page in 'Overview', 'Findings') {
            $onPage = @($DesignVisuals | Where-Object Page -eq $page | ForEach-Object Doc)
            $tables = @($onPage | Where-Object { $_.visual.visualType -eq 'tableEx' })
            $buttons = @($onPage | Where-Object { (Get-LinkValue $_ 'type') -eq 'Drillthrough' })
            $buttons.Count | Should -BeGreaterThan 0 -Because $page
            foreach ($btn in $buttons) {
                $b = $btn.position
                foreach ($t in $tables) {
                    $p = $t.position
                    $apart = ($b.x + $b.width -le $p.x) -or ($p.x + $p.width -le $b.x) -or ($b.y + $b.height -le $p.y) -or ($p.y + $p.height -le $b.y)
                    $apart | Should -BeTrue -Because "$($btn.name) and $($t.name)"
                }
                $frame = @($onPage | Where-Object { $_.name -like '*Frame' -and $b.x -ge $_.position.x -and ($b.x + $b.width) -le ($_.position.x + $_.position.width) -and $b.y -ge $_.position.y -and ($b.y + $b.height) -le ($_.position.y + 40) })
                $frame.Count | Should -Be 1 -Because "$($btn.name) sits in one frame's title strip"
                $b.z | Should -BeGreaterThan $frame[0].position.z -Because $btn.name
                @($frame[0].visual.visualContainerObjects.title)[0].properties.show.expr.Literal.Value | Should -Be 'true' -Because $frame[0].name
                # Same padding as the theme gives every other visual (regression: the frame's title sat flush left).
                $pad = @($frame[0].visual.visualContainerObjects.padding)[0].properties
                $themePad = @($LightTheme.visualStyles.'*'.'*'.padding)[0]
                foreach ($side in 'top', 'bottom', 'left', 'right') {
                    $pad.$side.expr.Literal.Value | Should -Be ('{0}D' -f $themePad.$side) -Because "$($frame[0].name) $side padding"
                }
                $table = @($tables | Where-Object { $_.name -eq ($frame[0].name -replace 'Frame$') })
                $table.Count | Should -Be 1 -Because "$($frame[0].name) frames a table"
                @($table[0].visual.visualContainerObjects.title)[0].properties.show.expr.Literal.Value | Should -Be 'false' -Because $table[0].name
                $table[0].position.y | Should -BeGreaterOrEqual ($frame[0].position.y + 40) -Because $table[0].name
            }
        }
    }

    It 'writes each tile as a count and a share in brackets, 0 (0%) when empty' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        $fact | Should -Match ([regex]::Escape('" (" & FORMAT(COALESCE([% of checks], 0), "0%") & ")"'))
    }

    It 'shows Finding detail headings on the band and its facts whole (regression: a white card hid the heading, and fact values were cut off)' {
        $heading = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'DetailHeading')[0]
        @($heading.visual.objects.fillCustom)[0].properties.show.expr.Literal.Value | Should -Be 'false'
        $facts = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'DetailFacts')[0]
        $facts.position.height | Should -BeGreaterOrEqual 100
        [double](@($facts.visual.objects.value)[0].properties.fontSize.expr.Literal.Value.TrimEnd('D')) | Should -BeLessOrEqual 16
    }

    It 'leaves the Findings ring visible around its total (regression: a white card covered the ring)' {
        $total = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'FindingsDonutTotal')[0]
        @($total.visual.objects.fillCustom)[0].properties.show.expr.Literal.Value | Should -Be 'false'
        $total.position.width | Should -BeLessOrEqual 140
        $total.position.height | Should -BeLessOrEqual 96
        # Big enough for the number and its label (regression: the label was cut off).
        $total.position.height | Should -BeGreaterOrEqual 72
    }

    It 'gives the band on kept pages room for a title and a two-line standfirst (regression: the standfirst was cut off)' {
        $kept = @($DesignVisuals | ForEach-Object Doc | Where-Object { $_.name -like '*Band' -and $_.name -ne 'DetailBand' -and $_.position.height -lt 160 })
        $kept.Count | Should -BeGreaterThan 0
        foreach ($band in $kept) { $band.position.height | Should -BeGreaterOrEqual 96 -Because $band.name }
    }

    It 'spells out the status letters in the grid title' {
        $grid = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'TrendsGrid')[0]
        @($grid.visual.visualContainerObjects.title)[0].properties.text.expr.Literal.Value | Should -Be "'Each check, run by run: Fail (F), Warn (W), Pass (P), Skipped (S), Error (E)'"
    }

    It 'fits the Data not collected title (regression: it was cut off)' {
        $ds = @($DesignVisuals | ForEach-Object Doc | Where-Object name -eq 'FindingsDatasets')[0]
        @($ds.visual.visualContainerObjects.title)[0].properties.text.expr.Literal.Value | Should -Be "'Data not collected'"
        @($ds.visual.visualContainerObjects.subTitle)[0].properties.text.expr.Literal.Value | Should -Be "'The checks that need it are Skipped'"
    }

    It 'shows status tiles, a reset tile and slicers on <_>' -ForEach @('Overview', 'Findings') {
        $onPage = @($DesignVisuals | Where-Object Page -eq $_ | ForEach-Object Doc)
        $tiles = @($onPage | Where-Object { $_.visual.visualType -eq 'advancedSlicerVisual' })
        $tiles.Count | Should -Be 1
        $tiles[0].visual.query.queryState.Values.projections[0].field.Column.Property | Should -Be 'Label'
        # The count and share come from Highlight label, and per-item colours carry the state id as Desktop
        # saves them (regression: a data-only selector was ignored and the tiles showed no count or colour).
        $tiles[0].visual.query.queryState.Label.projections[0].field.Measure.Property | Should -Be 'Tile value'
        # The fill's show flag sits in its own entry, and each state has its own dark text on the tile's colour
        # (regression: a selected tile was black in the light theme, and a hovered or selected one unreadable in the dark).
        @(@($tiles[0].visual.objects.fillCustom) | Where-Object { -not $_.PSObject.Properties['selector'] }).Count | Should -Be 1
        foreach ($state in 'selection:selected', 'interaction:hover', 'interaction:press') {
            foreach ($part in 'value', 'label') {
                $text = @($tiles[0].visual.objects.$part | Where-Object { $_.selector.id -eq $state })
                $text.Count | Should -Be 1 -Because "$part $state"
                $default = @($tiles[0].visual.objects.$part | Where-Object { $_.selector.id -eq 'default' })[0]
                $text[0].properties.fontColor.solid.color.expr.Literal.Value | Should -Be $default.properties.fontColor.solid.color.expr.Literal.Value
            }
            $fill = @($tiles[0].visual.objects.fillCustom | Where-Object { $_.PSObject.Properties['selector'] -and $_.selector.id -eq $state -and $_.selector.PSObject.Properties['data'] })
            $fill.Count | Should -Be 1 -Because $state
            $fill[0].properties.fillColor.solid.color.expr.Measure.Property | Should -Be 'Tile colour'
        }
        # Desktop ignores a plain "selected" state and falls back to the theme's colours.
        @($tiles[0].visual.objects.PSObject.Properties.Value | ForEach-Object { $_ } | Where-Object { $_.PSObject.Properties['selector'] -and $_.selector.id -eq 'selected' }).Count | Should -Be 0
        foreach ($entry in @($tiles[0].visual.objects.accentBar) + @($tiles[0].visual.objects.value)) {
            if ($entry.selector.PSObject.Properties['data']) {
                $entry.selector.id | Should -Be 'default'
                $entry.selector.hierarchyMatching | Should -Be 1
            }
        }
        $reset = @($onPage | Where-Object name -eq "$($_)ResetTile")
        $reset.Count | Should -Be 1
        Get-LinkValue $reset[0] 'type' | Should -Be 'ClearAllSlicers'
        @($reset[0].visual.objects.text)[1].properties.text.expr.Measure.Property | Should -Be 'Reset label'
        $slicers = @($onPage | Where-Object { $_.visual.visualType -eq 'slicer' })
        $slicers.Count | Should -BeGreaterOrEqual 5
    }

    It 'points every bookmark button at a bookmark, and every bookmark at visuals that exist' {
        $buttons = @($DesignVisuals | Where-Object { (Get-LinkValue $_.Doc 'type') -eq 'Bookmark' })
        $buttons.Count | Should -Be 2
        foreach ($b in $buttons) { $Bookmarks.name | Should -Contain (Get-LinkValue $b.Doc 'bookmark') }
        $listed = (Read-JsonFile (Join-Path $Report 'bookmarks/bookmarks.json')).items.name
        @($listed | Sort-Object) | Should -Be @($Bookmarks.name | Sort-Object)
        foreach ($bm in $Bookmarks) {
            $section = $bm.explorationState.activeSection
            foreach ($v in $bm.options.targetVisualNames) {
                @($DesignVisuals | Where-Object { $_.Page -eq $section -and $_.Doc.name -eq $v }).Count | Should -Be 1 -Because "$($bm.name) $v"
            }
            # Fails only selects the Fail status and nothing else.
            $values = @($bm.explorationState.sections.$section.visualContainers.PSObject.Properties.Value |
                    ForEach-Object { $_.singleVisual.objects.merge.general[0].properties.filter.filter.Where[0].Condition.In.Values[0][0].Literal.Value })
            $values.Count | Should -Be 2
            foreach ($value in $values) { $value | Should -Be ("'{0} Fail'" -f [char]0x2715) }
        }
    }

    It 'drills through to Finding detail by the check, from a button and from the tables' {
        $detail = Read-JsonFile (Join-Path $Report 'pages/FindingDetail/page.json')
        $detail.type | Should -Be 'Drillthrough'
        $detail.pageBinding.parameters[0].fieldExpr.Column.Property | Should -Be 'CheckId'
        $button = @($DesignVisuals | Where-Object { (Get-LinkValue $_.Doc 'type') -eq 'Drillthrough' })
        # Every drill-through is a labelled button named for its page: one drill method, not right-click for some.
        $toFinding = @($button | Where-Object { (Get-LinkValue $_.Doc 'drillthroughSection') -eq 'FindingDetail' })
        @($toFinding.Page | Sort-Object) | Should -Be @('Findings', 'Overview')
        foreach ($b in $button) {
            $target = Get-LinkValue $b.Doc 'drillthroughSection'
            $text = @(@($b.Doc.visual.objects.text) | Where-Object { $_.PSObject.Properties['selector'] })[0].properties.text.expr.Literal.Value
            $text | Should -Match ('^''{0} detail ' -f ($target -replace 'Detail$')) -Because $b.Doc.name
        }
        $table = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'FindingsTable' })[0].Doc
        $table.visual.query.queryState.Values.projections.field.Column.Property | Should -Contain 'CheckId'
        $back = @($DesignVisuals | Where-Object { $_.Page -eq 'FindingDetail' -and (Get-LinkValue $_.Doc 'type') -eq 'Back' })
        $back.Count | Should -Be 1
    }

    It 'reads every scan for the trend, and only the latest for the rest of Overview' {
        $overview = @($DesignVisuals | Where-Object Page -eq 'Overview' | ForEach-Object Doc)
        $trend = @($overview | Where-Object name -eq 'OverviewPassRate')[0]
        $trend.PSObject.Properties['filterConfig'] | Should -BeNullOrEmpty
        $trend.visual.objects.lineStyles[0].properties.strokeWidth.expr.Literal.Value | Should -Be '3L'
        foreach ($name in 'OverviewByArea', 'OverviewHosts', 'OverviewNotPassing') {
            $v = @($overview | Where-Object name -eq $name)[0]
            @($v.filterConfig.filters.field | ForEach-Object { if ($_.PSObject.Properties['Column']) { $_.Column.Property } }) | Should -Contain 'IsLatest' -Because $name
        }
    }

    It 'counts only the latest run in the status tiles (regression: the tiles counted every run)' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        $latest = [regex]::Escape('KEEPFILTERS(Runs[IsLatest] = TRUE())')
        $count = [regex]::Match($fact, "(?m)^\tmeasure 'Result count' = (.*)$").Groups[1].Value
        $share = [regex]::Match($fact, "(?m)^\tmeasure '% of checks' = (.*)$").Groups[1].Value
        ([regex]::Matches($count, $latest)).Count | Should -Be 1
        ([regex]::Matches($share, $latest)).Count | Should -Be 2
    }

    It 'shows something on Overview and Findings for every status tile (regression: Pass and Skipped emptied the lists and charts)' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        # The whole Status table, not one column: a visual grouped by status sees its own row as the choice.
        ([regex]::Matches($fact, [regex]::Escape("COUNTROWS(ALLSELECTED('Status')) < COUNTROWS(ALL('Status'))"))).Count | Should -BeGreaterOrEqual 5
        $byName = @{}
        foreach ($v in $DesignVisuals) { $byName[$v.Doc.name] = $v.Doc }
        foreach ($name in 'OverviewNotPassing', 'FindingsTable', 'OverviewByArea', 'FindingsDonut', 'FindingsDonutTotal') {
            $filters = @($byName[$name].filterConfig.filters)
            $columns = @($filters | ForEach-Object { if ($_.field.PSObject.Properties['Column']) { $_.field.Column.Property } })
            $columns | Should -Not -Contain 'Status' -Because $name
            $columns | Should -Not -Contain 'Severity' -Because $name
        }
        $measureFilter = @{ OverviewNotPassing = 'In first list'; FindingsTable = 'In status list' }
        foreach ($name in $measureFilter.Keys) {
            $f = @($byName[$name].filterConfig.filters | Where-Object { $_.field.PSObject.Properties['Measure'] })
            @($f.field.Measure.Property) | Should -Be @($measureFilter[$name]) -Because $name
            $f[0].filter.Where[0].Condition.Comparison.Right.Literal.Value | Should -Be '1L'
        }
        $series = @($byName['OverviewByArea'].visual.query.queryState.Y.projections.field.Measure.Property)
        foreach ($m in 'Fail checks', 'Warn checks', 'Error checks', 'Pass checks if chosen', 'Skipped checks if chosen') { $series | Should -Contain $m }
        foreach ($name in 'FindingsDonut', 'FindingsDonutTotal') {
            $role = if ($name -eq 'FindingsDonut') { 'Y' } else { 'Data' }
            @($byName[$name].visual.query.queryState.$role.projections.field.Measure.Property) | Should -Be @('Checks to chart') -Because $name
        }
    }

    It 'leaves the rest of Overview alone when a pass rate point is clicked (regression: the click filtered the page and Reset filters left it on)' {
        $overview = Read-JsonFile (Join-Path $Report 'pages/Overview/page.json')
        $data = @($DesignVisuals | Where-Object { $_.Page -eq 'Overview' -and $_.Doc.name -ne 'OverviewPassRate' -and
                $_.Doc.visual.PSObject.Properties['query'] } | ForEach-Object { $_.Doc.name })
        $data.Count | Should -BeGreaterThan 5
        foreach ($target in $data) {
            @($overview.visualInteractions | Where-Object { $_.source -eq 'OverviewPassRate' -and $_.target -eq $target -and $_.type -eq 'NoFilter' }).Count |
                Should -Be 1 -Because $target
        }
    }

    It 'keeps every run in the pass rate when a latest-only visual is clicked (regression: a row click cut the trend to one or two dates)' {
        $overview = Read-JsonFile (Join-Path $Report 'pages/Overview/page.json')
        foreach ($source in 'OverviewByArea', 'OverviewHosts', 'OverviewNotPassing') {
            @($overview.visualInteractions | Where-Object { $_.source -eq $source -and $_.target -eq 'OverviewPassRate' -and $_.type -eq 'NoFilter' }).Count |
                Should -Be 1 -Because $source
        }
    }

    It 'shows the findings and result of the run chosen in Finding detail''s history (regression: an older run left them empty)' {
        $findings = [IO.File]::ReadAllText((Join-Path $Model 'tables/Findings.tmdl'))
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        foreach ($t in $findings, $fact) { $t | Should -Match ([regex]::Escape('ISFILTERED(Runs[CollectedUtc])')) }
        $byName = @{}
        foreach ($v in @($DesignVisuals | Where-Object Page -eq 'FindingDetail')) { $byName[$v.Doc.name] = $v.Doc }
        $byName['DetailHistory'].visual.query.queryState.Values.projections.queryRef | Should -Contain 'Runs.CollectedUtc'
        foreach ($pair in @(@('DetailEvidence', 'In evidence'), @('DetailSummary', 'In summary'))) {
            $doc = $byName[$pair[0]]
            $doc.visual.query.queryState.Values.projections.queryRef | Should -Not -Contain 'Runs.CollectedUtc'
            $filters = @($doc.filterConfig.filters.field)
            @($filters | ForEach-Object { if ($_.PSObject.Properties['Column']) { $_.Column.Property } }) | Should -Not -Contain 'IsLatest' -Because $pair[0]
            @($filters | ForEach-Object { if ($_.PSObject.Properties['Measure']) { $_.Measure.Property } }) | Should -Contain $pair[1] -Because $pair[0]
        }
        $detail = Read-JsonFile (Join-Path $Report 'pages/FindingDetail/page.json')
        foreach ($pair in @('DetailHistory>DetailFacts', 'DetailEvidence>DetailFacts', 'DetailEvidence>DetailHistory', 'DetailSummary>DetailFacts', 'DetailSummary>DetailHistory')) {
            $a, $z = $pair -split '>'
            @($detail.visualInteractions | Where-Object { $_.source -eq $a -and $_.target -eq $z -and $_.type -eq 'NoFilter' }).Count | Should -Be 1 -Because $pair
        }
    }

    It 'shows every run in Finding detail, not only the filters of the table it came from (regression: the history showed one run)' {
        (Read-JsonFile (Join-Path $Report 'pages/FindingDetail/page.json')).pageBinding.acceptsFilterContext | Should -Be 'None'
    }

    It 'gives table measures blank, not 0, for nothing (regression: + 0 listed checks and tenants that never occur together)' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        $zero = @([regex]::Matches($fact, "(?m)^\tmeasure '?([^'=]+?)'? = .*\+ 0$") | ForEach-Object { $_.Groups[1].Value })
        $zero | Should -Contain 'Result count'
        foreach ($v in @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in 'tableEx', 'pivotTable' })) {
            foreach ($role in $v.Doc.visual.query.queryState.PSObject.Properties) {
                foreach ($pr in @($role.Value.projections)) {
                    if ($pr.field.PSObject.Properties['Measure']) { $zero | Should -Not -Contain $pr.field.Measure.Property -Because $v.Doc.name }
                }
            }
        }
    }

    It 'fits fixed column widths inside each table (regression: tables scrolled sideways)' {
        $fixed = @($DesignVisuals | Where-Object { $_.Doc.visual.PSObject.Properties['objects'] -and $_.Doc.visual.objects.PSObject.Properties['columnWidth'] })
        $fixed.Count | Should -BeGreaterOrEqual 4
        foreach ($v in $fixed) {
            $sum = ($v.Doc.visual.objects.columnWidth | ForEach-Object { [double]($_.properties.value.expr.Literal.Value -replace 'D$') } | Measure-Object -Sum).Sum
            $inside = $v.Doc.position.width - 32
            $sum | Should -BeLessOrEqual ($inside - 12) -Because $v.Doc.name
            $sum | Should -BeGreaterOrEqual ($inside - 24) -Because $v.Doc.name
            @($v.Doc.visual.objects.columnWidth).Count | Should -Be @($v.Doc.visual.query.queryState.Values.projections).Count -Because $v.Doc.name
        }
    }

    It 'writes the area bar counts in white inside the bars, readable on every status colour (regression: dark counts were hard to read)' {
        $bars = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'OverviewByArea' })[0].Doc.visual.objects
        $labels = $bars.labels[0].properties
        $labels.labelPosition.expr.Literal.Value | Should -Be "'InsideCenter'"
        $white = $labels.color.solid.color.expr.Literal.Value.Trim("'")
        $white | Should -Be '#ffffff'
        $bars.valueAxis[0].properties.show.expr.Literal.Value | Should -Be 'false'
        foreach ($dp in @($bars.dataPoint)) {
            $fill = $dp.properties.fill.solid.color.expr.Literal.Value.Trim("'")
            Get-ContrastRatio $white $fill | Should -BeGreaterOrEqual 4.5 -Because $fill
        }
    }

    It 'colours status series with the shared colours (regression: ThemeDataColor reaches only the first eight theme colours, so Fail showed orange)' {
        $light = @{}
        foreach ($row in $StatusRows) { $light["'$($row.Light)'"] = $row.Status }
        $series = @($DesignVisuals | ForEach-Object { $doc = $_.Doc
                if ($doc.visual.PSObject.Properties['objects'] -and $doc.visual.objects.PSObject.Properties['dataPoint']) {
                    foreach ($dp in @($doc.visual.objects.dataPoint)) {
                        $c = $dp.properties.fill.solid.color.expr
                        [pscustomobject]@{ Visual = $doc.name; Theme = [bool]$c.PSObject.Properties['ThemeDataColor']; Value = $(if ($c.PSObject.Properties['Literal']) { $c.Literal.Value }) }
                    }
                } })
        @($series | Where-Object Theme) | Should -BeNullOrEmpty
        @($series | Where-Object Value).Count | Should -BeGreaterThan 1
        foreach ($s in @($series | Where-Object Value)) { $light.ContainsKey($s.Value) | Should -BeTrue -Because "$($s.Visual) $($s.Value)" }
    }

    It 'draws a point at 0% for a run where nothing passed (regression: it was blank, so the graph skipped it)' {
        $fact = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        $fact | Should -Match 'RETURN DIVIDE\(passed \+ 0, judged\)'
    }

    It 'leaves room below 0 on every line chart (regression: points at 0 were cut in half by the axis)' {
        $lines = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -eq 'lineChart' } | ForEach-Object Doc)
        $lines.Count | Should -Be 2
        $model = ($Tables | ForEach-Object Text) -join "`n"
        foreach ($doc in $lines) {
            $start = $doc.visual.objects.valueAxis[0].properties.start.expr
            if ($start.PSObject.Properties['Literal']) { [double]($start.Literal.Value.TrimEnd('D')) | Should -BeLessThan 0 -Because $doc.name }
            else { $model | Should -Match "measure '$($start.Measure.Property)' = -0\.\d+ \* MAX\(1, " -Because $doc.name }
        }
        $rate = @($lines | Where-Object name -eq 'OverviewPassRate')[0]
        [double]($rate.visual.objects.valueAxis[0].properties.end.expr.Literal.Value.TrimEnd('D')) | Should -BeGreaterThan 1
    }

    It 'says why a table or chart is empty (regression: an empty page looked like a fault)' {
        $data = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in 'tableEx', 'pivotTable', 'barChart', 'lineChart', 'donutChart' })
        $data.Count | Should -Be 12
        $measures = @($Tables | ForEach-Object { $t = $_; $t.Measures | ForEach-Object { "$($t.Name).$_" } })
        foreach ($v in $data) {
            $name = $v.Doc.name
            $card = @($DesignVisuals | Where-Object { $_.Page -eq $v.Page -and $_.Doc.name -eq "${name}Empty" })
            $card.Count | Should -Be 1 -Because $name
            $ref = $card[0].Doc.visual.query.queryState.Data.projections[0].queryRef
            $ref | Should -BeLike "*.$name empty"
            $measures | Should -Contain $ref
            # Behind the visual, which lets it through, and over the same place.
            $card[0].Doc.position.z | Should -BeLessThan $v.Doc.position.z -Because $name
            foreach ($side in 'x', 'y', 'width', 'height') { $card[0].Doc.position.$side | Should -Be $v.Doc.position.$side -Because "$name $side" }
            $v.Doc.visual.visualContainerObjects.background[0].properties.show.expr.Literal.Value | Should -Be 'false' -Because $name
            # A framed table's message sits in front of its frame.
            $frame = @($DesignVisuals | Where-Object { $_.Page -eq $v.Page -and $_.Doc.name -eq "${name}Frame" })
            if ($frame.Count) { $card[0].Doc.position.z | Should -BeGreaterThan $frame[0].Doc.position.z -Because $name }
        }
    }

    It 'filters each message as its table or chart is filtered, and never by its own visual''s click' {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $Report 'pages') -Recurse -Filter 'page.json') {
            $doc = Read-JsonFile $file.FullName
            $names = @($DesignVisuals | Where-Object Page -eq $file.Directory.Name | ForEach-Object { $_.Doc.name })
            if (-not @($names | Where-Object { $_ -like '*Empty' }).Count) { continue }
            $pairs = @($doc.visualInteractions | ForEach-Object { "$($_.source) $($_.target) $($_.type)" })
            foreach ($i in @($doc.visualInteractions | Where-Object { $_.type -eq 'NoFilter' -and "$($_.target)Empty" -in $names })) { $pairs | Should -Contain "$($i.source) $($i.target)Empty NoFilter" }
            foreach ($card in @($names | Where-Object { $_ -like '*Empty' })) { $pairs | Should -Contain "$($card -replace 'Empty$', '') $card NoFilter" }
        }
    }

    It 'filters a bar or ring chart on a click elsewhere, or leaves it alone, and never only dims it (regression: a dimmed bar beside a message that there were none)' {
        $charts = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in 'barChart', 'donutChart' })
        $charts.Count | Should -Be 2
        foreach ($chart in $charts) {
            $doc = Read-JsonFile (Join-Path $Report "pages/$($chart.Page)/page.json")
            $sources = @($DesignVisuals | Where-Object { $_.Page -eq $chart.Page -and $_.Doc.name -ne $chart.Doc.name -and $_.Doc.visual.visualType -in 'tableEx', 'pivotTable', 'barChart', 'lineChart', 'donutChart' } | ForEach-Object { $_.Doc.name })
            $sources.Count | Should -BeGreaterThan 0
            foreach ($source in $sources) {
                @($doc.visualInteractions | Where-Object { $_.source -eq $source -and $_.target -eq $chart.Doc.name -and $_.type -in 'DataFilter', 'NoFilter' }).Count | Should -Be 1 -Because "$source to $($chart.Doc.name)"
            }
        }
    }

    It 'never says none for tenants whose data was not collected' {
        $model = ($Tables | ForEach-Object Text) -join "`n"
        $empty = @([regex]::Matches($model, "(?s)measure '(\w+) empty' =(.*?)lineageTag"))
        $empty.Count | Should -Be 12
        foreach ($m in $empty) {
            $m.Groups[2].Value | Should -Match '\[(Latest run|Run) gap\]' -Because $m.Groups[1].Value
            if ($m.Groups[2].Value -match '"No (Fail|high)') { $m.Groups[2].Value | Should -Match '\[Not collected note\]' -Because $m.Groups[1].Value }
        }
    }

    It 'keeps each page''s filters to itself (regression: a slicer set on Overview narrowed Findings)' {
        $slicers = @($DesignVisuals | Where-Object { $_.Doc.visual.visualType -in 'slicer', 'advancedSlicerVisual' })
        $slicers.Count | Should -BeGreaterOrEqual 12
        foreach ($s in $slicers) { $s.Doc.visual.PSObject.Properties['syncGroup'] | Should -BeNullOrEmpty -Because $s.Doc.name }
    }

    It 'lists the data each tenant''s latest run did not collect, not every run''s (regression: older runs'' gaps were listed too)' {
        $doc = @($DesignVisuals | Where-Object { $_.Doc.name -eq 'FindingsDatasets' })[0].Doc
        @($doc.filterConfig.filters | Where-Object { $_.field.PSObject.Properties['Column'] -and $_.field.Column.Property -eq 'IsLatest' }).Count | Should -Be 1
        $text = [IO.File]::ReadAllText((Join-Path $Model 'tables/Datasets.tmdl'))
        [regex]::Match($text, "(?s)measure 'FindingsDatasets empty' =(.*?)lineageTag").Groups[1].Value | Should -Match ([regex]::Escape('KEEPFILTERS(Runs[IsLatest] = TRUE())'))
    }

    It 'adds no blank dataset for a report with none (regression: an empty nested table expands to one row of nulls)' {
        [IO.File]::ReadAllText((Join-Path $Model 'tables/Datasets.tmdl')) | Should -Match 'Expanded = Table\.SelectRows\(Every, each \[Dataset\] <> null\)'
    }

    It 'follows the severity chosen in Checks to see first (regression: with Low chosen the list was empty)' {
        $text = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        foreach ($name in 'In first list', 'OverviewNotPassing empty') {
            [regex]::Match($text, "(?s)measure '$name' =(.*?)lineageTag").Groups[1].Value | Should -Match 'ISFILTERED\(Results\[Severity\]\)' -Because $name
        }
    }

    It 'says no check matches before it says all were skipped (regression: an area with no high-severity check read as all skipped)' {
        $text = [IO.File]::ReadAllText((Join-Path $Model 'tables/Results.tmdl'))
        $skipped = @([regex]::Matches($text, '"No check could be judged: all skipped\."'))
        $skipped.Count | Should -Be 5
        @([regex]::Matches($text, '"No check matches the filters\.", IF\(ISBLANK\(')).Count | Should -Be $skipped.Count
        # DAX refuses COALESCE with one value, and Desktop only says so once the page is open.
        $text | Should -Not -Match 'COALESCE\(\[[^\],]+\]\)'
    }

    It 'gives every chart and table alt text' {
        $needAlt = @($DesignVisuals | Where-Object { $_.Page -in 'Overview', 'Findings', 'FindingDetail' -and
                $_.Doc.visual.visualType -in 'lineChart', 'barChart', 'donutChart', 'tableEx', 'advancedSlicerVisual' })
        $needAlt.Count | Should -BeGreaterThan 5
        foreach ($v in $needAlt) { $v.Doc.visual.visualContainerObjects.general[0].properties.altText.expr.Literal.Value | Should -Not -BeNullOrEmpty -Because $v.Doc.name }
    }

    It 'uses the shared status colours in the HTML report' {
        $script = [IO.File]::ReadAllText((Join-Path $Root 'Invoke-EntraAccessAudit.ps1'))
        foreach ($row in @($StatusRows | Where-Object Status -in 'Fail', 'Warn', 'Error', 'Pass', 'Skipped')) {
            $var = if ($row.Status -eq 'Skipped') { 'skip' } else { $row.Status.ToLower() }
            $script | Should -Match ("--{0}:\s*{1}" -f $var, $row.Light) -Because "$($row.Status) light"
            $script | Should -Match ("--{0}:\s*{1}" -f $var, $row.Dark) -Because "$($row.Status) dark"
        }
    }
}
