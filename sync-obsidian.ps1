<#
.SYNOPSIS
    Syncs your public Obsidian Blog folder into this Hugo (E25DX) site:
      - Blog\Knowledge Bases\<Topic>\  -> content/en/kb/<topic-slug>/
      - Blog\Blog\                     -> content/en/blog/
      - Blog\Projects\                 -> content/en/projects/
.EXAMPLE
    .\sync-obsidian.ps1
    .\sync-obsidian.ps1 -Push
#>
param(
    [switch]$Push,
    [string]$CommitMessage = "Sync Obsidian Blog content"
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot
$ConfigPath = Join-Path $RepoRoot "obsidian-sync.json"
$Config = Get-Content -Path $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$ImgExts = @('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp')

function ConvertTo-Slug([string]$Name) {
    $s = [System.IO.Path]::GetFileNameWithoutExtension($Name)
    if ($s -ieq "README") { return "overview" }
    $s = $s.ToLowerInvariant()
    $s = $s -replace '&', ' and '
    $s = $s -replace '[^a-z0-9]+', '-'
    $s = $s.Trim('-')
    return $s
}

function Escape-Yaml([string]$Text) {
    if ($null -eq $Text) { return '""' }
    $clean = ($Text -replace "`r?`n", " ").Trim()
    $clean = $clean -replace '"', '\"'
    return "`"$clean`""
}

function Convert-ObsidianMarkdown([System.IO.FileInfo]$File, [hashtable]$SlugMap, [string]$UrlPrefix, [string]$ImgUrlPrefix, [int]$Weight, [bool]$IsBlog) {
    $slug = $SlugMap[$File.Name]
    $raw = [System.IO.File]::ReadAllText($File.FullName, [System.Text.Encoding]::UTF8)

    $hasFrontMatter = $raw -match '^(?s)---\r?\n.*?\r?\n---\r?\n'
    $body = $raw
    $title = [System.IO.Path]::GetFileNameWithoutExtension($File.Name)
    if ($title -ieq "README") { $title = "Overview" }

    if (-not $hasFrontMatter) {
        if ($body -match '(?m)^#\s+(.+?)\r?\n') {
            $title = $Matches[1].Trim()
            $body = [regex]::Replace($body, '^#\s+.+?\r?\n(\r?\n)?', '', 1)
        }
    }

    $summary = ""
    foreach ($line in ($body -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -ne "" -and -not $t.StartsWith("#") -and -not $t.StartsWith("|") -and -not $t.StartsWith(">") -and -not $t.StartsWith('```') -and -not $t.StartsWith("-") -and -not $t.StartsWith("![")) {
            $summary = ($t -replace '\[([^\]]+)\]\([^\)]+\)', '$1' -replace '[`*]', '')
            if ($summary.Length -gt 180) { $summary = $summary.Substring(0, 177) + "..." }
            break
        }
    }

    $body = [regex]::Replace($body, '!\[\[([^\]|]+)(?:\|([^\]]+))?\]\]', {
        param($m)
        $imgName = $m.Groups[1].Value.Trim()
        $alt = if ($m.Groups[2].Success) { $m.Groups[2].Value.Trim() } else { [System.IO.Path]::GetFileNameWithoutExtension($imgName) }
        $encoded = [System.Uri]::EscapeDataString($imgName)
        "![$alt]($ImgUrlPrefix/$encoded)"
    })

    $body = [regex]::Replace($body, '\[([^\]]+)\]\((?:\./)?([^)#\r\n]+\.md)(#[^)]+)?\)', {
        param($m)
        $linkText = $m.Groups[1].Value
        $decodedTarget = [System.Uri]::UnescapeDataString($m.Groups[2].Value)
        $anchor = $m.Groups[3].Value
        $targetFile = [System.IO.Path]::GetFileName($decodedTarget)
        if ($SlugMap.ContainsKey($targetFile)) {
            "[$linkText]($UrlPrefix/$($SlugMap[$targetFile])/$anchor)"
        } else {
            $m.Value
        }
    })

    $body = [regex]::Replace($body, '(?<!\!)\[\[([^\]|#]+)(?:#([^\]|]+))?(?:\|([^\]]+))?\]\]', {
        param($m)
        $target = $m.Groups[1].Value.Trim()
        $label = if ($m.Groups[3].Success) { $m.Groups[3].Value.Trim() } else { $target }
        if ($SlugMap.ContainsKey($target)) {
            "[$label]($UrlPrefix/$($SlugMap[$target])/)"
        } else {
            $label
        }
    })

    $dateStr = $File.LastWriteTime.ToString("yyyy-MM-dd")
    $blogLine = if ($IsBlog) { "`nisBlog: true" } else { "" }
    $outContent = if ($hasFrontMatter) {
        $body
    } else {
        @"
---
title: $(Escape-Yaml $title)
date: $dateStr
weight: $Weight
summary: $(Escape-Yaml $summary)$blogLine
---

$body
"@
    }

    return @{ Title = $title; Slug = $slug; Content = $outContent }
}

# 1. Sync Knowledge Bases (auto-discovers every subfolder under Knowledge Bases\)
$kbRoot = Join-Path $Config.blogRoot $Config.knowledgeBasesFolder
$destKbRoot = Join-Path $RepoRoot "content\en\kb"
$sidebarLines = New-Object System.Collections.Generic.List[string]

if (Test-Path $kbRoot) {
    # Clean old topic folders in content/en/kb (preserve _index.md)
    Get-ChildItem -Path $destKbRoot -Directory -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force

    $topicDirs = Get-ChildItem -Path $kbRoot -Directory | Where-Object { -not $_.Name.StartsWith(".") -and -not $_.Name.StartsWith("_") } | Sort-Object Name
    foreach ($topicDir in $topicDirs) {
        $topicName = $topicDir.Name
        $topicSlug = ConvertTo-Slug $topicName
        $destTopicDir = Join-Path $destKbRoot $topicSlug
        $destImgDir = Join-Path $RepoRoot "static\images\kb\$topicSlug"

        New-Item -ItemType Directory -Path $destTopicDir -Force | Out-Null
        if (Test-Path $destImgDir) { Remove-Item -Path $destImgDir -Recurse -Force }
        New-Item -ItemType Directory -Path $destImgDir -Force | Out-Null

        Get-ChildItem -Path $topicDir.FullName -File | Where-Object { $ImgExts -contains $_.Extension.ToLowerInvariant() } | ForEach-Object {
            Copy-Item -Path $_.FullName -Destination (Join-Path $destImgDir $_.Name) -Force
        }

        $mdFiles = Get-ChildItem -Path $topicDir.FullName -Filter "*.md" -File | Where-Object {
            ($Config.excludeFiles -notcontains $_.Name) -and (-not $_.Name.StartsWith(".")) -and (-not $_.Name.StartsWith("_"))
        }
        if (-not $mdFiles) { continue }

        $slugMap = @{}
        foreach ($f in $mdFiles) {
            $s = ConvertTo-Slug $f.Name
            $slugMap[$f.Name] = $s
            $slugMap[[System.IO.Path]::GetFileNameWithoutExtension($f.Name)] = $s
        }

        $sortedFiles = $mdFiles | Sort-Object @{
            Expression = {
                if ($_.Name -ieq "README.md") { "0000" }
                elseif ($_.Name -match '^(\d+)') { "0001_" + $Matches[1].PadLeft(4, '0') + "_" + $_.Name }
                else { "0002_" + $_.Name }
            }
        }

        $topicIndex = @"
---
title: $(Escape-Yaml $topicName)
summary: $(Escape-Yaml "Knowledge Base guides and runbooks for $topicName.")
---
"@
        [System.IO.File]::WriteAllText((Join-Path $destTopicDir "_index.md"), $topicIndex, $Utf8NoBom)

        $sidebarLines.Add("- title: $(Escape-Yaml $topicName)")
        $sidebarLines.Add("  pages:")

        $weight = 1
        foreach ($f in $sortedFiles) {
            $res = Convert-ObsidianMarkdown -File $f -SlugMap $slugMap -UrlPrefix "/kb/$topicSlug" -ImgUrlPrefix "/images/kb/$topicSlug" -Weight $weight -IsBlog $false
            [System.IO.File]::WriteAllText((Join-Path $destTopicDir "$($res.Slug).md"), $res.Content, $Utf8NoBom)
            $sidebarTitle = if ($res.Slug -eq "overview") { "Overview" } else { $res.Title }
            $sidebarLines.Add("    - title: $(Escape-Yaml $sidebarTitle)")
            $sidebarLines.Add("      slug: $topicSlug/$($res.Slug)")
            $weight++
        }
        Write-Host "Synced KB topic '$topicName': $($sortedFiles.Count) articles"
    }
}

$sidebarDir = Join-Path $RepoRoot "data\en\kb"
New-Item -ItemType Directory -Path $sidebarDir -Force | Out-Null
[System.IO.File]::WriteAllText((Join-Path $sidebarDir "sidebar.yaml"), ($sidebarLines -join "`n") + "`n", $Utf8NoBom)

# 2. Sync Flat Sections (Blog & Projects)
function Sync-FlatSection([string]$SourceSubfolder, [string]$SectionName, [bool]$IsBlog, [string]$ComingSoonSummary) {
    $srcDir = Join-Path $Config.blogRoot $SourceSubfolder
    $destDir = Join-Path $RepoRoot "content\en\$SectionName"
    $destImgDir = Join-Path $RepoRoot "static\images\$SectionName"
    New-Item -ItemType Directory -Path $destDir -Force | Out-Null

    # Remove old markdown pages (preserve _index.md)
    Get-ChildItem -Path $destDir -Filter "*.md" -File | Where-Object { $_.Name -ne "_index.md" } | Remove-Item -Force

    $mdFiles = @()
    if (Test-Path $srcDir) {
        if (Test-Path $destImgDir) { Remove-Item -Path $destImgDir -Recurse -Force }
        New-Item -ItemType Directory -Path $destImgDir -Force | Out-Null
        Get-ChildItem -Path $srcDir -File | Where-Object { $ImgExts -contains $_.Extension.ToLowerInvariant() } | ForEach-Object {
            Copy-Item -Path $_.FullName -Destination (Join-Path $destImgDir $_.Name) -Force
        }
        $mdFiles = @(Get-ChildItem -Path $srcDir -Filter "*.md" -File | Where-Object {
            ($Config.excludeFiles -notcontains $_.Name) -and (-not $_.Name.StartsWith(".")) -and (-not $_.Name.StartsWith("_"))
        })
    }

    if ($mdFiles.Count -eq 0) {
        $blogLine = if ($IsBlog) { "`nisBlog: true" } else { "" }
        $comingSoon = @"
---
title: Coming Soon
date: $(Get-Date -Format "yyyy-MM-dd")
summary: $(Escape-Yaml $ComingSoonSummary)$blogLine
---

$ComingSoonSummary Check back shortly!
"@
        [System.IO.File]::WriteAllText((Join-Path $destDir "coming-soon.md"), $comingSoon, $Utf8NoBom)
        Write-Host "Section '$SectionName': empty -> Coming Soon placeholder"
    } else {
        $slugMap = @{}
        foreach ($f in $mdFiles) {
            $s = ConvertTo-Slug $f.Name
            $slugMap[$f.Name] = $s
            $slugMap[[System.IO.Path]::GetFileNameWithoutExtension($f.Name)] = $s
        }
        $weight = 1
        foreach ($f in ($mdFiles | Sort-Object LastWriteTime -Descending)) {
            $res = Convert-ObsidianMarkdown -File $f -SlugMap $slugMap -UrlPrefix "/$SectionName" -ImgUrlPrefix "/images/$SectionName" -Weight $weight -IsBlog $IsBlog
            [System.IO.File]::WriteAllText((Join-Path $destDir "$($res.Slug).md"), $res.Content, $Utf8NoBom)
            $weight++
        }
        Write-Host "Synced section '$SectionName': $($mdFiles.Count) articles"
    }
}

Sync-FlatSection -SourceSubfolder $Config.blogFolder -SectionName "blog" -IsBlog $true -ComingSoonSummary "Blog posts and field stories are on the way."
Sync-FlatSection -SourceSubfolder $Config.projectsFolder -SectionName "projects" -IsBlog $false -ComingSoonSummary "Project write-ups and build logs are on the way."

if ($Push) {
    Push-Location $RepoRoot
    try {
        git add content/ static/ data/
        $status = git status --porcelain
        if ($status) {
            git commit -m $CommitMessage
            git push
            Write-Host "Pushed updates to GitHub!"
        } else {
            Write-Host "No changes to push."
        }
    } finally {
        Pop-Location
    }
}
