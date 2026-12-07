[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [switch]$ScanWholeC,
    [int]$MaxTextFileSizeMB = 8,
    [int]$MaxFilesToScan = 250000,
    [int]$MaxAclFilesToScan = 20000,
    [string[]]$AdditionalScanRoot = @()
)

# Read-only Windows LPE reconnaissance. It inventories configuration and ACLs,
# and fingerprints possible secrets without writing their values to the report.

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$script:Started = Get-Date

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path (Get-Location) ("lpe-recon-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$script:LiveLogPath = Join-Path $OutputDirectory 'live.log'
$script:FindingsLivePath = Join-Path $OutputDirectory 'findings-live.jsonl'
Set-Content -LiteralPath $script:LiveLogPath -Value ("# read-only LPE recon started {0}" -f (Get-Date).ToString('o')) -Encoding UTF8
Set-Content -LiteralPath $script:FindingsLivePath -Value '' -Encoding UTF8

$script:Findings = [System.Collections.Generic.List[object]]::new()
$script:Inventory = [ordered]@{}
$script:CurrentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$script:TokenSids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
[void]$script:TokenSids.Add($script:CurrentIdentity.User.Value)
foreach ($group in @($script:CurrentIdentity.Groups)) {
    try { [void]$script:TokenSids.Add($group.Translate([System.Security.Principal.SecurityIdentifier]).Value) } catch {}
}

function Write-Live {
    param([string]$Text, [ConsoleColor]$Color = [ConsoleColor]::Gray)
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Text
    Write-Host $line -ForegroundColor $Color
    try { Add-Content -LiteralPath $script:LiveLogPath -Value $line -Encoding UTF8 } catch {}
}

function Add-Inventory {
    param([string]$Name, [object]$Value)
    $script:Inventory[$Name] = @($Value)
    Write-Live ("inventory: {0}" -f $Name) DarkGray
}

function Add-Finding {
    param(
        [ValidateSet('Info','Low','Medium','High')][string]$Severity = 'Info',
        [string]$Category,
        [string]$Check,
        [string]$Path,
        [string]$Evidence,
        [string]$Detail,
        [string]$Remediation = '',
        [string[]]$Tags = @()
    )
    $item = [pscustomobject][ordered]@{
        Time         = (Get-Date).ToString('o')
        Severity     = $Severity
        Category     = $Category
        Check        = $Check
        Path         = $Path
        Evidence     = $Evidence
        Detail       = $Detail
        Remediation  = $Remediation
        Tags         = ($Tags -join ',')
    }
    [void]$script:Findings.Add($item)
    try {
        $item | ConvertTo-Json -Compress -Depth 6 | Add-Content -LiteralPath $script:FindingsLivePath -Encoding UTF8
    } catch {}
    $colour = switch ($Severity) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'Cyan' } default { 'Gray' } }
    Write-Live ("{0} {1} {2}" -f $Severity.ToUpperInvariant(), $Category, $Check) $colour
}

function Get-ExpandedPath {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($Value.Trim())
    if ($expanded.StartsWith('"') -and $expanded.Contains('"', 1)) {
        return $expanded.Substring(1, $expanded.IndexOf('"', 1) - 1)
    }
    return ($expanded -split '\s+')[0]
}

function Get-CommandPath {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $value = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($value.StartsWith('"')) {
        $end = $value.IndexOf('"', 1)
        if ($end -gt 1) { return $value.Substring(1, $end - 1) }
    }
    $candidate = ($value -split '\s+')[0]
    if ($candidate -match '^(?i)(cmd|powershell|pwsh|rundll32|svchost|msiexec)(\.exe)?$') {
        return $candidate
    }
    return $candidate
}

function Get-PathAclRisk {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return @() }
    $resolved = $Path
    try { $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path } catch { return @() }
    try {
        $acl = Get-Acl -LiteralPath $resolved -ErrorAction Stop
        $risky = foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $sid = $rule.IdentityReference.Value
            $rights = [string]$rule.FileSystemRights
            $writeLike = $rights -match 'Write|Modify|FullControl|ChangePermissions|TakeOwnership|CreateFiles|AppendData|Delete'
            if ($rule.AccessControlType -eq 'Allow' -and $writeLike -and ($script:TokenSids.Contains($sid) -or $sid -in @('S-1-1-0','S-1-5-11','S-1-5-32-545'))) {
                [pscustomobject]@{
                    Identity = $rule.IdentityReference.Value
                    Rights = $rights
                    Inherited = $rule.IsInherited
                    AccessControlType = [string]$rule.AccessControlType
                }
            }
        }
        return @($risky)
    } catch { return @() }
}

function Test-UserWritablePath {
    param([string]$Path)
    $candidate = $Path
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        $candidate = Split-Path -Path $candidate -Parent
    }
    while ($candidate -and -not (Test-Path -LiteralPath $candidate)) {
        $candidate = Split-Path -Path $candidate -Parent
    }
    $risks = @(Get-PathAclRisk -Path $candidate)
    if ($risks.Count -gt 0) {
        return [pscustomobject]@{ Path = $candidate; Risks = $risks }
    }
    return $null
}

function Add-PathRisk {
    param([string]$Category, [string]$Check, [string]$Path, [string]$Detail, [string[]]$Tags = @('ACL'))
    $risk = Test-UserWritablePath -Path $Path
    if ($null -ne $risk) {
        Add-Finding -Severity High -Category $Category -Check $Check -Path $Path `
            -Evidence (($risk.Risks | ForEach-Object { "$($_.Identity):$($_.Rights)" }) -join '; ') `
            -Detail $Detail -Remediation 'Usuń prawo zapisu dla zwykłego użytkownika lub uruchamiaj komponent z katalogu o restrykcyjnym ACL.' -Tags $Tags
        return $true
    }
    return $false
}

function Get-RegistryValueSafe {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Get-RedactedLine {
    param([string]$Line)
    $redacted = $Line -replace '(?i)(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|private[_-]?key)(\s*"?\s*[:=]\s*"?)([^";,\s}]+)', '$1$2<redacted>'
    $redacted = $redacted -replace '(?i)(AKIA[0-9A-Z]{12,})', '<redacted-aws-access-key>'
    $redacted = $redacted -replace '(?i)(-----BEGIN [^-]+ PRIVATE KEY-----)', '<redacted-private-key>'
    return $redacted.Trim()
}

function Get-LineFingerprint {
    param([string]$Line)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Line))).Replace('-', '')).ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Invoke-SecretScan {
    param([string[]]$Roots)
    $extensions = @('.ps1','.psm1','.psd1','.cmd','.bat','.vbs','.js','.jse','.wsf','.hta','.xml','.json','.ini','.config','.yaml','.yml','.env','.txt','.log','.rdp','.conf','.properties','.toml','.cfg','.cer','.pem','.key')
    $namePattern = '(?i)(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|private[_-]?key|connectionstring|authorization\s*:\s*bearer|aws_access_key_id|aws_secret_access_key|azurestorageconnectionstring)'
    $seen = 0
    foreach ($root in @($Roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) })) {
        Write-Live "secret-scan: $root" DarkGray
        try {
            Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -le ($MaxTextFileSizeMB * 1MB) -and ($extensions -contains $_.Extension.ToLowerInvariant() -or $_.Name -match '(?i)(unattend|sysprep|web\.config|\.env$|credentials|secret|config)') } |
                ForEach-Object {
                    if ($seen -ge $MaxFilesToScan) { return }
                    $file = $_
                    $seen++
                    try {
                        $lineNo = 0
                        foreach ($line in [IO.File]::ReadLines($file.FullName)) {
                            $lineNo++
                            if ($line -match $namePattern) {
                                Add-Finding -Severity Medium -Category 'Secrets' -Check 'Potential secret-like content' -Path $file.FullName `
                                    -Evidence ("line={0}; fingerprint={1}; preview={2}" -f $lineNo, (Get-LineFingerprint -Line $line), (Get-RedactedLine -Line $line)) `
                                    -Detail 'Dopasowanie zostało zredagowane. Zweryfikuj, czy jest to realny sekret oraz kto może odczytać plik.' `
                                    -Remediation 'Usuń sekret z pliku, zmień poświadczenie i zastosuj bezpieczny magazyn sekretów.' -Tags @('SECRET','CONTENT')
                            }
                        }
                    } catch {}
                }
        } catch {}
    }
    Write-Live ("secret-scan: przeanalizowano plików {0}" -f $seen) DarkGray
}

function Collect-System {
    Write-Live 'system and token inventory' Cyan
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    Add-Inventory 'System' ([pscustomobject][ordered]@{
        ComputerName = $env:COMPUTERNAME
        User = $env:USERNAME
        Domain = $env:USERDOMAIN
        OS = $os.Caption
        Version = $os.Version
        Build = $os.BuildNumber
        Architecture = $os.OSArchitecture
        BootTime = $os.LastBootUpTime
        DomainJoined = $cs.PartOfDomain
        DomainName = $cs.Domain
        Manufacturer = $cs.Manufacturer
        Model = $cs.Model
    })
    Add-Inventory 'WhoAmI' (& whoami /all 2>&1 | Out-String)
    Add-Inventory 'Environment' (Get-ChildItem Env: | ForEach-Object {
        $secretName = $_.Name -match '(?i)(pass|secret|token|key|credential)'
        [pscustomobject]@{ Name = $_.Name; Value = if ($secretName) { '<redacted>' } else { $_.Value } }
    })

    $privs = & whoami /priv 2>&1 | Out-String
    Add-Inventory 'Privileges' $privs
    foreach ($interesting in @('SeImpersonatePrivilege','SeAssignPrimaryTokenPrivilege','SeDebugPrivilege','SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege','SeLoadDriverPrivilege','SeCreateTokenPrivilege')) {
        if ($privs -match [regex]::Escape($interesting) -and $privs -match '(?i)Enabled') {
            Add-Finding -Severity Medium -Category 'Token' -Check 'Sensitive token privilege present' -Path $env:USERNAME `
                -Evidence $interesting -Detail 'Obecność przywileju nie jest sama w sobie dowodem LPE. Zapisz stan Enabled/Disabled i sprawdź, czy działa w bieżącym tokenie.' -Tags @('TOKEN','PRIVILEGE')
        }
    }
    $groups = & whoami /groups 2>&1 | Out-String
    Add-Inventory 'Groups' $groups
}

function Collect-Policies {
    Write-Live 'policy and UAC inventory' Cyan
    $policy = [ordered]@{}
    $policy.AlwaysInstallElevatedHKLM = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    $policy.AlwaysInstallElevatedHKCU = Get-RegistryValueSafe 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    $policy.EnableLUA = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    $policy.ConsentPromptBehaviorAdmin = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
    $policy.ConsentPromptBehaviorUser = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorUser'
    $policy.PromptOnSecureDesktop = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'PromptOnSecureDesktop'
    $policy.LsaRunAsPPL = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $policy.WDigestUseLogonCredential = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    $policy.DisableRestrictedAdmin = Get-RegistryValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'DisableRestrictedAdmin'
    $policy.AutoAdminLogon = Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
    $policy.DefaultPasswordPresent = $null -ne (Get-RegistryValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword')
    Add-Inventory 'Policies' ([pscustomobject]$policy)
    if ($policy.AlwaysInstallElevatedHKLM -eq 1 -and $policy.AlwaysInstallElevatedHKCU -eq 1) {
        Add-Finding -Severity High -Category 'Policy' -Check 'AlwaysInstallElevated enabled in HKLM and HKCU' `
            -Path 'HKLM/HKCU Software\Policies\Microsoft\Windows\Installer' -Evidence 'AlwaysInstallElevated=1 in both hives' `
            -Detail 'Windows Installer may run user-triggered MSI operations with elevated privileges.' -Remediation 'Wyłącz politykę w konfiguracji komputera i użytkownika.' -Tags @('MSI','POLICY','LPE')
    }
    if ($policy.AutoAdminLogon -eq 1 -or $policy.DefaultPasswordPresent) {
        Add-Finding -Severity High -Category 'Policy' -Check 'Auto logon or Winlogon password value present' -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' `
            -Evidence ("AutoAdminLogon={0}; DefaultPasswordPresent={1}" -f $policy.AutoAdminLogon, $policy.DefaultPasswordPresent) `
            -Detail 'Nie zapisano wartości hasła. Potwierdź właściciela ustawienia i zakres dostępu.' -Tags @('CREDENTIALS','POLICY')
    }
    try {
        $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        Add-Inventory 'DeviceGuard' $dg | Out-Null
    } catch {}
}

function Collect-Autoruns {
    Write-Live 'autoruns and startup inventory' Cyan
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $items = foreach ($key in $keys) {
        try {
            $props = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
            foreach ($prop in $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
                $path = Get-CommandPath ([string]$prop.Value)
                $risk = Test-UserWritablePath $path
                if ($risk) {
                    Add-Finding -Severity High -Category 'Autoruns' -Check 'User-writable autorun target' -Path $path `
                        -Evidence ("Key={0}; Value={1}; ACL={2}" -f $key, $prop.Name, (($risk.Risks | Out-String).Trim())) `
                        -Detail 'Proces uruchamiany przy logowaniu wskazuje na obiekt modyfikowalny przez bieżącego użytkownika/grupę.' -Tags @('AUTORUN','ACL','LPE')
                }
                [pscustomobject]@{ Key = $key; Name = $prop.Name; Command = [string]$prop.Value; ResolvedPath = $path }
            }
        } catch {}
    }
    Add-Inventory 'Autoruns' $items
    $startup = @($env:ProgramData, $env:APPDATA) | ForEach-Object { Join-Path $_ 'Microsoft\Windows\Start Menu\Programs\Startup' }
    foreach ($dir in $startup) {
        if (Test-Path -LiteralPath $dir) {
            foreach ($file in Get-ChildItem -LiteralPath $dir -Force -File) {
                Add-PathRisk -Category 'Autoruns' -Check 'Startup folder file writable' -Path $file.FullName -Detail 'Plik w katalogu Startup może zostać zmieniony przed kolejnym logowaniem użytkownika.' -Tags @('AUTORUN','STARTUP','ACL') | Out-Null
            }
        }
    }
}

function Collect-Services {
    Write-Live 'services and service ACL inventory' Cyan
    $services = @(Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ServiceType)
    Add-Inventory 'Services' $services
    foreach ($service in $services) {
        $path = Get-CommandPath $service.PathName
        if (-not $path) { continue }
        if ($path -match '(?i)\s' -and $service.PathName -notmatch '^\s*"') {
            Add-Finding -Severity Medium -Category 'Services' -Check 'Unquoted service path' -Path $service.Name -Evidence $service.PathName `
                -Detail 'Niekwotowana ścieżka zawierająca spacje wymaga dalszej analizy kolejności rozwiązywania ścieżki.' -Tags @('SERVICE','UNQUOTED')
        }
        $isHigh = $service.StartName -match '(?i)(LocalSystem|NT AUTHORITY\\SYSTEM|LocalService|NetworkService|\\SYSTEM$)'
        if ($isHigh) {
            Add-PathRisk -Category 'Services' -Check 'Privileged service image or parent writable' -Path $path `
                -Detail ("Usługa {0} działa jako {1}; binpath={2}" -f $service.Name, $service.StartName, $service.PathName) -Tags @('SERVICE','SYSTEM','ACL','LPE') | Out-Null
        }
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
        $regRisk = Get-PathAclRisk -Path $regPath
        if ($regRisk.Count -gt 0 -and $isHigh) {
            Add-Finding -Severity High -Category 'Services' -Check 'Privileged service registry key writable' -Path $regPath `
                -Evidence (($regRisk | Out-String).Trim()) -Detail 'Bieżący użytkownik lub jego grupa ma prawo modyfikacji klucza konfiguracji usługi.' -Tags @('SERVICE','REGISTRY','ACL','LPE')
        }
    }
}

function Collect-Tasks {
    Write-Live 'scheduled task inventory' Cyan
    $taskRows = [System.Collections.Generic.List[object]]::new()
    try { $tasks = @(Get-ScheduledTask) } catch { $tasks = @() }
    foreach ($task in $tasks) {
        foreach ($action in @($task.Actions)) {
            $execute = [string]$action.Execute
            $path = Get-CommandPath $execute
            $principal = [string]$task.Principal.UserId
            $high = $principal -match '(?i)(SYSTEM|LOCALSERVICE|NETWORKSERVICE|ADMINISTRATORS|BUILTIN\\ADMINISTRATORS)'
            $taskFile = Join-Path $env:windir ("System32\Tasks\{0}{1}" -f $task.TaskPath.TrimStart('\'), $task.TaskName)
            if ($high -and $path) {
                Add-PathRisk -Category 'ScheduledTasks' -Check 'Privileged task action writable' -Path $path `
                    -Detail ("Task={0}{1}; Principal={2}; Execute={3}" -f $task.TaskPath, $task.TaskName, $principal, $execute) -Tags @('TASK','SYSTEM','ACL','LPE') | Out-Null
            }
            [void]$taskRows.Add([pscustomobject]@{
                TaskPath = $task.TaskPath
                TaskName = $task.TaskName
                State = [string]$task.State
                Principal = $principal
                RunLevel = [string]$task.Principal.RunLevel
                Execute = $execute
                Arguments = [string]$action.Arguments
                WorkingDirectory = [string]$action.WorkingDirectory
                TaskFile = $taskFile
            })
        }
    }
    Add-Inventory 'ScheduledTasks' $taskRows
}

function Collect-Processes {
    Write-Live 'process and executable ACL inventory' Cyan
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($process in @(Get-CimInstance Win32_Process)) {
        $owner = $null
        try { $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner } catch {}
        $path = [string]$process.ExecutablePath
        if ($path) {
            $risk = Test-UserWritablePath $path
            if ($risk -and $owner.User -match '(?i)(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ADMINISTRATOR)') {
                Add-Finding -Severity High -Category 'Processes' -Check 'Privileged running process image writable' -Path $path `
                    -Evidence ("Owner={0}\{1}; PID={2}; ACL={3}" -f $owner.Domain, $owner.User, $process.ProcessId, (($risk.Risks | Out-String).Trim())) `
                    -Detail 'Uruchomiony proces o wysokich uprawnieniach wskazuje na obiekt modyfikowalny przez bieżącego użytkownika/grupę.' -Tags @('PROCESS','SYSTEM','ACL','LPE')
            }
        }
        [void]$rows.Add([pscustomobject]@{ PID = $process.ProcessId; Name = $process.Name; Owner = if ($owner) { "$($owner.Domain)\$($owner.User)" } else { $null }; Path = $path; CommandLine = [string]$process.CommandLine })
    }
    Add-Inventory 'Processes' $rows
}

function Collect-Drivers {
    Write-Live 'driver inventory' Cyan
    $drivers = @(Get-CimInstance Win32_SystemDriver | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ServiceType)
    Add-Inventory 'Drivers' $drivers
    foreach ($driver in $drivers) {
        $path = Get-CommandPath $driver.PathName
        if ($path) {
            $risk = Test-UserWritablePath $path
            if ($risk -and $driver.StartName -match '(?i)(SYSTEM|LocalSystem)') {
                Add-Finding -Severity High -Category 'Drivers' -Check 'Privileged driver image writable' -Path $path `
                    -Evidence (($risk.Risks | Out-String).Trim()) -Detail ("Driver={0}; State={1}; StartMode={2}" -f $driver.Name, $driver.State, $driver.StartMode) -Tags @('DRIVER','KERNEL','ACL','LPE')
            }
        }
    }
}

function Collect-PathAndCom {
    Write-Live 'PATH, IFEO, App Paths and user COM inventory' Cyan
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    Add-Inventory 'Path' ([pscustomobject]@{ Machine = $machinePath; User = $userPath })
    foreach ($part in @($machinePath -split ';', $userPath -split ';')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        $expanded = [Environment]::ExpandEnvironmentVariables($part.Trim())
        $risk = Test-UserWritablePath $expanded
        if ($risk) {
            Add-Finding -Severity High -Category 'PATH' -Check 'User-writable executable search path' -Path $expanded `
                -Evidence (($risk.Risks | Out-String).Trim()) -Detail 'Proces uruchamiający niezkwalifikowaną nazwę może załadować plik z modyfikowalnego katalogu.' -Tags @('PATH','DLL','ACL','LPE')
        }
    }
    try {
        $ifeo = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction Stop
        foreach ($key in $ifeo) {
            $debugger = Get-RegistryValueSafe $key.PSPath 'Debugger'
            if ($debugger) {
                Add-Finding -Severity Medium -Category 'Registry' -Check 'Image File Execution Options debugger' -Path $key.Name `
                    -Evidence (Get-RedactedLine $debugger) -Detail 'Debugger override może zmienić proces uruchamiany dla wskazanego obrazu.' -Tags @('IFEO','REGISTRY','LPE')
            }
        }
    } catch {}
    try {
        $clsid = Get-ChildItem 'HKCU:\Software\Classes\CLSID' -ErrorAction Stop
        foreach ($key in $clsid) {
            foreach ($sub in @('InprocServer32','LocalServer32')) {
                $server = Get-RegistryValueSafe "$($key.PSPath)\$sub" '(default)'
                if (-not $server) { $server = Get-RegistryValueSafe "$($key.PSPath)\$sub" '' }
                if ($server) {
                    $path = Get-CommandPath ([string]$server)
                    if (Test-Path -LiteralPath $path) {
                        Add-PathRisk -Category 'COM' -Check 'User COM server target writable' -Path $path -Detail ("CLSID={0}; Server={1}" -f $key.PSChildName, $server) -Tags @('COM','REGISTRY','ACL','LPE') | Out-Null
                    } else {
                        Add-Finding -Severity Medium -Category 'COM' -Check 'User COM server target missing' -Path $key.Name -Evidence $server -Detail 'Brakujący COM server wymaga dalszej weryfikacji kontekstu ładowania.' -Tags @('COM','REGISTRY')
                    }
                }
            }
        }
    } catch {}
}

function Collect-InstalledSoftware {
    Write-Live 'installed software and package inventory' Cyan
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $apps = foreach ($root in $roots) {
        Get-ItemProperty $root | Where-Object DisplayName | Select-Object DisplayName, DisplayVersion, Publisher, InstallLocation, UninstallString, QuietUninstallString, PSPath
    }
    Add-Inventory 'InstalledSoftware' $apps
    foreach ($app in $apps) {
        foreach ($command in @($app.UninstallString, $app.QuietUninstallString)) {
            $path = Get-CommandPath ([string]$command)
            if ($path) { Add-PathRisk -Category 'Software' -Check 'Uninstall/repair executable writable' -Path $path -Detail ("Application={0}; Version={1}" -f $app.DisplayName, $app.DisplayVersion) -Tags @('SOFTWARE','ACL') | Out-Null }
        }
    }
}

function Collect-WmiSubscriptions {
    Write-Live 'WMI permanent event subscription inventory' Cyan
    $rows = @()
    try {
        $filters = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter)
        $consumers = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer)
        $bindings = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding)
        Add-Inventory 'WmiEventFilters' $filters
        Add-Inventory 'WmiEventConsumers' $consumers
        Add-Inventory 'WmiEventBindings' $bindings
        foreach ($consumer in $consumers) {
            $text = ($consumer | Out-String).Trim()
            if ($text -match '(?i)(CommandLineTemplate|ExecutablePath|ScriptText|ActiveScriptEventConsumer)') {
                Add-Finding -Severity Medium -Category 'WMI' -Check 'Permanent WMI consumer present' -Path ([string]$consumer.Name) -Evidence (Get-RedactedLine $text) -Detail 'WMI consumers mogą uruchamiać polecenia w kontekście usługi WMI. Zweryfikuj właściciela i ACL konfiguracji.' -Tags @('WMI','PERSISTENCE','LPE')
            }
        }
    } catch {
        Add-Inventory 'WmiSubscriptionsError' $_.Exception.Message
    }
}

function Collect-Network {
    Write-Live 'network and local endpoint inventory' Cyan
    try {
        $listeners = Get-NetTCPConnection -State Listen | ForEach-Object {
            $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
            [pscustomobject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; PID = $_.OwningProcess; Process = $proc.ProcessName }
        }
        Add-Inventory 'TCPListeners' $listeners
    } catch { Add-Inventory 'TCPListeners' @() }
    try { Add-Inventory 'Shares' (Get-SmbMapping | Select-Object LocalPath, RemotePath, Status, UserName) } catch {}
}

function Collect-DefenderAndManagement {
    Write-Live 'Defender, ConfigMgr and management inventory' Cyan
    try {
        $mp = Get-MpPreference
        Add-Inventory 'DefenderPreferences' ([pscustomobject]@{
            DisableRealtimeMonitoring = $mp.DisableRealtimeMonitoring
            DisableBehaviorMonitoring = $mp.DisableBehaviorMonitoring
            DisableIOAVProtection = $mp.DisableIOAVProtection
            DisableScriptScanning = $mp.DisableScriptScanning
            ExclusionPathCount = @($mp.ExclusionPath).Count
            ExclusionProcessCount = @($mp.ExclusionProcess).Count
            ExclusionExtensionCount = @($mp.ExclusionExtension).Count
        })
        if ($mp.DisableRealtimeMonitoring -eq $true -or $mp.DisableBehaviorMonitoring -eq $true) {
            Add-Finding -Severity Medium -Category 'Defender' -Check 'Defender protection setting disabled' -Path 'Get-MpPreference' -Evidence 'One or more disable flags are true' -Detail 'Potwierdź, czy to konfiguracja zarządzana, oraz czy nie tworzy dodatkowej ścieżki do podmiany plików.' -Tags @('DEFENDER','CONFIG')
        }
    } catch { Add-Inventory 'DefenderPreferences' 'Get-MpPreference niedostępne dla bieżącego konta' }
    $ccmLogs = @("$env:windir\CCM\Logs\AppEnforce.log", "$env:windir\CCM\Logs\AppDiscovery.log", "$env:windir\CCM\Logs\AppIntentEval.log")
    $availableLogs = $ccmLogs | Where-Object { Test-Path -LiteralPath $_ }
    Add-Inventory 'ConfigMgrLogs' $availableLogs
    foreach ($log in $availableLogs) {
        Select-String -LiteralPath $log -Pattern 'Execution Context|with system context|with user context|Executing Command line' -Context 0,1 |
            Select-Object Path, LineNumber, Line, Context | ForEach-Object {
                Add-Inventory ("ConfigMgrLog_{0}" -f ([IO.Path]::GetFileName($log))) ([string]$_)
            }
    }
}

function Collect-HighValueAclTargets {
    Write-Live 'common high-value directory ACL inventory' Cyan
    $targets = @(
        "$env:ProgramData",
        "$env:ProgramFiles",
        "${env:ProgramFiles(x86)}",
        "$env:windir\Tasks",
        "$env:windir\System32\Tasks",
        "$env:windir\Temp",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:windir\CCMCache",
        "$env:ProgramFiles\Velociraptor",
        "$env:ProgramFiles(x86)\Netskope",
        "$env:ProgramData\Netskope",
        "$env:ProgramFiles\Qualys",
        "$env:ProgramFiles(x86)\Qualys",
        "$env:ProgramFiles\Palo Alto Networks",
        "$env:ProgramFiles(x86)\Dameware Development",
        "$env:ProgramFiles\SolarWinds"
    )
    foreach ($target in $targets | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
        Add-PathRisk -Category 'ACL' -Check 'High-value directory writable' -Path $target -Detail 'Katalog zawiera potencjalnie uprzywilejowane komponenty lub skrypty.' -Tags @('ACL','DIRECTORY') | Out-Null
    }
}

function Collect-WritablePayloads {
    Write-Live 'writable executable, library, driver and script inventory' Cyan
    $extensions = @('.exe','.dll','.sys','.ocx','.cpl','.ps1','.psm1','.cmd','.bat','.vbs','.js','.jse','.hta','.msi')
    $roots = @(
        $env:ProgramData,
        $env:ProgramFiles,
        "${env:ProgramFiles(x86)}",
        "$env:windir\Tasks",
        "$env:windir\System32\Tasks",
        "$env:windir\System32\drivers",
        "$env:windir\Temp",
        "$env:windir\CCMCache",
        "$env:ProgramData\Microsoft\IntuneManagementExtension",
        "$env:ProgramFiles\Velociraptor",
        "$env:ProgramFiles(x86)\Netskope",
        "$env:ProgramData\Netskope",
        "$env:ProgramFiles\Qualys",
        "$env:ProgramFiles(x86)\Qualys",
        "$env:ProgramFiles\Palo Alto Networks",
        "$env:ProgramFiles\SolarWinds",
        "$env:ProgramFiles(x86)\SolarWinds"
    )
    $seen = 0
    foreach ($root in $roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique) {
        try {
            Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue |
                Where-Object { $extensions -contains $_.Extension.ToLowerInvariant() } |
                ForEach-Object {
                    if ($seen -ge $MaxAclFilesToScan) { return }
                    $seen++
                    $risk = Test-UserWritablePath $_.FullName
                    if ($risk) {
                        Add-Finding -Severity High -Category 'ACL' -Check 'User-writable privileged payload' -Path $_.FullName `
                            -Evidence (($risk.Risks | ForEach-Object { "$($_.Identity):$($_.Rights)" }) -join '; ') `
                            -Detail 'Plik wykonywalny, biblioteka, sterownik albo skrypt w katalogu o znaczeniu systemowym jest modyfikowalny przez bieżącego użytkownika lub jego grupę.' `
                            -Remediation 'Usuń zapis dla zwykłych użytkowników i zweryfikuj, czy plik jest ładowany przez usługę, zadanie albo instalator o wyższych uprawnieniach.' -Tags @('ACL','PAYLOAD','LPE')
                    }
                }
        } catch {}
        if ($seen -ge $MaxAclFilesToScan) { break }
    }
    Write-Live ("payload ACL scan: sprawdzono plików {0}" -f $seen) DarkGray
}

function Collect-SecretTargets {
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($root in @(
        $env:USERPROFILE,
        "$env:PUBLIC",
        "$env:ProgramData",
        "$env:windir\Temp",
        "$env:windir\CCMCache",
        "$env:windir\CCM\Logs",
        "$env:ProgramFiles\Velociraptor",
        "$env:ProgramFiles(x86)\Netskope",
        "$env:ProgramData\Netskope",
        "$env:ProgramFiles\Qualys",
        "$env:ProgramFiles(x86)\Qualys",
        "$env:ProgramFiles\Palo Alto Networks",
        "$env:ProgramFiles\SolarWinds",
        "$env:ProgramFiles(x86)\SolarWinds"
    )) { if ($root -and (Test-Path -LiteralPath $root)) { [void]$roots.Add($root) } }
    foreach ($root in $AdditionalScanRoot) { if ($root -and (Test-Path -LiteralPath $root)) { [void]$roots.Add($root) } }
    if ($ScanWholeC) { [void]$roots.Add('C:\') }
    Invoke-SecretScan -Roots ($roots | Select-Object -Unique)
    try {
        $history = (Get-PSReadLineOption).HistorySavePath
        if ($history -and (Test-Path -LiteralPath $history)) { Invoke-SecretScan -Roots @((Split-Path $history -Parent)) }
    } catch {}
}

Write-Live "start read-only LPE recon on $env:COMPUTERNAME" Green
Collect-System
Collect-Policies
Collect-Autoruns
Collect-Services
Collect-Tasks
Collect-Processes
Collect-Drivers
Collect-PathAndCom
Collect-InstalledSoftware
Collect-WmiSubscriptions
Collect-Network
Collect-DefenderAndManagement
Collect-HighValueAclTargets
Collect-WritablePayloads
Collect-SecretTargets

$script:Findings | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutputDirectory 'findings.csv')
$script:Findings | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 -Path (Join-Path $OutputDirectory 'findings.json')
$script:Inventory | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 -Path (Join-Path $OutputDirectory 'inventory.json')
[pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Started = $script:Started.ToString('o')
    Finished = (Get-Date).ToString('o')
    User = "$env:USERDOMAIN\$env:USERNAME"
    Findings = $script:Findings.Count
    OutputDirectory = (Resolve-Path $OutputDirectory).Path
    LiveLog = (Join-Path (Resolve-Path $OutputDirectory).Path 'live.log')
    FindingsLive = (Join-Path (Resolve-Path $OutputDirectory).Path 'findings-live.jsonl')
    FindingsCsv = (Join-Path (Resolve-Path $OutputDirectory).Path 'findings.csv')
    FindingsJson = (Join-Path (Resolve-Path $OutputDirectory).Path 'findings.json')
    InventoryJson = (Join-Path (Resolve-Path $OutputDirectory).Path 'inventory.json')
} | ConvertTo-Json | Set-Content -Encoding UTF8 -Path (Join-Path $OutputDirectory 'summary.json')

Write-Live ("done: findings={0}; output={1}" -f $script:Findings.Count, (Resolve-Path $OutputDirectory).Path) Green
