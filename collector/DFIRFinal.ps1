#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Advanced Windows DFIR Triage & Threat Hunting Framework

.DESCRIPTION
    Comprehensive Windows DFIR and Threat Hunting script focused on:
    
    - Initial Triage
    - Persistence Hunting
    - Command & Control Detection
    - Exfiltration Detection
    - LOLBIN Abuse
    - WMI Persistence
    - Network Analysis
    - Timeline Correlation
    - Registry Persistence
    - Remote Access Tools
    - File Hashing
    - Parent/Child Process Analysis
    - MITRE ATT&CK Mapping

.NOTES
    
#>

# =========================================================
# Setup
# =========================================================

$TimeStamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$OutputDir = "C:\DFIR_Triage_$TimeStamp"

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

Write-Host "`n[+] Starting Advanced DFIR Triage & Threat Hunting..." -ForegroundColor Cyan

# =========================================================
# Variables
# ========================================================

# Common Legitimate Ports
$CommonPorts = @(80,443,53,135,139,445,3389,22)

# Suspicious Directories
$SuspiciousDirs = @(
    '\AppData\',
    '\ProgramData\',
    '\Temp\',
    '\Users\Public\',
    '\Videos\',
    '\Music\',
    '\Pictures\',
    '\$Recycle.Bin',
    '\Downloads\',
    '\Windows\Temp\',
    '\PerfLogs\',                 
    '\Windows\Tasks\',
    '\Windows\debug\',
    '\Windows\Fonts\',            
    '\Windows\System32\spool\',
    '\Users\Public\Libraries\',
    '\Intel\',                   
    '\Recovery\'
)

$LolbinDefs = @(
    @{ Name='cmd.exe'; Mitre=' '; Abuse=' ' }
    @{ Name='powershell.exe'; Mitre=' '; Abuse=' ' }
    @{ Name='pwsh.exe'; Mitre=' '; Abuse=' ' }
    @{ Name='certutil.exe'; Mitre='T1105'; Abuse='-urlcache|-split|-verifyctl|-f\s+https?://|-decode|-encode' }
    @{ Name='bitsadmin.exe'; Mitre='T1105'; Abuse='/transfer|/create|/addfile|https?://' }
    @{ Name='certreq.exe'; Mitre='T1105'; Abuse='-Post|-config\s+https?://' }
    @{ Name='desktopimgdownldr.exe'; Mitre='T1105'; Abuse='lockscreenurl:https?://' }
    @{ Name='esentutl.exe'; Mitre='T1105'; Abuse='/y|/d|/o|\\\\[^ ]+' }
    @{ Name='finger.exe'; Mitre='T1105'; Abuse='.+@.+' }
    @{ Name='expand.exe'; Mitre='T1105'; Abuse='\\\\[^ ]+|https?://' }
    @{ Name='extrac32.exe'; Mitre='T1105'; Abuse='/C\b|\\\\[^ ]+' }
    @{ Name='hh.exe'; Mitre='T1218.001'; Abuse='https?://|\.chm' }
    @{ Name='ieexec.exe'; Mitre='T1218'; Abuse='https?://' }
    @{ Name='rundll32.exe'; Mitre='T1218.011'; Abuse='javascript:|vbscript:|mshtml|url\.dll|shell32\.dll\s*,\s*Control_RunDLL|,\s*#?\d+|https?://' }
    @{ Name='regsvr32.exe'; Mitre='T1218.010'; Abuse='/i:https?://|scrobj\.dll|/s\s+/u\s+/i:|/i:.*\.(sct|dll)' }
    @{ Name='mshta.exe'; Mitre='T1218.005'; Abuse='https?://|javascript:|vbscript:|\.hta' }
    @{ Name='msiexec.exe'; Mitre='T1218.007'; Abuse='/q.*/i\s+https?://|/i\s+https?://|/y\s' }
    @{ Name='installutil.exe'; Mitre='T1218.004'; Abuse='/logfile=|/LogToConsole=false|/U\b' }
    @{ Name='regasm.exe'; Mitre='T1218.009'; Abuse='/U\b|\.dll' }
    @{ Name='regsvcs.exe'; Mitre='T1218.009'; Abuse='\.dll' }
    @{ Name='odbcconf.exe'; Mitre='T1218.008'; Abuse='/a\s*\{?\s*regsvr|-f\s' }
    @{ Name='mavinject.exe'; Mitre='T1218.013'; Abuse='/INJECTRUNNING' }
    @{ Name='verclsid.exe'; Mitre='T1218.012'; Abuse='/S\s*/C' }
    @{ Name='cmstp.exe'; Mitre='T1218.003'; Abuse='/s\b|/ns\b|\.inf' }
    @{ Name='msdt.exe'; Mitre='T1218'; Abuse='ms-msdt|IT_BrowseForFile|/id\b' }
    @{ Name='forfiles.exe'; Mitre='T1202'; Abuse='/c\b' }
    @{ Name='scriptrunner.exe';Mitre='T1218'; Abuse='-appvscript' }
    @{ Name='pcalua.exe'; Mitre='T1202'; Abuse='-a\b' }
    @{ Name='msxsl.exe'; Mitre='T1220'; Abuse='\.xsl|https?://' }
    @{ Name='wmic.exe'; Mitre='T1218'; Abuse='process\s+call\s+create|/format:https?://|/format:.*xsl|/node:' }
    @{ Name='msbuild.exe'; Mitre='T1127.001'; Abuse='\.(xml|csproj|proj|targets)\b|https?://' }
    @{ Name='csc.exe'; Mitre='T1127';     Abuse='/out:|\.cs\b' }
    @{ Name='wscript.exe'; Mitre='T1059.005'; Abuse='\.(vbs|js|wsf|vbe|jse)\b|//e:|https?://' }
    @{ Name='cscript.exe'; Mitre='T1059.005'; Abuse='\.(vbs|js|wsf|vbe|jse)\b|//e:|https?://' }
    @{ Name='schtasks.exe'; Mitre='T1053.005'; Abuse='/create\b' }
    @{ Name='sc.exe'; Mitre='T1543.003'; Abuse='\bcreate\b|binpath=|\bconfig\b' }
    @{ Name='reg.exe'; Mitre='T1547.001'; Abuse='add\b.*(Run|RunOnce|Winlogon|Image File Execution)|/d\b' }
    @{ Name='ntdsutil.exe'; Mitre='T1003.003'; Abuse='ac\s+i\s+ntds|create\s+full|ifm' }
    @{ Name='rdrleakdiag.exe'; Mitre='T1003.001'; Abuse='/fullmemdmp|/o\b' }
    @{ Name='pktmon.exe'; Mitre='T1040'; Abuse='start\b' }
)
# Remote Access Tools
$RemoteTools = @(
    "teamviewer",
    "anydesk",
    "screenconnect",
    "atera",
    "vnc",
    "ultravnc",
    "tightvnc",
    "rustdesk",
    "splashtop",
    "syncro",
    "n-able",
    "nable",
    "level",  
    "logmein",
    "gotoresolve",
    "goto",
    "pcanywhere",
    "remoteutilities",
    "remote utilities",
    "dwservice",
    "dwagent",
    "meshagent",
    "meshcentral",
    "netsupport",
    "quickassist",
    "quick assist",
    "action1",
    "kaseya",
    "pulseway",
    "zohoassist",
    "zoho assist",
    "beyondtrust",
    "bomgar",
    "supremo",
    "islonline",
    "isl online"
)
# Exfiltration Tools

$ExfilTools = @(
    "rclone", "mega", "megasync", "winscp", "filezilla",
    "scp", "pscp", "rsync", "curl", "wget", "ftp",
    "megacmd", "restic", "s5cmd", "azcopy", "backblaze", "b2",
    "fzsftp", "freefilesync","robocopy",
    "winrar", "7z","rar.exe", "tar.exe"
)
# Tunneling Tools
$TunnelKeywords = @(
    "plink", "ssh", "putty", "chisel", "iodine", "dns2tcp", "frp",
    "ngrok", "cloudflared", "frpc", "frps", "gost", "socat",
    "ligolo", "revsocks", "rpivot", "pysoxy", "nps.exe",
    "stowaway", "wstunnel", "regeorg", "neoreg",
    "localtonet", "pinggy", "pgrok"
)

# Cloud Storage Domains
$CloudStorageDomains = @(
    "dropbox",
    "onedrive",
    "googleapis",
    "drive.google",
    "box.com",
    "mega.nz",
    "icloud"
)

# Tunnel Callback Domains 
$TunnelDomains = @(
    "trycloudflare.com", 
    "cfargotunnel.com",
    "ngrok.io", 
    "ngrok.app",
    "loca.lt", 
    "localtonet.com", 
    "pinggy.io"
)
# Common Exfiltration Domains
$ExfilDomains = @(
    "anonfiles",
    "dropmefiles",
    "file.io",
    "mega",
    "temp.sh",
    "transfer.sh",
    "gofile",
    "sendspace",
    "mediafire"
)

function ConvertFrom-SysmonMessage {
    param([string]$Message)
    $h = @{}
    if (-not $Message) { return $h }
    foreach ($line in $Message -split "`r?`n") {
        if ($line -match '^\s*([A-Za-z0-9 _\-]+):\s*(.*)$') {
            $key = $matches[1].Trim() -replace '\s',''
            $val = $matches[2].Trim()
            if (-not $h.ContainsKey($key)) { $h[$key] = $val }
        }
    }
    return $h
}

function Export-SysmonEvents {
    param(
        [int]$EventId,
        [int]$Max = 500,
        [string]$OutFile,
        [scriptblock]$Transform
    )
    $events = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        Id      = $EventId
    } -MaxEvents $Max -ErrorAction SilentlyContinue
 
    if (-not $events) { return }
 
    $rows = foreach ($e in $events) {
        $f = ConvertFrom-SysmonMessage $e.Message
        & $Transform $e $f
    }
    $rows | Export-Csv $OutFile -NoTypeInformation
    Write-Host "    -> EID $EventId : $(@($rows).Count) events" -ForegroundColor Yellow
}
# =========================================================
# 1. Process Tree Collection
# =========================================================

Write-Host "[+] Collecting process tree..."

$AllProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
$PidToName = @{}
foreach ($p in $AllProcs) { $PidToName[[string]$p.ProcessId] = $p.Name }
$ProcessTree = foreach ($proc in $AllProcs) {

    $owner = try {
        $o = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction Stop
        if ($o.Domain) { "$($o.Domain)\$($o.User)" } else { $o.User }
    } catch { $null }

    if ($proc.ExecutablePath -and (Test-Path -LiteralPath $proc.ExecutablePath -ErrorAction SilentlyContinue)) {
        try { $sha256 = (Get-FileHash -LiteralPath $proc.ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
        try { $signed = (Get-AuthenticodeSignature -LiteralPath $proc.ExecutablePath -ErrorAction Stop).Status } catch {}
    }    
    [PSCustomObject]@{
        ProcessId       = $proc.ProcessId
        ParentProcessId = $proc.ParentProcessId
        ParentName      = $PidToName[[string]$proc.ParentProcessId]  
        Name            = $proc.Name
        Owner           = $owner                                     
        ExecutablePath  = $proc.ExecutablePath
        CommandLine     = $proc.CommandLine
        SHA256          = $sha256                                    
        Signature       = $signed                                    
        CreationDate    = $proc.CreationDate
    }
}
 
$ProcessTree | Export-Csv "$OutputDir\Process_Tree.csv" -NoTypeInformation

# =========================================================
# 2. Suspicious Process Hunting
# =========================================================

Write-Host "[+] Hunting suspicious processes..."

$SuspiciousProcesses = Get-CimInstance Win32_Process |
Where-Object {

    $SuspiciousPath = $false

    foreach ($dir in $SuspiciousDirs) {

        if ($_.ExecutablePath -match [regex]::Escape($dir)) {
            $SuspiciousPath = $true
        }
    }

    $SuspiciousPath -or

    ($_.Name -match '^(cmd|powershell|pwsh)\.exe$') -or

    ($_.CommandLine -match '(-enc|-encodedcommand)') -or

    ($_.ExecutablePath -match '\\SysWOW64\\' -and
     $_.CommandLine -ne $_.ExecutablePath) -or

    ($_.Name -eq "sc.exe" -and
     $_.CommandLine -match 'create|config') -or

    ($_.Name -eq "schtasks.exe" -and
     $_.CommandLine -match '/create') -or

    ($_.Name -eq "reg.exe" -and
     $_.CommandLine -match 'add|delete|import')

} |
Select-Object `
    ProcessId,
    ParentProcessId,
    Name,
    ExecutablePath,
    CommandLine,
    CreationDate

$SuspiciousProcesses |
Export-Csv "$OutputDir\Suspicious_Processes.csv" -NoTypeInformation

# =========================================================
# 3. LOLBIN Detection
# =========================================================*
Write-Host "[+] Hunting LOLBIN activity..."

$LolbinIndex = @{}
foreach ($d in $LolbinDefs) { $LolbinIndex[$d.Name.ToLower()] = $d }
 
$AllProcs  = Get-CimInstance Win32_Process
$PidToName = @{}
foreach ($p in $AllProcs) { $PidToName[[string]$p.ProcessId] = $p.Name }
 
$LolbinRows = foreach ($proc in $AllProcs) {
 
    $def = $LolbinIndex[$proc.Name.ToLower()]
    if (-not $def) { continue }                        
 
    $cmd     = if ($proc.CommandLine) { $proc.CommandLine } else { '' }
    $isAbuse = [bool]($cmd -match $def.Abuse)          
 
    [PSCustomObject]@{
        ProcessId       = $proc.ProcessId
        ParentProcessId = $proc.ParentProcessId
        ParentName      = $PidToName[[string]$proc.ParentProcessId] 
        Name            = $proc.Name
        MITRE           = $def.Mitre                   
        AbuseDetected   = if ($isAbuse) { 'Oui' } else { 'Non' }
        ExecutablePath  = $proc.ExecutablePath
        CommandLine     = $cmd
        CreationDate    = $proc.CreationDate
    }
}
 
$LolbinRows = $LolbinRows |
    Sort-Object @{ Expression = { $_.AbuseDetected -eq 'Oui' }; Descending = $true }, Name
 
$LolbinRows | Export-Csv "$OutputDir\LOLBins.csv" -NoTypeInformation
 
$abuseCount = @($LolbinRows | Where-Object { $_.AbuseDetected -eq 'Oui' }).Count
Write-Host " $(@($LolbinRows).Count) LOLBins collectes, dont $abuseCount avec abus" -ForegroundColor Yellow

# =========================================================
# 4. Encoded PowerShell Detection
# =========================================================

Write-Host "[+] Detecting encoded PowerShell..."

Get-CimInstance Win32_Process |
Where-Object {

    $_.Name -match 'powershell|pwsh' -and
    $_.CommandLine -match '(-en|-e|-enc|-encodedcommand)'

} |
Select-Object `
    ProcessId,
    ParentProcessId,
    Name,
    CommandLine,
    CreationDate |
Export-Csv "$OutputDir\Encoded_PowerShell.csv" -NoTypeInformation


# =========================================================
#  BITS Transfers - URLs completes des telechargements BITS
#     (T1197 BITS Jobs / T1105 Ingress Tool Transfer)
# =========================================================

try {
    Get-WinEvent -LogName "Microsoft-Windows-Bits-Client/Operational" -MaxEvents 500 -ErrorAction Stop |
        Where-Object { $_.Id -in 59,60,61 } |          # start / complete / error
        ForEach-Object {
            [PSCustomObject]@{
                TimeCreated = $_.TimeCreated
                EventId     = $_.Id
                # le XML de l'event contient le champ 'url'
                Url         = ([xml]$_.ToXml()).Event.EventData.Data |
                              Where-Object { $_.Name -eq 'url' } |
                              Select-Object -ExpandProperty '#text'
                Message     = $_.Message -replace "`r`n"," "
            }
        } | Export-Csv "$OutputDir\BITS_Transfers.csv" -NoTypeInformation -Encoding UTF8
} catch { Write-Warning "BITS log inaccessible: $_" }


# =========================================================
# Downloaded_Files_MOTW
# =========================================================

Get-ChildItem "$env:USERPROFILE\Downloads","$env:TEMP" -File -Recurse -ErrorAction SilentlyContinue |
    ForEach-Object {
        $zone = Get-Content $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
        if ($zone) {
            [PSCustomObject]@{
                File        = $_.FullName
                HostUrl     = ($zone | Where-Object { $_ -like "HostUrl=*" })     -replace "HostUrl=",""
                ReferrerUrl = ($zone | Where-Object { $_ -like "ReferrerUrl=*" }) -replace "ReferrerUrl=",""
            }
        }
    } | Export-Csv "$OutputDir\Downloaded_Files_MOTW.csv" -NoTypeInformation -Encoding UTF8


# =========================================================
# XX. Logon Events (Lateral Movement Detection)
# =========================================================

Write-Host "[+] Collecting logon events for lateral movement analysis..."

$LogonTypeMap = @{
    '2'  = 'Interactive'
    '3'  = 'Network'
    '4'  = 'Batch'
    '5'  = 'Service'
    '7'  = 'Unlock'
    '8'  = 'NetworkCleartext'
    '9'  = 'NewCredentials'
    '10' = 'RemoteInteractive_RDP'
    '11' = 'CachedInteractive'
}

# --- 4624 : Logons reussis ---------------------------------------
Get-WinEvent -FilterHashtable @{
    LogName='Security'
    ID=4624
} -MaxEvents 500 -ErrorAction SilentlyContinue | ForEach-Object {
    
    $xml = [xml]$_.ToXml()
    $eventData = @{}
    foreach ($data in $xml.Event.EventData.Data) {
        $eventData[$data.Name] = $data.'#text'
    }

    $logonTypeNum = $eventData['LogonType']
    $logonTypeLabel = $LogonTypeMap[$logonTypeNum]
    if (-not $logonTypeLabel) { $logonTypeLabel = "Type_$logonTypeNum" }

    [PSCustomObject]@{
        TimeCreated      = $_.TimeCreated
        Id               = $_.Id
        EventType        = 'Logon_Success'
   
        TargetUserName   = $eventData['TargetUserName']
        TargetDomainName = $eventData['TargetDomainName']
        
        LogonType        = $logonTypeNum
        LogonTypeLabel   = $logonTypeLabel
    
        IpAddress        = $eventData['IpAddress']
        IpPort           = $eventData['IpPort']
        WorkstationName  = $eventData['WorkstationName']
  
        LogonProcessName = $eventData['LogonProcessName']
        AuthPackage      = $eventData['AuthenticationPackageName']
        SubjectUserName  = $eventData['SubjectUserName']
    }
} | Export-Csv "$OutputDir\Logon_Events.csv" -NoTypeInformation

Write-Host " Logon success events (4624) collected" -ForegroundColor Yellow

Get-WinEvent -FilterHashtable @{
    LogName='Security'
    ID=4625
} -MaxEvents 500 -ErrorAction SilentlyContinue | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $eventData = @{}
    foreach ($data in $xml.Event.EventData.Data) {
        $eventData[$data.Name] = $data.'#text'
    }

    $logonTypeNum = $eventData['LogonType']
    $logonTypeLabel = $LogonTypeMap[$logonTypeNum]
    if (-not $logonTypeLabel) { $logonTypeLabel = "Type_$logonTypeNum" }

    [PSCustomObject]@{
        TimeCreated      = $_.TimeCreated
        Id               = $_.Id
        EventType        = 'Logon_Failed'
        TargetUserName   = $eventData['TargetUserName']
        TargetDomainName = $eventData['TargetDomainName']
        LogonType        = $logonTypeNum
        LogonTypeLabel   = $logonTypeLabel
        IpAddress        = $eventData['IpAddress']
        IpPort           = $eventData['IpPort']
        WorkstationName  = $eventData['WorkstationName']
        # FailureReason / Status aident a distinguer mauvais mot de passe vs
        # compte inexistant vs compte desactive
        FailureReason    = $eventData['FailureReason']
        Status           = $eventData['Status']
        SubStatus        = $eventData['SubStatus']
    }
} | Export-Csv "$OutputDir\Logon_Failed_Events.csv" -NoTypeInformation

Write-Host " Logon failed events (4625) collected" -ForegroundColor Yellow

# =========================================================
# 5. Network Connections
# =========================================================

Write-Host "[+] Collecting network connections (Sigma-compatible)..."
 
# Build a PID -> Win32_Process lookup once so we can enrich with CommandLine,
# User (via GetOwner), and ParentProcessId in a single WMI pass.
$Win32Procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
$PidToWin32 = @{}
foreach ($p in $Win32Procs) { $PidToWin32[[string]$p.ProcessId] = $p }
 
$OFNCache = @{}
 
function Get-OriginalFileName {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -ErrorAction SilentlyContinue)) { return $null }
    if ($OFNCache.ContainsKey($Path)) { return $OFNCache[$Path] }
    try {
        $ofn = (Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo.OriginalFilename
    } catch {
        $ofn = $null
    }
    $OFNCache[$Path] = $ofn
    return $ofn
}
 
$NetConnections = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object {
 
    $conn      = $_
    $win32Proc = $PidToWin32[[string]$conn.OwningProcess]
    $psProc    = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
 
    # --- Image (Sigma: full path) ---
    $imagePath = if ($psProc) { $psProc.Path } else { $null }
 
    # --- OriginalFileName (from the PE version resource) ---
    $originalFileName = Get-OriginalFileName -Path $imagePath
 
    # --- User (Sigma: 'DOMAIN\user') ---
    $userStr = $null
    if ($win32Proc) {
        try {
            $o = Invoke-CimMethod -InputObject $win32Proc -MethodName GetOwner -ErrorAction Stop
            if ($o.Domain) { $userStr = "$($o.Domain)\$($o.User)" } else { $userStr = $o.User }
        } catch { }
    }
 
    # --- ParentImage (full path of the parent process) ---
    $parentImage = $null
    if ($win32Proc -and $win32Proc.ParentProcessId) {
        $parentWin32 = $PidToWin32[[string]$win32Proc.ParentProcessId]
        if ($parentWin32) { $parentImage = $parentWin32.ExecutablePath }
    }
 
    # --- Initiated (heuristic — see header note) ---
    $ephemeralMin = 49152
    $initiated = if ($conn.LocalPort -ge $ephemeralMin -and $conn.RemotePort -lt $ephemeralMin) { 'true' } else { 'false' }
 
    # --- SourceIsIpv6 ---
    $srcIsV6 = if ($conn.LocalAddress -match ':') { 'true' } else { 'false' }
 
    [PSCustomObject]@{
        Image            = $imagePath
        OriginalFileName = $originalFileName
        CommandLine      = if ($win32Proc) { $win32Proc.CommandLine } else { $null }
        User             = $userStr
        ParentImage      = $parentImage
        SourceIp         = $conn.LocalAddress
        SourcePort       = $conn.LocalPort
        SourceIsIpv6     = $srcIsV6
        DestinationIp    = $conn.RemoteAddress
        DestinationPort  = $conn.RemotePort
        Protocol         = 'tcp'
        Initiated        = $initiated
        PID              = $conn.OwningProcess
        ProcessName      = if ($psProc) { $psProc.ProcessName } else { $null }
        State            = $conn.State
    }
}
 
$NetConnections | Export-Csv "$OutputDir\Network_Connections.csv" -NoTypeInformation
 
Write-Host " $(@($NetConnections).Count) connections collected (Sigma-compatible schema)" -ForegroundColor Yellow

# =========================================================
# 6. Non-Standard Ports
# =========================================================

Write-Host "[+] Hunting non-standard ports..."

$NetConnections |
Where-Object {

    $CommonPorts -notcontains $_.RemotePort

} |
Export-Csv "$OutputDir\Non_Standard_Ports.csv" -NoTypeInformation

# =========================================================
# 7. Listening Ports
# =========================================================

Write-Host "[+] Collecting listening ports..."

Get-NetTCPConnection -State Listen |
ForEach-Object {

    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue

    [PSCustomObject]@{
        LocalAddress = $_.LocalAddress
        LocalPort    = $_.LocalPort
        ProcessName  = $proc.ProcessName
        PID          = $_.OwningProcess
    }

} |
Export-Csv "$OutputDir\Listening_Ports.csv" -NoTypeInformation

# =========================================================
# 8. Remote Access Tool Detection
# =========================================================

Write-Host "[+] Hunting Remote Access Tools..."

Get-CimInstance Win32_Process |
Where-Object {

    $cmd = if ($_.CommandLine) { $_.CommandLine.ToLower() } else { '' }

    foreach ($tool in $RemoteTools) {

        if ($cmd -match $tool) {
            return $true
        }
    }

    return $false

} |
Select-Object `
    ProcessId,
    ParentProcessId,
    Name,
    ExecutablePath,
    CommandLine,
    CreationDate |
Export-Csv "$OutputDir\Remote_Access_Tools.csv" -NoTypeInformation

# =========================================================
# 9. Exfiltration Tool Detection
# =========================================================

Write-Host "[+] Hunting exfiltration tools..."

Get-CimInstance Win32_Process |
Where-Object {

    $cmd = if ($_.CommandLine) { $_.CommandLine.ToLower() } else { '' }

    foreach ($tool in $ExfilTools) {

        if ($cmd -match $tool) {
            return $true
        }
    }

    return $false

} |
Select-Object `
    ProcessId,
    ParentProcessId,
    Name,
    ExecutablePath,
    CommandLine,
    CreationDate |
Export-Csv "$OutputDir\Exfiltration_Tools.csv" -NoTypeInformation

# =========================================================
# 10. Protocol Tunneling Detection
# =========================================================

Write-Host "[+] Hunting tunneling activity..."

Get-CimInstance Win32_Process |
Where-Object {

    $cmd = if ($_.CommandLine) { $_.CommandLine.ToLower() } else { '' }

    foreach ($keyword in $TunnelKeywords) {

        if ($cmd -match $keyword) {
            return $true
        }
    }

    return $false

} |
Select-Object `
    ProcessId,
    ParentProcessId,
    Name,
    ExecutablePath,
    CommandLine |
Export-Csv "$OutputDir\Protocol_Tunneling.csv" -NoTypeInformation

# =========================================================
# 11. File Hash Collection
# =========================================================

Write-Host "[+] Collecting SHA256 hashes..."

$HashResults = foreach ($proc in $SuspiciousProcesses) {

    if ($proc.ExecutablePath -and
        (Test-Path $proc.ExecutablePath)) {

        try {

            $hash = Get-FileHash `
                $proc.ExecutablePath `
                -Algorithm SHA256

            [PSCustomObject]@{
                ProcessName = $proc.Name
                Path        = $proc.ExecutablePath
                SHA256      = $hash.Hash
            }

        } catch {}
    }
}

$HashResults |
Export-Csv "$OutputDir\File_Hashes.csv" -NoTypeInformation

# =========================================================
# 12. Services
# =========================================================

Write-Host "[+] Collecting services..."

Get-CimInstance Win32_Service |
Select-Object `
    Name,
    DisplayName,
    State,
    StartMode,
    PathName |
Export-Csv "$OutputDir\Services.csv" -NoTypeInformation

# =========================================================
# 13. Service Install Events
# =========================================================

Write-Host "[+] Reviewing service installation events..."

Get-WinEvent -FilterHashtable @{
    LogName='System'
    ID=7045
} -MaxEvents 100 -ErrorAction SilentlyContinue | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $eventData = @{}
    foreach ($data in $xml.Event.EventData.Data) {
        $eventData[$data.Name] = $data.'#text'
    }
    [PSCustomObject]@{
        TimeCreated      = $_.TimeCreated
        Id               = $_.Id
        ProviderName     = $_.ProviderName
        ServiceName      = $eventData['ServiceName']
        ImagePath        = $eventData['ImagePath']
        ServiceType      = $eventData['ServiceType']
        ServiceStartType = $eventData['StartType']
        AccountName      = $eventData['AccountName']
        Message          = $_.Message
    }
} | Export-Csv "$OutputDir\Service_Install_Events.csv" -NoTypeInformation

# =========================================================
# 14. Scheduled Tasks
# =========================================================
Write-Host "[+] Collecting scheduled tasks..."

Get-ScheduledTask | ForEach-Object {
 
    $task = $_
 
    $info = try { Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop } catch { $null }
     [PSCustomObject]@{
        TaskName    = $task.TaskName
        TaskPath    = $task.TaskPath
        State       = $task.State
        Author      = $task.Author                                   
        Execute     = ($task.Actions.Execute   -join "; ")
        Arguments   = ($task.Actions.Arguments -join "; ")
        RunAsUser   = $task.Principal.UserId                         
        RunLevel    = $task.Principal.RunLevel                       
        Triggers    = ($triggers -join "; ")                         
        Hidden      = $task.Settings.Hidden                          
        LastRunTime = $info.LastRunTime                              
        NextRunTime = $info.NextRunTime                              
        Description = $task.Description
    }
 } |
Export-Csv "$OutputDir\Scheduled_Tasks.csv" -NoTypeInformation
# ---------------------------------------------------------
# 14. Fichiers XML des taches sur disque 
# ---------------------------------------------------------
Write-Host "[+] Collecting task XML files on disk..." 
 
$TasksDir = "$env:SystemRoot\System32\Tasks"
if (Test-Path $TasksDir) {
    Get-ChildItem $TasksDir -Recurse -File -ErrorAction SilentlyContinue |
        Select-Object `
            @{N='TaskFile'; E={ $_.FullName.Replace($TasksDir,'') }},
            CreationTime,
            LastWriteTime |
        Export-Csv "$OutputDir\Scheduled_Tasks_Files.csv" -NoTypeInformation
}

# =========================================================
# 15. Scheduled Task Creation Events
# =========================================================

Write-Host "[+] Reviewing scheduled task creation events..."

Get-WinEvent -FilterHashtable @{
    LogName='Security'
    ID=@(4698, 4699, 4700, 4701, 4702)
} -MaxEvents 100 -ErrorAction SilentlyContinue | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $eventData = @{}
    foreach ($data in $xml.Event.EventData.Data) {
        $eventData[$data.Name] = $data.'#text'
    }
    [PSCustomObject]@{
        TimeCreated      = $_.TimeCreated
        Id               = $_.Id
        ProviderName     = $_.ProviderName
        SubjectUserName  = $eventData['SubjectUserName']
        TaskName         = $eventData['TaskName']
        TaskContent      = $eventData['TaskContent']
        Message          = $_.Message
    }
} | Export-Csv "$OutputDir\Scheduled_Task_Events.csv" -NoTypeInformation

 # =========================================================
# 16. Registry Persistence 
# =========================================================

Write-Host "[+] Hunting registry persistence..."


$PersistenceKeys = @(
    
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run";                          Mitre = "T1547.001"; Desc = "Run (user)" }
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce";                      Mitre = "T1547.001"; Desc = "RunOnce (user)" }
    @{ Path = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run";                          Mitre = "T1547.001"; Desc = "Run (machine)" }
    @{ Path = "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce";                      Mitre = "T1547.001"; Desc = "RunOnce (machine)" }
    @{ Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";        Mitre = "T1547.001"; Desc = "Policies Run (user)" }
    @{ Path = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run";        Mitre = "T1547.001"; Desc = "Policies Run (machine)" }
    @{ Path = "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run";              Mitre = "T1547.001"; Desc = "Run 32-bit (machine)" }
    @{ Path = "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce";          Mitre = "T1547.001"; Desc = "RunOnce 32-bit (machine)" }

    @{ Path = "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon";                  Mitre = "T1547.004"; Desc = "Winlogon Shell/Userinit" }
    @{ Path = "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon";                  Mitre = "T1547.004"; Desc = "Winlogon (user)" }

    @{ Path = "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows";                   Mitre = "T1547.001"; Desc = "Windows Load/Run value" }
)

$RegistryResults = foreach ($entry in $PersistenceKeys) {

    if (Test-Path $entry.Path) {

        try {

            $props = Get-ItemProperty -Path $entry.Path -ErrorAction Stop

            $props.PSObject.Properties |
            Where-Object {
                
                $_.Name -notmatch '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider)$'
            } |
            ForEach-Object {

                $data = "$($_.Value)"

                
                $suspect = $false
                if ($data -match '\\Temp\\|\\AppData\\|\\ProgramData\\|\\Users\\Public\\') { $suspect = $true }
                if ($data -match '(?i)-enc|-encodedcommand|frombase64|iex|invoke-expression') { $suspect = $true }
                if ($data -match '(?i)powershell|mshta|rundll32|regsvr32|wscript|cscript|certutil') { $suspect = $true }
                if ($data -match '(?i)\.(vbs|js|hta|bat|ps1)(\s|"|$)') { $suspect = $true }

                [PSCustomObject]@{
                    RegistryKey     = $entry.Path
                    KeyDescription  = $entry.Desc
                    ValueName       = $_.Name
                    ValueData       = $data
                    Suspicious      = $suspect
                    MITRE_Technique = $entry.Mitre
                }
            }

        } catch {}
    }
}

$RegistryResults |
Export-Csv "$OutputDir\Registry_Persistence.csv" -NoTypeInformation


$RegistryResults |
ConvertTo-Json -Depth 4 |
Out-File "$OutputDir\Registry_Persistence.json" -Encoding UTF8


# =========================================================
# XX. RMM Tools 
# =========================================================
Write-Host "[+] Hunting RMM tool usage evidence..."

$RMMPaths = @(
    "C:\ProgramData\AnyDesk",
    "C:\Users\*\AppData\Roaming\AnyDesk",
    "C:\Program Files (x86)\TeamViewer",
    "C:\Program Files\RealVNC",
    "C:\ProgramData\Splashtop",
    "C:\Program Files (x86)\ScreenConnect Client*"
)

$RMMResults = foreach ($path in $RMMPaths) {
    Get-ChildItem $path -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{
            Tool            = ($path -split '\\')[-1]
            Path            = $_.FullName
            LastWriteTime   = $_.LastWriteTime
            MITRE_Technique = "T1219"
        }
    }
}

$RMMResults | Export-Csv "$OutputDir\RMM_Usage_Evidence.csv" -NoTypeInformation



# =========================================================
# 17. Startup Folder Persistence
# =========================================================

Write-Host "[+] Checking startup folders..."

$StartupPaths = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)

foreach ($path in $StartupPaths) {

    if (Test-Path $path) {

        Get-ChildItem $path -Force |
        Select-Object `
            FullName,
            CreationTime,
            LastWriteTime |
        Export-Csv "$OutputDir\Startup_Folder.csv" -NoTypeInformation -Append
    }
}

# =========================================================
# 18. Local Users
# =========================================================

Write-Host "[+] Collecting local users..."

Get-LocalUser |
Select-Object `
    Name,
    Enabled,
    LastLogon,
    PasswordLastSet |
Export-Csv "$OutputDir\Local_Users.csv" -NoTypeInformation

# =========================================================
# 19. Local Group Membership
# =========================================================

Write-Host "[+] Enumerating local group memberships..."


$GroupSIDs = @{
    "Administrators"       = "S-1-5-32-544"
    "Remote Desktop Users" = "S-1-5-32-555"
    "Users"                = "S-1-5-32-545"
}

$GroupMembers = foreach ($g in $GroupSIDs.GetEnumerator()) {
    $grp = Get-LocalGroup -SID $g.Value -ErrorAction SilentlyContinue
    if ($grp) {
        Get-LocalGroupMember -SID $g.Value -ErrorAction SilentlyContinue | ForEach-Object {
            [PSCustomObject]@{
                Group       = $g.Key
                Member      = $_.Name
                ObjectClass = $_.ObjectClass
            }
        }
    }
}

$GroupMembers | Export-Csv "$OutputDir\Local_Group_Members.csv" -NoTypeInformation

# =========================================================
# 20. WMI Persistence Detection
# =========================================================

Write-Host "[+] Checking WMI persistence..."

try {

    Get-WmiObject -Namespace root\subscription `
        -Class __EventFilter |
    Export-Csv "$OutputDir\WMI_EventFilters.csv" -NoTypeInformation

    Get-WmiObject -Namespace root\subscription `
        -Class CommandLineEventConsumer |
    Export-Csv "$OutputDir\WMI_CommandLineConsumers.csv" -NoTypeInformation

    Get-WmiObject -Namespace root\subscription `
        -Class __FilterToConsumerBinding |
    Export-Csv "$OutputDir\WMI_FilterBindings.csv" -NoTypeInformation

} catch {

    Write-Host "[-] Unable to enumerate WMI persistence"
}

# =========================================================
# 21. WMI Spawned Processes
# =========================================================

Write-Host "[+] Hunting WMI spawned processes..."

Get-CimInstance Win32_Process |
ForEach-Object {

    $Parent = Get-CimInstance Win32_Process `
        -Filter "ProcessId=$($_.ParentProcessId)" `
        -ErrorAction SilentlyContinue

    if ($Parent.Name -eq "WmiPrvSE.exe") {

        [PSCustomObject]@{
            ParentProcess  = $Parent.Name
            ParentPID      = $_.ParentProcessId
            ChildProcess   = $_.Name
            ChildPID       = $_.ProcessId
            CommandLine    = $_.CommandLine
            ExecutablePath = $_.ExecutablePath
        }
    }

} |
Export-Csv "$OutputDir\WMI_Spawned_Processes.csv" -NoTypeInformation

# =========================================================
# 22. DNS Cache Collection
# =========================================================

Write-Host "[+] Collecting DNS cache..."

$DNSCache = Get-DnsClientCache -ErrorAction SilentlyContinue

$DNSCache |
Export-Csv "$OutputDir\DNS_Cache.csv" -NoTypeInformation

# =========================================================
# 23. Cloud Storage DNS Queries
# =========================================================

Write-Host "[+] Hunting cloud storage DNS queries..."

$DNSCache |
Where-Object {

    $entry = $_.Entry.ToLower()

    foreach ($domain in $CloudStorageDomains) {

        if ($entry -match $domain) {
            return $true
        }
    }

    return $false

} |
Export-Csv "$OutputDir\Cloud_Storage_DNS.csv" -NoTypeInformation

# =========================================================
# 24. Exfiltration Site DNS Queries
# =========================================================

Write-Host "[+] Hunting exfiltration-related DNS queries..."

$DNSCache |
Where-Object {

    $entry = $_.Entry.ToLower()

    foreach ($domain in $ExfilDomains) {

        if ($entry -match $domain) {
            return $true
        }
    }

    return $false

} |
Export-Csv "$OutputDir\Exfiltration_DNS.csv" -NoTypeInformation

# =========================================================
# 25. Suspicious DNS Query Lengths
# =========================================================

Write-Host "[+] Hunting suspicious DNS query lengths..."

$DNSLengths = $DNSCache |
Where-Object {
    $_.Entry -ne $null
} |
ForEach-Object {

    [PSCustomObject]@{
        DNSQuery = $_.Entry
        Length   = $_.Entry.Length
    }
}

$AverageLength = (
    $DNSLengths |
    Measure-Object Length -Average
).Average

$DNSLengths |
Where-Object {
    $_.Length -gt $AverageLength
} |
Export-Csv "$OutputDir\Suspicious_DNS_Lengths.csv" -NoTypeInformation

# =========================================================
# 26. Beaconing Detection
# =========================================================

Write-Host "[+] Detecting potential beaconing activity..."

$NetConnections |
Group-Object RemoteAddress |
Where-Object {
    $_.Count -gt 5
} |
Select-Object `
    Name,
    Count |
Export-Csv "$OutputDir\Potential_Beaconing.csv" -NoTypeInformation

# =========================================================
# 27. Timeline Correlation (+/- 10 mins)
# =========================================================

Write-Host "[+] Collecting recent file modifications..."

Get-ChildItem C:\ -Recurse -ErrorAction SilentlyContinue |
Where-Object {
    $_.LastWriteTime -gt (Get-Date).AddMinutes(-10)
} |
Select-Object `
    FullName,
    CreationTime,
    LastWriteTime |
Export-Csv "$OutputDir\Recent_File_Changes.csv" -NoTypeInformation

Write-Host "[+] Collecting recent process creations..."

Get-CimInstance Win32_Process |
Where-Object {
    $_.CreationDate -gt (Get-Date).AddMinutes(-10)
} |
Select-Object `
    ProcessId,
    ParentProcessId,
    Name,
    ExecutablePath,
    CommandLine,
    CreationDate |
Export-Csv "$OutputDir\Recent_Process_Creations.csv" -NoTypeInformation

# =========================================================
# 28. Parent/Child Relationship Mapping
# =========================================================

Write-Host "[+] Building parent-child process relationships..."

Get-CimInstance Win32_Process |
ForEach-Object {

    $Parent = Get-CimInstance Win32_Process `
        -Filter "ProcessId=$($_.ParentProcessId)" `
        -ErrorAction SilentlyContinue

    [PSCustomObject]@{
        ParentProcess = $Parent.Name
        ParentPID     = $_.ParentProcessId
        ChildProcess  = $_.Name
        ChildPID      = $_.ProcessId
        CommandLine   = $_.CommandLine
        CreationDate  = $_.CreationDate
    }

} |
Export-Csv "$OutputDir\Parent_Child_Relationships.csv" -NoTypeInformation


# =========================================================
# 29. Sysmon EID 1 - Process Creation 
# =========================================================
Write-Host "[+] Sysmon EID 1 - Process Creation..."
Export-SysmonEvents -EventId 1 -Max 1000 -OutFile "$OutputDir\Sysmon_ProcessCreation.csv" -Transform {
    param($e,$f)
    [PSCustomObject]@{
        TimeCreated       = $e.TimeCreated
        Image             = $f['Image']
        CommandLine       = $f['CommandLine']
        User              = $f['User']
        ProcessId         = $f['ProcessId']
        ParentImage       = $f['ParentImage']
        ParentCommandLine = $f['ParentCommandLine']
        ParentProcessId   = $f['ParentProcessId']
        Hashes            = $f['Hashes']
        IntegrityLevel    = $f['IntegrityLevel']
        CurrentDirectory  = $f['CurrentDirectory']
    }
}
# =========================================================
# 30. Sysmon EID 3 - Network Connections 
# =========================================================
Write-Host "[+] Collecting Sysmon Network Connection events..." 
Export-SysmonEvents -EventId 3 -Max 1000 -OutFile "$OutputDir\Sysmon_NetworkConnections.csv" -Transform {
    param($e,$f)
    [PSCustomObject]@{
        TimeCreated     = $e.TimeCreated
        Image           = $f['Image']
        User            = $f['User']
        Protocol        = $f['Protocol']
        SourceIp        = $f['SourceIp']
        SourcePort      = $f['SourcePort']
        DestinationIp   = $f['DestinationIp']
        DestinationPort = $f['DestinationPort']
        DestHostname    = $f['DestinationHostname']
    }
}
# =========================================================
# 31. Sysmon EID 22 - DNS Queries 
# =========================================================

Write-Host "[+] Collecting Sysmon DNS Query events..."
Export-SysmonEvents -EventId 22 -Max 1000 -OutFile "$OutputDir\Sysmon_DNSQueries.csv" -Transform {
    param($e,$f)
    [PSCustomObject]@{
        TimeCreated  = $e.TimeCreated
        Image        = $f['Image']
        QueryName    = $f['QueryName']
        QueryStatus  = $f['QueryStatus']
        QueryResults = $f['QueryResults']
    }
}

# =========================================================
# 32. Sysmon EID 7 - Image Loaded 
# =========================================================
Write-Host "[+] Sysmon EID 7 - Image Loaded..." 
Export-SysmonEvents -EventId 7 -Max 500 -OutFile "$OutputDir\Sysmon_ImageLoaded.csv" -Transform {
    param($e,$f)
    [PSCustomObject]@{
        TimeCreated  = $e.TimeCreated
        Image        = $f['Image']         
        ImageLoaded  = $f['ImageLoaded']   
        Signed       = $f['Signed']
        Signature    = $f['Signature']
        Hashes       = $f['Hashes']
    }
}

# =========================================================
# 33. Sysmon EID 8 - CreateRemoteThread 
# =========================================================

Write-Host "[+] Sysmon EID 8 - CreateRemoteThread..." 
Export-SysmonEvents -EventId 8 -Max 500 -OutFile "$OutputDir\Sysmon_RemoteThread.csv" -Transform {
    param($e,$f)
    [PSCustomObject]@{
        TimeCreated   = $e.TimeCreated
        SourceImage   = $f['SourceImage']    
        SourceProcess = $f['SourceProcessId']
        TargetImage   = $f['TargetImage']    
        TargetProcess = $f['TargetProcessId']
        StartAddress  = $f['StartAddress']
    }
}
# =========================================================
# 34. Sysmon EID 12/13/14 - Registry activity 
# =========================================================
Write-Host "[+] Sysmon EID 12/13/14 - Registry..." 
$RegEvents = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id      = 12,13,14
} -MaxEvents 1000 -ErrorAction SilentlyContinue
 
$RegEvents | ForEach-Object {
    $f = ConvertFrom-SysmonMessage $_.Message
    [PSCustomObject]@{
        TimeCreated  = $_.TimeCreated
        EventID      = $_.Id                
        EventType    = $f['EventType']
        Image        = $f['Image']
        TargetObject = $f['TargetObject']   
        Details      = $f['Details']        
    }
} | Export-Csv "$OutputDir\Sysmon_Registry.csv" -NoTypeInformation

 
 
# =========================================================
# 35. Sysmon EID 15 - FileCreateStreamHash 
# =========================================================
Write-Host "[+] Sysmon EID 15 - Alternate Data Streams..." 
Export-SysmonEvents -EventId 15 -Max 200 -OutFile "$OutputDir\Sysmon_ADS.csv" -Transform {
    param($e,$f)
    [PSCustomObject]@{
        TimeCreated    = $e.TimeCreated
        Image          = $f['Image']
        TargetFilename = $f['TargetFilename']
        Hash           = $f['Hash']
    }
}
 
 
# =========================================================
# 36. Sysmon EID 23 - FileDelete 
# =========================================================
Write-Host "[+] Sysmon EID 23 - File Delete..." 
Export-SysmonEvents -EventId 23 -Max 500 -OutFile "$OutputDir\Sysmon_FileDelete.csv" -Transform {
    param($e,$f)
    [PSCustomObject]@{
        TimeCreated    = $e.TimeCreated
        Image          = $f['Image']            
        TargetFilename = $f['TargetFilename']   
        User           = $f['User']
    }
}
# =========================================================
# 37. System Information
# =========================================================

Write-Host "[+] Collecting system information..."

systeminfo |
Out-File "$OutputDir\SystemInfo.txt"

# =========================================================
# 38. Compress Results
# =========================================================

Write-Host "[+] Compressing triage results..."

Compress-Archive `
    -Path "$OutputDir\*" `
    -DestinationPath "$OutputDir.zip" `
    -Force

# =========================================================
# Completion
# =========================================================

Write-Host "`n[+] DFIR TRIAGE COMPLETE!" -ForegroundColor Green
Write-Host "[+] Results saved in: $OutputDir" -ForegroundColor Green
Write-Host "[+] Archive saved as: $OutputDir.zip" -ForegroundColor Green

Write-Host @"

=========================================================
Recommended Investigation Workflow
=========================================================

1. Review:
   - Encoded PowerShell
   - LOLBIN activity
   - Remote access tools
   - WMI persistence
   - Registry persistence
   - Exfiltration tools

2. Investigate:
   - Parent-child process chains
   - Network connections
   - Services & scheduled tasks
   - DNS queries
   - Beaconing activity
   - Cloud storage communication

3. Upload SHA256 hashes to:
   - VirusTotal
   - MalwareBazaar
   - Hybrid Analysis

4. Correlate:
   - File modifications
   - Process execution
   - Network activity
   - Persistence events

5. Scope:
   - Additional hosts
   - Shared file hashes
   - Shared infrastructure
   - Shared DNS activity

=========================================================

"@