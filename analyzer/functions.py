import re
import pandas as pd
import ipaddress

CERTUTIL_FLAGS = ["urlcache ", "verifyctl ", "URL "]

URL_MARKERS_HTTP  = ["http://", "https://"]

URL_MARKERS_ALL   = ["http://", "https://", "ftp://"]

UNC_MARKER        = ["\\\\"] 

MSIEXEC_FLAGS_INSTALL = ["-i", "-package", "-a", "-j", "/i", "/package", "/a", "/j"]  

MSIEXEC_FLAGS_QUIET   = ["-q", "/q"]

MSIEXEC_REMOTE        = ["http", "\\\\"]  

WSCRIPT_UNCOMMON_EXT = [".csv", ".dat", ".doc", ".gif", ".jpeg", ".jpg",".png", ".ppt", ".txt", ".xls", ".xml"]

REGASM_SUSP_DIRS = [
    "\\AppData\\Local\\Temp\\",
    "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\",
    "\\PerfLogs\\",
    "\\Users\\Public\\",
    "\\Windows\\Temp\\",
]

ESENTUTL_SUSP_PATHS = [
    "\\config\\RegBack\\sam", "\\config\\RegBack\\security", "\\config\\RegBack\\system",
    "\\config\\sam", "\\config\\security", "\\config\\system ",
    "\\repair\\sam", "\\repair\\security", "\\repair\\system",
    "\\windows\\ntds\\ntds.dit",
]
 
EXPAND_SUSP_FOLDERS = [
    ":\\Perflogs\\", ":\\ProgramData", ":\\Users\\Public\\", ":\\Windows\\Temp\\",
    "\\Admin$\\", "\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\",
    "\\C$\\", "\\Temporary Internet",
]

PS_NAMES = ["powershell.exe", "pwsh.exe"]
 
B64_CONTENT_CMD = [" JAB", " SUVYI", " SQBFAFgA", " aQBlAHgA", " aWV4I",
                   " IAA", " IAB", " UwB", " cwB"]

B64_STANDALONE_CMD = [".exe -ENCOD ", " BA^J e-"]
 
B64_OBFUSC = [
    
    "IAAtAGIAeABvAHIAIAAwAHgA",
    "AALQBiAHgAbwByACAAMAB4A",
    "gAC0AYgB4AG8AcgAgADAAeA",
    
    "AC4ASQBuAHYAbwBrAGUAKAApACAAfAAg",
    "AuAEkAbgB2AG8AawBlACgAKQAgAHwAI",
    "ALgBJAG4AdgBvAGsAZQAoACkAIAB8AC",
    
    "AHsAMQB9AHsAMAB9ACIAIAAtAGYAI",
    "B7ADEAfQB7ADAAfQAiACAALQBmAC",
    "AewAxAH0AewAwAH0AIgAgAC0AZgAg",
    
    "AHsAMAB9AHsAMwB9ACIAIAAtAGYAI",
    "B7ADAAfQB7ADMAfQAiACAALQBmAC",
    "AewAwAH0AewAzAH0AIgAgAC0AZgAg",
    
    "AHsAMgB9AHsAMAB9ACIAIAAtAGYAI",
    "B7ADIAfQB7ADAAfQAiACAALQBmAC",
    "AewAyAH0AewAwAH0AIgAgAC0AZgAg",
    
    "AHsAMQB9AHsAMAB9ACcAIAAtAGYAI",
    "B7ADEAfQB7ADAAfQAnACAALQBmAC",
    "AewAxAH0AewAwAH0AJwAgAC0AZgAg",
    
    "AHsAMAB9AHsAMwB9ACcAIAAtAGYAI",
    "B7ADAAfQB7ADMAfQAnACAALQBmAC",
    "AewAwAH0AewAzAH0AJwAgAC0AZgAg",
    
    "AHsAMgB9AHsAMAB9ACcAIAAtAGYAI",
    "B7ADIAfQB7ADAAfQAnACAALQBmAC",
    "AewAyAH0AewAwAH0AJwAgAC0AZgAg",
]
 
B64_HIDDEN_CONTENT = [
    "AGkAdABzAGEAZABtAGkAbgAgAC8AdAByAGEAbgBzAGYAZQByA",
    "aXRzYWRtaW4gL3RyYW5zZmVy",
    "IAaQB0AHMAYQBkAG0AaQBuACAALwB0AHIAYQBuAHMAZgBlAHIA",
    "JpdHNhZG1pbiAvdHJhbnNmZX",
    "YgBpAHQAcwBhAGQAbQBpAG4AIAAvAHQAcgBhAG4AcwBmAGUAcg",
    "Yml0c2FkbWluIC90cmFuc2Zlc",
    "AGMAaAB1AG4AawBfAHMAaQB6AGUA",
    "JABjAGgAdQBuAGsAXwBzAGkAegBlA",
    "JGNodW5rX3Npem",
    "QAYwBoAHUAbgBrAF8AcwBpAHoAZQ",
    "RjaHVua19zaXpl",
    "Y2h1bmtfc2l6Z",
    "AE8ALgBDAG8AbQBwAHIAZQBzAHMAaQBvAG4A",
    "kATwAuAEMAbwBtAHAAcgBlAHMAcwBpAG8Abg",
    "lPLkNvbXByZXNzaW9u",
    "SQBPAC4AQwBvAG0AcAByAGUAcwBzAGkAbwBuA",
    "SU8uQ29tcHJlc3Npb2",
    "Ty5Db21wcmVzc2lvb",
    "AE8ALgBNAGUAbQBvAHIAeQBTAHQAcgBlAGEAbQ",
    "kATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtA",
    "lPLk1lbW9yeVN0cmVhb",
    "SQBPAC4ATQBlAG0AbwByAHkAUwB0AHIAZQBhAG0A",
    "SU8uTWVtb3J5U3RyZWFt",
    "Ty5NZW1vcnlTdHJlYW",
    "4ARwBlAHQAQwBoAHUAbgBrA",
    "5HZXRDaHVua",
    "AEcAZQB0AEMAaAB1AG4Aaw",
    "LgBHAGUAdABDAGgAdQBuAGsA",
    "LkdldENodW5r",
    "R2V0Q2h1bm",
    "AEgAUgBFAEEARABfAEkATgBGAE8ANgA0A",
    "QASABSAEUAQQBEAF8ASQBOAEYATwA2ADQA",
    "RIUkVBRF9JTkZPNj",
    "SFJFQURfSU5GTzY0",
    "VABIAFIARQBBAEQAXwBJAE4ARgBPADYANA",
    "VEhSRUFEX0lORk82N",
    "AHIAZQBhAHQAZQBSAGUAbQBvAHQAZQBUAGgAcgBlAGEAZA",
    "cmVhdGVSZW1vdGVUaHJlYW",
    "MAcgBlAGEAdABlAFIAZQBtAG8AdABlAFQAaAByAGUAYQBkA",
    "NyZWF0ZVJlbW90ZVRocmVhZ",
    "Q3JlYXRlUmVtb3RlVGhyZWFk",
    "QwByAGUAYQB0AGUAUgBlAG0AbwB0AGUAVABoAHIAZQBhAGQA",
    "0AZQBtAG0AbwB2AGUA",
    "1lbW1vdm",
    "AGUAbQBtAG8AdgBlA",
    "bQBlAG0AbQBvAHYAZQ",
    "bWVtbW92Z",
    "ZW1tb3Zl",
]
 
B64_IEX_EXPLICIT = [
    "SQBFAFgAIAAoAFsA", "kARQBYACAAKABbA", "JAEUAWAAgACgAWw",
    "aQBlAHgAIAAoAFsA", "kAZQB4ACAAKABbA", "pAGUAeAAgACgAWw",
    "aQBlAHgAIAAoAE4AZQB3A", "kAZQB4ACAAKABOAGUAdw", "pAGUAeAAgACgATgBlAHcA",
    "SQBFAFgAIAAoAE4AZQB3A", "kARQBYACAAKABOAGUAdw", "JAEUAWAAgACgATgBlAHcA",
]
KW_DYNAMIC_EXEC = ["iex ", "iex(", "invoke-expression", "gcm (", "get-command ("]

KW_DOWNLOAD = ["downloadstring", "downloadfile", "downloaddata", "webclient",
               "invoke-webrequest", "invoke-restmethod", " iwr ", " irm ",
               "net.webclient", "start-bitstransfer"]



KW_WMI = ["win32_process", "win32_shadowcopy", "win32_scheduledjob",
          "win32_useraccount", "get-wmiobject", "get-ciminstance", "invoke-wmimethod"]

KW_DEFENSE_EVASION = ["amsiutils", "amsiinitfailed", "set-mppreference",
                      "add-mppreference", "disablerealtimemonitoring",
                      "exclusionpath", "exclusionextension"]
 
B64_INVOKE = [
    
    "SQBuAHYAbwBrAGUALQ",
    "kAbgB2AG8AawBlAC0A",
    "JAG4AdgBvAGsAZQAtA",
    
    "SW52b2tlL",
    "ludm9rZS",
    "JbnZva2Ut",
]

B64_MPPREFERENCE_EXPLICIT = [
    "QQBkAGQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgA",
    "EAZABkAC0ATQBwAFAAcgBlAGYAZQByAGUAbgBjAGUAIA",
    "BAGQAZAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlACAA",
    "UwBlAHQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgA",
    "MAZQB0AC0ATQBwAFAAcgBlAGYAZQByAGUAbgBjAGUAIA",
    "TAGUAdAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlACAA",
    "YQBkAGQALQBtAHAAcAByAGUAZgBlAHIAZQBuAGMAZQAgA",
    "EAZABkAC0AbQBwAHAAcgBlAGYAZQByAGUAbgBjAGUAIA",
    "hAGQAZAAtAG0AcABwAHIAZQBmAGUAcgBlAG4AYwBlACAA",
    "cwBlAHQALQBtAHAAcAByAGUAZgBlAHIAZQBuAGMAZQAgA",
    "MAZQB0AC0AbQBwAHAAcgBlAGYAZQByAGUAbgBjAGUAIA",
    "zAGUAdAAtAG0AcABwAHIAZQBmAGUAcgBlAG4AYwBlACAA",
]

B64_REFLECTION_LOAD = [
    
    "WwBSAGUAZgBsAGUAYwB0AGkAbwBuAC4AQQBzAHMAZQBtAGIAbAB5AF0AOgA6AEwAbwBhAGQAKA",
    "sAUgBlAGYAbABlAGMAdABpAG8AbgAuAEEAcwBzAGUAbQBiAGwAeQBdADoAOgBMAG8AYQBkACgA",
    "bAFIAZQBmAGwAZQBjAHQAaQBvAG4ALgBBAHMAcwBlAG0AYgBsAHkAXQA6ADoATABvAGEAZAAoA",
    
    "AFsAcgBlAGYAbABlAGMAdABpAG8AbgAuAGEAcwBzAGUAbQBiAGwAeQBdADoAOgAoACIATABvAGEAZAAiAC",
    "BbAHIAZQBmAGwAZQBjAHQAaQBvAG4ALgBhAHMAcwBlAG0AYgBsAHkAXQA6ADoAKAAiAEwAbwBhAGQAIgAp",
    "AWwByAGUAZgBsAGUAYwB0AGkAbwBuAC4AYQBzAHMAZQBtAGIAbAB5AF0AOgA6ACgAIgBMAG8AYQBkACIAK",
   
    "WwBSAGUAZgBsAGUAYwB0AGkAbwBuAC4AQQBzAHMAZQBtAGIAbAB5AF0AOgA6ACgAIgBMAG8AYQBkACIAKQ",
    "sAUgBlAGYAbABlAGMAdABpAG8AbgAuAEEAcwBzAGUAbQBiAGwAeQBdADoAOgAoACIATABvAGEAZAAiACkA",
    "bAFIAZQBmAGwAZQBjAHQAaQBvAG4ALgBBAHMAcwBlAG0AYgBsAHkAXQA6ADoAKAAiAEwAbwBhAGQAIgApA",
    
    "WwByAGUAZgBsAGUAYwB0AGkAbwBuAC4AYQBzAHMAZQBtAGIAbAB5AF0AOgA6AEwAbwBhAGQAKA",
    "sAcgBlAGYAbABlAGMAdABpAG8AbgAuAGEAcwBzAGUAbQBiAGwAeQBdADoAOgBMAG8AYQBkACgA",
    "bAHIAZQBmAGwAZQBjAHQAaQBvAG4ALgBhAHMAcwBlAG0AYgBsAHkAXQA6ADoATABvAGEAZAAoA",
]


 
B64_WMI_SHADOWCOPY = [
    "VwBpAG4AMwAyAF8AUwBoAGEAZABvAHcAYwBvAHAAeQ",
    "cAaQBuADMAMgBfAFMAaABhAGQAbwB3AGMAbwBwAHkA",
    "XAGkAbgAzADIAXwBTAGgAYQBkAG8AdwBjAG8AcAB5A",
    "V2luMzJfU2hhZG93Y29we",
    "dpbjMyX1NoYWRvd2NvcH",
    "XaW4zMl9TaGFkb3djb3B5",
]

B64_WMI_SCHEDULEDJOB = [
    "VwBpAG4AMwAyAF8AUwBjAGgAZQBkAHUAbABlAGQASgBvAGIA",
    "cAaQBuADMAMgBfAFMAYwBoAGUAZAB1AGwAZQBkAEoAbwBiA",
    "XAGkAbgAzADIAXwBTAGMAaABlAGQAdQBsAGUAZABKAG8AYg",
    "V2luMzJfU2NoZWR1bGVkSm9i",
    "dpbjMyX1NjaGVkdWxlZEpvY",
    "XaW4zMl9TY2hlZHVsZWRKb2",
]

B64_WMI_PROCESS = [
    "VwBpAG4AMwAyAF8AUAByAG8AYwBlAHMAcw",
    "cAaQBuADMAMgBfAFAAcgBvAGMAZQBzAHMA",
    "XAGkAbgAzADIAXwBQAHIAbwBjAGUAcwBzA",
    "V2luMzJfUHJvY2Vzc",
    "dpbjMyX1Byb2Nlc3",
    "XaW4zMl9Qcm9jZXNz",
]

B64_WMI_USERACCOUNT = [
    "VwBpAG4AMwAyAF8AVQBzAGUAcgBBAGMAYwBvAHUAbgB0A",
    "cAaQBuADMAMgBfAFUAcwBlAHIAQQBjAGMAbwB1AG4AdA",
    "XAGkAbgAzADIAXwBVAHMAZQByAEEAYwBjAG8AdQBuAHQA",
    "V2luMzJfVXNlckFjY291bn",
    "dpbjMyX1VzZXJBY2NvdW50",
    "XaW4zMl9Vc2VyQWNjb3Vud",
]

B64_WMI_LOGGEDONUSER = [

    "VwBpAG4AMwAyAF8ATABvAGcAZwBlAGQATwBuAFUAcwBlAHIA",
    "cAaQBuADMAMgBfAEwAbwBnAGcAZQBkAE8AbgBVAHMAZQByA",
    "XAGkAbgAzADIAXwBMAG8AZwBnAGUAZABPAG4AVQBzAGUAcg",
    "V2luMzJfTG9nZ2VkT25Vc2Vy",
    "dpbjMyX0xvZ2dlZE9uVXNlc",
    "XaW4zMl9Mb2dnZWRPblVzZX",
]

PRIVATE_CIDRS = [
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "169.254.0.0/16",
    "::1/128", "fe80::/10", "fc00::/7",
]
 
RUNDLL32_MS_RANGES = [
    "20.0.0.0/8",       
    "51.103.0.0/16",    
    "51.104.0.0/16",    
    "51.105.0.0/16",    
]
 
WUAUCLT_MS_RANGES = [
    "20.184.0.0/13", "20.192.0.0/10", "23.79.0.0/16",
    "51.10.0.0/15", "51.103.0.0/16", "51.104.0.0/15",
    "52.224.0.0/11",
]
 

SERVICE_USER_KEYWORDS = [
    "NETWORK SERVICE", "NETZWERKDIENST",
    "SERVICIO DE RED", "SERVIZIO DI RETE",
]

SERVICE_USER_FRENCH_ALL = ["SERVICE R", "SEAU"]  
 
MALWARE_CALLBACK_PORTS = [
    100, 198, 200, 243, 473, 666, 700, 743, 777, 1443, 1515, 1777, 1817, 1904,
    1960, 2443, 2448, 3360, 3675, 3939, 4040, 4433, 4438, 4443, 4444, 4455,
    5445, 5552, 5649, 6625, 7210, 7777, 8143, 8843, 9631, 9943, 10101, 12102,
    12103, 12322, 13145, 13394, 13504, 13505, 13506, 13507, 14102, 14103,
    14154, 49180, 65520, 65535,
]

MALWARE_CALLBACK_PORTS_UNCOMMON = [8080, 8888]

SMTP_PORTS = [25, 587, 465, 2525]

OFFICE_COMMON_PORTS = [53, 80, 139, 389, 443, 445, 3268]

OFFICE_OUTLOOK_PORTS = [143, 465, 587, 993, 995]

WORDPAD_COMMON_PORTS = [80, 139, 443, 445, 465, 587, 993, 995]

CERTUTIL_TARGET_PORTS = [80, 135, 443, 445]
 
METERPRETER_DEFAULT_PORT = [4444]

COBALT_STRIKE_DEFAULT_PORT = [50050]
 
HISTORICAL_BACKDOOR_PORTS = [12345, 12346, 20034, 27374, 31337, 6667]
 
SOCKS_PORT = [1080]
 
NON_SERVER_INTERPRETERS = [
    "powershell", "pwsh", "cmd", "wscript", "cscript",
    "notepad", "notepad++", "calc", "mspaint", "wordpad",
    "excel", "winword", "powerpnt", "outlook",
    "explorer",
]
 
LOLBIN_NON_SERVERS = [
    "mshta", "rundll32", "regsvr32", "regasm", "regsvcs",
    "certutil", "bitsadmin", "installutil", "msiexec",
    "msbuild", "csc", "cmstp", "hh", "ieexec", "msxsl",
    "verclsid", "odbcconf", "forfiles", "finger", "pktmon",
    "esentutl", "expand", "wmic", "eqnedt32",
]
 
ANYDESK_VULNERABLE_VERSIONS = [
    "7.0.", "7.1.", "8.0.1", "8.0.2", "8.0.3",
    "8.0.4", "8.0.5", "8.0.6", "8.0.7",
]
 
SCREENCONNECT_SUSPICIOUS_CHILDREN = [
    "\\bitsadmin.exe", "\\cmd.exe", "\\curl.exe", "\\dllhost.exe",
    "\\net.exe", "\\nltest.exe", "\\powershell.exe", "\\pwsh.exe",
    "\\rundll32.exe", "\\wevtutil.exe",
]
 
ATERA_BINARIES     = ["\\AteraAgent.exe"]

ATERA_LEGIT_PATHS  = ["C:\\Program Files (x86)\\ATERA Networks\\", "C:\\Program Files\\ATERA Networks\\"]

SPLASHTOP_BINARIES    = ["\\SRManager.exe", "\\SRServer.exe", "\\strwinclt.exe"]

SPLASHTOP_LEGIT_PATHS = ["C:\\Program Files (x86)\\Splashtop\\", "C:\\Program Files\\Splashtop\\"]
 

SYNCRO_BINARIES    = ["\\Syncro.exe", "\\SyncroLive.Agent.exe","\\SyncroLive.Service.exe", "\\Kabuto.exe", "\\Kabuto.Installer.Service.exe"]

SYNCRO_LEGIT_PATHS = ["C:\\Program Files\\RepairShopr\\","C:\\ProgramData\\Syncro\\"]

RUSTDESK_BINARIES    = ["\\rustdesk.exe"]

RUSTDESK_LEGIT_PATHS = ["C:\\Program Files\\RustDesk\\"]


RUN_KEY_PATHS = [
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
]
 

B64_MARKERS = [" JAB", " SUVYI", " SQBFAFgA", " aQBlAHgA", " aWV4I", " IAA", " IAB", " UwB", " cwB"]
ENC_STANDALONE = [".exe -ENCOD ", " BA^J e-"]
 

SIGMA_SUSP_FOLDERS = [
    ":\\Perflogs\\", ":\\Users\\All Users\\", ":\\Users\\Default\\", ":\\Users\\NetworkService\\",
    ":\\Windows\\addins\\", ":\\Windows\\debug\\", ":\\Windows\\Fonts\\", ":\\Windows\\Help\\",
    ":\\Windows\\IME\\", ":\\Windows\\Media\\", ":\\Windows\\repair\\", ":\\Windows\\security\\",
    ":\\Windows\\System32\\Tasks\\", ":\\Windows\\Tasks\\", "$Recycle.bin",
    "\\config\\systemprofile\\", "\\Intel\\Logs\\", "\\RSA\\MachineKeys\\",
]

SIGMA_SUSP_FOLDERS_FILTER = [ 
    "C:\\Users\\Public\\IBM\\ClientSolutions\\Start_Programs\\",
    "C:\\Windows\\SysWOW64\\config\\systemprofile\\Citrix\\UpdaterBinaries\\",
]

PS_IMAGES = ["\\powershell.exe", "\\pwsh.exe"]
 
PS_DOWNLOAD_KEYWORDS = [
    ".DownloadString(", ".DownloadFile(",
    "Invoke-WebRequest ", "iwr ",
    "Invoke-RestMethod ", "irm ",
]
 
PS_IEX_KEYWORDS = [
    ";iex $", "| IEX", "|IEX ", "I`E`X", "I`EX", "IE`X",
    "iex ", "IEX (", "IEX(", "Invoke-Expression",
]
 
PS_IEX_PATTERN_COMBINED_1 = [
    " | iex;", " | iex ", " | iex}", " | IEX ;", " | IEX -Error",
    " | IEX (new", ");IEX ",
]
PS_IEX_PATTERN_COMBINED_2 = [
    "::FromBase64String", ".GetString([System.Convert]::",
]
PS_IEX_PATTERN_STANDALONE = [
    ")|iex;$", ");iex($",
]
 
PS_HIDDEN_FLAGS = [
    " -W Hidden ", " -w hidden ", " -w hid ", " -WindowStyle Hidden",
    " -windowstyle hidden", " -windowstyl h",
]
 
PS_EP_BYPASS_FLAGS = [
    " -ExecutionPolicy Bypass", " -ep bypass", " -exec bypass",
    " -executionpolicy bypass",
]
 
PS_WEB_REQUEST_CMDLETS = [
    "Invoke-WebRequest", "iwr ", "curl ", "wget ",
    "Invoke-RestMethod", "irm ",
    "Start-BitsTransfer",
    "New-Object Net.WebClient",
    "New-Object System.Net.WebClient",
    "(New-Object Net.WebClient)",
]
 
PS_B64_HIDDEN = [
    "LQBXACAAaABpAGQAZABlAG4A",
    "0AVwAgAGgAaQBkAGQAZQBuA",
    "tAFcAIABoAGkAZABkAGUAbg",
    "LQB3ACAAaABpAGQAZABlAG4A",
    "0AdwAgAGgAaQBkAGQAZQBuA",
    "tAHcAIABoAGkAZABkAGUAbg",
]
 
PS_REVSHELL_KEYWORDS = [
    "TCPClient", "GetStream()",
    ".Socket", "System.Net.Sockets.TcpClient",
    ".Read($bytes",
]
 
PS_DOWNLOAD_IEX_PATTERNS = [
    ".DownloadString('http",
    '.DownloadString("http',
    ".DownloadFile('http",
    '.DownloadFile("http',
]
 
PS_CLIPBOARD_KEYWORD = ["Get-Clipboard"]
 
PS_HISTORY_PATH = ["ConsoleHost_history.txt"]
 
PS_XOR_HELPERS = [
    "ForEach", "for(", "for ",
    "-join ", "-join'", "-join\"", "-join`",
]
 
AMSI_BYPASS_KEYWORDS = [
    "amsiInitFailed",
    "System.Management.Automation.AmsiUtils",
]
 
PS_IMPO_BYPASS_PATTERNS = [
    " -ep bypass -e ", " -EP Bypass -E ",
    " -ExecutionPolicy Bypass -EncodedCommand",
]
 
PS_ADDCAPABILITY_KEYWORDS = [
    "Add-WindowsCapability",
    "OpenSSH.Server",
]

CERTUTIL_DOWNLOAD_FLAGS = ["-urlcache", "-URLCache", "-verifyctl", "-VerifyCtl"]
CERTUTIL_URL = ["http://", "https://", "ftp://"]
 
CERTUTIL_ENCODE_FLAGS = ["-encode", "-decode", "-decodehex", "-encodehex"]
 
BITSADMIN_DL_FLAGS = ["/transfer ", "/create ", "/addfile "]
BITSADMIN_URL = ["http://", "https://", "ftp://"]
 
BITSADMIN_UNCOMMON_EXT = [
    ".asp", ".aspx", ".bat", ".chm", ".cmd", ".dll", ".exe",
    ".gif", ".hta", ".jpeg", ".jpg", ".jse", ".png", ".ps1",
    ".rar", ".scr", ".sct", ".sys", ".tmp", ".txt", ".vbe",
    ".vbs", ".wsf", ".zip",
]
 
REGSVR32_SCROBJ = ["scrobj.dll"]
REGSVR32_HTTP_INSTALL = ["/i:http", "/i:ftp"]
 
REGSVR32_UNC = ["\\\\"]
 
RUNDLL32_JAVASCRIPT = ["javascript:", "vbscript:", "mshtml,RunHTMLApplication"]
 
RUNDLL32_DIRECT_DLL = ["url.dll,", "shell32.dll,Control_RunDLL"]
 
MSHTA_URL = ["http://", "https://", "javascript:", "vbscript:"]
 
MSIEXEC_WEB_INSTALL = ["/i http://", "/i https://", "/i ftp://",
                       "/quiet http", "/qn http"]
 
MSIEXEC_LEGIT = ["\\msiexec.exe"]
 
INSTALLUTIL_URL = ["http://", "https://", "ftp://"]
 
CMSTP_URL_INF = [".inf http://", ".inf https://", ".inf ftp://"]
 
FORFILES_LOLBINS = [
    " cmd", " powershell", " powershell.exe",
    " pwsh", " pwsh.exe", " wscript", " cscript",
    " mshta", " rundll32", " regsvr32", " installutil", " cmstp",
]
 
HH_URL_CHM = ["http://", "https://", ".chm"]
 
FINGER_ARG_PATTERN = r"@[a-zA-Z0-9\.\-]+"
 
ESENTUTL_SENSITIVE = [
    "\\config\\SAM ", "\\config\\SYSTEM ", "\\config\\SECURITY ",
    "\\NTDS.dit", "\\ntds.dit",
]
ESENTUTL_COPY_FLAGS = ["/y ", "/vss ", "/vssrec "]
 
WMIC_PROCESS_CREATE = ["process ", "call ", "create "]
 
WMIC_RECON_KEYWORDS = [
    "process list", "service list", "startup list",
    "os get", "computersystem get", "product get",
    "useraccount list", "group list",
]
 
SC_CREATE_FLAGS = ["create ", "config "]
SC_BINPATH = ["binpath="]


RUN_KEY_PATHS = [
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices",
    "Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
    "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
]
 
WINLOGON_HELPER_PATHS = [
    "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
]
WINLOGON_HELPER_VALUES = ["Shell", "Userinit", "Notify"]
 
IFEO_PATH = ["Image File Execution Options"]
IFEO_HIJACK_VALUES = ["Debugger", "GlobalFlag", "MonitorProcess"]
 
APPINIT_PATHS = [
    "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
    "AppInit_DLLs",
]
 
UAC_BYPASS_KEYS = [
    "Software\\Classes\\ms-settings\\Shell\\Open\\command",
    "Software\\Classes\\ms-settings\\shell\\open\\command",
    "Software\\Classes\\Folder\\shell\\open\\command",
]
 
SCHTASKS_CREATE_FLAGS = ["/create", "/Create", "/CREATE"]
 
SCHTASKS_SYSTEM_FLAGS = ["/RU SYSTEM", "/ru system", "/RU \"NT AUTHORITY\\SYSTEM\""]
 
SCHTASKS_CHANGE_FLAGS = ["/change", "/Change", "/CHANGE"]
 
SC_SUSP_BINPATHS = [
    "\\AppData\\", "\\Temp\\", "\\Public\\", "\\ProgramData\\",
    "\\Users\\Public\\", "cmd.exe", "powershell", "pwsh",
]
 
REG_HIVES = ["HKCU", "HKLM", "HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE"]
 
STARTUP_PATHS = [
    "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\",
    "\\Start Menu\\Programs\\Startup\\",
]
 
SERVICE_CREATE_SUSP_PARENTS = [
    "\\powershell.exe", "\\pwsh.exe",
    "\\cmd.exe", "\\wscript.exe", "\\cscript.exe",
    "\\mshta.exe", "\\rundll32.exe", "\\regsvr32.exe",
]
 
AT_COMMAND_ARGS = [" /add ", "at.exe ", "at "]
 
BCDEDIT_TAMPER = [
    "bootstatuspolicy ignoreallfailures",
    "recoveryenabled no",
    "recoveryenabled No",
]

MIMIKATZ_KEYWORDS = [
    "DumpCreds", "mimikatz", "mimilib.dll", "gentilkiwi",
    "sekurlsa::", "kerberos::", "crypto::", "vault::",
    "lsadump::", "misc::memssp", "privilege::debug",
    "token::elevate", "lsa::secrets",
]
 
PROCDUMP_LSASS = ["-ma lsass", "-ma  lsass", "lsass.exe"]
 
COMSVCS_MINIDUMP = ["comsvcs.dll", "MiniDump", "minidump"]
 
REG_SAM_DUMP_KEYS = [
    "HKLM\\SAM", "HKLM\\SECURITY", "HKLM\\SYSTEM", "hklm\\sam",
    "\\config\\SAM", "\\config\\SYSTEM", "\\config\\SECURITY",
]
REG_SAVE_FLAGS = ["save ", "export "]
 
NTDSUTIL_KEYWORDS = ["ac i ntds", "activate instance ntds",
                     "ifm", "create full", "\"create full\""]
 
LSASS_DUMP_TOOLS = [
    "procdump", "procdump.exe", "procdump64.exe",
    "sqldumper.exe", "dumpit.exe",
    "rundll32.exe comsvcs.dll",
    "createdump.exe",
]
 
PS_CREDS_CMDLETS = [
    "Get-Credential", "PSCredential", "ConvertTo-SecureString",
    "New-Object System.Management.Automation.PSCredential",
]
 
PS_SECURESTRING_PLAIN = [
    "ConvertTo-SecureString", "-AsPlainText", "-Force",
]
 
FINDSTR_LSASS_KEYWORDS = ["lsass", "SAM", "SYSTEM", "SECURITY", "password"]
 
DPAPI_MASTERKEY_PATHS = [
    "\\Microsoft\\Protect\\",
    "\\Microsoft\\Crypto\\",
]
 
REG_QUERY_CREDS = [
    "Software\\SimonTatham\\PuTTY\\Sessions",
    "Software\\OpenSSH\\Agent\\Keys",
    "Winlogon\\DefaultPassword",
]
 
CREDMAN_KEYWORDS = ["vaultcmd", "/listcreds", "cmdkey /list"]
 
RUNDLL_KEYMGR = ["keymgr.dll", "KRShowKeyMgr"]


SUSP_EXECUTION_PATHS = [
    "\\AppData\\Local\\Temp\\",
    "\\Windows\\Temp\\",
    "\\Users\\Public\\",
    "\\ProgramData\\",
    "\\PerfLogs\\",
    "\\Windows\\Fonts\\",
    "\\Windows\\Cursors\\",
    "\\Windows\\Debug\\",
    "\\Windows\\Help\\",
    "\\Windows\\Tasks\\",
    "\\Windows\\Media\\",
    "\\Windows\\repair\\",
    "\\Recycle.Bin\\",
    "\\$Recycle.Bin\\",
    "\\Intel\\Logs\\",
]
 
SVCHOST_PARENT_LEGIT = ["\\services.exe"]
SVCHOST_IMAGE = ["\\svchost.exe"]
 
RENAMED_CANDIDATES = {
    "\\svchost.exe":     ["services.exe"],
    "\\lsass.exe":       ["services.exe", "wininit.exe"],
    "\\csrss.exe":       ["smss.exe"],
    "\\winlogon.exe":    ["smss.exe"],
    "\\explorer.exe":    ["userinit.exe"],
}
 
PATH_TRAVERSAL_PATTERN = r"\.\.[\\/]"
 
DECEPTIVE_EXT_MAPPING = [".txt.exe", ".pdf.exe", ".jpg.exe", ".docx.exe",
                          ".xlsx.exe", ".doc.exe", ".zip.exe"]
 
DOUBLE_EXT_PATTERN = r"\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|png|zip)\.(?:exe|scr|com|bat|cmd|pif|vbs|js|hta)"
 
PS_ENCODED_FLAGS = [" -e ", " -enc ", " -EncodedCommand ", " -ec "]
 
PS_ENV_CMD_PATTERN = [
    "$env:", "%env:", "cmd /v",
    "cmd /r", "cmd /c", "^\"^ ", "^^",
]
 
REVERSED_STRING_INDICATORS = [
    "]::Reverse(",
    "-join $reversed",
]
 
TASKKILL_AV_PROCESSES = [
    "MsMpEng", "MpCmdRun", "NisSrv", "WerFault",
    "SentinelAgent", "SentinelStaticEngine", "SentinelHelperService",
    "CylanceSvc", "CylanceUI", "CylanceProtectPolicy",
    "SophosCleanm", "SophosFileScanner", "SophosHealth",
    "CrowdStrike", "CSFalcon",
    "MBAMService", "MBAMTray",
    "TrendMicro", "AvastSvc", "AvastUI", "AVGSvc",
    "AVGUI", "kavfs", "kavfsslp", "avp.exe",
]
 
IISRESET_STOP = ["/stop"]
 
TASKMGR_LEGIT_PARENTS = ["\\explorer.exe", "\\dwm.exe"]
 
FILE_DELETION_TOOLS = ["\\cmd.exe", "\\powershell.exe", "\\pwsh.exe"]
FILE_DELETION_KEYWORDS = ["del ", "erase ", "Remove-Item", "rm "]
 
PING_DELAY_PATTERN = [
    "ping -n", "ping /n", "&& del ", "&& rd ", "; del ",
    "; Remove-Item",
]
 
NET_STOP_AV = [
    "windefend", "wscsvc", "wuauserv",
    "sense", "SecurityHealthService",
    "MDCoreSvc", "WdNisSvc",
]
 
SC_STOP_FLAGS = ["stop ", "delete ", "config "]
SC_DISABLE_START = ["start= disabled", "start=disabled"]
 
CHOICE_PAUSE_PATTERN = ["choice /t ", "timeout /t ", "timeout /nobreak /t "]
 
ATTRIB_HIDDEN_FLAGS = ["+h", "+s", "+r"]
 
PS_ENV_BYPASS = [
    "$env:PSExecutionPolicy",
    "$env:__PSLockDownPolicy",
]
 
CIPHER_WIPE_FLAGS = ["/w:", "/w "]
 
TAKEOWN_KEYWORDS = ["/r", "/d y", "/D Y"]
ICACLS_KEYWORDS = ["/grant everyone:F", "/grant Everyone:F", "/reset"]
 
ROOT_EXEC_PATTERN = r"^[A-Z]:\\[^\\]+\.exe$"


LOCAL_CIDRS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fe80::/10",
    "fc00::/7",
]
 
MICROSOFT_CIDRS = [
    "20.0.0.0/8",
    "51.103.0.0/16",
    "51.104.0.0/16",
    "51.105.0.0/16",
]
 
MALWARE_CALLBACK_PORTS = [
    100, 198, 200, 243, 473, 666, 700, 743, 777,
    1443, 1515, 1777, 1817, 1904, 1960,
    2443, 2448, 3360, 3675, 3939,
    4040, 4433, 4438, 4443, 4444, 4455,
    5445, 5552, 5649,
    6625, 7210, 7777, 8143, 8843, 9631, 9943,
]
 
UNCOMMON_CALLBACK_PORTS = [8080, 8888]
 
CERTUTIL_PORTS = [80, 135, 443, 445]
 
SMTP_PORTS = [25, 587, 465, 2525]
SMTP_LEGIT_CLIENTS = ["\\thunderbird.exe", "\\outlook.exe"]
 
KERBEROS_LEGIT_IMAGES = [
    "C:\\Windows\\System32\\lsass.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
    "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
]
 
WINRM_PORTS = [5985, 5986]
NETWORK_SERVICE_USERS = [
    "NETWORK SERVICE",
    "NETZWERKDIENST",
    "SERVICIO DE RED",
    "SERVIZIO DI RETE",
]
 
NGROK_DOMAINS = [
    ".ngrok-free.app", ".ngrok-free.dev",
    ".ngrok.app", ".ngrok.dev", ".ngrok.io",
]
 
MEGA_DOMAINS = ["mega.co.nz", "mega.nz"]
 
DROPBOX_API_DOMAINS = ["api.dropboxapi.com", "content.dropboxapi.com"]
 
LOCALTONET_DOMAINS = ["localtonet.com"]
 
CLOUDFLARED_TUNNEL_DOMAINS = [
    ".trycloudflare.com", ".cfargotunnel.com",
]
 
DEV_TUNNEL_DOMAINS = [
    ".devtunnels.ms", ".rel.tunnels.api.visualstudio.com",
]
 
PORTMAP_DOMAINS = [".portmap.io", "portmap.host"]
 
IP_LOOKUP_EXACT = ["www.ip.cn", "l2.io"]
IP_LOOKUP_CONTAINS = [
    "api.2ip.ua", "api.bigdatacloud.net", "api.ipify.org",
    "bot.whatismyipaddress.com", "canireachthe.net",
    "checkip.amazonaws.com", "checkip.dyndns.org", "curlmyip.com",
    "db-ip.com", "edns.ip-api.com", "eth0.me", "freegeoip.app",
    "geoipy.com", "getip.pro", "icanhazip.com", "ident.me",
    "ifconfig.io", "ifconfig.me", "ip-api.com", "ip.360.cn",
    "ip.anysrc.net", "ip.taobao.com", "ip.tyk.nu",
    "ipaddressworld.com", "ipapi.co", "ipconfig.io",
    "ipecho.net", "ipinfo.io", "ipip.net", "ipof.in",
    "ipv4.icanhazip.com", "ipv4bot.whatismyipaddress.com",
    "ipv6-test.com", "ipwho.is",
]
 
CRYPTO_MINING_POOL_DOMAINS = [
    ".ethermine.org", ".nanopool.org", ".dwarfpool.com",
    ".miningpoolhub.com", ".suprnova.cc", ".zergpool.com",
    ".slushpool.com", ".2miners.com", "pool.supportxmr.com",
    ".hashvault.pro", ".xmrpool.eu",
]
 
TELEGRAM_API_DOMAINS = ["api.telegram.org"]
BROWSER_IMAGES = [
    "\\chrome.exe", "\\firefox.exe", "\\msedge.exe",
    "\\iexplore.exe", "\\brave.exe", "\\opera.exe",
    "\\Telegram.exe",
]
 
GOOGLE_APIS_DOMAINS = ["www.googleapis.com", "googleapis.com"]
 
NOTION_API_DOMAINS = ["api.notion.com"]
 
DEAD_DROP_DOMAINS = [
    "pastebin.com", "paste.ee", "hastebin.com",
    "ghostbin.com", "gist.github.com",
]
 
NOTEPAD_IMAGE = ["\\notepad.exe"]
 
MOBSYNC_IMAGE = ["\\mobsync.exe"]
 
SCRIPT_INTERPRETERS = ["\\wscript.exe", "\\cscript.exe"]
 
REGSVR32_IMAGE = ["\\regsvr32.exe"]
 
RUNDLL32_IMAGE = ["\\rundll32.exe"]
 
FINGER_IMAGE = ["\\finger.exe"]
 
OFFICE_IMAGES = [
    "\\winword.exe", "\\excel.exe", "\\powerpnt.exe",
    "\\outlook.exe", "\\onenote.exe", "\\mspub.exe",
    "\\visio.exe", "\\msaccess.exe",
]
 
RDP_PORT = [3389]
 
PYTHON_IMAGE = ["\\python.exe", "\\pythonw.exe", "\\py.exe"]
 
WUAUCLT_IMAGE = ["\\wuauclt.exe"]
 
TOR_PORTS = [9001, 9030, 9050, 9051]
 
FILE_SHARING_DOMAINS = [
    "anonfiles.com", "gofile.io", "sendspace.com",
    "transfer.sh", "file.io", "temp.sh",
    "wetransfer.com", "mediafire.com",
]
 
SUSP_FOLDERS_FOR_UPLOADS = [
    "\\AppData\\Local\\Temp\\",
    "\\Users\\Public\\",
    "\\ProgramData\\",
    "\\Windows\\Temp\\",
]

ANONFILES_DOMAINS = [".anonfiles.com"]
 
CLOUDFLARED_DOMAINS = [
    ".v2.argotunnel.com",
    "protocol-v2.argotunnel.com",
    "trycloudflare.com",
    "update.argotunnel.com",
]
 
MALWARE_HOSTING_SHORTENERS = [
    "msapp.workers.dev",
    "trycloudflare.com",
    "infinityfreeapp.com",
    "my5353.com",
    "reurl.cc",
    "lihi.cc",
    "tinyurl.com",
]
 
DEVTUNNELS_DOMAINS = [".devtunnels.ms"]
 
LDAP_QUERY_PREFIX = ["_ldap."]
LDAP_FILTER_GENERIC_IMAGE_PARTS = [
    ":\\Program Files\\",
    ":\\Program Files (x86)\\",
    ":\\Windows\\",
]
LDAP_FILTER_DEFENDER_PATH = [":\\ProgramData\\Microsoft\\Windows Defender\\Platform\\"]
LDAP_FILTER_DEFENDER_IMAGE = ["\\MsMpEng.exe"]
LDAP_FILTER_AZURE_PATH = ["C:\\WindowsAzure\\GuestAgent"]
LDAP_FILTER_BROWSERS = ["\\chrome.exe", "\\firefox.exe", "\\opera.exe"]
LDAP_FILTER_UNKNOWN_IMAGE = ["<unknown process>"]
 
AZUREWEBSITES_DOMAIN = ["azurewebsites.net"]
AZUREWEBSITES_LEGIT_IMAGES = [
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
    "C:\\Program Files (x86)\\Internet Explorer\\iexplore.exe",
    "C:\\Program Files\\Internet Explorer\\iexplore.exe",
]
AZUREWEBSITES_LEGIT_ENDSWITH = [
    "\\safari.exe",
    "\\msedge.exe",
    "\\msedgewebview2.exe",
    "\\WindowsApps\\MicrosoftEdge.exe",
]
AZUREWEBSITES_LEGIT_STARTSWITH = [
    "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\",
    "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\",
    "C:\\Program Files\\Microsoft\\EdgeCore\\",
]
 
FINGER_IMAGE = ["\\finger.exe"]
 
GUP_IMAGE = ["\\gup.exe"]
GUP_LEGIT_EXACT = ["notepad-plus-plus.org", "github.com"]
GUP_LEGIT_ENDSWITH = [
    ".sourceforge.net", ".githubusercontent.com", ".googleapis.com",
]
GUP_UNCOMMON = [
    ".azurewebsites.net",
    "block.opendns.com",
    "gateway.zscalerthree.net",
]
 
HYBRIDCONN_DOMAIN = ["servicebus.windows.net"]
HYBRIDCONN_IMAGE = ["HybridConnectionManager"]
 
KERBEROS_COERCION_KEYWORDS = ["UWhRCA", "BAAAA"]
 
CS_BEACON_STARTSWITH = ["aaa.stage.", "post.1"]
CS_BEACON_CONTAINS = [".stage.123456."]
 
MEGA_DNS = ["userstorage.mega.co.nz"]
 
ONELAUNCH_DOMAIN = ["update.onelaunch.com"]
ONELAUNCH_IMAGE = ["\\OneLaunch.exe"]
 
QUICKASSIST_IMAGE = ["\\QuickAssist.exe"]
QUICKASSIST_DOMAIN = ["remoteassistance.support.services.microsoft.com"]
 
REGSVR32_IMAGE = ["\\regsvr32.exe"]
 
RAT_DOMAINS = [
    "agent.jumpcloud.com", "agentreporting.atera.com", "ammyy.com",
    "api.parsec.app", "api.playanext.com", "api.splashtop.com",
    "app.atera.com", "assist.zoho.com", "authentication.logmeininc.com",
    "beyondtrustcloud.com", "cdn.kaseya.net", "client.teamviewer.com",
    "comserver.corporate.beanywhere.com", "control.connectwise.com",
    "downloads.zohocdn.com", "dwservice.net",
    "express.gotoassist.com", "getgo.com", "getscreen.me",
    "integratedchat.teamviewer.com", "join.zoho.com",
    "kickstart.jumpcloud.com", "license.bomgar.com",
    "logmein-gateway.com", "logmein.com",
    "logmeincdn.http.internapcdn.net", "n-able.com",
]
RAT_BROWSER_IMAGES = [
    "\\chrome.exe", "\\firefox.exe", "\\msedge.exe",
    "\\iexplore.exe", "\\opera.exe", "\\brave.exe", "\\safari.exe",
]
 
IP_LOOKUP_EXACT = ["www.ip.cn", "l2.io"]
IP_LOOKUP_CONTAINS = [
    "api.2ip.ua", "api.bigdatacloud.net", "api.ipify.org",
    "bot.whatismyipaddress.com", "canireachthe.net",
    "checkip.amazonaws.com", "checkip.dyndns.org", "curlmyip.com",
    "db-ip.com", "edns.ip-api.com", "eth0.me", "freegeoip.app",
    "geoipy.com", "getip.pro", "icanhazip.com", "ident.me",
    "ifconfig.io", "ifconfig.me", "ip-api.com", "ip.360.cn",
    "ip.anysrc.net", "ip.taobao.com", "ip.tyk.nu",
    "ipaddressworld.com",
]
 
TEAMVIEWER_DNS_EXACT = ["taf.teamviewer.com", "udp.ping.teamviewer.com"]
TEAMVIEWER_LEGIT_IMAGE = ["TeamViewer"]
 
TOR_ONION_DOMAINS = [
    ".hiddenservice.net", ".onion.ca", ".onion.cab", ".onion.casa",
    ".onion.city", ".onion.direct", ".onion.dog", ".onion.glass",
    ".onion.gq", ".onion.ink", ".onion.it", ".onion.link",
    ".onion.lt", ".onion.lu", ".onion.nu", ".onion.pet",
    ".onion.plus", ".onion.rip", ".onion.sh", ".onion.to",
    ".onion.top", ".onion",
    ".s1.tor-gateways.de", ".s2.tor-gateways.de", ".s3.tor-gateways.de",
    ".s4.tor-gateways.de", ".s5.tor-gateways.de",
]
 
UFILE_DOMAIN = ["ufile.io"]
 
VSCODE_TUNNEL_DOMAIN = [".tunnels.api.visualstudio.com"]
 
APPINSTALLER_STARTSWITH = ["C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_"]
APPINSTALLER_ENDSWITH = ["\\AppInstaller.exe"]

AMSI_LOADED = ["\\amsi.dll"]
AMSI_SUSP_LOLBINS = ["\\ExtExport.exe", "\\odbcconf.exe", "\\rundll32.exe"]
 
COMSVCS_IMPHASH_VALUES = [
    "IMPHASH=eed93054cb555f3de70eaa9787f32ebb",
    "IMPHASH=5e0dbdec1fce52daae251a110b4f309d",
    "IMPHASH=eadbccbb324829acb5f2bbe87e5549a8",
    "IMPHASH=407ca0f7b523319d758a40d7c0193699",
    "IMPHASH=281d618f4e6271e527e6386ea6f748de",
]
COMSVCS_DLL = ["\\comsvcs.dll"]
 
CREDUI_DLLS = ["\\credui.dll", "\\wincredui.dll"]
CREDUI_LEGIT_STARTSWITH = [
    "C:\\Program Files (x86)\\",
    "C:\\Program Files\\",
    "C:\\Windows\\System32\\",
    "C:\\Windows\\SysWOW64\\",
    "C:\\Windows\\SystemApps\\",
]
CREDUI_LEGIT_EXACT = [
    "C:\\Windows\\explorer.exe",
    "C:\\Windows\\ImmersiveControlPanel\\SystemSettings.exe",
    "C:\\Windows\\regedit.exe",
]
CREDUI_LEGIT_ENDSWITH = [
    "\\opera_autoupdate.exe",
    "\\procexp64.exe",
    "\\procexp64a.exe",
    "\\procexp.exe",
]
 
DBGHELP_DLLS = ["\\dbghelp.dll", "\\dbgcore.dll"]
 
RSTRTMGR_DLL = ["\\RstrtMgr.dll"]
RSTRTMGR_SUSP_PATHS = [
    ":\\Perflogs\\", ":\\Users\\Public\\", "\\Temporary Internet",
]
RSTRTMGR_USER_SUSP_FOLDERS = [
    "\\Favorites\\", "\\Favourites\\", "\\Contacts\\",
]
 
TTD_DLLS = ["\\ttdrecord.dll", "\\ttdwriter.dll", "\\ttdloader.dll"]
 
VSSAPI_DLL = ["\\vssapi.dll"]
VSSAPI_LEGIT_EXACT = [
    "C:\\Windows\\explorer.exe",
    "C:\\Windows\\ImmersiveControlPanel\\SystemSettings.exe",
]
VSSAPI_LEGIT_STARTSWITH = [
    "C:\\Windows\\System32\\", "C:\\Windows\\SysWOW64\\",
    "C:\\Windows\\Temp\\{", "C:\\Windows\\WinSxS\\",
    "C:\\$WinREAgent\\Scratch\\",
    "C:\\Program Files\\", "C:\\Program Files (x86)\\",
    "C:\\ProgramData\\Package Cache\\",
]
 
SHARPEVTMUTE_IMPHASH = ["IMPHASH=330768A4F172E10ACB6287B87289D83B"]
 
LSASS_IMAGE = ["\\lsass.exe"]
 
OFFICE_IMAGES = [
    "\\excel.exe", "\\mspub.exe", "\\onenote.exe", "\\onenoteim.exe",
    "\\outlook.exe", "\\powerpnt.exe", "\\winword.exe",
]
OFFICE_ASSEMBLY_STARTSWITH = ["C:\\Windows\\assembly\\"]
OFFICE_CLR_CONTAINS = ["\\clr.dll"]
OFFICE_GAC_STARTSWITH = ["C:\\Windows\\Microsoft.NET\\assembly\\GAC_MSIL"]
OFFICE_POWERSHELL_DLL_CONTAINS = [
    "\\System.Management.Automation.Dll",
    "\\System.Management.Automation.ni.Dll",
]
 
EXCEL_IMAGE = ["\\excel.exe"]
XLL_SUSP_PATHS = [
    "\\Desktop\\", "\\Downloads\\", "\\Perflogs\\", "\\Temp\\",
    "\\Users\\Public\\", "\\Windows\\Tasks\\",
]
XLL_EXTENSION = [".xll"]
 
RUNDLL32_IMAGE = ["\\rundll32.exe"]
REMOTE_SHARE_PREFIX = ["\\\\"]
 
SCRCONS_IMAGE = ["\\scrcons.exe"]
SCRCONS_LOADED = [
    "\\vbscript.dll", "\\wbemdisp.dll",
    "\\wshom.ocx", "\\scrrun.dll",
]
 
PSCORE_DLL = [
    "\\System.Management.Automation.dll",
    "\\System.Management.Automation.ni.dll",
]
PSCORE_LEGIT_POWERSHELL = [
    "C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe",
    "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell_ise.exe",
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell_ise.exe",
    "C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe",
]
PSCORE_LEGIT_GENERIC = [
    "C:\\Windows\\System32\\dsac.exe",
    "C:\\WINDOWS\\System32\\RemoteFXvGPUDisablement.exe",
    "C:\\Windows\\System32\\runscripthelper.exe",
    "C:\\WINDOWS\\System32\\sdiagnhost.exe",
    "C:\\Windows\\System32\\ServerManager.exe",
    "C:\\Windows\\System32\\SyncAppvPublishingServer.exe",
    "C:\\Windows\\System32\\winrshost.exe",
    "C:\\Windows\\System32\\wsmprovhost.exe",
]

CACTUSTORCH_SOURCES = [
    "\\System32\\cscript.exe", "\\System32\\wscript.exe",
    "\\System32\\mshta.exe", "\\winword.exe", "\\excel.exe",
]
CACTUSTORCH_TARGET_CONTAINS = ["\\SysWOW64\\"]
 
COBALT_STRIKE_START_ADDRESS_SUFFIXES = ["0B80", "0C7C", "0C88"]
 
KEEPASS_TARGET = ["\\KeePass.exe"]
 
MSTSC_TARGET = ["\\mstsc.exe"]
MSTSC_SUSP_SOURCE_PATHS = [
    ":\\Temp\\", ":\\Users\\Public\\",
    ":\\Windows\\PerfLogs\\", ":\\Windows\\Tasks\\",
    ":\\Windows\\Temp\\", "\\AppData\\Local\\Temp\\",
]
 
PS_SOURCES = ["\\powershell.exe", "\\pwsh.exe"]
LSASS_TARGET = ["\\lsass.exe"]
 
PS_SUSP_TARGETS = ["\\rundll32.exe", "\\regsvr32.exe"]
 
LOLBIN_INJECTOR_SOURCES = [
    "\\bash.exe", "\\cscript.exe", "\\cvtres.exe",
    "\\defrag.exe", "\\dialer.exe", "\\dnx.exe",
    "\\esentutl.exe", "\\excel.exe", "\\expand.exe",
    "\\find.exe", "\\findstr.exe", "\\forfiles.exe",
    "\\gpupdate.exe", "\\hh.exe", "\\installutil.exe",
    "\\lync.exe", "\\makecab.exe", "\\mDNSResponder.exe",
    "\\monitoringhost.exe", "\\msbuild.exe", "\\mshta.exe",
    "\\mspaint.exe", "\\outlook.exe", "\\ping.exe",
    "\\provtool.exe", "\\python.exe", "\\regsvr32.exe",
    "\\robocopy.exe", "\\runonce.exe", "\\sapcimc.exe",
    "\\smartscreen.exe", "\\spoolsv.exe",
]
 
UNCOMMON_SOURCE_IMAGES = [
    "\\explorer.exe", "\\iexplore.exe", "\\msiexec.exe",
    "\\powerpnt.exe", "\\schtasks.exe", "\\winlogon.exe",
]
WINLOGON_LEGIT_TARGETS = [
    "C:\\Windows\\System32\\services.exe",
    "C:\\Windows\\System32\\wininit.exe",
    "C:\\Windows\\System32\\csrss.exe",
    "C:\\Windows\\System32\\LogonUI.exe",
    "C:\\Windows\\System32\\wlrmdr.exe",
    "C:\\Windows\\System32\\AtBroker.exe",
    "C:\\Windows\\System32\\dwm.exe",
    "C:\\Windows\\System32\\fontdrvhost.exe",
    "C:\\Windows\\System32\\userinit.exe",
]
SCHTASKS_LEGIT_SOURCE = [
    "C:\\Windows\\System32\\schtasks.exe",
    "C:\\Windows\\SysWOW64\\schtasks.exe",
]
SCHTASKS_LEGIT_TARGET = ["C:\\Windows\\System32\\conhost.exe"]
EXPLORER_LEGIT_SOURCE = ["C:\\Windows\\explorer.exe"]
EXPLORER_LEGIT_TARGET_STARTSWITH = [
    "C:\\Program Files (x86)\\",
    "C:\\Program Files\\",
    "C:\\Windows\\System32\\",
]
 
UNCOMMON_TARGET_IMAGES = [
    "\\calc.exe", "\\calculator.exe", "\\mspaint.exe",
    "\\notepad.exe", "\\ping.exe", "\\sethc.exe",
    "\\spoolsv.exe", "\\wordpad.exe", "\\write.exe",
]
CSRSS_LEGIT_SOURCE = ["C:\\Windows\\System32\\csrss.exe"]
NOTEPAD_LEGIT_SOURCES = [
    "C:\\Windows\\System32\\explorer.exe",
    "C:\\Windows\\System32\\OpenWith.exe",
]
NOTEPAD_LEGIT_TARGET = ["C:\\Windows\\System32\\notepad.exe"]
SETHC_LEGIT_SOURCE = ["C:\\Windows\\System32\\AtBroker.exe"]
SETHC_LEGIT_TARGET = ["C:\\Windows\\System32\\Sethc.exe"]
 
TTDINJECT_SOURCE = ["\\ttdinject.exe"]

RUN_KEY_PATHS = [
    "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    "\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
]
PS_SUSP_DETAILS = [
    "powershell", "pwsh ",
    "FromBase64String", ".DownloadFile(", ".DownloadString(",
    " -w hidden ", " -w 1 ", "-windowstyle hidden", "-window hidden",
    " -nop ", " -encodedcommand ", "-ExecutionPolicy Bypass",
    "Invoke-Expression", "IEX (", "Invoke-Command", "ICM -",
    "Invoke-WebRequest", "IWR ", "Invoke-RestMethod", "IRM ",
    " -noni ", " -noninteractive ",
]
 
COMMON_AUTORUN_KEYS = [
    "\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows CE Services\\AutoStart",
    "\\Software\\Wow6432Node\\Microsoft\\Command Processor\\Autorun",
    "\\SOFTWARE\\Wow6432Node\\Microsoft\\Active Setup\\Installed Components",
    "\\SOFTWARE\\Microsoft\\Windows CE Services\\AutoStartOnDisconnect",
    "\\SOFTWARE\\Microsoft\\Windows CE Services\\AutoStartOnConnect",
    "\\SYSTEM\\Setup\\CmdLine",
    "\\Software\\Microsoft\\Ctf\\LangBarAddin",
    "\\Software\\Microsoft\\Command Processor\\Autorun",
    "\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components",
    "\\SOFTWARE\\Classes\\Protocols\\Handler",
    "\\SOFTWARE\\Classes\\Protocols\\Filter",
    "\\SOFTWARE\\Classes\\Htmlfile\\Shell\\Open\\Command\\(Default)",
    "\\Environment\\UserInitMprLogonScript",
    "\\SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\Scrnsave.exe",
    "\\Software\\Microsoft\\Internet Explorer\\UrlSearchHooks",
    "\\SOFTWARE\\Microsoft\\Internet Explorer\\Desktop\\Components",
    "\\Software\\Classes\\Clsid\\{AB8902B4-09CA-4bb6-B78D-A8F59079A8D5}\\Inprocserver32",
    "\\Control Panel\\Desktop\\Scrnsave.exe",
]
 
CV_BASE = ["\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"]
CV_KEYS = [
    "\\ShellServiceObjectDelayLoad",
    "\\Run\\", "\\RunOnce\\", "\\RunOnceEx\\",
    "\\RunServices\\", "\\RunServicesOnce\\",
    "\\Policies\\System\\Shell",
    "\\Policies\\Explorer\\Run",
    "\\Group Policy\\Scripts\\Startup",
    "\\Group Policy\\Scripts\\Shutdown",
    "\\Group Policy\\Scripts\\Logon",
    "\\Group Policy\\Scripts\\Logoff",
    "\\Explorer\\ShellServiceObjects",
    "\\Explorer\\ShellIconOverlayIdentifiers",
    "\\Explorer\\ShellExecuteHooks",
    "\\Explorer\\SharedTaskScheduler",
    "\\Explorer\\Browser Helper Objects",
    "\\Authentication\\PLAP Providers",
    "\\Authentication\\Credential Providers",
    "\\Authentication\\Credential Provider Filters",
]
 
WINLOGON_NOTIFY_PATH = [
    "\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify\\logon"
]
 
AMSI_DISABLE_KEY = [
    "\\Software\\Microsoft\\Windows Script\\Settings\\AmsiEnable"
]
DWORD_ZERO = ["DWORD (0x00000000)"]
DWORD_ONE = ["DWORD (0x00000001)"]
 
UAC_EVENTVIEWER_KEY = ["_Classes\\mscfile\\shell\\open\\command\\(Default)"]
UAC_EVENTVIEWER_LEGIT_MMC = ["%SystemRoot%\\system32\\mmc.exe \"%1\" %"]
 
UAC_DELEGATE_KEY = ["\\open\\command\\DelegateExecute"]
 
UAC_SILENTCLEANUP_KEY = ["\\Environment\\windir"]
UAC_SILENTCLEANUP_LEGIT = ["%SystemRoot%"]
 
RDP_PORT_KEY = ["\\Control\\Terminal Server\\WinStations\\RDP-Tcp\\PortNumber"]
RDP_DEFAULT_PORT = ["DWORD (0x00000d3d)"]
 
SAFEBOOT_PATHS = ["\\Control\\SafeBoot\\Minimal\\", "\\Control\\SafeBoot\\Network\\"]
SAFEBOOT_ENDSWITH = ["\\(Default)"]
SAFEBOOT_DETAILS = ["Service"]
 
SYSMON_ALTITUDE_PART1 = ["\\Services\\"]
SYSMON_ALTITUDE_ENDSWITH = ["\\Instances\\Sysmon Instance\\Altitude"]
 
SHIM_DB_KEYS = [
    "\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\InstalledSDB\\",
    "\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom\\",
]
 
SCR_RUNDLL32_IMAGE = ["\\rundll32.exe"]
SCR_SCRNSAVE_KEY = ["\\Control Panel\\Desktop\\SCRNSAVE.EXE"]
SCR_SCR_ENDSWITH = [".scr"]
SCR_LEGIT_PATHS = ["C:\\Windows\\System32\\", "C:\\Windows\\SysWOW64\\"]
 
DEFENDER_KEYS = [
    "\\SOFTWARE\\Microsoft\\Windows Defender\\",
    "\\SOFTWARE\\Policies\\Microsoft\\Windows Defender Security Center\\",
    "\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\",
]
DEFENDER_DWORD_1_KEYS = [
    "\\DisableAntiSpyware", "\\DisableAntiVirus",
    "\\DisableBehaviorMonitoring", "\\DisableBlockAtFirstSeen",
    "\\DisableEnhancedNotifications", "\\DisableIntrusionPreventionSystem",
    "\\DisableIOAVProtection", "\\DisableOnAccessProtection",
    "\\DisableRealtimeMonitoring", "\\DisableScanOnRealtimeEnable",
    "\\DisableScriptScanning",
]
DEFENDER_DWORD_0_KEYS = [
    "\\DisallowExploitProtectionOverride",
    "\\Features\\TamperProtection",
    "\\MpEngine\\MpEnablePus",
    "\\PUAProtection",
    "\\Signature Update\\ForceUpdateFromMU",
    "\\SpyNet\\SpynetReporting", "\\SpyNet\\SubmitSamplesConsent",
    "\\Windows Defender Exploit Guard\\Controlled Folder Access\\EnableControlledFolderAccess",
]
 
WDIGEST_KEY = ["WDigest\\UseLogonCredential"]
 
WINEVT_CHANNEL_PATH = ["\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\"]
WINEVT_CHANNEL_ENDSWITH = ["\\ChannelAccess"]
WINEVT_ADMIN_ACCESS = [
    "(A;;0x1;;;LA)", "(A;;0x1;;;SY)", "(A;;0x5;;;BA)",
]
WINEVT_LEGIT_TRUSTEDINSTALLER = ["C:\\Windows\\servicing\\TrustedInstaller.exe"]
 
SERVICE_CONTROLSET = ["HKLM\\System\\CurrentControlSet\\Services\\"]
SERVICE_START_ENDSWITH = ["\\Start"]
SERVICE_IMAGEPATH_ENDSWITH = ["\\ImagePath"]
SERVICE_SUSP_LOCATIONS = [
    "\\Users\\Public\\", "\\Perflogs\\", "\\ADMIN$\\", "\\Temp\\",
]
SERVICE_START_TYPES = [
    "DWORD (0x00000000)",
    "DWORD (0x00000001)",
    "DWORD (0x00000002)",
]

HACKTOOL_IMPHASH_VALUES = [
    "IMPHASH=BCCA3C247B619DCD13C8CDFF5F123932",  
    "IMPHASH=3A19059BD7688CB88E70005F18EFC439",
    "IMPHASH=bf6223a49e45d99094406777eb6004ba",
    "IMPHASH=0C106686A31BFE2BA931AE1CF6E9DBC6",
    "IMPHASH=0D1447D4B3259B3C2A1D4CFB7ECE13C3",
    "IMPHASH=1B0369A1E06271833F78FFA70FFB4EAF",
    "IMPHASH=4C1B52A19748428E51B14C278D0F58E3",
    "IMPHASH=4D927A711F77D62CEBD4F322CB57EC6F",
    "IMPHASH=66EE036DF5FC1004D9ED5E9A94A1086A",
    "IMPHASH=672B13F4A0B6F27D29065123FE882DFC",
    "IMPHASH=6BBD59CEA665C4AFCC2814C1327EC91F",
    "IMPHASH=725BB81DC24214F6ECACC0CFB36AD30D",
    "IMPHASH=9528A0E91E28FBB88AD433FEABCA2456",
    "IMPHASH=9DA6D5D77BE11712527DCAB86DF449A3",
    "IMPHASH=A6E01BC1AB89F8D91D9EAB72032AAE88",
    "IMPHASH=B24C5EDDAEA4FE50C6A96A2A133521E4",
    "IMPHASH=D21BBC50DCC169D7B4D0F01962793154",
    "IMPHASH=FCC251CCEAE90D22C392215CC9A2D5D6",
    "IMPHASH=23867A89C2B8FC733BE6CF5EF902F2D1",
    "IMPHASH=A37FF327F8D48E8A4D2F757E1B6E70BC",
    "IMPHASH=F9A28C458284584A93B14216308D31BD",
    "IMPHASH=6118619783FC175BC7EBECFF0769B46E",
    "IMPHASH=959A83047E80AB68B368FDB3F4C6E4EA",
    "IMPHASH=563233BFA169ACC7892451F71AD5850A",
    "IMPHASH=87575CB7A0E0700EB37F2E3668671A08",
    "IMPHASH=13F08707F759AF6003837A150A371BA1",
    "IMPHASH=1781F06048A7E58B323F0B9259BE798B",
]
 
NULL_IMPHASH = "IMPHASH=00000000000000000000000000000000"

BACKUP_DELETE_IMAGES = [
    "\\cmd.exe", "\\powershell.exe", "\\pwsh.exe",
    "\\wt.exe", "\\rundll32.exe", "\\regsvr32.exe",
]
BACKUP_EXTENSIONS = [
    ".VHD", ".bac", ".bak", ".wbcat", ".bkf",
    ".set", ".win", ".dsk",
]
 
EVTX_LOG_START = ["C:\\Windows\\System32\\winevt\\Logs\\"]
EVTX_EXT = [".evtx"]
 
EXCHANGE_PSLOG_START = ["\\Logging\\CmdletInfra\\LocalPowerShell\\Cmdlet\\"]
EXCHANGE_PSLOG_KEYWORD = ["_Cmdlet_"]
 
IIS_LOG_PATH = ["\\inetpub\\logs\\LogFiles\\"]
IIS_LOG_EXT = [".log"]
 
PS_HISTORY_ENDSWITH = ["\\PSReadLine\\ConsoleHost_history.txt"]
 
PREFETCH_PATH = [":\\Windows\\Prefetch\\"]
PREFETCH_EXT = [".pf"]
PREFETCH_LEGIT_IMAGE = [":\\windows\\system32\\svchost.exe"]
PREFETCH_LEGIT_USERS = ["AUTHORI", "AUTORI"]
 
TEAMVIEWER_LOG_KEYWORD = ["\\TeamViewer_"]
TEAMVIEWER_LOG_EXT = [".log"]
TEAMVIEWER_LEGIT_IMAGE = ["C:\\Windows\\system32\\svchost.exe"]
 
TOMCAT_PATH_PARTS = ["\\Tomcat", "\\logs\\"]
TOMCAT_LOG_KEYWORDS = [
    "catalina.", "_access_log.", "localhost.",
]
 
SDELETE_EXT = [".AAA", ".ZZZ"]
SDELETE_WIRESHARK_FILTER = ["\\Wireshark\\radius\\dictionary.alcatel-lucent.aaa"]
 
DNS_IMAGE = ["\\dns.exe"]
DNS_LOG_FILTER = ["\\dns.log"]
 
ZONE_IDENTIFIER_ENDSWITH = [":Zone.Identifier"]
ZONE_LEGIT_IMAGES = [
    "C:\\Program Files\\PowerShell\\7-preview\\pwsh.exe",
    "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
    "C:\\Windows\\explorer.exe",
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "C:\\Windows\\SysWOW64\\explorer.exe",
    "C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
    "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
]


RCLONE_SPECIFIC_FLAGS = ["--config ", "--no-check-certificate ", " copy "]
RCLONE_IMAGES = ["\\rclone.exe"]
RCLONE_CLI_KEYWORDS = [
    "pass", "user", "copy", "sync", "config",
    "lsd", "remote", "ls",
    "mega", "pcloud", "ftp",
    "ignore-existing", "auto-confirm",
    "transfers", "multi-thread-streams",
    "no-check-certificate ",
]
 
RAR_IMAGES = ["\\rar.exe"]
RAR_ADD_FLAG = [" a "]
 
SEVENZIP_IMAGES = ["\\7z.exe", "\\7zr.exe", "\\7za.exe"]
SEVENZIP_PASSWORD_FLAG = [" -p"]
SEVENZIP_ACTION_FLAGS = [" a ", " u "]
 
SEVENZIP_DMP_EXTENSIONS = [".dmp", ".dump", ".hdmp"]
 
PS_IMAGES = ["\\powershell.exe", "\\pwsh.exe"]
PS_EMAIL_EXFIL_KEYWORDS = [
    "Add-PSSnapin", "Get-Recipient", "-ExpandProperty",
    "EmailAddresses", "SmtpAddress", "-hidetableheaders",
]
 
CURL_IMAGES = ["\\curl.exe"]
CURL_UPLOAD_DOMAINS = [
    "0x0.st", "bashupload.com", "chunk.io", "file.io",
    "filebin.net", "pastebin", "send.firefox.com",
    "temp.sh", "transfer.sh", "ufile.io",
    "uploadfiles.io", "wetransfer.com", "x0.at",
]
CURL_UPLOAD_FLAGS = [
    " --form", " --upload-file", " --data",
    " -X POST", " --request POST ",
]
CURL_UPLOAD_FLAGS_REGEX = r"\s-[FTd]\s|\s-sT\s"
 
DNS_EXFIL_IMAGES = ["\\iodine.exe"]
DNS_EXFIL_PATH_KEYWORDS = ["\\dnscat2"]
 
DATASVCUTIL_IMAGES = ["\\DataSvcUtil.exe"]
DATASVCUTIL_CLI_KEYWORDS = ["/in:", "/out:", "/uri:"]
 
RESTIC_INIT_FLAGS = ["--password-file", "init", " -r "]
RESTIC_BACKUP_FLAGS = ["--use-fs-snapshot", "backup", " -r "]
RESTIC_REMOTE_KEYWORDS = [
    "sftp:", "rest:http", "s3:s3.", "s3.http",
    "azure:", " gs:", "rclone:", "swift:", " b2:",
]
 
CURL_DOWNLOAD_DOMAINS = [
    ".githubusercontent.com", "0x0.st", "anonfiles.com",
    "bashupload.com", "cdn.discordapp.com", "chunk.io",
    "ddns.net", "dl.dropboxusercontent.com", "ghostbin.co",
    "github.com", "glitch.me", "gofile.io", "hastebin.com",
    "mediafire.com", "mega.nz", "onrender.com", "pages.dev",
    "paste.ee", "pastebin.com", "pastebin.pl", "pastetext.net",
    "pixeldrain.com", "privatlab.com", "privatlab.net",
]
 
QUERY_IMAGES = [":\\Windows\\System32\\query.exe"]
QUERY_EXFIL_KEYWORDS = ["session >", "process >"]
 
 
AZCOPY_IMAGES = ["\\azcopy.exe"]
AZCOPY_EXFIL_KEYWORDS = ["blob.core.windows.net", "copy", "sync"]
 
MEGASYNC_IMAGES = ["\\megasync.exe", "\\megacmd.exe", "\\megatools.exe"]
 
ROBOCOPY_IMAGES = ["\\robocopy.exe"]
ROBOCOPY_MIRROR_FLAGS = ["/MIR", "/mir", "/COPYALL", "/copyall"]
ROBOCOPY_STAGING_PATHS = [
    "\\Temp\\", "\\AppData\\", "\\Public\\", "\\ProgramData\\",
    "\\PerfLogs\\", "\\Windows\\Tasks\\",
]
 
S5CMD_IMAGES = ["\\s5cmd.exe"]
S5CMD_UPLOAD_KEYWORDS = [" cp ", " sync ", " s3://"]


PSEXEC_SERVICE_NAMES = ["PSEXESVC"]
PSEXEC_IMAGE_ENDSWITH = ["\\PSEXESVC.exe"]
 
PAEXEC_SERVICE_PREFIX = "PAExec-"
PAEXEC_IMAGE_PREFIX = "C:\\WINDOWS\\PAExec-"
 
REMCOM_SERVICE_NAMES = ["RemComSvc"]
REMCOM_IMAGE_ENDSWITH = ["\\RemComSvc.exe"]
 
CSEXEC_SERVICE_NAMES = ["csexecsvc"]
CSEXEC_IMAGE_ENDSWITH = ["\\csexecsvc.exe"]
 
SMBEXEC_SERVICE_NAMES = ["BTOBTO"]
SMBEXEC_IMAGE_PATTERNS = [".bat & del ", "__output 2^>^&1 >"]
 
CS_ADMIN_MARKERS = ["ADMIN$", ".exe"]
CS_COMSPEC_MARKERS = ["%COMSPEC%", "start", "powershell"]
CS_PSHIDDEN_MARKER = "powershell -nop -w hidden -encodedcommand"
 
PS_IN_SERVICE = ["powershell", "pwsh"]
 
SUSP_INSTALL_FOLDERS = [
    "\\AppData\\",
    "\\\\127.0.0.1",
    "\\\\localhost",
]
ZOOM_SERVICE_NAME_EQUAL = ["Zoom Sharing Service"]
ZOOM_IMAGE_PATH = ":\\Program Files\\Common Files\\Zoom\\Support\\CptService.exe"
 
SUSP_FOLDER_PATTERN_1 = r"[Cc]:\\[Pp]rogram[Dd]ata\\.{1,9}\.exe"
SUSP_FOLDER_PATTERN_2 = r"[Cc]:\\.{1,9}\.exe"
 
SUSP_SCRIPT_FLAGS = [" -c ", " -r ", " -k ", " /c ", " /r ", " /k "]
SUSP_SCRIPT_BINARIES = [
    "cscript", "mshta", "powershell", "pwsh",
    "regsvr32", "rundll32", "wscript",
]
 
UNCOMMON_SUSP_PATHS = ["\\\\.\\pipe", "\\Users\\Public\\", "\\Windows\\Temp\\"]
UNCOMMON_ENCODED_FLAG = [" -e"]
UNCOMMON_ENCODED_KEYWORDS = [
    " aQBlAHgA", " aWV4I", " IAB", " JAB",
    " PAA", " SQBFAFgA", " SUVYI",
]
UNCOMMON_FILTER_THOR = "C:\\WINDOWS\\TEMP\\thor10-remote\\thor64.exe"
UNCOMMON_FILTER_DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\"
 
SUSP_INSTALL_MARKERS = [
    " -nop ", " -sta ", " -w hidden ", ":\\Temp\\",
    ".downloadfile(", ".downloadstring(",
    "\\ADMIN$\\", "\\Perflogs\\", "&&",
]
 
HACKTOOL_SERVICE_NAMES = [
    "cachedump", "DumpSvc", "gsecdump",
    "pwdump", "UACBypassedService",
    "WCE SERVICE", "WCESERVICE", "winexesvc",
]
HACKTOOL_IMAGE_MARKER = ["bypass"]
 
CREDDUMPER_KEYWORDS = [
    "cachedump", "dumpsvc", "fgexec", "gsecdump",
    "mimidrv", "pwdump", "servpw",
]
 
MORIYA_SERVICE_NAMES = ["ZzNetSvc"]
 
KRBRELAYUP_SERVICE_NAMES = ["KrbSCM"]
 
GETSYSTEM_CMD_MARKERS = ["/c", "echo", "\\pipe\\"]
GETSYSTEM_CMD_HINTS = ["cmd", "%COMSPEC%"]
GETSYSTEM_RUNDLL_MARKERS = ["rundll32", ".dll,a", "/p:"]
GETSYSTEM_SHARE_PREFIX = "\\\\127.0.0.1\\ADMIN$\\"
 
ANYDESK_SERVICENAME_ALL = ["AnyDesk", "Service"]
ANYDESK_IMAGE_MARKER = ["AnyDesk"]
 
MESH_IMAGE = ["MeshAgent.exe"]
MESH_SERVICE_NAME_CONTAINS = ["Mesh Agent"]
 
NETSUPPORT_IMAGE_MARKER = ["\\NetSupport Manager\\client32.exe"]
NETSUPPORT_SERVICE_NAME = ["Client32"]
 
REMOTE_UTIL_IMAGE_MARKERS = ["\\rutserv.exe", "-service"]
REMOTE_UTIL_SERVICE_NAME = ["Remote Utilities - Host"]
 
TACTICALRMM_IMAGE = ["tacticalrmm.exe"]
TACTICALRMM_SERVICE_NAME_CONTAINS = ["TacticalRMM Agent Service"]
 
RTCORE_SERVICE_NAMES = ["RTCore64"]
 
SLIVER_IMAGE_PATTERN = r"^[a-zA-Z]:\\windows\\temp\\[a-zA-Z0-9]{10}\.exe"
SLIVER_SERVICE_NAMES = ["Sliver", "Sliver implant"]
 
TAP_DRIVER_MARKER = ["tap0901"]


SUSP_TASK_PATHS = [
    "\\AppData\\Local\\Temp\\",
    "\\AppData\\Roaming\\",
    "\\Users\\Public\\",
    "\\WINDOWS\\Temp\\",
    "C:\\Temp\\",
    "\\Desktop\\",
    "\\Downloads\\",
    "\\Temporary Internet",
    "C:\\ProgramData\\",
    "C:\\Perflogs\\",
]
 
SUSP_TASK_COMMANDS = [
    "regsvr32", "rundll32",
    "cmd.exe</Command>", "cmd</Command>",
    "<Arguments>/c ", "<Arguments>/k ", "<Arguments>/r ",
    "powershell", "pwsh", "mshta",
    "wscript", "cscript",
    "certutil", "bitsadmin",
    "bash.exe", "bash ",
    "scrcons",
    "wmic ", "wmic.exe",
    "forfiles", "scriptrunner", "hh.exe",
]
 
IMPORTANT_TASK_NAMES = [
    "\\Windows\\SystemRestore\\SR",
    "\\Windows\\Windows Defender\\",
    "\\Windows\\BitLocker",
    "\\Windows\\WindowsBackup\\",
    "\\Windows\\WindowsUpdate\\",
    "\\Windows\\UpdateOrchestrator\\Schedule",
    "\\Windows\\ExploitGuard",
]
 
 
CS_METERPRETER_TASK_NAMES = [
    "cobalt", "beacon", "meterpreter", "metasploit",
    "empire", "sliver",
]
 
RANSOMWARE_DISABLE_KEYWORDS = ["/change", "/disable", "/delete"]
 
SYSTEM_RUNAS_MARKERS = [
    "NT AUTHORITY\\SYSTEM",
    "S-1-5-18",
]
 
ENCODED_PS_MARKERS = [
    "-EncodedCommand", "-enc ", "-e ", " -ec ",
    "FromBase64String",
]
 
LOGON_TRIGGER_MARKERS = ["<LogonTrigger>", "<BootTrigger>"]

WMI_DOWNLOAD_STRING_COMBO = ["new-object", "net.webclient", ".downloadstring"]
WMI_DOWNLOAD_FILE_COMBO = ["new-object", "net.webclient", ".downloadfile"]
WMI_SUSP_SCRIPT_KEYWORDS = [
    " iex(",
    " -nop ",
    " -noprofile ",
    " -decode ",
    " -enc ",
    "WScript.Shell",
    "System.Security.Cryptography.FromBase64Transform",
]
 

LOLBIN_IN_CONSUMER = [
    "powershell", "pwsh",
    "cmd.exe", "cmd /c", "cmd /k",
    "wscript", "cscript",
    "mshta", "rundll32", "regsvr32",
    "certutil", "bitsadmin",
    "hh.exe",
]
 
TEMP_LIKE_PATHS = [
    "\\AppData\\Local\\Temp\\",
    "\\AppData\\Roaming\\",
    "\\Users\\Public\\",
    "\\Windows\\Temp\\",
    "\\ProgramData\\",
    "\\Perflogs\\",
    "C:\\Temp\\",
]
 
WQL_LOGON_TRIGGERS = [
    "Win32_LogonSession",
    "Win32_ProcessStartTrace",
    "__InstanceCreationEvent",
    "Win32_ComputerShutdownEvent",
    "Win32_ProcessTrace",
]
 
LEGIT_FILTER_NAMES = [
    "SCM Event Log Filter",
    "BVTFilter",
    "RAEventFilter",
]
LEGIT_CONSUMER_NAMES = [
    "SCM Event Log Consumer",
    "BVTConsumer",
]

PS_IN_RUN_MARKERS = [
    "powershell", "pwsh ", "pwsh.exe",
    "FromBase64String", ".DownloadFile(", ".DownloadString(",
    " -w hidden ", " -w 1 ", "-windowstyle hidden", "-window hidden",
    " -nop ", "-EncodedCommand", "-ExecutionPolicy Bypass",
    "Invoke-Expression", "IEX (",
    "Invoke-WebRequest", "IWR ",
    "Invoke-RestMethod", "IRM ",
    " -noni ", " -noninteractive ",
]
 
SUSP_ASEP_PATHS = [
    "\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\",
    "\\Users\\Public\\", "\\Windows\\Temp\\",
    "\\ProgramData\\", "\\Perflogs\\",
    "\\Windows\\Debug\\", "\\Windows\\Tasks\\",
    "\\Windows\\Fonts\\", "\\Windows\\Cursors\\",
    "\\Windows\\Media\\", "\\Windows\\Help\\",
    "\\Recycle.Bin\\", "\\$Recycle.Bin\\",
    "\\Downloads\\", "\\Desktop\\",
    "\\Documents\\", "\\Pictures\\",
    "\\Music\\", "\\Videos\\",
    "\\Contacts\\", "\\Favorites\\", "\\Favourites\\",
    "\\Links\\", "\\Searches\\",
]
 
LOLBIN_MARKERS = [
    "mshta", "rundll32", "regsvr32",
    "wscript", "cscript",
    "certutil", "bitsadmin",
    "hh.exe", "installutil",
    "cmstp", "msbuild",
    "forfiles", "scriptrunner",
]
 
SCRIPT_EXTENSIONS = [
    ".vbs", ".js", ".jse", ".hta", ".bat", ".cmd",
    ".ps1", ".psm1", ".wsf",
]
 
ENCODED_PS_MARKERS = [
    " -e ", " -enc ", " -EncodedCommand ", " -ec ",
    "-e ", "-enc ", "-encodedcommand ", "-ec ",
]
 
LEGIT_WINLOGON_SHELL = ["explorer.exe"]
LEGIT_WINLOGON_USERINIT = [
    "C:\\Windows\\system32\\userinit.exe,",
    "C:\\Windows\\SysWOW64\\userinit.exe,",
]
 
WINLOGON_CRITICAL_VALUES = ["Shell", "Userinit", "Notify", "System", "Taskman"]
 
ADVERSARY_FRAMEWORK_NAMES = [
    "cobalt", "beacon", "meterpreter", "metasploit",
    "empire", "sliver", "poshc2",
]
 
CLOUD_RMM_MARKERS = [
    "OneDrive.exe", "Dropbox.exe",
]
 
BASE64_PAYLOAD_HINTS = [
    "SQBFAFgA",
    "aQBlAHgA",
    "SUVYIC",
    "PABzY3Jp",
    "PABTAGMA",
    "aWV4IC",
    "IABJAEUA",
    "SAB0AHQA",
    "aAB0AHQA",
]



EXECUTABLE_EXTENSIONS = [
    ".exe", ".com", ".scr", ".pif",
]
 
SCRIPT_EXTENSIONS = [
    ".vbs", ".vbe", ".js", ".jse",
    ".ps1", ".psm1",
    ".bat", ".cmd",
    ".hta", ".wsf", ".wsh",
    ".jar",
]
 
DANGEROUS_EXTENSIONS = [
    ".dll", ".ocx", ".ax",
    ".sys", ".drv",
    ".msi", ".msp",
    ".reg",
]
 
MASQUERADING_NAMES = [
    "svchost", "system", "csrss", "services",
    "lsass", "winlogon", "explorer",
    "update", "chrome_update", "firefox_update",
    "adobeupdate", "javaupdate",
    "runtime", "helper", "driver",
]

SYSTEM_PROCESS_NAMES = ["svchost.exe","lsass.exe","services.exe","winlogon.exe",
                        "csrss.exe","wininit.exe","smss.exe","spoolsv.exe"]
SYSTEM_PATHS_OK = ["\\system32\\","\\syswow64\\"]
SUSPICIOUS_PARENTS_OF_SHELL = ["winword.exe","excel.exe","powerpnt.exe","outlook.exe"]

SVCHOST_OK_PARENTS = ["services.exe","msmpeng.exe","mrt.exe","ngen.exe",
                      "tiworker.exe","rpcnet.exe"]

PS_SUSPICIOUS_PARENTS = ["winword.exe","excel.exe","powerpnt.exe","outlook.exe",
                         "chrome.exe","firefox.exe","iexplore.exe","msedge.exe",
                         "mshta.exe","wscript.exe","cscript.exe","httpd.exe",
                         "nginx.exe","tomcat.exe","sqlservr.exe"]

SYSTEM_BIN_LOCATIONS = {
    "svchost.exe": ["\\system32\\","\\syswow64\\"],
    "lsass.exe":   ["\\system32\\"],
    "services.exe":["\\system32\\"],
    "winlogon.exe":["\\system32\\"],
    "csrss.exe":   ["\\system32\\"],
    "wininit.exe": ["\\system32\\"],
    "smss.exe":    ["\\system32\\"],
    "explorer.exe":["\\windows\\"],
}

SQL_SUSPICIOUS_CHILDREN = ["cmd.exe","powershell.exe","pwsh.exe","bitsadmin.exe",
                           "regsvr32.exe","rundll32.exe","netstat.exe","ping.exe"]

SIGNATURE_ALLOWLIST = ["vboxservice.exe","vboxtray.exe","vmtoolsd.exe"]









def uncommon_svchost_parent(df):
    """svchost.exe dont le parent n'est PAS services.exe (ou autres legitimes).
    Un vrai svchost est TOUJOURS enfant de services.exe. Sinon = masquerading.
    Sigma: proc_creation_win_svchost_uncommon_parent_process (T1036.005)."""
    name   = series_of(df, "Name").str.lower()
    parent = series_of(df, "ParentName").str.lower()
    is_svchost = name == "svchost.exe"
    bad_parent = ~parent.isin(SVCHOST_OK_PARENTS) & (parent != "")
    return df[is_svchost & bad_parent]

def suspicious_powershell_parent(df):
    """PowerShell lance par un navigateur, Office, ou un serveur web.
    Word/Excel/Chrome ne lancent JAMAIS powershell normalement = macro/exploit.
    Sigma: proc_creation_win_powershell_susp_parent_process (T1059.001)."""
    name   = series_of(df, "Name").str.lower()
    parent = series_of(df, "ParentName").str.lower()
    is_ps = name.isin(["powershell.exe","pwsh.exe"])
    bad_parent = parent.isin(PS_SUSPICIOUS_PARENTS)
    return df[is_ps & bad_parent]

def system_binary_wrong_location(df):
    """Binaire systeme (svchost/lsass...) execute HORS de son emplacement legitime.
    Sigma: T1036.005 Match Legitimate Name or Location. severite Critical."""
    name = series_of(df, "Name").str.lower()
    path = series_of(df, "ExecutablePath").str.lower()
    def is_masq(row_name, row_path):
        if not row_path: return False
        ok = SYSTEM_BIN_LOCATIONS.get(row_name)
        if ok is None: return False
        return not any(loc in row_path for loc in ok)
    mask = [is_masq(n, p) for n, p in zip(name, path)]
    import pandas as pd
    return df[pd.Series(mask, index=df.index)]

def unsigned_binary_in_system(df):
    """Binaire dans System32/SysWOW64 avec signature invalide/absente.
    Detecte un binaire systeme remplace. Allowlist pour les outils VM.
    Sigma-inspired: signature-based masquerading detection (T1036)."""
    name = series_of(df, "Name").str.lower()
    path = series_of(df, "ExecutablePath").str.lower()
    sig  = series_of(df, "Signature").str.lower()
    in_system = path.str.contains("system32|syswow64", regex=True, na=False)
    bad_sig = sig.isin(["notsigned","hashmismatch"])
    allow = name.isin(SIGNATURE_ALLOWLIST)
    return df[in_system & bad_sig & ~allow]

def sql_server_suspicious_child(df):
    """sqlservr.exe qui lance cmd/powershell/etc = RCE ou SQL injection.
    Sigma: proc_creation_win_mssql_susp_child_process (T1505.003, T1190)."""
    name   = series_of(df, "Name").str.lower()
    parent = series_of(df, "ParentName").str.lower()
    is_sql_parent = parent == "sqlservr.exe"
    bad_child = name.isin(SQL_SUSPICIOUS_CHILDREN)
    return df[is_sql_parent & bad_child]

def proc_unsigned_in_system(df):
    """Processus dans System32/SysWOW64 avec signature invalide/absente.
    Detecte les binaires systeme remplaces (masquerading par substitution)."""
    path = series_of(df, "ExecutablePath").str.lower()
    sig  = series_of(df, "Signature").str.lower()
    in_system = path.str.contains("system32|syswow64", regex=True, na=False)
    bad_sig = sig.isin(["notsigned","hashmismatch"]) | (sig == "")
    has_path = path != ""
    return df[in_system & bad_sig & has_path]

def proc_masquerade_location(df):
    """Binaire systeme (svchost, lsass...) execute HORS de System32.
    Un vrai svchost est TOUJOURS dans System32. Ailleurs = masquerading (T1036.005)."""
    name = series_of(df, "Name").str.lower()
    path = series_of(df, "ExecutablePath").str.lower()
    is_system_name = name.isin(SYSTEM_PROCESS_NAMES)
    in_ok_path = path.str.contains("system32|syswow64", regex=True, na=False)
    has_path = path != ""
    return df[is_system_name & ~in_ok_path & has_path]

def proc_office_spawns_shell(df):
    """Office (Word/Excel...) qui lance powershell/cmd = macro malveillante (T1059)."""
    parent = series_of(df, "ParentName").str.lower()
    name   = series_of(df, "Name").str.lower()
    parent_office = parent.isin(SUSPICIOUS_PARENTS_OF_SHELL)
    child_shell = name.isin(["powershell.exe","cmd.exe","pwsh.exe","wscript.exe","mshta.exe"])
    return df[parent_office & child_shell]


def regex_search(df, col, pattern, case_sensitive=False):
    flags = 0 if case_sensitive else re.IGNORECASE
    return series_of(df, col).str.contains(pattern, regex=True, na=False, flags=flags)

def _series(df, col):
    if col not in df.columns:
        return pd.Series([""] * len(df), index=df.index, dtype=str)
    return df[col].astype(str).fillna("")
 
def any_of(df, col, values):
    
    if not values:
        return pd.Series([False] * len(df), index=df.index)
    pat = "(?:" + "|".join(re.escape(v) for v in values) + ")"
    return _series(df, col).str.contains(pat, case=False, regex=True, na=False)
 
def all_of(df, col, values):
    if not values:
        return pd.Series([True] * len(df), index=df.index)
    mask = pd.Series([True] * len(df), index=df.index)
    for v in values:
        mask &= _series(df, col).str.contains(re.escape(v), case=False, regex=True, na=False)
    return mask
 
def col_contains(df, col, pattern):
    return _series(df, col).str.contains(pattern, case=False, regex=True, na=False)
 
def name_is(df, names):
    return _series(df, "Name").str.lower().isin([n.lower() for n in names])

def certreq_download(df):
    return df[name_is(df, ["certreq.exe"])
              & any_of(df, "CommandLine", ["-Post", "/Post"])
              & any_of(df, "CommandLine", ["-config", "/config"])
              & any_of(df, "CommandLine", ["http"])]

def certutil_download(df):
    return df[name_is(df, ["certutil.exe"])
              & any_of(df, "CommandLine", CERTUTIL_FLAGS)
              & any_of(df, "CommandLine", ["http"])]
 
def bitsadmin_download(df):
    img       = name_is(df, ["bitsadmin.exe"])
    transfer  = any_of(df, "CommandLine", [" /transfer "])
    create    = any_of(df, "CommandLine", [" /create ", " /addfile "])
    http      = any_of(df, "CommandLine", ["http"])
    return df[img & (transfer | (create & http))]

def finger_exec(df):
    return df[name_is(df, ["finger.exe"])]
 
def hh_chm_remote(df):
    return df[name_is(df, ["hh.exe"]) & any_of(df, "CommandLine", ["http://", "https://", "\\\\"])]

def ieexec_download(df):
    return df[name_is(df, ["ieexec.exe"])
              & any_of(df, "CommandLine", URL_MARKERS_HTTP)]
 
def rundll32_no_params(df):
    cli = _series(df, "CommandLine").str.strip().str.lower()
    return df[name_is(df, ["rundll32.exe"]) & cli.isin(["rundll32.exe", "rundll32"])]
 
def regsvr32_network(df):
    return df[name_is(df, ["regsvr32.exe"])
              & any_of(df, "CommandLine", [" /i", " -i"])
              & any_of(df, "CommandLine", ["ftp", "http"])]
 
def mshta_http(df):
    return df[name_is(df, ["mshta.exe"])
              & any_of(df, "CommandLine", URL_MARKERS_ALL)]
 
def msiexec_remote(df):
    img    = name_is(df, ["msiexec.exe"])
    inst   = any_of(df, "CommandLine", MSIEXEC_FLAGS_INSTALL)
    quiet  = any_of(df, "CommandLine", MSIEXEC_FLAGS_QUIET)
    remote = any_of(df, "CommandLine", ["http", "\\\\"])
    oo = all_of(df, "CommandLine",
                ["\\AppData\\Local\\Temp\\OpenOffice", "Installation Files\\openoffice"])
    return df[img & inst & quiet & remote & ~oo]
 
def installutil_download(df):
    return df[name_is(df, ["installutil.exe"])
              & any_of(df, "CommandLine", URL_MARKERS_ALL)]
 
def regasm_susp_location(df):
    return df[name_is(df, ["regasm.exe", "regsvcs.exe"])
              & any_of(df, "CommandLine", REGASM_SUSP_DIRS)]
 
def odbcconf_regsvr_dll(df):
    return df[name_is(df, ["odbcconf.exe"])
              & all_of(df, "CommandLine", ["REGSVR ", ".dll"])]

def ntdsutil_susp(df):
    img          = name_is(df, ["ntdsutil.exe"])
    snap_mount   = all_of(df, "CommandLine", ["snapshot", "mount "])
    ac_i_ntds    = all_of(df, "CommandLine", ["ac", " i", " ntds"])
    return df[img & (snap_mount | ac_i_ntds)]
 
def rdrleakdiag_dump(df):
    img    = name_is(df, ["rdrleakdiag.exe"])
    dump   = any_of(df, "CommandLine", ["/memdmp", "-memdmp", "fullmemdmp"])
    io_pid = any_of(df, "CommandLine", [" /o ", " -o ", " /p ", " -p "])
    return df[img & dump & io_pid]
 
def pktmon_exec(df):
    return df[name_is(df, ["pktmon.exe"])]

def esentutl_sensitive(df):
    img    = name_is(df, ["esentutl.exe"])
    flags  = any_of(df, "CommandLine", ["vss", " /m ", " -m ", " /y ", " -y "])
    paths  = any_of(df, "CommandLine", ESENTUTL_SUSP_PATHS)
    return df[(img & flags) | paths]
 
def expand_cab(df): 
    cmd   = name_is(df, ["expand.exe"]) & any_of(df, "CommandLine", ["-F:", "/F:"])
    f1    = any_of(df, "CommandLine", EXPAND_SUSP_FOLDERS)
    f2    = (all_of(df, "CommandLine", [":\\Users\\", "\\Favorites\\"])
             | all_of(df, "CommandLine", [":\\Users\\", "\\Favourites\\"])
             | all_of(df, "CommandLine", [":\\Users\\", "\\Contacts\\"]))
    dell = any_of(df, "CommandLine", ["C:\\ProgramData\\Dell\\UpdateService\\Temp\\"])
    return df[cmd & (f1 | f2) & ~dell]

def image_endswith(df, values):
    """Match on either Name (short) or ExecutablePath (full path).
    Sigma's Image|endswith works on the full path with leading backslash,
    so we match both columns to be robust."""
    return endswith_any(df, "Name", [v.lstrip("\\") for v in values]) | \
           endswith_any(df, "ExecutablePath", values)

def certutil_download(df):
    """proc_creation_win_certutil_download.yml"""
    return df[endswith_any(df, "Image", ["\\certutil.exe"])
              & any_of(df, "CommandLine", CERTUTIL_DOWNLOAD_FLAGS)
              & any_of(df, "CommandLine", CERTUTIL_URL)]
 
 
def certutil_encode(df):
    """proc_creation_win_certutil_encode.yml"""
    return df[endswith_any(df, "Image", ["\\certutil.exe"])
              & any_of(df, "CommandLine", CERTUTIL_ENCODE_FLAGS)]
 
 
def bitsadmin_download(df):
    """proc_creation_win_bitsadmin_download_file.yml"""
    return df[endswith_any(df, "Image", ["\\bitsadmin.exe"])
              & any_of(df, "CommandLine", BITSADMIN_DL_FLAGS)
              & any_of(df, "CommandLine", BITSADMIN_URL)]
 
 
def bitsadmin_uncommon_extension(df):
    """proc_creation_win_bitsadmin_uncommon_extension.yml"""
    return df[endswith_any(df, "Image", ["\\bitsadmin.exe"])
              & any_of(df, "CommandLine", BITSADMIN_DL_FLAGS)
              & any_of(df, "CommandLine", BITSADMIN_UNCOMMON_EXT)]
 
 
def regsvr32_scriptlet(df):
    """proc_creation_win_regsvr32_scrobj_scriptlet.yml
    condition: selection_img and (selection_scrobj or selection_http)"""
    img = endswith_any(df, "Image", ["\\regsvr32.exe"])
    scrobj = any_of(df, "CommandLine", REGSVR32_SCROBJ)
    http = any_of(df, "CommandLine", REGSVR32_HTTP_INSTALL)
    return df[img & (scrobj | http)]
 
 
def regsvr32_unc_path(df):
    """proc_creation_win_regsvr32_susp_unc.yml"""
    return df[endswith_any(df, "Image", ["\\regsvr32.exe"])
              & any_of(df, "CommandLine", REGSVR32_UNC)]
 
 
def rundll32_javascript_vbscript(df):
    """proc_creation_win_rundll32_javascript.yml"""
    return df[endswith_any(df, "Image", ["\\rundll32.exe"])
              & any_of(df, "CommandLine", RUNDLL32_JAVASCRIPT)]
 
 
def rundll32_direct_dll_call(df):
    """proc_creation_win_rundll32_susp_direct_dll_call.yml"""
    return df[endswith_any(df, "Image", ["\\rundll32.exe"])
              & any_of(df, "CommandLine", RUNDLL32_DIRECT_DLL)]
 
 
def mshta_remote_hta(df):
    """proc_creation_win_mshta_hta_url.yml"""
    return df[endswith_any(df, "Image", ["\\mshta.exe"])
              & any_of(df, "CommandLine", MSHTA_URL)]
 
 
def msiexec_web_install(df):
    """proc_creation_win_msiexec_web_install.yml"""
    return df[endswith_any(df, "Image", ["\\msiexec.exe"])
              & any_of(df, "CommandLine", MSIEXEC_WEB_INSTALL)]
 
 
def installutil_download(df):
    """proc_creation_win_installutil_download.yml"""
    return df[endswith_any(df, "Image", ["\\installutil.exe"])
              & any_of(df, "CommandLine", INSTALLUTIL_URL)]
 
 
def cmstp_susp_url(df):
    """proc_creation_win_cmstp_susp_url.yml"""
    return df[endswith_any(df, "Image", ["\\cmstp.exe"])
              & any_of(df, "CommandLine", CMSTP_URL_INF)]
 
 
def forfiles_lolbin_execution(df):
    """proc_creation_win_forfiles_lolbin.yml"""
    return df[endswith_any(df, "Image", ["\\forfiles.exe"])
              & any_of(df, "CommandLine", FORFILES_LOLBINS)]
 
 
def hh_remote_chm(df):
    """proc_creation_win_hh_susp_chm.yml"""
    return df[endswith_any(df, "Image", ["\\hh.exe"])
              & any_of(df, "CommandLine", HH_URL_CHM)]
 
 
def finger_command_execution(df):
    """proc_creation_win_finger_command.yml"""
    img = endswith_any(df, "Image", ["\\finger.exe"])
    cli = series_of(df, "CommandLine").str.contains(
        FINGER_ARG_PATTERN, regex=True, na=False
    )
    return df[img & cli]
 
 
def esentutl_sensitive_file_copy(df):
    """proc_creation_win_esentutl_sensitive_files.yml"""
    return df[endswith_any(df, "Image", ["\\esentutl.exe"])
              & any_of(df, "CommandLine", ESENTUTL_SENSITIVE)
              & any_of(df, "CommandLine", ESENTUTL_COPY_FLAGS)]
 
 
def wmic_process_call_create(df):
    """proc_creation_win_wmic_process_call_create.yml"""
    return df[endswith_any(df, "Image", ["\\wmic.exe"])
              & all_of(df, "CommandLine", WMIC_PROCESS_CREATE)]
 
 
def wmic_recon(df):
    """proc_creation_win_wmic_recon.yml"""
    return df[endswith_any(df, "Image", ["\\wmic.exe"])
              & any_of(df, "CommandLine", WMIC_RECON_KEYWORDS)]
 
 
def sc_service_create_binpath(df):
    """proc_creation_win_sc_service_create.yml"""
    return df[endswith_any(df, "Image", ["\\sc.exe"])
              & any_of(df, "CommandLine", SC_CREATE_FLAGS)
              & any_of(df, "CommandLine", SC_BINPATH)]
 
 
def lolbin_parent_office(df):
    """proc_creation_win_office_spawn_susp_child.yml
    Office spawning LOLBins is a phishing pattern."""
    parent = endswith_any(df, "ParentImage",
                          ["\\winword.exe", "\\excel.exe", "\\powerpnt.exe",
                           "\\outlook.exe"])
    lolbin_children = endswith_any(df, "Image",
                                    ["\\cmd.exe", "\\wscript.exe", "\\cscript.exe",
                                     "\\mshta.exe", "\\regsvr32.exe", "\\rundll32.exe",
                                     "\\bitsadmin.exe", "\\certutil.exe",
                                     "\\msiexec.exe", "\\installutil.exe"])
    return df[parent & lolbin_children]

def suspicious_encoded_ps(df):
    img        = name_is(df, PS_NAMES)
    cli_enc    = any_of(df, "CommandLine", [" -e"])
    cli_cont   = any_of(df, "CommandLine", B64_CONTENT_CMD)
    standalone = any_of(df, "CommandLine", B64_STANDALONE_CMD)
    remotesign = any_of(df, "CommandLine", [" -ExecutionPolicy remotesigned "])
    return df[img & ((cli_enc & cli_cont) | standalone) & ~remotesign]
 
 
def obfuscated_ps(df):
    def score(s):
        if not isinstance(s, str) or not s:
            return False
        low = s.lower()
        sig = 0
        if len(re.findall(r'"\s*\+\s*"', s)) >= 2:            sig += 1
        if re.search(r'\{\d\}.*-f\s', s):                     sig += 1
        if re.search(r'gcm\s*\(|get-command\s*\(', low):      sig += 1
        if len(re.findall(r'\[char\]', low)) >= 2:            sig += 1
        if s.count('`') >= 2:                                 sig += 1
        return sig >= 1
    dc = series_of(df, "DecodedCommand")
    cl = series_of(df, "CommandLine")
    return df[dc.apply(score) | cl.apply(score)]
 
 
def hidden_flag_ps(df):
    hidden = any_in_either(df, ["-w hidden", "-windowstyle hidden", "-nop -w hidden"])
    bad    = any_in_either(df, [
        "iex", "invoke-expression", "downloadstring", "downloadfile",
        "frombase64string", "-enc", "hidden",
    ])
    return df[hidden & bad]
 
 
def b64_iex(df):
    return df[any_in_either(df, KW_DYNAMIC_EXEC)]
 
 
def b64_invoke(df):
    return df[any_in_either(df, [
        "invoke-expression", "invoke-command", "invoke-shellcode",
        "invoke-mimikatz", "invoke-obfuscation", "invoke-webrequest",
        "invoke-restmethod", "invoke-item", "invoke-wmimethod",
    ])]
 
def b64_mppreference(df):
    return df[any_in_either(df, [
        "set-mppreference", "add-mppreference",
        "disablerealtimemonitoring", "disablebehaviormonitoring",
        "disableioavprotection", "exclusionpath", "exclusionextension",
        "disablescriptscanning",
    ])]
 
 
def b64_reflection_load(df):
    return df[any_in_either(df,[
        "reflection.assembly", "[reflection.assembly]",
        ".load(", "loadwithpartialname", "loadfile(", "loadfrom(",  "gettype(", "getmethod("])]
 
 
def b64_reflection_obfusc(df):
    refl = any_in_either(df, ["reflection.assembly", ".load(", "gettype(", "getmethod("])
    obf  = any_in_either(df, ['"+"', "{0}", "[char]", "-join"])
    return df[refl & obf]
 
 
def b64_wmi_classes(df):
    return df[any_in_either(df, [
        "win32_process", "win32_shadowcopy", "win32_scheduledjob",
        "win32_useraccount", "win32_loggedonuser",
        "get-wmiobject", "get-ciminstance", "invoke-wmimethod", "gwmi ",
    ])]
 
 
def frombase64string(df):
    return df[any_in_either(df, ["frombase64string", "convert]::frombase64"])]

def is_obfuscated_ps(df):
    def score(s):
        if not isinstance(s, str) or not s:
            return False
        low = s.lower()
        sig = 0
        if len(re.findall(r'"\s*\+\s*"', s)) >= 2:            sig += 1 
        if re.search(r'\{\d\}.*-f\s', s):                     sig += 1  
        if re.search(r'gcm\s*\(|get-command\s*\(', low):      sig += 1  
        if len(re.findall(r'\[char\]', low)) >= 2:            sig += 1  
        if s.count('`') >= 2:                                 sig += 1  
        return sig >= 1
    dc = series_of(df, "DecodedCommand")
    cl = series_of(df, "CommandLine")
    return df[dc.apply(score) | cl.apply(score)]


def endswith_any(df, col, suffixes):
    s = _series(df, col).str.lower()
    lowered = [v.lower() for v in suffixes]
    mask = pd.Series([False] * len(df), index=df.index)
    for suf in lowered:
        mask |= s.str.endswith(suf)
    return mask
 
def startswith_any(df, col, prefixes):
    s = _series(df, col).str.lower()
    lowered = [v.lower() for v in prefixes]
    mask = pd.Series([False] * len(df), index=df.index)
    for pre in lowered:
        mask |= s.str.startswith(pre)
    return mask
 
def equals_any(df, col, values):
    s = _series(df, col).str.lower()
    return s.isin([v.lower() for v in values])

def check_ip_in_networks(df, col, networks):
    def _in_any(ip_str):
            try:
                ip = ipaddress.ip_address(str(ip_str))
            except (ValueError, TypeError):
                return False
            return any(ip in n for n in networks if ip.version == n.version)

    return df[col].astype(str).map(_in_any)


def not_empty(df, col):
    s = series_of(df, col).str.strip()
    return s.ne("") & s.ne("null")

def port_in(df, col, ports):
    if col not in df.columns:
        return pd.Series([False] * len(df), index=df.index)
    s = pd.to_numeric(df[col], errors="coerce")
    return s.isin(ports)
 
def ip_in_cidrs(df, col, cidrs):
    if col not in df.columns:
        return pd.Series([False] * len(df), index=df.index)
    networks = [ipaddress.ip_network(c, strict=False) for c in cidrs]
 
    def match(val):
        try:
            addr = ipaddress.ip_address(str(val))
        except (ValueError, TypeError):
            return False
        return any(addr.version == n.version and addr in n for n in networks)
 
    return df[col].apply(match)
 
def is_initiated(df):
    return series_of(df, "Initiated").str.lower() == "true"
 
def cmdline_missing(df):
    if "CommandLine" not in df.columns:
        return pd.Series([True] * len(df), index=df.index)
    col = df["CommandLine"]
    return col.isna() | (col.astype(str).str.strip() == "")

def certutil_uncommon_connection(df):
    return df[endswith_any(df, "Image", ["\\certutil.exe"])
              & is_initiated(df)
              & port_in(df, "DestinationPort", CERTUTIL_TARGET_PORTS)]
 
def cmstp_outbound(df):
    hit    = endswith_any(df, "Image", ["\\cmstp.exe"]) & is_initiated(df)
    local  = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    return df[hit & ~local]
 
def finger_connection(df):
    return df[endswith_any(df, "Image", ["\\finger.exe"]) & is_initiated(df)]
 
def notepad_connection(df):
    hit = endswith_any(df, "Image", ["\\notepad.exe"])
    printq = port_in(df, "DestinationPort", [9100])
    return df[hit & ~printq]
 
def regasm_public_connection(df):
    hit   = endswith_any(df, "Image", ["\\regasm.exe"]) & is_initiated(df)
    local = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    return df[hit & ~local]
 
def regsvr32_connection(df):
    return df[endswith_any(df, "Image", ["\\regsvr32.exe"]) & is_initiated(df)]
 
def rundll32_internet_connection(df):
    sel        = endswith_any(df, "Image", ["\\rundll32.exe"]) & is_initiated(df)
    fp_local   = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    fp_ms      = ip_in_cidrs(df, "DestinationIp", RUNDLL32_MS_RANGES)
    fp_appsdb  = endswith_any(df, "CommandLine", ["\\system32\\PcaSvc.dll,PcaPatchSdbTask"])
    fp_svchost = equals_any(df, "ParentImage", ["C:\\Windows\\System32\\svchost.exe"]) \
                 & port_in(df, "DestinationPort", [443])
    return df[sel & ~fp_local & ~fp_ms & ~fp_appsdb & ~fp_svchost]
 
def winlogon_public_connection(df):
    hit   = endswith_any(df, "Image", ["\\winlogon.exe"]) & is_initiated(df)
    local = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    return df[hit & ~local]
 
def wuauclt_suspicious_connection(df):
    sel = any_of(df, "Image", ["wuauclt"]) \
          & any_of(df, "CommandLine", [" /RunHandlerComServer"])
    fp_local = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    fp_ms    = ip_in_cidrs(df, "DestinationIp", WUAUCLT_MS_RANGES)
    fp_uus = any_of(df, "CommandLine", [
        ":\\Windows\\UUS\\Packages\\Preview\\amd64\\updatedeploy.dll /ClassId",
        ":\\Windows\\UUS\\amd64\\UpdateDeploy.dll /ClassId",
    ])
    fp_winsxs = all_of(df, "CommandLine",
                       [":\\Windows\\WinSxS\\", "\\UpdateDeploy.dll /ClassId "])
    fp_cli = cmdline_missing(df)
    return df[sel & ~fp_local & ~fp_ms & ~fp_uus & ~fp_winsxs & ~fp_cli]
 
def python_initiated_connection(df):
    sel = is_initiated(df) & all_of(df, "Image", ["\\python", ".exe"])
    fp_conda_upd = equals_any(df, "ParentImage",
                              ["C:\\ProgramData\\Anaconda3\\Scripts\\conda.exe"]) \
                   & all_of(df, "CommandLine",
                            [":\\ProgramData\\Anaconda3\\Scripts\\conda-script.py", "update"])
    fp_conda_jup = equals_any(df, "ParentImage",
                              ["C:\\ProgramData\\Anaconda3\\python.exe"]) \
                   & any_of(df, "CommandLine",
                            ["C:\\ProgramData\\Anaconda3\\Scripts\\jupyter-notebook-script.py"])
    fp_local = equals_any(df, "DestinationIp", ["127.0.0.1"]) \
               & equals_any(df, "SourceIp", ["127.0.0.1"])
    fp_pip   = all_of(df, "CommandLine", ["pip.exe", "install"])
    return df[sel & ~fp_conda_upd & ~fp_conda_jup & ~fp_local & ~fp_pip]
 
def kerberos_outbound_uncommon(df):
    hit = port_in(df, "DestinationPort", [88]) & is_initiated(df)
    fp_lsass = equals_any(df, "Image", ["C:\\Windows\\System32\\lsass.exe"])
    fp_chrome = equals_any(df, "Image", [
        "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    ])
    fp_firefox = equals_any(df, "Image", [
        "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
        "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    ])
    fp_tomcat = endswith_any(df, "Image", ["\\tomcat\\bin\\tomcat8.exe"])
    return df[hit & ~fp_lsass & ~fp_chrome & ~fp_firefox & ~fp_tomcat]
 
def smtp_outbound_uncommon(df):
    hit = port_in(df, "DestinationPort", SMTP_PORTS) & is_initiated(df)
    fp_clients = endswith_any(df, "Image", ["\\thunderbird.exe", "\\outlook.exe"])
    fp_mailserver = startswith_any(df, "Image",
                                   ["C:\\Program Files\\Microsoft\\Exchange Server\\"])
    fp_outlook = startswith_any(df, "Image",
                                ["C:\\Program Files\\WindowsApps\\microsoft.windowscommunicationsapps_"]) \
                 & endswith_any(df, "Image", ["\\HxTsr.exe"])
    return df[hit & ~fp_clients & ~fp_mailserver & ~fp_outlook]
 
def malware_callback_port(df):
    hit    = is_initiated(df) & port_in(df, "DestinationPort", MALWARE_CALLBACK_PORTS)
    local  = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    sysdir = startswith_any(df, "Image", ["C:\\Program Files\\", "C:\\Program Files (x86)\\"])
    return df[hit & ~local & ~sysdir]
 
def malware_callback_ports_uncommon(df):
    hit    = is_initiated(df) & port_in(df, "DestinationPort", MALWARE_CALLBACK_PORTS_UNCOMMON)
    local  = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    sysdir = startswith_any(df, "Image", ["C:\\Program Files\\", "C:\\Program Files (x86)\\"])
    return df[hit & ~local & ~sysdir]
 
def rdp_outbound_non_standard(df):
    hit = port_in(df, "DestinationPort", [3389]) & is_initiated(df)
    fp_mstsc = equals_any(df, "Image",
                          ["C:\\Windows\\System32\\mstsc.exe",
                           "C:\\Windows\\SysWOW64\\mstsc.exe"])
    fp_avast = endswith_any(df, "Image",
                            ["\\Avast Software\\Avast\\AvastSvc.exe",
                             "\\Avast\\AvastSvc.exe"])
    fp_rdcm  = endswith_any(df, "Image", ["\\RDCMan.exe"])
    fp_chrome = equals_any(df, "Image",
                           ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"])
    fp_thirdparty = endswith_any(df, "Image", [
        "\\FSAssessment.exe", "\\FSDiscovery.exe", "\\MobaRTE.exe",
        "\\mRemote.exe", "\\mRemoteNG.exe", "\\Passwordstate.exe",
        "\\RemoteDesktopManager.exe", "\\RemoteDesktopManager64.exe",
        "\\RemoteDesktopManagerFree.exe", "\\RSSensor.exe", "\\RTS2App.exe",
        "\\RTSApp.exe", "\\spiceworks-finder.exe", "\\Terminals.exe",
        "\\ws_TunnelService.exe",
    ])
    fp_thor    = endswith_any(df, "Image", ["\\thor.exe", "\\thor64.exe"])
    fp_splunk  = startswith_any(df, "Image", ["C:\\Program Files\\SplunkUniversalForwarder\\bin\\"])
    fp_sentinel = endswith_any(df, "Image", ["\\Ranger\\SentinelRanger.exe"])
    fp_firefox = equals_any(df, "Image", ["C:\\Program Files\\Mozilla Firefox\\firefox.exe"])
    fp_tsplus = equals_any(df, "Image", [
        "C:\\Program Files\\TSplus\\Java\\bin\\HTML5service.exe",
        "C:\\Program Files (x86)\\TSplus\\Java\\bin\\HTML5service.exe",
    ])
    img = _series(df, "Image")
    fp_null = img.isna() | (img == "") | (img.str.lower() == "<unknown process>")
    return df[hit & ~fp_mstsc & ~fp_avast & ~fp_rdcm & ~fp_chrome
              & ~fp_thirdparty & ~fp_thor & ~fp_splunk & ~fp_sentinel
              & ~fp_firefox & ~fp_tsplus & ~fp_null]
 
def rdp_reverse_tunnel(df):
    return df[endswith_any(df, "Image", ["\\svchost.exe"])
              & is_initiated(df)
              & port_in(df, "SourcePort", [3389])
              & ip_in_cidrs(df, "DestinationIp", ["127.0.0.0/8", "::1/128"])]
 
def remote_powershell_session(df):
    sel = port_in(df, "DestinationPort", [5985, 5986]) \
          & is_initiated(df) \
          & (_series(df, "SourceIsIpv6").str.lower() == "false")
    fp_users_kw = any_of(df, "User", SERVICE_USER_KEYWORDS)
    fp_users_fr = all_of(df, "User", SERVICE_USER_FRENCH_ALL)
    fp_users = fp_users_kw | fp_users_fr
    fp_local = equals_any(df, "SourceIp", ["::1", "127.0.0.1"]) \
               & equals_any(df, "DestinationIp", ["::1", "127.0.0.1"])
    fp_avast = equals_any(df, "Image", [
        "C:\\Program Files\\Avast Software\\Avast\\AvastSvc.exe",
        "C:\\Program Files (x86)\\Avast Software\\Avast\\AvastSvc.exe",
    ])
    return df[sel & ~fp_users & ~fp_local & ~fp_avast]
 
def susp_binary_no_cmdline(df):
    targets = ["\\regsvr32.exe", "\\rundll32.exe", "\\dllhost.exe"]
    sel = is_initiated(df) \
          & endswith_any(df, "Image", targets) \
          & endswith_any(df, "CommandLine", targets)
    fp_cli = cmdline_missing(df)
    return df[sel & ~fp_cli]
 
def office_uncommon_ports(df):
    is_office = endswith_any(df, "Image",
                             ["\\excel.exe", "\\outlook.exe", "\\powerpnt.exe",
                              "\\winword.exe", "\\wordview.exe"]) \
                & is_initiated(df)
    common = port_in(df, "DestinationPort", OFFICE_COMMON_PORTS)
    is_outlook_mso = any_of(df, "Image", [":\\Program Files\\Microsoft Office\\"]) \
                     & endswith_any(df, "Image", ["\\OUTLOOK.EXE"])
    outlook_mail  = port_in(df, "DestinationPort", OFFICE_OUTLOOK_PORTS)
    return df[is_office & ~common & ~(is_outlook_mso & outlook_mail)]
 
def wordpad_uncommon_ports(df):
    hit    = endswith_any(df, "Image", ["\\wordpad.exe"]) & is_initiated(df)
    common = port_in(df, "DestinationPort", WORDPAD_COMMON_PORTS)
    return df[hit & ~common]
 
def wscript_cscript_outbound(df):
    hit      = endswith_any(df, "Image", ["\\wscript.exe", "\\cscript.exe"]) \
               & is_initiated(df)
    local    = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    ms_range = ip_in_cidrs(df, "DestinationIp", ["20.0.0.0/11"])
    return df[hit & ~local & ~ms_range]
 
def mobsync_suspicious_connection(df):
    hit   = endswith_any(df, "Image", ["\\mobsync.exe"])
    local = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    return df[hit & ~local]
 
def dialer_outbound(df):
    hit   = endswith_any(df, "Image", [":\\Windows\\System32\\dialer.exe"]) \
            & is_initiated(df)
    local = ip_in_cidrs(df, "DestinationIp", PRIVATE_CIDRS)
    return df[hit & ~local]
 
def eqnedt_network_connection(df):
    return df[endswith_any(df, "Image", ["\\eqnedt32.exe"])]
 
def imewdbld_connection(df):
    return df[endswith_any(df, "Image", ["\\IMEWDBLD.exe"]) & is_initiated(df)]
 
def addinutil_connection(df):
    return df[endswith_any(df, "Image", ["\\addinutil.exe"]) & is_initiated(df)]

def series_of(df, col):
    if col not in df.columns:
        return pd.Series([""] * len(df), index=df.index, dtype=str)
    return df[col].astype(str).fillna("")

 
def process_is(df, names_without_ext):
    return series_of(df, "ProcessName").str.lower().isin(
        [n.lower() for n in names_without_ext]
    )
 
def port_in(df, col, ports):
    if col not in df.columns:
        return pd.Series([False] * len(df), index=df.index)
    s = pd.to_numeric(df[col], errors="coerce")
    return s.isin(ports)
 

def port_ge(df, col, threshold):
    if col not in df.columns:
        return pd.Series([False] * len(df), index=df.index)
    s = pd.to_numeric(df[col], errors="coerce")
    return s.ge(threshold)
 
def address_is_any(df, addresses):
    return series_of(df, "LocalAddress").isin(addresses)
 
def meterpreter_default_listener(df):
    return df[port_in(df, "LocalPort", METERPRETER_DEFAULT_PORT)]
 
def cobalt_strike_default_listener(df):
    return df[port_in(df, "LocalPort", COBALT_STRIKE_DEFAULT_PORT)]
 
def historical_backdoor_listener(df):
    return df[port_in(df, "LocalPort", HISTORICAL_BACKDOOR_PORTS)]
 
def socks_proxy_listener(df):
    return df[port_in(df, "LocalPort", SOCKS_PORT)]
 
def interpreter_or_gui_listening(df):
    return df[process_is(df, NON_SERVER_INTERPRETERS)]
 
def lolbin_listening(df):
    return df[process_is(df, LOLBIN_NON_SERVERS)]
 


def equals_any(df, col, values):

    s = series_of(df, col).str.lower()
    return s.isin([v.lower() for v in values])

def anydesk_execution(df):
    return df[endswith_any(df, "Image", ["\\AnyDesk.exe", "\\AnyDeskMSI.exe"])
              | equals_any(df, "Description", ["AnyDesk"])
              | equals_any(df, "Product",     ["AnyDesk"])
              | equals_any(df, "Company",     ["AnyDesk Software GmbH"])]
  
def anydesk_piped_password(df):
    return df[all_of(df, "CommandLine", ["/c ", "echo ", ".exe --set-password"])]
  
def anydesk_revoked_cert(df):
    sel_img = (endswith_any(df, "Image", ["\\AnyDesk.exe"])
               | equals_any(df, "Description", ["AnyDesk"])
               | equals_any(df, "Product",     ["AnyDesk"])
               | equals_any(df, "Company",     ["AnyDesk Software GmbH"]))
    sel_ver = startswith_any(df, "FileVersion", ANYDESK_VULNERABLE_VERSIONS)
    fp_uninstall = any_of(df, "CommandLine", [" --remove", " --uninstall"])
    return df[sel_img & sel_ver & ~fp_uninstall]
  
def anydesk_silent_install(df):
    return df[all_of(df, "CommandLine", ["--install", "--start-with-win", "--silent"])]
  
def anydesk_suspicious_folder(df):
    sel = (endswith_any(df, "Image", ["\\AnyDesk.exe", "\\AnyDeskMSI.exe"])
           | equals_any(df, "Description", ["AnyDesk"])
           | equals_any(df, "Product",     ["AnyDesk"])
           | equals_any(df, "Company",     ["AnyDesk Software GmbH"]))
    fp = any_of(df, "Image",
                ["\\AppData\\",
                 "Program Files (x86)\\AnyDesk",
                 "Program Files\\AnyDesk"])
    return df[sel & ~fp]
  
def gotoassist_execution(df):
    return df[equals_any(df, "Description", ["GoTo Opener"])
              | equals_any(df, "Product",     ["GoTo Opener"])
              | equals_any(df, "Company",     ["LogMeIn, Inc."])]
  
def logmein_execution(df):
    return df[equals_any(df, "Description", ["LMIGuardianSvc"])
              | equals_any(df, "Product",     ["LMIGuardianSvc"])
              | equals_any(df, "Company",     ["LogMeIn, Inc."])]
 
def meshagent_service_arguments(df):
    return df[any_of(df, "CommandLine", ["--meshServiceName"])]
 
def meshagent_command_execution(df):
    return df[endswith_any(df, "ParentImage", ["\\meshagent.exe"])
              & endswith_any(df, "Image", ["\\cmd.exe", "\\powershell.exe", "\\pwsh.exe"])]
 
def netsupport_execution(df):
    return df[equals_any(df, "Description", ["NetSupport Client Configurator"])
              | equals_any(df, "Product",     ["NetSupport Remote Control"])
              | equals_any(df, "Company",     ["NetSupport Ltd"])
              | equals_any(df, "OriginalFileName", ["PCICFGUI.EXE"])]
 
def netsupport_unusual_location(df):
    sel = (endswith_any(df, "Image", ["\\client32.exe"])
           | any_of(df, "Product", ["NetSupport Remote Control"])
           | any_of(df, "OriginalFileName", ["client32.exe"]))
    fp  = startswith_any(df, "Image",
                         ["C:\\Program Files\\", "C:\\Program Files (x86)\\"])
    return df[sel & ~fp]
 
def renamed_meshagent(df):
    sel = (any_of(df, "CommandLine", ["--meshServiceName"])
           | any_of(df, "OriginalFileName", ["meshagent"]))
    fp  = endswith_any(df, "Image", ["\\meshagent.exe"])
    return df[sel & ~fp]
 
def rurat_unusual_location(df):
    sel = (endswith_any(df, "Image", ["\\rutserv.exe", "\\rfusclient.exe"])
           | equals_any(df, "Product", ["Remote Utilities"]))
    fp  = startswith_any(df, "Image",
                         ["C:\\Program Files\\Remote Utilities",
                          "C:\\Program Files (x86)\\Remote Utilities"])
    return df[sel & ~fp]
 
def screenconnect_execution(df):
    return df[equals_any(df, "Description", ["ScreenConnect Service"])
              | equals_any(df, "Product",     ["ScreenConnect"])
              | equals_any(df, "Company",     ["ScreenConnect Software"])]
 
def screenconnect_installation_cli(df):
    return df[all_of(df, "CommandLine",
                     ["e=Access&", "y=Guest&", "&p=", "&c=", "&k="])]
 
def screenconnect_remote_execution(df):
    parent = endswith_any(df, "ParentImage", ["\\ScreenConnect.ClientService.exe"])
    img    = (endswith_any(df, "Image", ["\\cmd.exe"])
              | equals_any(df, "OriginalFileName", ["Cmd.Exe"]))
    cli    = any_of(df, "CommandLine", ["\\TEMP\\ScreenConnect\\"])
    return df[parent & img & cli]
 
def screenconnect_remote_execution_susp(df):
    parent = all_of(df, "ParentCommandLine",
                    [":\\Windows\\TEMP\\ScreenConnect\\", "run.cmd"])
    img    = endswith_any(df, "Image", SCREENCONNECT_SUSPICIOUS_CHILDREN)
    return df[parent & img]
 
def screenconnect_webshell(df):
    return df[endswith_any(df, "ParentImage", ["\\ScreenConnect.Service.exe"])
              & endswith_any(df, "Image", ["\\cmd.exe", "\\csc.exe"])]
 
def simple_help_execution(df):
    contains = any_of(df, "Image",
                      ["\\JWrapper-Remote Access\\", "\\JWrapper-Remote Support\\"])
    ends     = endswith_any(df, "Image", ["\\SimpleService.exe"])
    return df[contains & ends]
 
def tacticalrmm_registration(df):
    img = any_of(df, "Image", ["\\TacticalAgent\\tacticalrmm.exe"])
    cli = all_of(df, "CommandLine",
                 ["--api", "--auth", "--client-id", "--site-id", "--agent-type"])
    return df[img & cli]
 
def teamviewer_incoming_session(df):
    img       = endswith_any(df, "Image",       ["\\TeamViewer_Desktop.exe"]) \
                | equals_any(df, "Image",       ["TeamViewer_Desktop.exe"])
    parent    = endswith_any(df, "ParentImage", ["\\TeamViewer_Service.exe"]) \
                | equals_any(df, "ParentImage", ["TeamViewer_Service.exe"])
    cli       = endswith_any(df, "CommandLine",
                             ["TeamViewer_Desktop.exe --IPCport 5939 --Module 1"])
    return df[img & parent & cli]
 
def ultraviewer_execution(df):
    return df[equals_any(df, "Product",  ["UltraViewer"])
              | equals_any(df, "Company", ["DucFabulous Co,ltd"])
              | equals_any(df, "OriginalFileName", ["UltraViewer_Desktop.exe"])]
 
def quickassist_execution(df):
    return df[endswith_any(df, "Image", ["\\QuickAssist.exe"])]

def atera_execution_uncommon_location(df):
    sel = endswith_any(df, "Image", ATERA_BINARIES) \
          | any_of(df, "OriginalFileName", ["AteraAgent"])
    fp  = startswith_any(df, "Image", ATERA_LEGIT_PATHS)
    return df[sel & ~fp]
 
def splashtop_execution_uncommon_location(df):
    sel = endswith_any(df, "Image", SPLASHTOP_BINARIES) \
          | equals_any(df, "Company", ["Splashtop Inc."])
    fp  = startswith_any(df, "Image", SPLASHTOP_LEGIT_PATHS)
    return df[sel & ~fp]
 
def syncro_execution_uncommon_location(df):
    sel = endswith_any(df, "Image", SYNCRO_BINARIES)
    fp  = startswith_any(df, "Image", SYNCRO_LEGIT_PATHS)
    return df[sel & ~fp]
 
def rustdesk_execution(df):

    sel = endswith_any(df, "Image", RUSTDESK_BINARIES) \
          | equals_any(df, "Product", ["RustDesk"])
    fp  = startswith_any(df, "Image", RUSTDESK_LEGIT_PATHS)
    return df[sel & ~fp]

def encoded_powershell(df):
    img        = name_is(df, ["powershell.exe", "pwsh.exe"])
    cli_enc    = any_of(df, "CommandLine", [" -e"])
    cli_cont   = any_of(df, "CommandLine", B64_CONTENT_CMD)
    standalone = any_of(df, "CommandLine", B64_STANDALONE_CMD)
    remotesign = any_of(df, "CommandLine", [" -ExecutionPolicy remotesigned "])
    return df[img & ((cli_enc & cli_cont) | standalone) & ~remotesign]

def susp_folder(df):
    hit    = any_of(df, "ExecutablePath", SIGMA_SUSP_FOLDERS)
    benign = any_of(df, "ExecutablePath", SIGMA_SUSP_FOLDERS_FILTER)
    return df[hit & ~benign]
 
def reg_add_run(df):
    return df[name_is(df, ["reg.exe"])
              & any_of(df, "CommandLine", [" add "])
              & any_of(df, "CommandLine", RUN_KEY_PATHS)]
 
def sc_create_service(df):
    return df[name_is(df, ["sc.exe"])
              & any_of(df, "CommandLine", ["create"])
              & any_of(df, "CommandLine", ["binpath"])]

def schtasks_create(df):
    return df[name_is(df, ["schtasks.exe"])
              & any_of(df, "CommandLine", [" /create "])]

def ps_download_and_iex(df):

    return df[any_of(df, "CommandLine", PS_DOWNLOAD_KEYWORDS)
              & any_of(df, "CommandLine", PS_IEX_KEYWORDS)]
 
def ps_suspicious_iex_patterns(df):
    img = endswith_any(df, "Image", PS_IMAGES)
    combined = (any_of(df, "CommandLine", PS_IEX_PATTERN_COMBINED_1)
                & any_of(df, "CommandLine", PS_IEX_PATTERN_COMBINED_2))
    standalone = any_of(df, "CommandLine", PS_IEX_PATTERN_STANDALONE)
    return df[img & (combined | standalone)]
 
def ps_hidden_window(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_HIDDEN_FLAGS)]

def any_in_either(df, keywords):
    cl = series_of(df, "CommandLine").str.lower()
    dc = series_of(df, "DecodedCommand").str.lower()
    kws = [k.lower() for k in keywords]
    mask_cl = cl.apply(lambda s: any(k in s for k in kws))
    mask_dc = dc.apply(lambda s: any(k in s for k in kws))
    return mask_cl | mask_dc
 
def ps_execution_policy_bypass(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_EP_BYPASS_FLAGS)
              & ~is_self_artifact(df)]  


SELF_ARTIFACT_PATTERNS = [
    "DFIRFinal.ps1",          
]
def is_self_artifact(df):
    cl = series_of(df, "CommandLine").str.lower()
    mask = cl.apply(lambda s: any(p.lower() in s for p in SELF_ARTIFACT_PATTERNS))
    return mask        
 
def ps_impo_execution_policy_bypass(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_IMPO_BYPASS_PATTERNS)]
 
def ps_web_request(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_WEB_REQUEST_CMDLETS)]
 
def ps_base64_hidden_flag(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_B64_HIDDEN)]
 
def ps_reverse_shell(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_REVSHELL_KEYWORDS)]
 
def ps_downloadstring_iex(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_DOWNLOAD_IEX_PATTERNS)]
 
def ps_get_clipboard(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_CLIPBOARD_KEYWORD)]
 
def ps_console_history_access(df):
    return df[any_of(df, "CommandLine", PS_HISTORY_PATH)]
 
def ps_xor_commandline(df):
    img = endswith_any(df, "Image", PS_IMAGES)
    xor = any_of(df, "CommandLine", ["bxor"])
    other = any_of(df, "CommandLine", PS_XOR_HELPERS)
    return df[img & xor & other]
 
def ps_amsi_bypass(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", AMSI_BYPASS_KEYWORDS)]
 
def ps_add_windows_capability(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & any_of(df, "CommandLine", PS_ADDCAPABILITY_KEYWORDS)]
 
def ps_no_profile_shortflag(df):
    return df[endswith_any(df, "Image", PS_IMAGES)
              & regex_search(df, "CommandLine", r"\s-(?:NoP|noprofile|nop)\s")]
 
def ps_office_spawns_powershell(df):
    parent = endswith_any(df, "ParentImage",
                          ["\\winword.exe", "\\excel.exe", "\\powerpnt.exe",
                           "\\outlook.exe", "\\onenote.exe"])
    child = endswith_any(df, "Image", PS_IMAGES)
    return df[parent & child]
 
def ps_susp_parent_browser(df):

    parent = endswith_any(df, "ParentImage",
                          ["\\chrome.exe", "\\firefox.exe", "\\msedge.exe",
                           "\\iexplore.exe", "\\opera.exe", "\\brave.exe"])
    child = endswith_any(df, "Image", PS_IMAGES)
    return df[parent & child]

def reg_add_run_key(df):
    """proc_creation_win_registry_add_run_key.yml"""
    return df[endswith_any(df, "Image", ["\\reg.exe"])
              & any_of(df, "CommandLine", [" add "])
              & any_of(df, "CommandLine", RUN_KEY_PATHS)]
 
 
def reg_startup_hkcu(df):
    """Wide detection for HKCU Run persistence via reg.exe or PowerShell."""
    is_reg_add = (endswith_any(df, "Image", ["\\reg.exe"])
                  & any_of(df, "CommandLine", [" add "]))
    is_ps_new = (endswith_any(df, "Image", ["\\powershell.exe", "\\pwsh.exe"])
                 & any_of(df, "CommandLine", ["New-ItemProperty", "Set-ItemProperty"]))
    key = any_of(df, "CommandLine", RUN_KEY_PATHS)
    return df[(is_reg_add | is_ps_new) & key]
 
 
def reg_winlogon_helper_hijack(df):
    """proc_creation_win_reg_persistence_winlogon.yml"""
    is_reg = endswith_any(df, "Image", ["\\reg.exe"])
    key = any_of(df, "CommandLine", WINLOGON_HELPER_PATHS)
    val = any_of(df, "CommandLine", WINLOGON_HELPER_VALUES)
    return df[is_reg & key & val]
 
 
def reg_ifeo_hijack(df):
    is_reg = endswith_any(df, "Image", ["\\reg.exe"])
    key = any_of(df, "CommandLine", IFEO_PATH)
    val = any_of(df, "CommandLine", IFEO_HIJACK_VALUES)
    return df[is_reg & key & val]
 
 
def reg_appinit_dlls_modification(df):
    return df[endswith_any(df, "Image", ["\\reg.exe"])
              & all_of(df, "CommandLine", APPINIT_PATHS)]
 
 
def reg_uac_bypass_fodhelper(df):
    is_reg = endswith_any(df, "Image", ["\\reg.exe"])
    key = any_of(df, "CommandLine", UAC_BYPASS_KEYS)
    return df[is_reg & key]
 
 
def schtasks_create(df):
    return df[endswith_any(df, "Image", ["\\schtasks.exe"])
              & any_of(df, "CommandLine", SCHTASKS_CREATE_FLAGS)]
 
 
def schtasks_create_as_system(df):
    return df[endswith_any(df, "Image", ["\\schtasks.exe"])
              & any_of(df, "CommandLine", SCHTASKS_CREATE_FLAGS)
              & any_of(df, "CommandLine", SCHTASKS_SYSTEM_FLAGS)]
 
 
def schtasks_change(df):
    return df[endswith_any(df, "Image", ["\\schtasks.exe"])
              & any_of(df, "CommandLine", SCHTASKS_CHANGE_FLAGS)]
 
 
def sc_create_susp_binpath(df):
    is_sc = endswith_any(df, "Image", ["\\sc.exe"])
    action = any_of(df, "CommandLine", ["create ", "config "])
    susp = any_of(df, "CommandLine", SC_SUSP_BINPATHS)
    return df[is_sc & action & susp]
 
 
def service_created_by_susp_parent(df):
    child = endswith_any(df, "Image", ["\\sc.exe"])
    action = any_of(df, "CommandLine", ["create ", "config "])
    parent = endswith_any(df, "ParentImage", SERVICE_CREATE_SUSP_PARENTS)
    return df[child & action & parent]
 
 
def startup_folder_persistence(df):
    is_writer = endswith_any(df, "Image",
                              ["\\cmd.exe", "\\powershell.exe", "\\pwsh.exe",
                               "\\xcopy.exe", "\\robocopy.exe"])
    startup = any_of(df, "CommandLine", STARTUP_PATHS)
    return df[is_writer & startup]
 
 
def at_command_scheduling(df):
    return df[endswith_any(df, "Image", ["\\at.exe"])
              & any_of(df, "CommandLine", AT_COMMAND_ARGS)]
 
 
def bcdedit_boot_tampering(df):
    return df[endswith_any(df, "Image", ["\\bcdedit.exe"])
              & any_of(df, "CommandLine", BCDEDIT_TAMPER)]
 
 
def vssadmin_shadow_copy_delete(df):
    is_vss = endswith_any(df, "Image", ["\\vssadmin.exe", "\\wmic.exe"])
    keywords = all_of(df, "CommandLine", ["delete", "shadow"])
    return df[is_vss & keywords]
 
 
def wmic_shadowcopy_delete(df):
    return df[endswith_any(df, "Image", ["\\wmic.exe"])
              & all_of(df, "CommandLine", ["shadowcopy", "delete"])]
 
 
def wevtutil_clear_logs(df):
    return df[endswith_any(df, "Image", ["\\wevtutil.exe"])
              & any_of(df, "CommandLine", ["cl ", "clear-log ", "cl Security", "cl System"])]
 
 
def net_user_add(df):
    is_net = endswith_any(df, "Image", ["\\net.exe", "\\net1.exe"])
    action = any_of(df, "CommandLine", ["user ", "localgroup "])
    add = any_of(df, "CommandLine", [" /add"])
    return df[is_net & action & add]
 
 
def net_localgroup_admin_add(df):
    is_net = endswith_any(df, "Image", ["\\net.exe", "\\net1.exe"])
    keywords = all_of(df, "CommandLine", ["localgroup", "administrators", "/add"])
    return df[is_net & keywords]
 
 
def netsh_firewall_disable(df):
    return df[endswith_any(df, "Image", ["\\netsh.exe"])
              & all_of(df, "CommandLine", ["firewall", "set"])
              & any_of(df, "CommandLine", ["state off", "disable"])]
 
 
def netsh_firewall_add_rule(df):
    return df[endswith_any(df, "Image", ["\\netsh.exe"])
              & any_of(df, "CommandLine", ["advfirewall"])
              & any_of(df, "CommandLine", ["add", "set rule"])]

def mimikatz_command_line(df):
    return df[any_of(df, "CommandLine", MIMIKATZ_KEYWORDS)]
 
 
def procdump_lsass_dump(df):
    return df[endswith_any(df, "Image", ["\\procdump.exe", "\\procdump64.exe"])
              & any_of(df, "CommandLine", PROCDUMP_LSASS)]
 
 
def comsvcs_minidump(df):
    is_rundll = endswith_any(df, "Image", ["\\rundll32.exe"])
    keywords = all_of(df, "CommandLine", COMSVCS_MINIDUMP)
    return df[is_rundll & keywords]
 
 
def reg_dump_sam_hive(df):
    is_reg = endswith_any(df, "Image", ["\\reg.exe"])
    action = any_of(df, "CommandLine", REG_SAVE_FLAGS)
    target = any_of(df, "CommandLine", REG_SAM_DUMP_KEYS)
    return df[is_reg & action & target]
 
 
def ntdsutil_ntds_dit_export(df):
    return df[endswith_any(df, "Image", ["\\ntdsutil.exe"])
              & any_of(df, "CommandLine", NTDSUTIL_KEYWORDS)]
 
 
def lsass_dump_via_susp_tool(df):
    return df[any_of(df, "CommandLine", LSASS_DUMP_TOOLS)
              & any_of(df, "CommandLine", ["lsass"])]
 
 
def ps_get_credential(df):
    is_ps = endswith_any(df, "Image", ["\\powershell.exe", "\\pwsh.exe"])
    return df[is_ps & any_of(df, "CommandLine", PS_CREDS_CMDLETS)]
 
 
def ps_convertto_securestring_plaintext(df):
    is_ps = endswith_any(df, "Image", ["\\powershell.exe", "\\pwsh.exe"])
    return df[is_ps & all_of(df, "CommandLine", PS_SECURESTRING_PLAIN)]
 
 
def findstr_credential_search(df):
    is_findstr = endswith_any(df, "Image", ["\\findstr.exe"])
    return df[is_findstr & any_of(df, "CommandLine", FINDSTR_LSASS_KEYWORDS)]
 
 
def dpapi_masterkey_access(df):
    return df[any_of(df, "CommandLine", DPAPI_MASTERKEY_PATHS)]
 
 
def reg_query_credentials(df):
    is_reg = endswith_any(df, "Image", ["\\reg.exe"])
    is_query = any_of(df, "CommandLine", ["query "])
    keys = any_of(df, "CommandLine", REG_QUERY_CREDS)
    return df[is_reg & is_query & keys]
 
 
def credential_manager_dump(df):
    return df[any_of(df, "CommandLine", CREDMAN_KEYWORDS)]
 
 
def rundll_keymgr(df):
    is_rundll = endswith_any(df, "Image", ["\\rundll32.exe"])
    return df[is_rundll & any_of(df, "CommandLine", RUNDLL_KEYMGR)]
 
 
def whoami_priv(df):
    is_whoami = endswith_any(df, "Image", ["\\whoami.exe"])
    return df[is_whoami & any_of(df, "CommandLine", ["/priv", "/all", "/groups"])]
 
 
def whoami_susp_parent(df):
    is_whoami = endswith_any(df, "Image", ["\\whoami.exe"])
    susp_parent = endswith_any(df, "ParentImage",
                                ["\\powershell.exe", "\\pwsh.exe",
                                 "\\wscript.exe", "\\cscript.exe",
                                 "\\mshta.exe", "\\rundll32.exe",
                                 "\\regsvr32.exe", "\\winword.exe",
                                 "\\excel.exe", "\\outlook.exe"])
    return df[is_whoami & susp_parent]

def suspicious_execution_path(df):
    return df[any_of(df, "Image", SUSP_EXECUTION_PATHS)]
 
 
def susp_svchost_parent(df):
    is_svchost = endswith_any(df, "Image", SVCHOST_IMAGE)
    bad_parent = ~endswith_any(df, "ParentImage", SVCHOST_PARENT_LEGIT)
    return df[is_svchost & bad_parent]
 
 
def renamed_system_binary(df):
    parts = []
    for img, expected_parents in RENAMED_CANDIDATES.items():
        parts.append(
            endswith_any(df, "Image", [img])
            & ~endswith_any(df, "ParentImage", ["\\" + p for p in expected_parents])
        )
    if not parts:
        return df.iloc[0:0]
    mask = parts[0]
    for m in parts[1:]:
        mask = mask | m
    return df[mask]
 
 
def path_traversal_in_commandline(df):
    return df[regex_search(df, "CommandLine", PATH_TRAVERSAL_PATTERN)]
 
 
def deceptive_double_extension(df):
    return df[regex_search(df, "Image", DOUBLE_EXT_PATTERN)
              | any_of(df, "Image", DECEPTIVE_EXT_MAPPING)]
 
 
def powershell_encoded_short_flag(df):
    return df[endswith_any(df, "Image", ["\\powershell.exe", "\\pwsh.exe"])
              & any_of(df, "CommandLine", PS_ENCODED_FLAGS)]
 
 
def powershell_env_obfuscation(df):
    return df[endswith_any(df, "Image", ["\\powershell.exe", "\\pwsh.exe", "\\cmd.exe"])
              & any_of(df, "CommandLine", PS_ENV_CMD_PATTERN)]
 
 
def powershell_reversed_string(df):
    return df[endswith_any(df, "Image", ["\\powershell.exe", "\\pwsh.exe"])
              & any_of(df, "CommandLine", REVERSED_STRING_INDICATORS)]
 
 
def taskkill_av(df):
    is_taskkill = endswith_any(df, "Image", ["\\taskkill.exe"])
    return df[is_taskkill & any_of(df, "CommandLine", TASKKILL_AV_PROCESSES)]
 
 
def iisreset_stop(df):
    return df[endswith_any(df, "Image", ["\\iisreset.exe"])
              & any_of(df, "CommandLine", IISRESET_STOP)]
 
 
def taskmgr_susp_parent(df):
    is_taskmgr = endswith_any(df, "Image", ["\\taskmgr.exe"])
    bad_parent = ~endswith_any(df, "ParentImage", TASKMGR_LEGIT_PARENTS)
    return df[is_taskmgr & bad_parent]
 
 
def file_deletion_of_executable(df):
    is_shell = endswith_any(df, "Image", FILE_DELETION_TOOLS)
    action = any_of(df, "CommandLine", FILE_DELETION_KEYWORDS)
    target = any_of(df, "CommandLine", [".exe", ".dll", ".ps1", ".vbs", ".bat"])
    return df[is_shell & action & target]
 
 
def ping_then_delete(df):
    return df[any_of(df, "CommandLine", ["ping -n", "ping /n"])
              & any_of(df, "CommandLine", ["del ", "erase ", "Remove-Item", "rd "])]
 
 
def net_stop_security_service(df):
    """proc_creation_win_susp_service_stop.yml"""
    is_net = endswith_any(df, "Image", ["\\net.exe", "\\net1.exe", "\\sc.exe"])
    is_stop = any_of(df, "CommandLine", ["stop ", "delete ", "config "])
    target = any_of(df, "CommandLine", NET_STOP_AV)
    return df[is_net & is_stop & target]
 
 
def sc_stop_or_disable_service(df):
    is_sc = endswith_any(df, "Image", ["\\sc.exe"])
    action = any_of(df, "CommandLine", SC_STOP_FLAGS)
    disable = any_of(df, "CommandLine", SC_DISABLE_START)
    return df[is_sc & (action | disable)]
 
 
def choice_or_timeout_pause(df):
    return df[any_of(df, "CommandLine", CHOICE_PAUSE_PATTERN)]
 
 
def attrib_hidden_system(df):
    return df[endswith_any(df, "Image", ["\\attrib.exe"])
              & any_of(df, "CommandLine", ATTRIB_HIDDEN_FLAGS)]
 
 
def ps_env_bypass_variables(df):
    return df[endswith_any(df, "Image", ["\\powershell.exe", "\\pwsh.exe"])
              & any_of(df, "CommandLine", PS_ENV_BYPASS)]
 
 
def cipher_wipe_free_space(df):
    return df[endswith_any(df, "Image", ["\\cipher.exe"])
              & any_of(df, "CommandLine", CIPHER_WIPE_FLAGS)]
 
 
def takeown_and_icacls_chain(df):
    is_target = endswith_any(df, "Image", ["\\takeown.exe", "\\icacls.exe"])
    keywords = any_of(df, "CommandLine", TAKEOWN_KEYWORDS + ICACLS_KEYWORDS)
    return df[is_target & keywords]
 
 
def process_from_root_c(df):
    return df[regex_search(df, "Image", ROOT_EXEC_PATTERN)]
 
 
def cmd_with_pipes_and_output_redirect(df):
    is_cmd = endswith_any(df, "Image", ["\\cmd.exe"])
    pipes = any_of(df, "CommandLine", [" | ", " > ", " >> ", " & "])
    dangerous = any_of(df, "CommandLine",
                       ["iex", "-enc", "powershell", "invoke-expression"])
    return df[is_cmd & pipes & dangerous]
 
 
def rundll32_no_arguments(df):
    is_rundll = endswith_any(df, "Image", ["\\rundll32.exe"])
    no_args = regex_search(df, "CommandLine",
                            r"^[^ ]*rundll32(?:\.exe)?\s*$")
    return df[is_rundll & no_args]


def malware_callback_port(df):
    return df[port_in(df, "DestinationPort", MALWARE_CALLBACK_PORTS)]
 
 
def uncommon_callback_port(df):
    selection = port_in(df, "DestinationPort", UNCOMMON_CALLBACK_PORTS)
    filter_local = ip_in_cidrs(df, "DestinationIp", LOCAL_CIDRS)
    filter_progfiles = startswith_any(df, "Image",
                                       ["C:\\Program Files\\",
                                        "C:\\Program Files (x86)\\"])
    return df[selection & ~filter_local & ~filter_progfiles]
 
 
def certutil_network_connection(df):
    return df[endswith_any(df, "Image", ["\\certutil.exe"])
              & port_in(df, "DestinationPort", CERTUTIL_PORTS)]
 
 
def outbound_smtp(df):
    selection = port_in(df, "DestinationPort", SMTP_PORTS)
    is_client = endswith_any(df, "Image", SMTP_LEGIT_CLIENTS)
    is_exchange = startswith_any(df, "Image",
                                  ["C:\\Program Files\\Microsoft\\Exchange Server\\"])
    return df[selection & ~is_client & ~is_exchange]
 
 
def outbound_kerberos(df):
    selection = port_in(df, "DestinationPort", [88])
    is_legit = series_of(df, "Image").isin(KERBEROS_LEGIT_IMAGES)
    return df[selection & ~is_legit]
 
 
def outbound_winrm_powershell(df):
    selection = port_in(df, "DestinationPort", WINRM_PORTS)
    is_service_user = any_of(df, "User", NETWORK_SERVICE_USERS)
    is_localhost = (equals_any(df, "SourceIp", ["::1", "127.0.0.1"])
                    | equals_any(df, "DestinationIp", ["::1", "127.0.0.1"]))
    return df[selection & ~is_service_user & ~is_localhost]
 
 
def rdp_outbound_uncommon(df):
    port = port_in(df, "DestinationPort", RDP_PORT)
    legit = endswith_any(df, "Image",
                         ["\\mstsc.exe", "\\rdcman.exe", "\\rdclient.exe"])
    return df[port & ~legit]
 
 
def notepad_network_connection(df):
    return df[endswith_any(df, "Image", NOTEPAD_IMAGE)]
 
 
def mobsync_uncommon_connection(df):
    is_mobsync = endswith_any(df, "Image", MOBSYNC_IMAGE)
    is_local = ip_in_cidrs(df, "DestinationIp", LOCAL_CIDRS)
    return df[is_mobsync & ~is_local]
 
 
def script_interpreter_outbound(df):
    is_script = endswith_any(df, "Image", SCRIPT_INTERPRETERS)
    is_local = ip_in_cidrs(df, "DestinationIp", LOCAL_CIDRS)
    is_ms = ip_in_cidrs(df, "DestinationIp", ["20.0.0.0/11"])
    return df[is_script & ~is_local & ~is_ms]
 
 
def regsvr32_network(df):
    return df[endswith_any(df, "Image", REGSVR32_IMAGE)]
 
 
def rundll32_network(df):
    is_rundll = endswith_any(df, "Image", RUNDLL32_IMAGE)
    is_local = ip_in_cidrs(df, "DestinationIp", LOCAL_CIDRS)
    is_ms = ip_in_cidrs(df, "DestinationIp", MICROSOFT_CIDRS)
    return df[is_rundll & ~is_local & ~is_ms]
 
 
def finger_network(df):
    return df[endswith_any(df, "Image", FINGER_IMAGE)]
 
 
def python_network(df):
    is_py = endswith_any(df, "Image", PYTHON_IMAGE)
    is_progfiles = startswith_any(df, "Image",
                                   ["C:\\Program Files\\", "C:\\Program Files (x86)\\"])
    is_local = ip_in_cidrs(df, "DestinationIp", LOCAL_CIDRS)
    return df[is_py & ~is_progfiles & ~is_local]
 
 
def wuauclt_network(df):
    return df[endswith_any(df, "Image", WUAUCLT_IMAGE)]
 
 
def office_outbound_non_local(df):
    is_office = endswith_any(df, "Image", OFFICE_IMAGES)
    is_local = ip_in_cidrs(df, "DestinationIp", LOCAL_CIDRS)
    return df[is_office & ~is_local]
 
 
def ngrok_domain(df):
    return df[endswith_any(df, "DestHostname", NGROK_DOMAINS)]
 
 
def mega_nz_domain(df):
    return df[endswith_any(df, "DestHostname", MEGA_DOMAINS)]
 
 
def dropbox_api_from_non_dropbox(df):
    dom = endswith_any(df, "DestHostname", DROPBOX_API_DOMAINS)
    is_dropbox = any_of(df, "Image", ["\\Dropbox"])
    return df[dom & ~is_dropbox]
 
 
def localtonet_tunnel(df):
    return df[endswith_any(df, "DestHostname", LOCALTONET_DOMAINS)]
 
 
def cloudflared_tunnel(df):
    return df[endswith_any(df, "DestHostname", CLOUDFLARED_TUNNEL_DOMAINS)]
 
 
def devtunnel_ms(df):
    return df[endswith_any(df, "DestHostname", DEV_TUNNEL_DOMAINS)]
 
 
def portmap_io(df):
    return df[endswith_any(df, "DestHostname", PORTMAP_DOMAINS)]
 
 
def ip_lookup_service(df):
    exact = equals_any(df, "DestHostname", IP_LOOKUP_EXACT)
    contains = any_of(df, "DestHostname", IP_LOOKUP_CONTAINS)
    return df[exact | contains]
 
 
def crypto_mining_pool(df):
    return df[endswith_any(df, "DestHostname", CRYPTO_MINING_POOL_DOMAINS)
              | any_of(df, "DestHostname", CRYPTO_MINING_POOL_DOMAINS)]
 
 
def telegram_api_non_browser(df):
    dom = endswith_any(df, "DestHostname", TELEGRAM_API_DOMAINS)
    is_browser = endswith_any(df, "Image", BROWSER_IMAGES)
    return df[dom & ~is_browser]
 
 
def google_api_non_browser(df):
    dom = endswith_any(df, "DestHostname", GOOGLE_APIS_DOMAINS)
    is_browser = endswith_any(df, "Image", BROWSER_IMAGES + ["\\googledrivesync.exe"])
    return df[dom & ~is_browser]
 
 
def notion_api_susp(df):
    dom = endswith_any(df, "DestHostname", NOTION_API_DOMAINS)
    is_notion = any_of(df, "Image", ["\\Notion"])
    return df[dom & ~is_notion]
 
 
def dead_drop_resolver(df):
    is_browser = endswith_any(df, "Image", BROWSER_IMAGES)
    dom = any_of(df, "DestHostname", DEAD_DROP_DOMAINS)
    return df[dom & ~is_browser]
 
 
def file_sharing_from_susp_folder(df):
    dom = any_of(df, "DestHostname", FILE_SHARING_DOMAINS)
    susp_folder = any_of(df, "Image", SUSP_FOLDERS_FOR_UPLOADS)
    return df[dom & susp_folder]
 
 
def tor_ports_connection(df):
    """Custom based on well-known Tor ports. authored"""
    return df[port_in(df, "DestinationPort", TOR_PORTS)]
 
 
def binary_from_appdata_temp(df):
    return df[any_of(df, "Image", SUSP_FOLDERS_FOR_UPLOADS)]

def anonfiles_dns(df):
    """dns_query_win_anonymfiles_com.yml"""
    return df[any_of(df, "QueryName", ANONFILES_DOMAINS)]
 
 
def appinstaller_dns(df):
    return df[startswith_any(df, "Image", APPINSTALLER_STARTSWITH)
              & endswith_any(df, "Image", APPINSTALLER_ENDSWITH)]
 
 
def cloudflared_dns(df):
    return df[endswith_any(df, "QueryName", CLOUDFLARED_DOMAINS)]
 
 
def malware_hosting_and_shorteners(df):
    return df[any_of(df, "QueryName", MALWARE_HOSTING_SHORTENERS)]
 
 
def devtunnels_dns(df):
    return df[endswith_any(df, "QueryName", DEVTUNNELS_DOMAINS)]
 
 
def dns_server_discovery_via_ldap(df):
    selection = startswith_any(df, "QueryName", LDAP_QUERY_PREFIX)
    filter_generic = any_of(df, "Image", LDAP_FILTER_GENERIC_IMAGE_PARTS)
    filter_defender = (any_of(df, "Image", LDAP_FILTER_DEFENDER_PATH)
                       & endswith_any(df, "Image", LDAP_FILTER_DEFENDER_IMAGE))
    filter_unknown = equals_any(df, "Image", LDAP_FILTER_UNKNOWN_IMAGE)
    filter_null = equals_any(df, "Image", [""])
    filter_azure = startswith_any(df, "Image", LDAP_FILTER_AZURE_PATH)
    filter_browsers = endswith_any(df, "Image", LDAP_FILTER_BROWSERS)
 
    filter_all = (filter_generic | filter_defender | filter_unknown
                  | filter_null | filter_azure | filter_browsers)
    return df[selection & ~filter_all]
 
 
def azurewebsites_by_non_browser(df):
    selection = endswith_any(df, "QueryName", AZUREWEBSITES_DOMAIN)
    is_legit_exact = series_of(df, "Image").isin(AZUREWEBSITES_LEGIT_IMAGES)
    is_legit_endswith = endswith_any(df, "Image", AZUREWEBSITES_LEGIT_ENDSWITH)
    is_legit_startswith = startswith_any(df, "Image", AZUREWEBSITES_LEGIT_STARTSWITH)
    filter_all = is_legit_exact | is_legit_endswith | is_legit_startswith
    return df[selection & ~filter_all]
 
 
def finger_dns(df):
    return df[endswith_any(df, "Image", FINGER_IMAGE)]
 
 
def gup_uncommon_domains(df):
    selection = endswith_any(df, "Image", GUP_IMAGE)
    is_legit_exact = equals_any(df, "QueryName", GUP_LEGIT_EXACT)
    is_legit_endswith = endswith_any(df, "QueryName", GUP_LEGIT_ENDSWITH)
    is_uncommon = endswith_any(df, "QueryName", GUP_UNCOMMON)
    filter_legit = is_legit_exact | is_legit_endswith
    return df[selection & is_uncommon & ~filter_legit]
 
 
def hybridconnectionmgr_servicebus(df):
    return df[any_of(df, "QueryName", HYBRIDCONN_DOMAIN)
              & any_of(df, "Image", HYBRIDCONN_IMAGE)]
 
 
def kerberos_coercion_dns(df):
    return df[all_of(df, "QueryName", KERBEROS_COERCION_KEYWORDS)]
 
 
def cobaltstrike_dns_beacon(df):
    starts = startswith_any(df, "QueryName", CS_BEACON_STARTSWITH)
    contains = any_of(df, "QueryName", CS_BEACON_CONTAINS)
    return df[starts | contains]
 
 
def mega_nz_dns(df):
    return df[any_of(df, "QueryName", MEGA_DNS)]
 
 
def onelaunch_dns(df):
    return df[equals_any(df, "QueryName", ONELAUNCH_DOMAIN)
              & endswith_any(df, "Image", ONELAUNCH_IMAGE)]
 
 
def quickassist_dns(df):
    return df[endswith_any(df, "Image", QUICKASSIST_IMAGE)
              & endswith_any(df, "QueryName", QUICKASSIST_DOMAIN)]
 
 
def regsvr32_dns(df):
    return df[endswith_any(df, "Image", REGSVR32_IMAGE)]
 
 
def rat_domains_from_non_browser(df):
    selection = endswith_any(df, "QueryName", RAT_DOMAINS)
    is_browser = endswith_any(df, "Image", RAT_BROWSER_IMAGES)
    return df[selection & ~is_browser]
 
 
def ip_lookup_service_dns(df):
    exact = equals_any(df, "QueryName", IP_LOOKUP_EXACT)
    contains = any_of(df, "QueryName", IP_LOOKUP_CONTAINS)
    is_browser = endswith_any(df, "Image", RAT_BROWSER_IMAGES)
    return df[(exact | contains) & ~is_browser]
 
 
def teamviewer_domain_by_non_teamviewer(df):
    selection = equals_any(df, "QueryName", TEAMVIEWER_DNS_EXACT)
    is_teamviewer = any_of(df, "Image", TEAMVIEWER_LEGIT_IMAGE)
    return df[selection & ~is_teamviewer]
 
 
def tor_onion_dns(df):
    return df[endswith_any(df, "QueryName", TOR_ONION_DOMAINS)]
 
 
def ufile_io_dns(df):
    return df[any_of(df, "QueryName", UFILE_DOMAIN)]
 
 
def vscode_tunnel_dns(df):
    return df[endswith_any(df, "QueryName", VSCODE_TUNNEL_DOMAIN)]


def amsi_loaded_by_lolbin(df):
    return df[endswith_any(df, "ImageLoaded", AMSI_LOADED)
              & endswith_any(df, "Image", AMSI_SUSP_LOLBINS)]
 
 
def comsvcs_renamed_by_rundll32(df):
    is_rundll = endswith_any(df, "Image", RUNDLL32_IMAGE)
    imphash_match = any_of(df, "Hashes", COMSVCS_IMPHASH_VALUES)
    is_literal_comsvcs = endswith_any(df, "ImageLoaded", COMSVCS_DLL)
    return df[is_rundll & imphash_match & ~is_literal_comsvcs]
 
 
def credui_uncommon_process(df):
    selection = endswith_any(df, "ImageLoaded", CREDUI_DLLS)
    filter_generic = startswith_any(df, "Image", CREDUI_LEGIT_STARTSWITH)
    filter_exact = series_of(df, "Image").isin(CREDUI_LEGIT_EXACT)
    filter_optional = endswith_any(df, "Image", CREDUI_LEGIT_ENDSWITH)
    return df[selection & ~filter_generic & ~filter_exact & ~filter_optional]
 
 
def dbghelp_dbgcore_unsigned(df):
    return df[endswith_any(df, "ImageLoaded", DBGHELP_DLLS)
              & equals_any(df, "Signed", ["false"])]
 
 
def rstrtmgr_susp_load(df):
    selection_img = endswith_any(df, "ImageLoaded", RSTRTMGR_DLL)
    folders_1 = any_of(df, "Image", RSTRTMGR_SUSP_PATHS)
    is_user_path = any_of(df, "Image", [":\\Users\\"])
    is_user_susp = any_of(df, "Image", RSTRTMGR_USER_SUSP_FOLDERS)
    folders_2 = is_user_path & is_user_susp
    return df[selection_img & (folders_1 | folders_2)]
 
 
def ttd_dll_loaded(df):
    return df[endswith_any(df, "ImageLoaded", TTD_DLLS)]
 
 
def vssapi_susp_load(df):
    selection = endswith_any(df, "ImageLoaded", VSSAPI_DLL)
    filter_exact = series_of(df, "Image").isin(VSSAPI_LEGIT_EXACT)
    filter_starts = startswith_any(df, "Image", VSSAPI_LEGIT_STARTSWITH)
    filter_null = equals_any(df, "Image", [""])
    return df[selection & ~filter_exact & ~filter_starts & ~filter_null]
 
 
def sharpevtmute_load(df):
    """image_load_hktl_sharpevtmute.yml - IMPHASH-based detection."""
    return df[any_of(df, "Hashes", SHARPEVTMUTE_IMPHASH)]
 
 
def lsass_unsigned_load(df):
    return df[endswith_any(df, "Image", LSASS_IMAGE)
              & equals_any(df, "Signed", ["false"])]
 
 
def office_dotnet_assembly(df):
    return df[endswith_any(df, "Image", OFFICE_IMAGES)
              & startswith_any(df, "ImageLoaded", OFFICE_ASSEMBLY_STARTSWITH)]
 
 
def office_clr_dll(df):
    return df[endswith_any(df, "Image", OFFICE_IMAGES)
              & any_of(df, "ImageLoaded", OFFICE_CLR_CONTAINS)]
 
 
def office_gac_dll(df):
    return df[endswith_any(df, "Image", OFFICE_IMAGES)
              & startswith_any(df, "ImageLoaded", OFFICE_GAC_STARTSWITH)]
 
 
def office_powershell_dll(df):
    return df[endswith_any(df, "Image", OFFICE_IMAGES)
              & any_of(df, "ImageLoaded", OFFICE_POWERSHELL_DLL_CONTAINS)]
 
 
def excel_xll_from_susp_location(df):
    return df[endswith_any(df, "Image", EXCEL_IMAGE)
              & any_of(df, "ImageLoaded", XLL_SUSP_PATHS)
              & endswith_any(df, "ImageLoaded", XLL_EXTENSION)]
 
 
def rundll32_remote_share_load(df):
    return df[endswith_any(df, "Image", RUNDLL32_IMAGE)
              & startswith_any(df, "ImageLoaded", REMOTE_SHARE_PREFIX)]
 
 
def scrcons_wmi_scriptconsumer(df):
    return df[endswith_any(df, "Image", SCRCONS_IMAGE)
              & endswith_any(df, "ImageLoaded", SCRCONS_LOADED)]
 
 
def pscore_dll_by_non_powershell(df):
    selection = endswith_any(df, "ImageLoaded", PSCORE_DLL)
    filter_ps = series_of(df, "Image").isin(PSCORE_LEGIT_POWERSHELL)
    filter_generic = series_of(df, "Image").isin(PSCORE_LEGIT_GENERIC)
    filter_preview = (any_of(df, "Image", ["C:\\Program Files\\WindowsApps\\Microsoft.PowerShellPreview",
                                            "\\AppData\\Local\\Microsoft\\WindowsApps\\Microsoft.PowerShellPreview"])
                       & endswith_any(df, "Image", ["\\pwsh.exe"]))
    return df[selection & ~filter_ps & ~filter_generic & ~filter_preview]


def cactustorch_injection(df):
    return df[endswith_any(df, "SourceImage", CACTUSTORCH_SOURCES)
              & any_of(df, "TargetImage", CACTUSTORCH_TARGET_CONTAINS)]
 
 
def cobalt_strike_injection(df):
    return df[endswith_any(df, "StartAddress", COBALT_STRIKE_START_ADDRESS_SUFFIXES)]
 
 
def keepass_injection(df):
    return df[endswith_any(df, "TargetImage", KEEPASS_TARGET)]
 
 
def mstsc_injection_from_susp_location(df):
    return df[endswith_any(df, "TargetImage", MSTSC_TARGET)
              & any_of(df, "SourceImage", MSTSC_SUSP_SOURCE_PATHS)]
 
 
def powershell_injects_lsass(df):
    return df[endswith_any(df, "SourceImage", PS_SOURCES)
              & endswith_any(df, "TargetImage", LSASS_TARGET)]
 
 
def powershell_injects_susp_targets(df):
    return df[endswith_any(df, "SourceImage", PS_SOURCES)
              & endswith_any(df, "TargetImage", PS_SUSP_TARGETS)]
 
 
def lolbin_source_injection(df):
    return df[endswith_any(df, "SourceImage", LOLBIN_INJECTOR_SOURCES)]

def is_empty_details(df):
    d = series_of(df, "Details")
    return d.isin(["", "(Empty)", "null", "None"])

def is_set_value_event(df):
    eid = series_of(df, "EventID")
    et = series_of(df, "EventType")
    return eid.isin(["13"]) | et.str.lower().eq("setvalue")

def is_key_event(df):
    eid = series_of(df, "EventID")
    return eid.isin(["12"])

def uncommon_source_injection(df):
    selection = endswith_any(df, "SourceImage", UNCOMMON_SOURCE_IMAGES)
 
    is_winlogon = equals_any(df, "SourceImage", ["C:\\Windows\\System32\\winlogon.exe"])
    winlogon_ok_target = series_of(df, "TargetImage").isin(WINLOGON_LEGIT_TARGETS)
    filter_winlogon = is_winlogon & winlogon_ok_target
 
    is_schtasks = series_of(df, "SourceImage").isin(SCHTASKS_LEGIT_SOURCE)
    schtasks_ok = series_of(df, "TargetImage").isin(SCHTASKS_LEGIT_TARGET)
    filter_schtasks = is_schtasks & schtasks_ok
 
    is_explorer = series_of(df, "SourceImage").isin(EXPLORER_LEGIT_SOURCE)
    explorer_ok = startswith_any(df, "TargetImage", EXPLORER_LEGIT_TARGET_STARTSWITH)
    filter_explorer = is_explorer & explorer_ok
 
    filter_all = filter_winlogon | filter_schtasks | filter_explorer
    return df[selection & ~filter_all]
 
 
def uncommon_target_injection(df):
    selection = endswith_any(df, "TargetImage", UNCOMMON_TARGET_IMAGES)
 
    filter_csrss = series_of(df, "SourceImage").isin(CSRSS_LEGIT_SOURCE)
    is_notepad_launcher = series_of(df, "SourceImage").isin(NOTEPAD_LEGIT_SOURCES)
    notepad_ok = series_of(df, "TargetImage").isin(NOTEPAD_LEGIT_TARGET)
    filter_notepad = is_notepad_launcher & notepad_ok
    is_atbroker = series_of(df, "SourceImage").isin(SETHC_LEGIT_SOURCE)
    sethc_ok = series_of(df, "TargetImage").isin(SETHC_LEGIT_TARGET)
    filter_sethc = is_atbroker & sethc_ok
 
    filter_all = filter_csrss | filter_notepad | filter_sethc
    return df[selection & ~filter_all]
 
 
def ttdinject_injection(df):
    return df[endswith_any(df, "SourceImage", TTDINJECT_SOURCE)]



def ps_in_run_keys(df):
    return df[is_set_value_event(df)
              & any_of(df, "TargetObject", RUN_KEY_PATHS)
              & any_of(df, "Details", PS_SUSP_DETAILS)]
 
 
def common_autorun_keys(df):
    selection = any_of(df, "TargetObject", COMMON_AUTORUN_KEYS)
    filter_empty = is_empty_details(df)
    filter_poqexec = equals_any(df, "Image", ["C:\\Windows\\System32\\poqexec.exe"])
    filter_msoffice = any_of(df, "TargetObject",
                              ["\\Office\\ClickToRun\\REGISTRY\\MACHINE\\Software\\Classes\\PROTOCOLS\\Handler\\"])
    return df[is_set_value_event(df) & selection
              & ~filter_empty & ~filter_poqexec & ~filter_msoffice]
 
 
def currentversion_autoruns(df):
    base = any_of(df, "TargetObject", CV_BASE)
    keys = any_of(df, "TargetObject", CV_KEYS)
    filter_empty = is_empty_details(df)
    filter_ngc = endswith_any(df, "TargetObject", ["\\NgcFirst\\ConsecutiveSwitchCount"])
    filter_onedrive = endswith_any(df, "Image",
                                    ["\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveSetup.exe"])
    return df[is_set_value_event(df) & base & keys
              & ~filter_empty & ~filter_ngc & ~filter_onedrive]
 
 
def winlogon_notify_key(df):
    return df[is_set_value_event(df)
              & endswith_any(df, "TargetObject", WINLOGON_NOTIFY_PATH)
              & endswith_any(df, "Details", [".dll"])]
 
 
def amsi_disabled_via_registry(df):
    return df[is_set_value_event(df)
              & endswith_any(df, "TargetObject", AMSI_DISABLE_KEY)
              & equals_any(df, "Details", DWORD_ZERO)]
 
 
def uac_bypass_eventviewer(df):
    selection = endswith_any(df, "TargetObject", UAC_EVENTVIEWER_KEY)
    filter_legit = startswith_any(df, "Details", UAC_EVENTVIEWER_LEGIT_MMC)
    return df[is_set_value_event(df) & selection & ~filter_legit]
 
 
def uac_bypass_delegateexecute(df):
    return df[is_set_value_event(df)
              & endswith_any(df, "TargetObject", UAC_DELEGATE_KEY)
              & is_empty_details(df)]
 
 
def uac_bypass_silentcleanup(df):
    selection = endswith_any(df, "TargetObject", UAC_SILENTCLEANUP_KEY)
    filter_legit = equals_any(df, "Details", UAC_SILENTCLEANUP_LEGIT)
    return df[is_set_value_event(df) & selection & ~filter_legit]
 
 
def rdp_port_changed(df):
    selection = endswith_any(df, "TargetObject", RDP_PORT_KEY)
    filter_default = equals_any(df, "Details", RDP_DEFAULT_PORT)
    return df[is_set_value_event(df) & selection & ~filter_default]
 
 
def service_in_safe_mode(df):
    selection = (any_of(df, "TargetObject", SAFEBOOT_PATHS)
                 & endswith_any(df, "TargetObject", SAFEBOOT_ENDSWITH)
                 & equals_any(df, "Details", SAFEBOOT_DETAILS))
    filter_sophos = (equals_any(df, "Image", ["C:\\WINDOWS\\system32\\msiexec.exe"])
                     & endswith_any(df, "TargetObject",
                                    ["\\Control\\SafeBoot\\Minimal\\SAVService\\(Default)",
                                     "\\Control\\SafeBoot\\Network\\SAVService\\(Default)"]))
    filter_mbam = (endswith_any(df, "Image", ["\\MBAMInstallerService.exe"])
                   & endswith_any(df, "TargetObject", ["\\MBAMService\\(Default)"]))
    return df[is_set_value_event(df) & selection & ~filter_sophos & ~filter_mbam]
 
 
def sysmon_altitude_change(df):
    return df[is_set_value_event(df)
              & any_of(df, "TargetObject", SYSMON_ALTITUDE_PART1)
              & endswith_any(df, "TargetObject", SYSMON_ALTITUDE_ENDSWITH)]
 
 
def shim_database_persistence(df):
    selection = any_of(df, "TargetObject", SHIM_DB_KEYS)
    filter_empty = is_empty_details(df)
    return df[is_set_value_event(df) & selection & ~filter_empty]
 
 
def screensaver_registry_rundll32(df):
    image = endswith_any(df, "Image", SCR_RUNDLL32_IMAGE)
    key = any_of(df, "TargetObject", SCR_SCRNSAVE_KEY)
    ext = endswith_any(df, "Details", SCR_SCR_ENDSWITH)
    filter_legit = any_of(df, "Details", SCR_LEGIT_PATHS)
    return df[is_set_value_event(df) & image & key & ext & ~filter_legit]
 
 
def defender_tamper(df):
    selection_main = any_of(df, "TargetObject", DEFENDER_KEYS)
    dword_1 = endswith_any(df, "TargetObject", DEFENDER_DWORD_1_KEYS) & equals_any(df, "Details", DWORD_ONE)
    dword_0 = endswith_any(df, "TargetObject", DEFENDER_DWORD_0_KEYS) & equals_any(df, "Details", DWORD_ZERO)
    filter_symantec = (startswith_any(df, "Image",
                                       ["C:\\Program Files\\Symantec\\Symantec Endpoint Protection\\"])
                       & endswith_any(df, "Image", ["\\sepWscSvc64.exe"]))
    return df[is_set_value_event(df) & selection_main & (dword_1 | dword_0) & ~filter_symantec]
 
 
def wdigest_uselogoncredential(df):
    return df[is_set_value_event(df)
              & endswith_any(df, "TargetObject", WDIGEST_KEY)
              & equals_any(df, "Details", DWORD_ONE)]
 
 
def winevt_channel_access_change(df):
    selection = (any_of(df, "TargetObject", WINEVT_CHANNEL_PATH)
                 & endswith_any(df, "TargetObject", WINEVT_CHANNEL_ENDSWITH)
                 & any_of(df, "Details", WINEVT_ADMIN_ACCESS))
    filter_ti = equals_any(df, "Image", WINEVT_LEGIT_TRUSTEDINSTALLER)
    filter_worker = (startswith_any(df, "Image", ["C:\\Windows\\WinSxS\\"])
                     & endswith_any(df, "Image", ["\\TiWorker.exe"]))
    return df[is_set_value_event(df) & selection & ~filter_ti & ~filter_worker]
 
 
def service_binary_susp_folder(df):
    is_svc_key = startswith_any(df, "TargetObject", SERVICE_CONTROLSET)
    variant_start = (is_svc_key
                     & endswith_any(df, "TargetObject", SERVICE_START_ENDSWITH)
                     & any_of(df, "Image", SERVICE_SUSP_LOCATIONS)
                     & equals_any(df, "Details", SERVICE_START_TYPES))
    variant_imagepath = (is_svc_key
                        & endswith_any(df, "TargetObject", SERVICE_IMAGEPATH_ENDSWITH)
                        & any_of(df, "Details", SERVICE_SUSP_LOCATIONS))
    filter_mbam = (endswith_any(df, "TargetObject",
                                 ["\\CurrentControlSet\\Services\\MBAMInstallerService\\ImagePath"])
                   & equals_any(df, "Image", ["C:\\Windows\\system32\\services.exe"]))
    return df[is_set_value_event(df) & (variant_start | variant_imagepath) & ~filter_mbam]
 
 
def ifeo_debugger_persistence(df):
    key = any_of(df, "TargetObject", ["\\Image File Execution Options\\"])
    debugger = endswith_any(df, "TargetObject", ["\\Debugger", "\\GlobalFlag", "\\MonitorProcess"])
    return df[is_set_value_event(df) & key & debugger]
 
 
def lsa_ppl_disable(df):
    key = endswith_any(df, "TargetObject",
                       ["\\Control\\Lsa\\RunAsPPL", "\\Control\\Lsa\\RunAsPPLBoot"])
    return df[is_set_value_event(df) & key & equals_any(df, "Details", DWORD_ZERO)]
 
 
def uac_disable(df):
    lua = endswith_any(df, "TargetObject", ["\\System\\EnableLUA"])
    consent = endswith_any(df, "TargetObject", ["\\System\\ConsentPromptBehaviorAdmin"])
    return df[is_set_value_event(df) & (lua | consent) & equals_any(df, "Details", DWORD_ZERO)]
 
 
def smart_screen_disable(df):
    key = endswith_any(df, "TargetObject",
                       ["\\Explorer\\SmartScreenEnabled", "\\System\\EnableSmartScreen"])
    off = equals_any(df, "Details", ["Off", "0"])
    return df[is_set_value_event(df) & key & (off | equals_any(df, "Details", DWORD_ZERO))]
 
 
def rdp_enable(df):
    key = endswith_any(df, "TargetObject", ["\\Terminal Server\\fDenyTSConnections"])
    return df[is_set_value_event(df) & key & equals_any(df, "Details", DWORD_ZERO)]
 
 
def defender_exclusion_added(df):
    key = any_of(df, "TargetObject",
                  ["\\Microsoft\\Windows Defender\\Exclusions\\Paths\\",
                   "\\Microsoft\\Windows Defender\\Exclusions\\Extensions\\",
                   "\\Microsoft\\Windows Defender\\Exclusions\\Processes\\"])
    return df[is_set_value_event(df) & key]
 
 
def dot_net_etw_tamper(df):
    key = endswith_any(df, "TargetObject",
                       ["\\Microsoft\\.NETFramework\\ETWEnabled",
                        "\\Software\\Microsoft\\.NETFramework\\ETWEnabled"])
    return df[is_set_value_event(df) & key & equals_any(df, "Details", DWORD_ZERO)]
 
 
def dsrm_tampering(df):
    key = endswith_any(df, "TargetObject", ["\\Control\\Lsa\\DsrmAdminLogonBehavior"])
    return df[is_set_value_event(df) & key
              & (equals_any(df, "Details", DWORD_ONE)
                 | equals_any(df, "Details", ["DWORD (0x00000002)"]))]
 
 
def evtx_file_key_tamper(df):
    return df[is_set_value_event(df)
              & endswith_any(df, "TargetObject", ["\\File"])
              & any_of(df, "TargetObject", WINEVT_CHANNEL_PATH)]
 

def ads_hidden_executable(df):
    has_imphash = any_of(df, "Hash", ["IMPHASH="])
    null_hash = any_of(df, "Hash", [NULL_IMPHASH])
    return df[has_imphash & ~null_hash]
 
 
def ads_hacktool_hash(df):
    return df[any_of(df, "Hash", HACKTOOL_IMPHASH_VALUES)]
 
 
def ads_regedit_export(df):
    return df[endswith_any(df, "Image", ["\\regedit.exe"])]

def backup_files_deleted(df):
    """file_delete_win_delete_backup_file.yml
    T1490 - ransomware precursor: erasing VHD/bak/bkf backups."""
    return df[endswith_any(df, "Image", BACKUP_DELETE_IMAGES)
              & endswith_any(df, "TargetFilename", BACKUP_EXTENSIONS)]
 
 
def evtx_log_deleted(df):
    """file_delete_win_delete_event_log_files.yml
    T1070 - deletion of Windows Event Log files."""
    return df[startswith_any(df, "TargetFilename", EVTX_LOG_START)
              & endswith_any(df, "TargetFilename", EVTX_EXT)]
 
 
def exchange_pslog_deleted(df):
    """file_delete_win_delete_exchange_powershell_logs.yml
    T1070 - Exchange PowerShell cmdlet history deletion."""
    return df[startswith_any(df, "TargetFilename", EXCHANGE_PSLOG_START)
              & any_of(df, "TargetFilename", EXCHANGE_PSLOG_KEYWORD)]
 
 
def iis_access_log_deleted(df):
    """file_delete_win_delete_iis_access_logs.yml
    T1070 - IIS webserver access log deletion (webshell hiding)."""
    return df[any_of(df, "TargetFilename", IIS_LOG_PATH)
              & endswith_any(df, "TargetFilename", IIS_LOG_EXT)]
 
 
def process_deletes_own_image(df):
    """file_delete_win_delete_own_image.yml
    A process deleting its own executable = classic self-cleanup after payload.
    Sigma modifier |fieldref: Image -> compare two columns row-wise."""
    if "Image" not in df.columns or "TargetFilename" not in df.columns:
        return df.iloc[0:0]
    same = (series_of(df, "Image").str.lower()
            == series_of(df, "TargetFilename").str.lower())
    return df[same]
 
 
def ps_history_deleted(df):
    """file_delete_win_delete_powershell_command_history.yml
    T1070 - PowerShell console history logs deletion."""
    return df[endswith_any(df, "TargetFilename", PS_HISTORY_ENDSWITH)]
 
 
def prefetch_deleted(df):
    """file_delete_win_delete_prefetch.yml
    T1070.004 - Prefetch deletion (removes execution evidence)."""
    selection = (any_of(df, "TargetFilename", PREFETCH_PATH)
                 & endswith_any(df, "TargetFilename", PREFETCH_EXT))
    filter_svchost = (endswith_any(df, "Image", PREFETCH_LEGIT_IMAGE)
                      & any_of(df, "User", PREFETCH_LEGIT_USERS))
    return df[selection & ~filter_svchost]
 
 
def teamviewer_log_deleted(df):
    """file_delete_win_delete_teamviewer_logs.yml
    T1070.004 - TeamViewer log deletion (RMM abuse hiding)."""
    selection = (any_of(df, "TargetFilename", TEAMVIEWER_LOG_KEYWORD)
                 & endswith_any(df, "TargetFilename", TEAMVIEWER_LOG_EXT))
    filter_svchost = equals_any(df, "Image", TEAMVIEWER_LEGIT_IMAGE)
    return df[selection & ~filter_svchost]
 
 
def tomcat_log_deleted(df):
    """file_delete_win_delete_tomcat_logs.yml
    T1070 - Tomcat webserver log deletion (webshell hiding)."""
    tomcat_path = all_of(df, "TargetFilename", TOMCAT_PATH_PARTS)
    log_kw = any_of(df, "TargetFilename", TOMCAT_LOG_KEYWORDS)
    return df[tomcat_path & log_kw]
 
 
def sdelete_signature(df):
    """file_delete_win_sysinternals_sdelete_file_deletion.yml
    T1070.004 - SDelete leaves .AAA / .ZZZ files during overwrite passes."""
    selection = endswith_any(df, "TargetFilename", SDELETE_EXT)
    filter_ws = endswith_any(df, "TargetFilename", SDELETE_WIRESHARK_FILTER)
    return df[selection & ~filter_ws]
 
 
def dns_exe_unusual_deletion(df):
    is_dns = endswith_any(df, "Image", DNS_IMAGE)
    filter_dnslog = endswith_any(df, "TargetFilename", DNS_LOG_FILTER)
    return df[is_dns & ~filter_dnslog]
 
 
def zone_identifier_deleted_by_uncommon_app(df):

    selection = endswith_any(df, "TargetFilename", ZONE_IDENTIFIER_ENDSWITH)
    filter_legit = series_of(df, "Image").isin(ZONE_LEGIT_IMAGES)
    return df[selection & ~filter_legit]

def rclone_execution(df):

    specific = all_of(df, "CommandLine", RCLONE_SPECIFIC_FLAGS)
    img = image_endswith(df, RCLONE_IMAGES)
    cli = any_of(df, "CommandLine", RCLONE_CLI_KEYWORDS)
    all_rclone = img & cli
    return df[specific | all_rclone]
 
 
def rar_compression(df):

    return df[image_endswith(df, RAR_IMAGES)
              & any_of(df, "CommandLine", RAR_ADD_FLAG)]
 
 
def sevenzip_password_compression(df):

    img = image_endswith(df, SEVENZIP_IMAGES)
    pwd = any_of(df, "CommandLine", SEVENZIP_PASSWORD_FLAG)
    act = any_of(df, "CommandLine", SEVENZIP_ACTION_FLAGS)
    return df[img & pwd & act]
 
 
def sevenzip_dmp_compression(df):

    img = image_endswith(df, SEVENZIP_IMAGES)
    ext = any_of(df, "CommandLine", SEVENZIP_DMP_EXTENSIONS)
    return df[img & ext]
 
 
def powershell_email_exfil(df):

    img = image_endswith(df, PS_IMAGES)
    keywords = all_of(df, "CommandLine", PS_EMAIL_EXFIL_KEYWORDS)
    return df[img & keywords]
 
 
def curl_upload_to_sharing_domain(df):
    img = image_endswith(df, CURL_IMAGES)
    dom = any_of(df, "CommandLine", CURL_UPLOAD_DOMAINS)
    flag_contain = any_of(df, "CommandLine", CURL_UPLOAD_FLAGS)
    flag_regex = regex_search(df, "CommandLine", CURL_UPLOAD_FLAGS_REGEX,
                              case_sensitive=True)
    return df[img & dom & (flag_contain | flag_regex)]
 
 
def curl_download_from_sharing_domain(df):
    img = image_endswith(df, CURL_IMAGES)
    dom = any_of(df, "CommandLine", CURL_DOWNLOAD_DOMAINS)
    return df[img & dom]
 
 
def dns_exfiltration_tool(df):
    return df[image_endswith(df, DNS_EXFIL_IMAGES)
              | any_of(df, "ExecutablePath", DNS_EXFIL_PATH_KEYWORDS)]
 
 
def datasvcutil_exfil(df):
    return df[image_endswith(df, DATASVCUTIL_IMAGES)
              & any_of(df, "CommandLine", DATASVCUTIL_CLI_KEYWORDS)]
 
 
def restic_backup_execution(df):
    init_flags = all_of(df, "CommandLine", RESTIC_INIT_FLAGS)
    backup_flags = all_of(df, "CommandLine", RESTIC_BACKUP_FLAGS)
    remote = (any_of(df, "CommandLine", RESTIC_REMOTE_KEYWORDS)
              & all_of(df, "CommandLine", [" init ", " -r "]))
    return df[init_flags | backup_flags | remote]
 
 
def query_session_exfil(df):
    img = endswith_any(df, "ExecutablePath", QUERY_IMAGES)
    kw = any_of(df, "CommandLine", QUERY_EXFIL_KEYWORDS)
    return df[img & kw]
 
 
def azcopy_azure_blob_exfil(df):
    img = image_endswith(df, AZCOPY_IMAGES)
    kw = all_of(df, "CommandLine", ["blob.core.windows.net"])
    return df[img & kw & any_of(df, "CommandLine", ["copy", "sync"])]
 
 
def megasync_execution(df):

    return df[image_endswith(df, MEGASYNC_IMAGES)]
 
 
def robocopy_mirror_from_staging(df):
    img = image_endswith(df, ROBOCOPY_IMAGES)
    mirror = any_of(df, "CommandLine", ROBOCOPY_MIRROR_FLAGS)
    staging = any_of(df, "CommandLine", ROBOCOPY_STAGING_PATHS)
    return df[img & mirror & staging]
 
 
def s5cmd_s3_exfil(df):
    img = image_endswith(df, S5CMD_IMAGES)
    kw = any_of(df, "CommandLine", S5CMD_UPLOAD_KEYWORDS)
    return df[img & kw]
 
 
def rclone_with_mega_backend(df):

    img = image_endswith(df, RCLONE_IMAGES)
    mega = any_of(df, "CommandLine", ["mega:", "mega ", "--config"])
    copy_sync = any_of(df, "CommandLine", [" copy ", " sync ", " move "])
    return df[img & mega & copy_sync]

def psexec_service_install(df):
    name = service_name_equals(df, PSEXEC_SERVICE_NAMES)
    img = any_of(df, "Message", PSEXEC_IMAGE_ENDSWITH)
    return df[name | img]
 
 
def paexec_service_install(df):
    """win_system_service_install_paexec.yml
    condition: ServiceName startswith 'PAExec-' OR ImagePath startswith 'C:\\WINDOWS\\PAExec-'"""
    name = service_name_startswith(df, PAEXEC_SERVICE_PREFIX)
    img = any_of(df, "Message", [PAEXEC_IMAGE_PREFIX])
    return df[name | img]
 
 
def remcom_service_install(df):
    """win_system_service_install_remcom.yml"""
    name = service_name_equals(df, REMCOM_SERVICE_NAMES)
    img = any_of(df, "Message", REMCOM_IMAGE_ENDSWITH)
    return df[name | img]
 
 
def csexec_service_install(df):
    """win_system_service_install_csexecsvc.yml"""
    name = service_name_equals(df, CSEXEC_SERVICE_NAMES)
    img = any_of(df, "Message", CSEXEC_IMAGE_ENDSWITH)
    return df[name | img]
 
 
def smbexec_service_install(df):
    """win_system_hack_smbexec.yml
    condition: EID + (ServiceName == 'BTOBTO' OR ImagePath contains .bat markers)"""
    name = service_name_equals(df, SMBEXEC_SERVICE_NAMES)
    img = any_of(df, "Message", SMBEXEC_IMAGE_PATTERNS)
    return df[name | img]
 
 
def cobaltstrike_service_install(df):
    """win_system_cobaltstrike_service_installs.yml
    condition: EID and (selection1 OR selection2 OR selection3 OR selection4)
    selection4 uses base64offset|contains which cannot be translated without
    the precomputed fragments. Skipped."""
    s1 = all_of(df, "Message", CS_ADMIN_MARKERS)
    s2 = all_of(df, "Message", CS_COMSPEC_MARKERS)
    s3 = any_of(df, "Message", [CS_PSHIDDEN_MARKER])
    return df[s1 | s2 | s3]
 
 
def powershell_installed_as_service(df):
    """win_system_powershell_script_installed_as_service.yml"""
    return df[any_of(df, "Message", PS_IN_SERVICE)]
 
 
def service_install_in_suspicious_folder(df):
    """win_system_susp_service_installation_folder.yml
    condition: selection and not filter_optional_zoom"""
    selection = any_of(df, "Message", SUSP_INSTALL_FOLDERS)
    zoom_name = service_name_equals(df, ZOOM_SERVICE_NAME_EQUAL)
    zoom_img = any_of(df, "Message", [ZOOM_IMAGE_PATH])
    filter_zoom = zoom_name & zoom_img
    return df[selection & ~filter_zoom]
 
 
def service_install_susp_folder_pattern(df):
    """win_system_susp_service_installation_folder_pattern.yml
    ImagePath regex: C:\\ProgramData\\<1-9chars>.exe OR C:\\<1-9chars>.exe"""
    p1 = regex_search(df, "Message", SUSP_FOLDER_PATTERN_1, case_sensitive=False)
    p2 = regex_search(df, "Message", SUSP_FOLDER_PATTERN_2, case_sensitive=False)
    return df[p1 | p2]
 
 
def service_install_susp_script(df):
    """win_system_susp_service_installation_script.yml
    condition: all of selection_* (cmd flags + suspicious binary in ImagePath)"""
    flags = any_of(df, "Message", SUSP_SCRIPT_FLAGS)
    binaries = any_of(df, "Message", SUSP_SCRIPT_BINARIES)
    return df[flags & binaries]
 
 
def service_install_uncommon_path(df):
    """win_system_service_install_uncommon.yml
    condition: selection and (suspicious_paths or all of suspicious_encoded_*)
               and not filters"""
    susp_paths = any_of(df, "Message", UNCOMMON_SUSP_PATHS)
    enc_flag = any_of(df, "Message", UNCOMMON_ENCODED_FLAG)
    enc_kw = any_of(df, "Message", UNCOMMON_ENCODED_KEYWORDS)
    filter_thor = any_of(df, "Message", [UNCOMMON_FILTER_THOR])
    filter_def = any_of(df, "Message", [UNCOMMON_FILTER_DEFENDER])
    return df[(susp_paths | (enc_flag & enc_kw)) & ~filter_thor & ~filter_def]
 
 
def service_install_suspicious_markers(df):
    """win_system_service_install_susp.yml
    ImagePath containing any of the risky markers."""
    return df[any_of(df, "Message", SUSP_INSTALL_MARKERS)]
 
 
def service_install_hacktool(df):
    """win_system_service_install_hacktools.yml
    condition: EID (7045 or 7036) and (hacktool name OR 'bypass' marker)"""
    hacktool_name = service_name_contains(df, HACKTOOL_SERVICE_NAMES)
    bypass = any_of(df, "Message", HACKTOOL_IMAGE_MARKER)
    return df[hacktool_name | bypass]
 
 
def credential_dumper_service(df):
    """win_system_mal_creddumper.yml"""
    return df[any_of(df, "Message", CREDDUMPER_KEYWORDS)]
 
 
def moriya_rootkit_service(df):
    """win_system_moriya_rootkit.yml"""
    return df[service_name_equals(df, MORIYA_SERVICE_NAMES)]
 
 
def krbrelayup_service(df):
    """win_system_krbrelayup_service_installation.yml"""
    return df[service_name_equals(df, KRBRELAYUP_SERVICE_NAMES)]
 
 
def meterpreter_getsystem_service(df):
    """win_system_meterpreter_or_cobaltstrike_getsystem_service_installation.yml
    condition: EID and (cli_cmd OR cli_rundll OR cli_share)"""
    cli_cmd = (all_of(df, "Message", GETSYSTEM_CMD_MARKERS)
               & any_of(df, "Message", GETSYSTEM_CMD_HINTS))
    cli_rundll = all_of(df, "Message", GETSYSTEM_RUNDLL_MARKERS)
    cli_share = any_of(df, "Message", [GETSYSTEM_SHARE_PREFIX])
    return df[cli_cmd | cli_rundll | cli_share]
 
 
def anydesk_service_install(df):
    """win_system_service_install_anydesk.yml
    condition: EID and (ServiceName contains all [AnyDesk, Service] OR ImagePath contains AnyDesk)"""
    name = (service_name_contains(df, ["AnyDesk"])
            & service_name_contains(df, ["Service"]))
    img = any_of(df, "Message", ANYDESK_IMAGE_MARKER)
    return df[name | img]
 
 
def mesh_agent_service_install(df):
    """win_system_service_install_mesh_agent.yml"""
    name = service_name_contains(df, MESH_SERVICE_NAME_CONTAINS)
    img = any_of(df, "Message", MESH_IMAGE)
    return df[name | img]
 
 
def netsupport_manager_service_install(df):
    """win_system_service_install_netsupport_manager.yml"""
    name = service_name_equals(df, NETSUPPORT_SERVICE_NAME)
    img = any_of(df, "Message", NETSUPPORT_IMAGE_MARKER)
    return df[name | img]
 
 
def remote_utilities_service_install(df):
    """win_system_service_install_remote_utilities.yml
    ImagePath|contains|all: '\\rutserv.exe' AND '-service'"""
    name = service_name_equals(df, REMOTE_UTIL_SERVICE_NAME)
    img_all = all_of(df, "Message", REMOTE_UTIL_IMAGE_MARKERS)
    return df[name | img_all]
 
 
def tacticalrmm_service_install(df):
    name = service_name_contains(df, TACTICALRMM_SERVICE_NAME_CONTAINS)
    img = any_of(df, "Message", TACTICALRMM_IMAGE)
    return df[name | img]
 
 
def rtcore64_service_install(df):
    return df[service_name_equals(df, RTCORE_SERVICE_NAMES)]
 
 
def sliver_c2_service_install(df):
    """win_system_service_install_sliver.yml
    condition: EID and (10-char random exe in windows\\temp OR ServiceName 'Sliver')"""
    random_bin = regex_search(df, "Message", SLIVER_IMAGE_PATTERN, case_sensitive=False)
    known_name = service_name_equals(df, SLIVER_SERVICE_NAMES)
    return df[random_bin | known_name]
 
 
def tap_driver_install(df):
    return df[any_of(df, "Message", TAP_DRIVER_MARKER)]


def _extract_service_name(msg):
    if not isinstance(msg, str):
        return ""
    m = _SERVICE_NAME_RE.search(msg)
    return m.group(1).strip() if m else ""

_SERVICE_NAME_RE = re.compile(
    r"(?:Service Name|Nom du service)\s*:\s*([^\r\n]+)",
    re.IGNORECASE,
)
 
def service_name_series(df):
    if "Message" not in df.columns:
        return pd.Series([""] * len(df), index=df.index, dtype=str)
    return df["Message"].astype(str).apply(_extract_service_name)
 
 
def service_name_equals(df, values):
    """Sigma ServiceName == <value> equivalent."""
    names = service_name_series(df).str.lower()
    return names.isin([v.lower() for v in values])
 
 
def service_name_startswith(df, prefix):
    return service_name_series(df).str.lower().str.startswith(prefix.lower())
 
 
def service_name_contains(df, values):
    names = service_name_series(df).str.lower()
    if not values:
        return pd.Series([False] * len(df), index=df.index)
    pat = "|".join(re.escape(v.lower()) for v in values)
    return names.str.contains(pat, regex=True, na=False)

def suspicious_scheduled_task_creation(df):
    paths = any_of(df, "Message", SUSP_TASK_PATHS)
    commands = any_of(df, "Message", SUSP_TASK_COMMANDS)
    return df[paths & commands]
 
 
def suspicious_scheduled_task_update(df):
    paths = any_of(df, "Message", SUSP_TASK_PATHS)
    commands = any_of(df, "Message", SUSP_TASK_COMMANDS)
    return df[paths & commands]
 
 
def important_task_deleted_or_disabled(df):
    important = task_name_contains(df, IMPORTANT_TASK_NAMES)

    defender_upgrade = (
        task_name_contains(df, ["\\Windows\\Windows Defender\\"])
        & subject_user_endswith(df, "$")
    )
    return df[important & ~defender_upgrade]
 
 
def scheduled_task_with_encoded_powershell(df):
    return df[any_of(df, "Message", ["powershell", "pwsh"])
              & any_of(df, "Message", ENCODED_PS_MARKERS)]
 
 
def scheduled_task_runs_as_system(df):
    return df[any_of(df, "Message", SYSTEM_RUNAS_MARKERS)
              & any_of(df, "Message", ["<Actions", "<Command>"])]
 
 
def scheduled_task_with_adversary_framework_name(df):
    return df[task_name_contains(df, CS_METERPRETER_TASK_NAMES)]
 
 
def scheduled_task_download_command(df):
    return df[regex_search(df, "Message", r"https?://[a-zA-Z0-9\-\.]+")
              & any_of(df, "Message", ["<Command>", "<Arguments>"])]
 
 
def scheduled_task_with_logon_trigger_and_binary_in_temp(df):
    return df[any_of(df, "Message", LOGON_TRIGGER_MARKERS)
              & any_of(df, "Message", SUSP_TASK_PATHS)]


_TASK_NAME_RE = re.compile(
    r"(?:Task Name|Nom de la t[aâ]che)\s*:\s*([^\r\n]+)",
    re.IGNORECASE,
)
 
_SUBJECT_USER_RE = re.compile(
    r"(?:Account Name|Nom du compte)\s*:\s*([^\r\n]+)",
    re.IGNORECASE,
)
 
 
def _extract_task_name(msg):
    """Pull the TaskName value out of the message text."""
    if not isinstance(msg, str):
        return ""
    m = _TASK_NAME_RE.search(msg)
    return m.group(1).strip() if m else ""
 
 
def _extract_subject_user(msg):
    """Pull the SubjectUserName (Account Name) from the message text."""
    if not isinstance(msg, str):
        return ""
    m = _SUBJECT_USER_RE.search(msg)
    return m.group(1).strip() if m else ""
 
 
def task_name_series(df):
    """Return a pandas Series with the extracted TaskName per row."""
    if "Message" not in df.columns:
        return pd.Series([""] * len(df), index=df.index, dtype=str)
    return df["Message"].astype(str).apply(_extract_task_name)
 
 
def subject_user_series(df):
    """Return a pandas Series with the extracted subject user name per row."""
    if "Message" not in df.columns:
        return pd.Series([""] * len(df), index=df.index, dtype=str)
    return df["Message"].astype(str).apply(_extract_subject_user)
 
 
def task_name_contains(df, values):
    """Sigma TaskName|contains equivalent."""
    names = task_name_series(df).str.lower()
    if not values:
        return pd.Series([False] * len(df), index=df.index)
    pat = "|".join(re.escape(v.lower()) for v in values)
    return names.str.contains(pat, regex=True, na=False)
 
 
def task_name_startswith_any(df, prefixes):
    """Sigma TaskName|startswith equivalent."""
    names = task_name_series(df).str.lower()
    mask = pd.Series([False] * len(df), index=df.index)
    for pre in prefixes:
        mask |= names.str.startswith(pre.lower())
    return mask
 
 
def subject_user_endswith(df, suffix):
    """Sigma SubjectUserName|endswith equivalent (e.g. '$' for machine accounts)."""
    return subject_user_series(df).str.endswith(suffix)

def wmi_consumer_downloadstring_combo(df):
    """sysmon_wmi_susp_scripting.yml, adapted.
    Field: Destination (Sigma) -> CommandLineTemplate (CSV).
    Detects PowerShell download cradle inside a consumer's action."""
    return df[all_of(df, "CommandLineTemplate", WMI_DOWNLOAD_STRING_COMBO)
              | all_of(df, "CommandLineTemplate", WMI_DOWNLOAD_FILE_COMBO)]
 
 
def wmi_consumer_susp_scripting(df):
    """sysmon_wmi_susp_scripting.yml, adapted.
    Field: Destination (Sigma) -> CommandLineTemplate (CSV).
    Detects PowerShell/WSH obfuscation flags in a consumer's action."""
    return df[any_of(df, "CommandLineTemplate", WMI_SUSP_SCRIPT_KEYWORDS)]
 
 
def wmi_consumer_with_lolbin(df):
    """authored.
    Any consumer whose action invokes a known LOLBin. WMI consumers should
    not, in practice, invoke script interpreters or LOLBins during normal
    system operation.
    MITRE: T1546.003 + T1059"""
    return df[any_of(df, "CommandLineTemplate", LOLBIN_IN_CONSUMER)]
 
 
def wmi_consumer_from_writable_path(df):
    """authored.
    Consumer's ExecutablePath or CommandLineTemplate points to a
    user-writable location (Temp, AppData, Public...).
    MITRE: T1546.003 + T1036"""
    exec_susp = any_of(df, "ExecutablePath", TEMP_LIKE_PATHS)
    cmd_susp = any_of(df, "CommandLineTemplate", TEMP_LIKE_PATHS)
    return df[exec_susp | cmd_susp]
 
 
def wmi_consumer_named_after_framework(df):
    """authored.
    Consumer names that impersonate legitimate Windows components
    (Update, Defender, SCM) - typical masquerading pattern.
    MITRE: T1546.003 + T1036.005"""
    fake_legit = any_of(df, "Name",
                        ["Update", "Defender", "Security", "Monitor",
                         "Health", "Diagnostics"])
    is_legit_path = startswith_any(df, "ExecutablePath",
                                    ["C:\\Windows\\System32\\",
                                     "C:\\Windows\\SysWOW64\\"])
    return df[fake_legit & ~is_legit_path]
 
 
def wmi_consumer_with_encoded_command(df):
    """authored.
    Consumer directly containing an encoded PowerShell payload.
    Strong signal - legitimate WMI subscriptions never do this.
    MITRE: T1546.003 + T1027 + T1059.001"""
    ps_present = any_of(df, "CommandLineTemplate", ["powershell", "pwsh"])
    enc_flag = any_of(df, "CommandLineTemplate",
                      [" -e ", " -enc ", " -EncodedCommand", " -ec "])
    return df[ps_present & enc_flag]

def wmi_filter_with_logon_trigger(df):
    """authored.
    EventFilter whose WQL query subscribes to logon-related events.
    Classic T1546.003 primitive - fire the consumer on user logon.
    MITRE: T1546.003 + T1547"""
    triggers = any_of(df, "Query", WQL_LOGON_TRIGGERS)
    is_legit = any_of(df, "Name", LEGIT_FILTER_NAMES)
    return df[triggers & ~is_legit]
 
 
def wmi_filter_non_standard_namespace(df):
    """authored.
    EventFilter subscribing outside root\\cimv2 - attackers occasionally
    hide subscriptions in less-audited namespaces (root\\subscription
    itself, root\\default).
    MITRE: T1546.003"""
    ns = series_of(df, "EventNamespace").str.lower()
    non_std = ns.ne("") & ~ns.isin(["root\\cimv2", "\\\\.\\root\\cimv2"])
    is_legit = any_of(df, "Name", LEGIT_FILTER_NAMES)
    return df[non_std & ~is_legit]
 
 
def wmi_filter_short_polling_interval(df):
    """authored.
    WQL query using WITHIN N with N<=10 seconds - aggressive polling
    typical of attacker persistence (fast reaction to trigger).
    MITRE: T1546.003"""
    q = series_of(df, "Query")
    return df[q.str.contains(r"WITHIN\s+(?:[0-9]|10)\b", regex=True, case=False, na=False)]
 
 
 
def wmi_binding_present(df):
    """sysmon_wmi_event_subscription.yml, adapted.
    Original Sigma detects EID 21 (FilterToConsumerBinding activity via
    Sysmon). Snapshot equivalent: ANY existing binding at collection time
    is worth reporting since it means an active persistence hook exists.
    Excludes the well-known legit ones."""
    is_legit = (any_of(df, "Filter", LEGIT_FILTER_NAMES)
                | any_of(df, "Consumer", LEGIT_CONSUMER_NAMES))
    has_filter = not_empty(df, "Filter")
    has_consumer = not_empty(df, "Consumer")
    return df[has_filter & has_consumer & ~is_legit]



def registry_persistence_powershell_in_run(df):
    """registry_set_powershell_in_run_keys.yml, adapted to snapshot.
    Detects a PowerShell payload lurking in a Run/RunOnce key."""
    in_run = key_is_run(df) | key_is_policies_explorer_run(df)
    payload = any_of(df, "ValueData", PS_IN_RUN_MARKERS)
    return df[in_run & payload]
 
 
def registry_persistence_lolbin_in_run(df):
    """authored - a LOLBin (mshta/rundll32/certutil/...) referenced in a
    Run key. Rare in legitimate configurations.
    MITRE: T1547.001 + T1218"""
    in_run = key_is_run(df) | key_is_policies_explorer_run(df)
    payload = any_of(df, "ValueData", LOLBIN_MARKERS)
    return df[in_run & payload]
 
 
def registry_persistence_script_ext_in_run(df):
    """authored - Run key value pointing to a scripting engine file.
    MITRE: T1547.001 + T1059.005/T1059.007"""
    in_run = key_is_run(df) | key_is_policies_explorer_run(df)
    ext = regex_search(df, "ValueData",
                       r"\.(?:vbs|js|jse|hta|bat|cmd|ps1|psm1|wsf)(?:\s|\"|'|$)")
    return df[in_run & ext]
 
 
def registry_persistence_suspicious_path_in_run(df):
    """authored - Run key value stored in a user-writable / uncommon
    system path. Very high signal.
    MITRE: T1547.001 + T1036"""
    in_run = key_is_run(df) | key_is_policies_explorer_run(df)
    path = any_of(df, "ValueData", SUSP_ASEP_PATHS)
    return df[in_run & path]
 
 
def registry_persistence_encoded_ps(df):
    """authored - ASEP value containing an encoded PowerShell command
    or PS with obfuscation flag.
    MITRE: T1547.001 + T1027 + T1059.001"""
    ps_present = any_of(df, "ValueData", ["powershell", "pwsh"])
    enc_flag = any_of(df, "ValueData", ENCODED_PS_MARKERS)
    return df[ps_present & enc_flag]
 
 
def registry_persistence_base64_fragment(df):
    """authored - ASEP value containing a known base64 fragment
    typical of PowerShell in-memory execution.
    MITRE: T1547.001 + T1027"""
    return df[any_of(df, "ValueData", BASE64_PAYLOAD_HINTS)]
 
 
def registry_persistence_winlogon_shell_modified(df):
    """registry_set_winlogon_notify_key.yml, adapted to snapshot.
    Winlogon Shell/Userinit/Notify with unexpected value = high risk.
    T1547.004"""
    in_winlogon = key_is_winlogon(df)
    critical = series_of(df, "ValueName").str.lower().isin(
        [v.lower() for v in WINLOGON_CRITICAL_VALUES])
 
    is_legit_shell = (
        series_of(df, "ValueName").str.lower().eq("shell")
        & series_of(df, "ValueData").str.lower().isin(
            [v.lower() for v in LEGIT_WINLOGON_SHELL])
    )
    is_legit_userinit = (
        series_of(df, "ValueName").str.lower().eq("userinit")
        & any_of(df, "ValueData", LEGIT_WINLOGON_USERINIT)
    )
    return df[in_winlogon & critical & ~is_legit_shell & ~is_legit_userinit]
 
 
def registry_persistence_winlogon_notify_dll(df):
    """registry_set_winlogon_notify_key.yml (specific Notify variant).
    T1547.004"""
    in_winlogon = key_is_winlogon(df)
    is_notify = series_of(df, "ValueName").str.lower().eq("notify")
    is_dll = endswith_any(df, "ValueData", [".dll"])
    return df[in_winlogon & is_notify & is_dll]
 
 
def registry_persistence_adversary_framework_name(df):
    """authored - ASEP entry named after a red-team framework.
    T1547.001"""
    return df[any_of(df, "ValueName", ADVERSARY_FRAMEWORK_NAMES)]
 
 
def registry_persistence_pre_flagged_by_collector(df):
    """authored - collector already flagged Suspicious=True.
    Keep as a safety-net catch-all with medium severity so the analyst
    always sees them even if no other precise rule fired."""
    return df[series_of(df, "Suspicious").str.lower().eq("true")]

def key_is_run(df):
    """Match on RegistryKey being a Run/RunOnce/RunServices variant."""
    return any_of(df, "RegistryKey",
                  ["\\CurrentVersion\\Run", "\\CurrentVersion\\RunOnce",
                   "\\CurrentVersion\\RunServices"])
 
 
def key_is_winlogon(df):
    """Match on RegistryKey being a Winlogon variant."""
    return any_of(df, "RegistryKey", ["\\CurrentVersion\\Winlogon"])
 
 
def key_is_policies_explorer_run(df):
    return any_of(df, "RegistryKey", ["\\Policies\\Explorer\\Run"])

def startup_folder_contains_executable(df):
    """authored - Any .exe/.com/.scr/.pif dropped directly into the
    Startup folder. Legitimate startup entries are usually .lnk shortcuts.
    MITRE: T1547.001"""
    return df[endswith_any(df, "FullName", EXECUTABLE_EXTENSIONS)]
 
 
def startup_folder_contains_script(df):
    """authored - Script file (.vbs/.ps1/.bat/etc.) in Startup folder.
    Direct execution of a script at logon = classic persistence.
    MITRE: T1547.001 + T1059"""
    return df[endswith_any(df, "FullName", SCRIPT_EXTENSIONS)]
 
 
def startup_folder_contains_dangerous_ext(df):
    """authored - Uncommon executable-adjacent extensions
    (.dll, .ocx, .msi, .reg) in Startup. Rare and typically malicious.
    MITRE: T1547.001 + T1055/T1218/T1112"""
    return df[endswith_any(df, "FullName", DANGEROUS_EXTENSIONS)]
 
 
def startup_folder_masquerading_name(df):
    """authored - File name mimicking a legitimate system component.
    MITRE: T1547.001 + T1036.005"""
    return df[any_of(df, "FullName", MASQUERADING_NAMES)]
 
 
def startup_folder_double_extension(df):
    """authored - Double extension pattern (invoice.pdf.exe, doc.docx.vbs).
    MITRE: T1547.001 + T1036.007"""
    return df[
        series_of(df, "FullName").str.contains(
            r"\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|png|zip)"
            r"\.(?:exe|scr|com|bat|cmd|pif|vbs|js|hta)$",
            regex=True, case=False, na=False
        )
    ]
 
 
def startup_folder_hidden_file(df):
    """authored - File name starting with a dot or containing
    invisible characters. Rare in legitimate startup entries.
    MITRE: T1547.001 + T1564.001"""
    fnames = series_of(df, "FullName")
    base = fnames.str.rsplit("\\", n=1).str[-1]
    starts_dot = base.str.startswith(".")
    return df[starts_dot]
 
 
def startup_folder_recently_created(df):
    """authored - File created in the last 7 days.
    Fresh Startup entries deserve extra scrutiny during incident triage.
    MITRE: T1547.001"""
    if "CreationTime" not in df.columns:
        return df.iloc[0:0]
    try:
        times = pd.to_datetime(df["CreationTime"], errors="coerce",
                                format="mixed", utc=False)
    except (TypeError, ValueError):
        times = pd.to_datetime(df["CreationTime"], errors="coerce")
 
    now = pd.Timestamp.now()
    week_ago = now - pd.Timedelta(days=7)
    recent = times >= week_ago
    return df[recent.fillna(False)]
 
 
def startup_folder_creation_write_mismatch(df):
    """authored - LastWriteTime significantly later than CreationTime
    on a Startup entry. May indicate a legitimate file that was overwritten
    with a malicious payload (T1036 / T1027 timestomp precursor).
    MITRE: T1547.001 + T1070.006"""
    if "CreationTime" not in df.columns or "LastWriteTime" not in df.columns:
        return df.iloc[0:0]
    try:
        c = pd.to_datetime(df["CreationTime"], errors="coerce",
                            format="mixed", utc=False)
        w = pd.to_datetime(df["LastWriteTime"], errors="coerce",
                            format="mixed", utc=False)
    except (TypeError, ValueError):
        c = pd.to_datetime(df["CreationTime"], errors="coerce")
        w = pd.to_datetime(df["LastWriteTime"], errors="coerce")
    diff = (w - c).dt.total_seconds()
    mismatched = diff.gt(86400)
    return df[mismatched.fillna(False)]

