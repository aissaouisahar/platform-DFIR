"""
DFIR Detection Rules Catalog

This module applies specialized filtering logic and heuristics against forensic telemetry (CSV format) 
to identify malicious activity Upon detection it generates actionable findings enriched with 
context and mapped directly to the MITRE ATT&CK framework and the Cyber Kill Chain

The detection logic is derived from SigmaHQ and further enriched with custom threat intelligence
"""

import re
import pandas as pd
import ipaddress
from functions import *


SUSPICIOUS_EXEC_PATHS = [
    ":\\Perflogs\\", ":\\Users\\All Users\\", ":\\Users\\Default\\",
    ":\\Users\\NetworkService\\", ":\\Windows\\addins\\", ":\\Windows\\debug\\",
    ":\\Windows\\Fonts\\", ":\\Windows\\Help\\", ":\\Windows\\IME\\",
    ":\\Windows\\Media\\", ":\\Windows\\repair\\", ":\\Windows\\security\\",
    ":\\Windows\\System32\\Tasks\\", ":\\Windows\\Tasks\\", "$Recycle.bin",
    "\\config\\systemprofile\\", "\\Intel\\Logs\\", "\\RSA\\MachineKeys\\",
]

SCRIPT_INTERPRETERS = [
    "\\powershell.exe", "\\pwsh.exe", "\\mshta.exe",
    "\\wscript.exe", "\\cscript.exe",
]

TEMP_EXEC_PATHS = [
    ":\\Temp\\", ":\\Windows\\Temp\\",
    "\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\",
]

REGSVR32_IMAGES = ["\\regsvr32.exe"]

REGSVR32_SUSPICIOUS_PATHS = [


    ":\\ProgramData\\", ":\\Temp\\", ":\\Users\\Public\\",
    ":\\Windows\\Temp\\", "\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\",
]

POWERSHELL_ENCODED_FLAGS = [
    "-enc", "-encodedcommand", "-e ", "-ec ",
    "frombase64string",
]

POWERSHELL_EVASION_FLAGS = [

    "-nop", "-noprofile", "-w hidden", "-windowstyle hidden",
    "-ep bypass", "-executionpolicy bypass", "-noni", "-noninteractive",
    "-c ", "-command", "downloadstring", "downloadfile",
    "iex", "invoke-expression",
]

CERTUTIL_FLAGS = ["urlcache ", "verifyctl ", "URL "]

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





 
RULES = [ 



# =========================================================
# RULES Process Tree Collection
# =========================================================


    {
        'name': 'Process execution from suspicious folder',
        'file': 'Process_Tree.csv',
        'logic': lambda df: df[any_of(df, 'ExecutablePath', SUSPICIOUS_EXEC_PATHS)],
        'severity': 'High',
        'mitre': 'T1036',
        'killchain': 'Defense Evasion',
        
        
    },

    {
        'name': 'Suspicious script execution from Temp folder',
        'file': 'Process_Tree.csv',
        'logic': lambda df: df[
            any_of(df, 'ExecutablePath', SCRIPT_INTERPRETERS)
            & any_of(df, 'CommandLine', TEMP_EXEC_PATHS)
        ],
        'severity': 'High',
        'mitre': 'T1059',
        'killchain': 'Execution',
        
    },

    {
        'name': 'Regsvr32 execution from suspicious path',
        'file': 'Process_Tree.csv',
        'logic': lambda df: df[
            any_of(df, 'ExecutablePath', REGSVR32_IMAGES)
            & any_of(df, 'CommandLine', REGSVR32_SUSPICIOUS_PATHS)],
        'severity': 'Medium',
        'mitre': 'T1218.010',
        'killchain': 'Defense Evasion',
        
    },

    {
        'name': 'Encoded PowerShell command',
        'file': 'Process_Tree.csv',
        'logic': lambda df: df[any_of(df, 'CommandLine', POWERSHELL_ENCODED_FLAGS)],
        'severity': 'High',
        'mitre': 'T1027',
        'killchain': 'Defense Evasion',
        
    },
 
    {
        'name': 'PowerShell evasion flags',
        'file': 'Process_Tree.csv',
        'logic': lambda df: df[any_of(df, 'CommandLine', POWERSHELL_EVASION_FLAGS)& ~is_self_artifact(df)],  
        'severity': 'High',
        'mitre': 'T1059.001',
        'killchain': 'Execution',
        
    },



# =========================================================
# RULES Suspicious Process Hunting
# ========================================================= 

   {
    "name": "Unsigned or tampered binary in System folder",
    "file": "Process_Tree.csv",
    "logic": proc_unsigned_in_system,
    "severity": "High",
    "mitre": "T1036",
    "killchain": "Defense Evasion",
    "sigma_source": "process tree signature heuristic",
   },

   {
    "name": "System process masquerading (wrong location)",
    "file": "Process_Tree.csv",
    "logic": proc_masquerade_location,
    "severity": "Critical",
    "mitre": "T1036.005",
    "killchain": "Defense Evasion",
    "sigma_source": "process tree location heuristic",
   },

   {
    "name": "Office application spawned a shell",
    "file": "Process_Tree.csv",
    "logic": proc_office_spawns_shell,
    "severity": "High",
    "mitre": "T1059",
    "killchain": "Execution",
    "sigma_source": "process tree parent-child heuristic",
    },

    {
    "name":"Uncommon Svchost Parent Process",
    "file":"Process_Tree.csv",
    "logic":uncommon_svchost_parent,
    "severity":"High",
    "mitre":"T1036.005",
    "killchain":"Defense Evasion",
    "sigma_source":"proc_creation_win_svchost_uncommon_parent_process.yml"
    },

    {
    "name":"Suspicious PowerShell Parent Process",""
    "file":"Process_Tree.csv",
    "logic":suspicious_powershell_parent,
    "severity":"High",
    "mitre":"T1059.001",
    "killchain":"Execution",
    "sigma_source":"proc_creation_win_powershell_susp_parent_process.yml"

    },


    {
    "name":"System Binary Executed From Wrong Location",
    "file":"Process_Tree.csv",
    "logic":system_binary_wrong_location,
    "severity":"Critical","mitre":"T1036.005",
    "killchain":"Defense Evasion",
    "sigma_source":"proc_creation_win_svchost_masqueraded_execution.yml"
    },


    {
    "name":"Unsigned Or Tampered Binary In System Folder",
    "file":"Process_Tree.csv",
    "logic":unsigned_binary_in_system,
    "severity":"High","mitre":"T1036",
    "killchain":"Defense Evasion",
    "sigma_source":"signature-based masquerading heuristic"
    },

    {
        "name":"SQL Server Spawned Suspicious Child",
    "file":"Process_Tree.csv",
    "logic":sql_server_suspicious_child,"severity":
    "High","mitre":"T1505.003",
    "killchain":"Execution",
    "sigma_source":"proc_creation_win_mssql_susp_child_process.yml"
    },

    {
        "name": "Process Execution From A Potentially Suspicious Folder",
        "file": "Suspicious_Processes.csv",
        "logic": susp_folder,
        "severity": "High",
        "mitre": "T1036",                      
        "killchain": "Installation",
        "sigma_source": "proc_creation_win_susp_execution_path.yml",
       
    },

    {
        "name": "Suspicious Encoded PowerShell Command Line",
        "file": "Suspicious_Processes.csv",
        "logic": encoded_powershell,
        "severity": "High",
        "mitre": "T1059.001",                  
        "killchain": "Delivery",
        "sigma_source": "proc_creation_win_powershell_base64_encoded_cmd.yml",

    },

    {
        "name": "Potential Persistence Attempt Via Run Keys Using Reg.EXE",
        "file": "Suspicious_Processes.csv",
        "logic": reg_add_run,
        "severity": "Medium",
        "mitre": "T1547.001",                  
        "killchain": "Installation",
        "sigma_source": "proc_creation_win_reg_add_run_key.yml",

    },

    {
        "name": "New Service Creation Using Sc.EXE",
        "file": "Suspicious_Processes.csv",
        "logic": sc_create_service,
        "severity": "Low",
        "mitre": "T1543.003",                  
        "killchain": "Installation",
        "sigma_source": "proc_creation_win_sc_create_service.yml",

    },

    {
        "name": "Scheduled Task Creation Via Schtasks.EXE",
        "file": "Suspicious_Processes.csv",
        "logic": schtasks_create,
        "severity": "Low",
        "mitre": "T1053.005",                  
        "killchain": "Installation",
        "sigma_source": "proc_creation_win_schtasks_creation.yml",

    },


# =========================================================
# RULES LOLBIN Detection
# =========================================================


    {
        "name": "Suspicious Download Via Certutil.EXE",
        "file": "LOLBins.csv",
        "logic": certutil_download,
        "severity": "Medium",
        "mitre": "T1027, T1105",
        "killchain": "Command & Control",
 
    },
    
    {
        "name": "File Download Via Bitsadmin",
        "file": "LOLBins.csv",
        "logic": bitsadmin_download,
        "severity": "Medium",
        "mitre": "T1197, T1105",
        "killchain": "Command & Control",

    },

    {
        "name": "Suspicious CertReq Command to Download",
        "file": "LOLBins.csv",
        "logic": certreq_download ,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Command & Control",

    },

    {
        "name": "Finger.EXE Execution",
        "file": "LOLBins.csv",
        "logic": finger_exec,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Command & Control",
        
    },

    {
        "name": "Remote CHM File Download/Execution Via HH.EXE",
        "file": "LOLBins.csv",
        "logic": hh_chm_remote,
        "severity": "High",
        "mitre": "T1218.001",
        "killchain": "Defense Evasion",
        
    },

    {
        "name": "File Download And Execution Via IEExec.EXE",
        "file": "LOLBins.csv",
        "logic": ieexec_download,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Command & Control",

    },

    {
        "name": "File Download Via InstallUtil.EXE",
        "file": "LOLBins.csv",
        "logic": installutil_download,
        "severity": "Medium",
        "mitre": "T1218",
        "killchain": "Defense Evasion",

    },
 
    {
        "name": "Rundll32 Execution Without Parameters",
        "file": "LOLBins.csv",
        "logic": rundll32_no_params,
        "severity": "High",
        "mitre": "T1021.002, T1569.002, T1570",
        "killchain": "Execution",

    },

    {
        "name": "Potentially Suspicious Regsvr32 HTTP/FTP Pattern",
        "file": "LOLBins.csv",
        "logic": regsvr32_network,
        "severity": "Medium",
        "mitre": "T1218.010",
        "killchain": "Defense Evasion",

     },

    {
        "name": "Remotely Hosted HTA File Executed Via Mshta.EXE",
        "file": "LOLBins.csv",
        "logic": mshta_http,
        "severity": "High",
        "mitre": "T1218.005",
        "killchain": "Defense Evasion",

    },

    {
        "name": "Suspicious Msiexec Quiet Install From Remote Location",
        "file": "LOLBins.csv",
        "logic": msiexec_remote,
        "severity": "Medium",
        "mitre": "T1218.007",
        "killchain": "Defense Evasion",

    },

    {
        "name": "Regasm/Regsvcs From Uncommon Location",
        "file": "LOLBins.csv",
        "logic": regasm_susp_location,
        "severity": "Medium",
        "mitre": "T1218.009",
        "killchain": "Defense Evasion",


    },

    {
        "name": "New DLL Registered Via Odbcconf.EXE",
        "file": "LOLBins.csv",
        "logic": odbcconf_regsvr_dll,
        "severity": "Medium",
        "mitre": "T1218.008",
        "killchain": "Defense Evasion",

    },

    {
         
        "name": "Suspicious Usage Of Ntdsutil.EXE",
        "file": "LOLBins.csv",
        "logic": ntdsutil_susp,
        "severity": "Medium",
        "mitre": "T1003.003",
        "killchain": "Actions on Objectives",

    },

    {
        "name": "Process Memory Dump via RdrLeakDiag.EXE",
        "file": "LOLBins.csv",
        "logic": rdrleakdiag_dump,
        "severity": "High",
        "mitre": "T1003.001",
        "killchain": "Actions on Objectives",

    },
     
    {
        "name": "Copying Sensitive Files with Credential Data (esentutl)",
        "file": "LOLBins.csv",
        "logic": esentutl_sensitive,
        "severity": "High",
        "mitre": "T1003.002, T1003.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_esentutl_sensitive_file_copy.yml",
        "danger": "esentutl abused via VSS/backup mode, OR a command line touching "
                  "SAM/SECURITY/SYSTEM/NTDS.dit paths. Credential-store theft.",
    },

    {
        "name": "Potentially Suspicious Cabinet File Expansion",
        "file": "LOLBins.csv",
        "logic": expand_cab,
        "severity": "Medium",
        "mitre": "T1218",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_expand_cabinet_files.yml",
        "danger": "expand.exe -F: expanding a .cab into a user-writable / staging "
                  "directory. Common way to drop payload files past AV file-write hooks.",
    },

    {
        "name": "PktMon.EXE Execution",
        "file": "LOLBins.csv",
        "logic": pktmon_exec,
        "severity": "Medium",
        "mitre": "T1040",
        "killchain": "Actions on Objectives",

    },



# =========================================================
# RULES Encoded PowerShell Detection
# =========================================================


    {
        "name": "Suspicious Encoded PowerShell Command Line",
        "file": "Encoded_PowerShell.csv",
        "logic": suspicious_encoded_ps,
        "severity": "High",
        "mitre": "T1059.001",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_base64_encoded_cmd.yml "
                        "(OriginalFileName branch not applicable — CSV lacks column)",
    },

    {
        "name": "Suspicious Obfuscated PowerShell Code",
        "file": "Encoded_PowerShell.csv",
        "logic": obfuscated_ps,
        "severity": "High",
        "mitre": "T1027, T1059.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_base64_encoded_obfusc.yml",
    },

    {
        "name": "Malicious Base64 Encoded PowerShell Keywords in Command Lines",
        "file": "Encoded_PowerShell.csv",
        "logic": hidden_flag_ps,
        "severity": "High",
        "mitre": "T1059.001",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_base64_hidden_flag.yml "
                        
    },

    {
        "name": "PowerShell Base64 Encoded IEX Cmdlet",
        "file": "Encoded_PowerShell.csv",
        "logic": b64_iex,
        "severity": "High",
        "mitre": "T1059.001",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_base64_iex.yml "

    },

    {
        "name": "PowerShell Base64 Encoded Invoke Keyword",
        "file": "Encoded_PowerShell.csv",
        "logic": b64_invoke,
        "severity": "High",
        "mitre": "T1027, T1059.001",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_base64_invoke.yml "
                        
    },

    {
        "name": "Powershell Base64 Encoded MpPreference Cmdlet",
        "file": "Encoded_PowerShell.csv",
        "logic": b64_mppreference,
        "severity": "High",
        "mitre": "T1685",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_base64_mppreference.yml "
                        "(|base64offset|contains block dropped no pandas equivalent; "
                        "explicit UTF-16LE variants kept verbatim)",
    },

    {
        "name": "PowerShell Base64 Encoded Reflective Assembly Load",
        "file": "Encoded_PowerShell.csv",
        "logic": b64_reflection_load,
        "severity": "High",
        "mitre": "T1027, T1059.001, T1620",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_base64_reflection_assembly_load.yml",
    },

    {
        "name": "Suspicious Encoded And Obfuscated Reflection Assembly Load Function Call",
        "file": "Encoded_PowerShell.csv",
        "logic": b64_reflection_obfusc,
        "severity": "High",
        "mitre": "T1027, T1059.001",
        "killchain": "Execution",
        "sigma_source": "proc_creation_win_powershell_base64_reflection_assembly_load_obfusc.yml",
    },

    {
        "name": "PowerShell Base64 Encoded WMI Classes",
        "file": "Encoded_PowerShell.csv",
        "logic": b64_wmi_classes,
        "severity": "High",
        "mitre": "T1027, T1059.001",
        "killchain": "Execution",
        "sigma_source": "proc_creation_win_powershell_base64_wmi_classes.yml "
                        "(OriginalFileName branch not applicable — CSV lacks column)",
    },

    {
        "name": "Base64 Encoded PowerShell Command Detected (FromBase64String)",
        "file": "Encoded_PowerShell.csv",
        "logic": frombase64string,
        "severity": "High",
        "mitre": "T1027, T1059.001, T1140",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_frombase64string.yml",
    },

    {
    "name": "Obfuscated PowerShell (generic behavioral)",
    "file": "Encoded_PowerShell.csv",
    "logic": is_obfuscated_ps,
    "severity": "High",
    "mitre": "T1027, T1059.001",
    "killchain": "Defense Evasion",
    "sigma_source": " behavioral obfuscation heuristic",
},


# =========================================================
#  RULES Network Connections
# =========================================================


    {
        "name": "Uncommon Network Connection Initiated By Certutil.EXE",
        "file": "Network_Connections.csv",
        "logic": certutil_uncommon_connection,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_certutil_initiated_connection.yml",
    },

    {
        "name": "Outbound Network Connection Initiated By Cmstp.EXE",
        "file": "Network_Connections.csv",
        "logic": cmstp_outbound,
        "severity": "High",
        "mitre": "T1218.003",
        "killchain": "Defense Evasion",
        "sigma_source": "net_connection_win_cmstp_initiated_connection.yml",
    },

    {
        "name": "Network Connection Initiated via Finger.EXE",
        "file": "Network_Connections.csv",
        "logic": finger_connection,
        "severity": "High",
        "mitre": "T1071.004, T1059.003",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_finger.yml",
    },

    {
        "name": "Network Connection Initiated Via Notepad.EXE",
        "file": "Network_Connections.csv",
        "logic": notepad_connection,
        "severity": "High",
        "mitre": "T1055",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_notepad.yml",
    },

    {
        "name": "RegAsm.EXE Initiating Network Connection To Public IP",
        "file": "Network_Connections.csv",
        "logic": regasm_public_connection,
        "severity": "Medium",
        "mitre": "T1218.009",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_regasm_network_activity.yml",
    },

    {
        "name": "Network Connection Initiated By Regsvr32.EXE",
        "file": "Network_Connections.csv",
        "logic": regsvr32_connection,
        "severity": "Medium",
        "mitre": "T1218.010, T1559.001",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_regsvr32_network_activity.yml",
    },

    {
        "name": "Rundll32 Internet Connection",
        "file": "Network_Connections.csv",
        "logic": rundll32_internet_connection,
        "severity": "Medium",
        "mitre": "T1218.011",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_rundll32_net_connections.yml "
                        "(filter_main_azure_managed dropped — SourceHostname not collected)",
    },

    {
        "name": "Outbound Network Connection To Public IP Via Winlogon",
        "file": "Network_Connections.csv",
        "logic": winlogon_public_connection,
        "severity": "Medium",
        "mitre": "T1218.011",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_winlogon_net_connections.yml",
    },

    {
        "name": "Potentially Suspicious Wuauclt Network Connection",
        "file": "Network_Connections.csv",
        "logic": wuauclt_suspicious_connection,
        "severity": "Medium",
        "mitre": "T1218",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_wuauclt_network_connection.yml",
    },

    {
        "name": "Python Initiated Connection",
        "file": "Network_Connections.csv",
        "logic": python_initiated_connection,
        "severity": "Medium",
        "mitre": "T1046",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_python.yml",
    },

    {
        "name": "Uncommon Outbound Kerberos Connection",
        "file": "Network_Connections.csv",
        "logic": kerberos_outbound_uncommon,
        "severity": "Medium",
        "mitre": "T1558, T1550.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_susp_outbound_kerberos_connection.yml",
    },

    {
        "name": "Suspicious Outbound SMTP Connections",
        "file": "Network_Connections.csv",
        "logic": smtp_outbound_uncommon,
        "severity": "Medium",
        "mitre": "T1048.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_susp_outbound_smtp_connections.yml",
    },

    {
        "name": "Potentially Suspicious Malware Callback Communication",
        "file": "Network_Connections.csv",
        "logic": malware_callback_port,
        "severity": "High",
        "mitre": "T1571",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_susp_malware_callback_port.yml",
    },

    {
        "name": "Communication To Uncommon Destination Ports",
        "file": "Network_Connections.csv",
        "logic": malware_callback_ports_uncommon,
        "severity": "Medium",
        "mitre": "T1571",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_susp_malware_callback_ports_uncommon.yml",
    },

    {
        "name": "Outbound RDP Connections Over Non-Standard Tools",
        "file": "Network_Connections.csv",
        "logic": rdp_outbound_non_standard,
        "severity": "High",
        "mitre": "T1021.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_rdp_outbound_over_non_standard_tools.yml "
                        "(filter_optional_dns satisfied by TCP-only scope)",
    },

    {
        "name": "RDP Over Reverse SSH Tunnel",
        "file": "Network_Connections.csv",
        "logic": rdp_reverse_tunnel,
        "severity": "High",
        "mitre": "T1021.001, T1572",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_rdp_reverse_tunnel.yml",
    },

    {
        "name": "Potential Remote PowerShell Session Initiated",
        "file": "Network_Connections.csv",
        "logic": remote_powershell_session,
        "severity": "High",
        "mitre": "T1059.001, T1021.006",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_susp_remote_powershell_session.yml",
    },

    {
        "name": "Suspicious Network Connection Binary No CommandLine",
        "file": "Network_Connections.csv",
        "logic": susp_binary_no_cmdline,
        "severity": "High",
        "mitre": "T1071.001, T1055",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_susp_binary_no_cmdline.yml",
    },

    {
        "name": "Office Application Initiated Network Connection Over Uncommon Ports",
        "file": "Network_Connections.csv",
        "logic": office_uncommon_ports,
        "severity": "Medium",
        "mitre": "T1071.001, T1204.002",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_office_uncommon_ports.yml",
    },

    {
        "name": "Suspicious Wordpad Outbound Connections",
        "file": "Network_Connections.csv",
        "logic": wordpad_uncommon_ports,
        "severity": "Medium",
        "mitre": "T1071.001, T1204.002",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_wordpad_uncommon_ports.yml",
    },

    {
        "name": "Outbound Network Connection Initiated By Script Interpreter",
        "file": "Network_Connections.csv",
        "logic": wscript_cscript_outbound,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_wscript_cscript_outbound_connection.yml",
    },

    {
        "name": "Microsoft Sync Center Suspicious Network Connections",
        "file": "Network_Connections.csv",
        "logic": mobsync_suspicious_connection,
        "severity": "Medium",
        "mitre": "T1055, T1218",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_susp_outbound_mobsync_connection.yml",
    },

    {
        "name": "Outbound Network Connection Initiated By Microsoft Dialer",
        "file": "Network_Connections.csv",
        "logic": dialer_outbound,
        "severity": "High",
        "mitre": "T1071.001",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_dialer_initiated_connection.yml",
    },

    {
        "name": "Network Connection Initiated By Eqnedt32.EXE",
        "file": "Network_Connections.csv",
        "logic": eqnedt_network_connection,
        "severity": "High",
        "mitre": "T1203",
        "killchain": "Delivery",
        "sigma_source": " net_connection_win_eqnedt.yml",
    },

    {
        "name": "Network Connection Initiated By IMEWDBLD.EXE",
        "file": "Network_Connections.csv",
        "logic": imewdbld_connection,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_imewdbld.yml",
    },

    {
        "name": "Network Connection Initiated By AddinUtil.EXE",
        "file": "Network_Connections.csv",
        "logic": addinutil_connection,
        "severity": "High",
        "mitre": "T1218",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_addinutil_initiated.yml",
    },


# =========================================================
# RULES Listening Ports
# =========================================================


    {
        "name": "Metasploit Meterpreter Default Listener Port (4444)",
        "file": "Listening_Ports.csv",
        "logic": meterpreter_default_listener,
        "severity": "High",
        "mitre": "T1571",
        "killchain": "Command & Control",
        "sigma_source": " authored — anchor: ATT&CK T1571 "
                        "(attack.mitre.org/techniques/T1571); default port from "
                        "Metasploit's exploit/multi/handler documentation "
                        "(docs.metasploit.com) and ManageEngine T1571 detection "
                        "notes (manageengine.com/log-management/mitre-attack/"
                        "command-and-control/non-standard-port.html).",
    },

    {
        "name": "Cobalt Strike Team Server Default Port (50050)",
        "file": "Listening_Ports.csv",
        "logic": cobalt_strike_default_listener,
        "severity": "Critical",
        "mitre": "T1571",
        "killchain": "Command & Control",
        "sigma_source": " authored — anchor: ATT&CK T1571 + software page "
                        "S0154 Cobalt Strike (attack.mitre.org/software/S0154); "
                        "default port from Cobalt Strike manual and "
                        "'The Art and Science of Detecting Cobalt Strike' "
                        "(Mavis, 2020, cited by MITRE S0154).",
    },

    {
        "name": "Legacy Backdoor Signature Ports Listening",
        "file": "Listening_Ports.csv",
        "logic": historical_backdoor_listener,
        "severity": "Medium",
        "mitre": "T1571",
        "killchain": "Command & Control",
        "sigma_source": "authored — anchor: ATT&CK T1571. Port set is "
                        "documented DFIR folklore: 31337 = Back Orifice / BO2K, "
                        "12345 & 12346 = NetBus, 20034 = NetBus Pro, 27374 = "
                        "SubSeven, 6667 = IRC (RAT bot channel).",
    },

    {
        "name": "SOCKS Proxy Listener On Endpoint",
        "file": "Listening_Ports.csv",
        "logic": socks_proxy_listener,
        "severity": "High",
        "mitre": "T1090",
        "killchain": "Command & Control",
        "sigma_source": "authored — anchor: ATT&CK T1090 Proxy "
                        "(attack.mitre.org/techniques/T1090); SOCKS standard "
                        "port from RFC 1928 (datatracker.ietf.org/doc/rfc1928).",
    },

    {
        "name": "Script Interpreter Or GUI Application Listening",
        "file": "Listening_Ports.csv",
        "logic": interpreter_or_gui_listening,
        "severity": "High",
        "mitre": "T1055, T1071.001",
        "killchain": "Defense Evasion",
        "sigma_source": " authored — anchor: ATT&CK T1055 Process Injection "
                        "(attack.mitre.org/techniques/T1055) + T1071.001 Web "
                        "Protocols. Rationale: powershell / cmd / wscript / "
                        "notepad / office suite never legitimately open a TCP "
                        "listener; a Listen state on these processes is a "
                        "strong indicator of in-memory implant or hijack.",
    },

    {
        "name": "LOLBin Listening On TCP Socket",
        "file": "Listening_Ports.csv",
        "logic": lolbin_listening,
        "severity": "High",
        "mitre": "T1218, T1571",
        "killchain": "Defense Evasion",
        "sigma_source": " authored — anchor: ATT&CK T1218 Signed Binary "
                        "Proxy Execution (attack.mitre.org/techniques/T1218); "
                        "LOLBin catalogue from LOLBAS project "
                        "(lolbas-project.github.io). None of these signed MS "
                        "binaries has a documented server role, so a listening "
                        "state indicates abuse.",
    },


# =========================================================
# RULES  Remote Access Tool Detection
# =========================================================


    {
        "name": "Remote Access Tool - AnyDesk Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": anydesk_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "proc_creation_win_remote_access_tools_anydesk.yml",
    },

    {
        "name": "Remote Access Tool - AnyDesk Piped Password Via CLI",
        "file": "Remote_Access_Tools.csv",
        "logic": anydesk_piped_password,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_anydesk_piped_password_via_cli.yml",
    },

    {
        "name": "Remote Access Tool - AnyDesk Execution With Known Revoked Signing Certificate",
        "file": "Remote_Access_Tools.csv",
        "logic": anydesk_revoked_cert,
        "severity": "Medium",
        "mitre": "T1133, T1190",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_remote_access_tools_anydesk_revoked_cert.yml",
    },

    {
        "name": "Remote Access Tool - AnyDesk Silent Installation",
        "file": "Remote_Access_Tools.csv",
        "logic": anydesk_silent_install,
        "severity": "High",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_anydesk_silent_install.yml",
    },

    {
        "name": "Remote Access Tool - AnyDesk Execution From Suspicious Folder",
        "file": "Remote_Access_Tools.csv",
        "logic": anydesk_suspicious_folder,
        "severity": "High",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "proc_creation_win_remote_access_tools_anydesk_susp_exec.yml",
    },

    {
        "name": "Remote Access Tool - GoToAssist Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": gotoassist_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "proc_creation_win_remote_access_tools_gotoopener.yml",
    },
    
    {
        "name": "Remote Access Tool - LogMeIn Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": logmein_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "proc_creation_win_remote_access_tools_logmein.yml",
    },
    
    {
        "name": "Remote Access Tool - Potential MeshAgent Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": meshagent_service_arguments,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_meshagent_arguments.yml",
    },
    
    {
        "name": "Remote Access Tool - MeshAgent Command Execution via MeshCentral",
        "file": "Remote_Access_Tools.csv",
        "logic": meshagent_command_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_meshagent_exec.yml",
    },

    {
        "name": "Remote Access Tool - NetSupport Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": netsupport_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_netsupport.yml",
    },

    {
        "name": "Remote Access Tool - NetSupport Execution From Unusual Location",
        "file": "Remote_Access_Tools.csv",
        "logic": netsupport_unusual_location,
        "severity": "Medium",
        "mitre": "T1219.002, T1036",
        "killchain": "Defense Evasion",
        "sigma_source": "proc_creation_win_remote_access_tools_netsupport_susp_exec.yml "
                        "(Hashes IMPHASH branch dropped — Hashes column not collected)",
    },

    {
        "name": "Remote Access Tool - Renamed MeshAgent Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": renamed_meshagent,
        "severity": "High",
        "mitre": "T1219.002, T1036.003",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_remote_access_tools_renamed_meshagent_execution.yml",
    },

    {
        "name": "Remote Access Tool - RURAT Execution From Unusual Location",
        "file": "Remote_Access_Tools.csv",
        "logic": rurat_unusual_location,
        "severity": "Medium",
        "mitre": "T1219.002, T1036",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_remote_access_tools_rurat_non_default_location.yml",
    },

    {
        "name": "Remote Access Tool - ScreenConnect Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": screenconnect_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_screenconnect.yml",
    },
    
    {
        "name": "Remote Access Tool - ScreenConnect Installation Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": screenconnect_installation_cli,
        "severity": "Medium",
        "mitre": "T1133",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_remote_access_tools_screenconnect_installation_cli_param.yml",
    },

    {
        "name": "Remote Access Tool - ScreenConnect Remote Command Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": screenconnect_remote_execution,
        "severity": "Low",
        "mitre": "T1059.003",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_remote_access_tools_screenconnect_remote_execution.yml",
    },

    {
        "name": "Remote Access Tool - ScreenConnect Potential Suspicious Remote Command Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": screenconnect_remote_execution_susp,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_screenconnect_remote_execution_susp.yml",
    },

    {
        "name": "Remote Access Tool - ScreenConnect Server Web Shell Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": screenconnect_webshell,
        "severity": "High",
        "mitre": "T1190",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_remote_access_tools_screenconnect_webshell.yml",
    },

    {
        "name": "Remote Access Tool - Simple Help Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": simple_help_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_simple_help.yml",
    },

    {
        "name": "Remote Access Tool - TacticalRMM Agent Registration",
        "file": "Remote_Access_Tools.csv",
        "logic": tacticalrmm_registration,
        "severity": "Medium",
        "mitre": "T1219, T1105",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_tacticalrmm_agent_registration_via_cli.yml",
    },

    {
        "name": "Remote Access Tool - Team Viewer Session Started On Windows Host",
        "file": "Remote_Access_Tools.csv",
        "logic": teamviewer_incoming_session,
        "severity": "Low",
        "mitre": "T1133",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_remote_access_tools_teamviewer_incoming_connection.yml",
    },

    {
        "name": "Remote Access Tool - UltraViewer Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": ultraviewer_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_remote_access_tools_ultraviewer.yml",
    },

    {
        "name": "QuickAssist Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": quickassist_execution,
        "severity": "Low",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_quickassist_execution.yml",
    },
 
    {
        "name": "Remote Access Tool - Atera Agent Execution From Unusual Location",
        "file": "Remote_Access_Tools.csv",
        "logic": atera_execution_uncommon_location,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " ATT&CK T1219.002 "
                        "(attack.mitre.org/techniques/T1219/002); "
                        "CISA advisory AA23-025A + AA23-320A (RMM abuse); "
                        "Securonix Threat Research 2024 (Atera install path); "
                        "Intel 471 2024 (MuddyWater / TA450 using Atera).",
    },

    {
        "name": "Remote Access Tool - Splashtop Execution From Unusual Location",
        "file": "Remote_Access_Tools.csv",
        "logic": splashtop_execution_uncommon_location,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " ATT&CK T1219.002; "
                        "CISA AA23-025A/AA23-320A; "
                        "Halcyon.ai IOC index 2024 (LockBit 3.0 pairs "
                        "Splashtop + AnyDesk + Atera).",
    },

    {
        "name": "Remote Access Tool - Syncro Agent Execution From Unusual Location",
        "file": "Remote_Access_Tools.csv",
        "logic": syncro_execution_uncommon_location,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " ATT&CK T1219.002; "
                        "CISA AA23-320A (Syncro named); "
                        "CSO Online 2023 (BatLoader → Syncro + Atera).",
    },

    {
        "name": "Remote Access Tool - RustDesk Execution",
        "file": "Remote_Access_Tools.csv",
        "logic": rustdesk_execution,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "ATT&CK T1219 "
                        "(attack.mitre.org/techniques/T1219). RustDesk is not "
                        "yet covered by a dedicated SigmaHQ rule; documented "
                        "as an emerging RMM in ransomware ops (open-source, "
                        "free, cross-platform attractive to actors).",
    },


# =========================================================
#   RULES : Sysmon powershell 
# =========================================================


    {
        "name": "PowerShell Download and Execution Cradles",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_download_and_iex,
        "severity": "High",
        "mitre": "T1059",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_download_iex.yml",
    },
    {
        "name": "Suspicious PowerShell IEX Execution Patterns",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_suspicious_iex_patterns,
        "severity": "High",
        "mitre": "T1059.001",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_iex_patterns.yml",
    },
    {
        "name": "PowerShell With Hidden Window",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_hidden_window,
        "severity": "Medium",
        "mitre": "T1059.001, T1564.003",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_hidden_flag.yml (Image branch only)",
    },
    {
        "name": "PowerShell Execution Policy Bypass",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_execution_policy_bypass,
        "severity": "Medium",
        "mitre": "T1059.001, T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_execution_policy_bypass.yml",
    },
    {
        "name": "PowerShell Execution Policy Bypass With Encoded Command",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_impo_execution_policy_bypass,
        "severity": "High",
        "mitre": "T1059.001, T1027",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_impo_execution_policy.yml",
    },
    {
        "name": "PowerShell Web Request Cmdlets",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_web_request,
        "severity": "Medium",
        "mitre": "T1105, T1059.001",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_powershell_web_request.yml",
    },
    {
        "name": "Base64 Encoded '-w hidden' Flag in PowerShell CommandLine",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_base64_hidden_flag,
        "severity": "High",
        "mitre": "T1059.001, T1027, T1564.003",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_base64_hidden_flag.yml",
    },
    {
        "name": "Potential PowerShell Reverse Shell",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_reverse_shell,
        "severity": "High",
        "mitre": "T1059.001, T1571",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_powershell_reverse_shell.yml",
    },
    {
        "name": "PowerShell DownloadString/DownloadFile from HTTP",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_downloadstring_iex,
        "severity": "High",
        "mitre": "T1059.001, T1105",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_powershell_downloadstring_iex.yml",
    },
    {
        "name": "PowerShell Get-Clipboard Cmdlet Via CLI",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_get_clipboard,
        "severity": "Medium",
        "mitre": "T1115",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_powershell_get_clipboard.yml",
    },
    {
        "name": "PowerShell Console History File Access",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_console_history_access,
        "severity": "Medium",
        "mitre": "T1552.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_powershell_console_history_file_access.yml",
    },
    {
        "name": "Suspicious XOR Encoded PowerShell Command",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_xor_commandline,
        "severity": "Medium",
        "mitre": "T1059.001, T1140, T1027",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_xor_commandline.yml (Image branch only)",
    },
    {
        "name": "PowerShell AMSI Bypass Pattern",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_amsi_bypass,
        "severity": "High",
        "mitre": "T1562.001, T1059.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_amsi_init_failed_bypass.yml + amsi_null_bits_bypass.yml",
    },
    {
        "name": "PowerShell Add Windows Capability - OpenSSH.Server",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_add_windows_capability,
        "severity": "Medium",
        "mitre": "T1021.004, T1543.003",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_powershell_add_windows_capability.yml",
    },
    {
        "name": "PowerShell With -NoProfile Flag",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_no_profile_shortflag,
        "severity": "Low",
        "mitre": "T1059.001",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_powershell_nop_flag.yml",
    },
    {
        "name": "PowerShell Spawned by Microsoft Office Application",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_office_spawns_powershell,
        "severity": "High",
        "mitre": "T1204.002, T1566.001, T1059.001",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_office_spawn_susp_child.yml (subset for PS)",
    },
    {
        "name": "PowerShell Spawned by Browser Process",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_susp_parent_browser,
        "severity": "High",
        "mitre": "T1204, T1059.001",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_powershell_susp_browser_parent.yml",
    },


# =========================================================
#   RULES : Sysmon lolbins
# =========================================================

 {
        "name": "Certutil.EXE Download (URLCache)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": certutil_download,
        "severity": "Medium",
        "mitre": "T1105, T1027",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_certutil_download.yml",
    },
    {
        "name": "Certutil.EXE Encode / Decode",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": certutil_encode,
        "severity": "Medium",
        "mitre": "T1140, T1027",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_certutil_encode.yml",
    },
    {
        "name": "Bitsadmin Download File",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": bitsadmin_download,
        "severity": "Medium",
        "mitre": "T1197, T1105",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_bitsadmin_download_file.yml",
    },
    {
        "name": "Bitsadmin Download to Uncommon Extension",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": bitsadmin_uncommon_extension,
        "severity": "High",
        "mitre": "T1197, T1105, T1036",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_bitsadmin_uncommon_extension.yml",
    },
    {
        "name": "Regsvr32 Scriptlet Execution (Squiblydoo)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": regsvr32_scriptlet,
        "severity": "High",
        "mitre": "T1218.010",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_regsvr32_scrobj_scriptlet.yml",
    },
    {
        "name": "Regsvr32 Loading DLL from UNC Path",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": regsvr32_unc_path,
        "severity": "High",
        "mitre": "T1218.010, T1021.002",
        "killchain": "Lateral Movement",
        "sigma_source": " proc_creation_win_regsvr32_susp_unc.yml",
    },
    {
        "name": "Rundll32 JavaScript/VBScript URL Handler",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": rundll32_javascript_vbscript,
        "severity": "High",
        "mitre": "T1218.011, T1059.005",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_rundll32_javascript.yml",
    },
    {
        "name": "Rundll32 Direct DLL Call for Execution",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": rundll32_direct_dll_call,
        "severity": "Medium",
        "mitre": "T1218.011",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_rundll32_susp_direct_dll_call.yml",
    },
    {
        "name": "MSHTA Remote HTA / Script Execution",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": mshta_remote_hta,
        "severity": "High",
        "mitre": "T1218.005, T1059",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_mshta_hta_url.yml",
    },
    {
        "name": "MSIExec Web Install (Remote MSI)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": msiexec_web_install,
        "severity": "High",
        "mitre": "T1218.007",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_msiexec_web_install.yml",
    },
    {
        "name": "InstallUtil.EXE Download from URL",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": installutil_download,
        "severity": "Medium",
        "mitre": "T1218.004, T1105",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_installutil_download.yml",
    },
    {
        "name": "CMSTP Suspicious URL Install",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": cmstp_susp_url,
        "severity": "High",
        "mitre": "T1218.003",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_cmstp_susp_url.yml",
    },
    {
        "name": "Forfiles Execution Chain to LOLBins",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": forfiles_lolbin_execution,
        "severity": "Medium",
        "mitre": "T1202",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_forfiles_lolbin.yml",
    },
    {
        "name": "HH.EXE Remote CHM Execution",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": hh_remote_chm,
        "severity": "High",
        "mitre": "T1218.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_hh_susp_chm.yml",
    },
    {
        "name": "Finger.EXE Command Execution",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": finger_command_execution,
        "severity": "Medium",
        "mitre": "T1105",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_finger_command.yml",
    },
    {
        "name": "Esentutl.EXE Sensitive File Copy (SAM/SYSTEM/NTDS)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": esentutl_sensitive_file_copy,
        "severity": "Critical",
        "mitre": "T1003.002, T1003.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_esentutl_sensitive_files.yml",
    },
    {
        "name": "WMIC Process Call Create (Remote Execution Primitive)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": wmic_process_call_create,
        "severity": "High",
        "mitre": "T1047",
        "killchain": "Execution",
        "sigma_source": " proc_creation_win_wmic_process_call_create.yml",
    },
    {
        "name": "WMIC Reconnaissance",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": wmic_recon,
        "severity": "Medium",
        "mitre": "T1047, T1082, T1057, T1518",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_wmic_recon.yml",
    },
    {
        "name": "SC.EXE Service Create with binPath",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": sc_service_create_binpath,
        "severity": "High",
        "mitre": "T1543.003",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_sc_service_create.yml",
    },
    {
        "name": "LOLBin Spawned by Microsoft Office Application",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": lolbin_parent_office,
        "severity": "High",
        "mitre": "T1204.002, T1566.001",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_office_spawn_susp_child.yml (LOLBin subset)",
    },

# =========================================================
#   RULES : Sysmon persistence 
# =========================================================

    {
        "name": "Registry Persistence via Run Keys (reg.exe)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_add_run_key,
        "severity": "High",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_registry_add_run_key.yml",
    },
    {
        "name": "Registry Persistence via Run Keys (any writer)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_startup_hkcu,
        "severity": "High",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_registry_add_run_key.yml (extended to PowerShell)",
    },
    {
        "name": "Winlogon Helper DLL Hijack Attempt",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_winlogon_helper_hijack,
        "severity": "High",
        "mitre": "T1547.004",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_reg_persistence_winlogon.yml",
    },
    {
        "name": "Image File Execution Options Hijack",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_ifeo_hijack,
        "severity": "High",
        "mitre": "T1546.012, T1183",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_reg_image_file_execution_options.yml",
    },
    {
        "name": "AppInit DLL Persistence",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_appinit_dlls_modification,
        "severity": "High",
        "mitre": "T1546.010",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_reg_appinit_dlls.yml",
    },
    {
        "name": "UAC Bypass via Fodhelper / Ms-Settings Registry",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_uac_bypass_fodhelper,
        "severity": "High",
        "mitre": "T1548.002",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_reg_uac_bypass_fodhelper.yml",
    },
    {
        "name": "Scheduled Task Creation Via Schtasks.EXE",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": schtasks_create,
        "severity": "Medium",
        "mitre": "T1053.005",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_schtasks_creation.yml",
    },
    {
        "name": "Scheduled Task Created To Run As SYSTEM",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": schtasks_create_as_system,
        "severity": "High",
        "mitre": "T1053.005, T1068",
        "killchain": "Privilege Escalation",
        "sigma_source": " proc_creation_win_schtasks_ru_system.yml",
    },
    {
        "name": "Scheduled Task Modification Via Schtasks.EXE",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": schtasks_change,
        "severity": "Medium",
        "mitre": "T1053.005",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_schtasks_change.yml",
    },
    {
        "name": "SC.EXE Service Creation with Suspicious binPath",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": sc_create_susp_binpath,
        "severity": "High",
        "mitre": "T1543.003",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_sc_create_binpath_susp_paths.yml",
    },
    {
        "name": "Service Created by Suspicious Parent Process",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": service_created_by_susp_parent,
        "severity": "High",
        "mitre": "T1543.003",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_new_service_creation.yml",
    },
    {
        "name": "File Written to Startup Folder for Persistence",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": startup_folder_persistence,
        "severity": "High",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_startup_folder_persistence.yml",
    },
    {
        "name": "AT.EXE Command Scheduling (Legacy)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": at_command_scheduling,
        "severity": "Medium",
        "mitre": "T1053.002",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_at_command.yml",
    },
    {
        "name": "BCDEdit Boot Configuration Tampering (Ransomware Precursor)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": bcdedit_boot_tampering,
        "severity": "Critical",
        "mitre": "T1490",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_bcdedit_boot_conf_tamper.yml",
    },
    {
        "name": "VSSAdmin Delete Shadow Copies (Ransomware Precursor)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": vssadmin_shadow_copy_delete,
        "severity": "Critical",
        "mitre": "T1490",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_vssadmin_delete_shadow_copies.yml",
    },
    {
        "name": "WMIC Shadow Copy Deletion",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": wmic_shadowcopy_delete,
        "severity": "Critical",
        "mitre": "T1490, T1047",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_wmic_shadow_copy_delete.yml",
    },
    {
        "name": "Wevtutil Clear Event Logs",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": wevtutil_clear_logs,
        "severity": "High",
        "mitre": "T1070.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_wevtutil_clear_logs.yml",
    },
    {
        "name": "Net.EXE Local User or Group Added",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": net_user_add,
        "severity": "Medium",
        "mitre": "T1136.001",
        "killchain": "Installation",
        "sigma_source": " proc_creation_win_net_user_add.yml",
    },
    {
        "name": "Net.EXE Add User to Local Administrators",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": net_localgroup_admin_add,
        "severity": "High",
        "mitre": "T1136.001, T1078.003",
        "killchain": "Privilege Escalation",
        "sigma_source": " proc_creation_win_net_localgroup_admin_add.yml",
    },
    {
        "name": "Netsh Firewall Disabled",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": netsh_firewall_disable,
        "severity": "High",
        "mitre": "T1562.004",
        "killchain": "Defense Evasion",
        "sigma_source": "proc_creation_win_netsh_firewall_disable.yml",
    },
    {
        "name": "Netsh Firewall Rule Added",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": netsh_firewall_add_rule,
        "severity": "Medium",
        "mitre": "T1562.004",
        "killchain": "Defense Evasion",
        "sigma_source": "proc_creation_win_netsh_firewall_add_rule.yml",
    },

# =========================================================
#   RULES : Sysmon credential access
# =========================================================

{
        "name": "Mimikatz Command Line",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": mimikatz_command_line,
        "severity": "Critical",
        "mitre": "T1003.001, T1003.002, T1558",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_mimikatz_command_line.yml",
    },
    {
        "name": "ProcDump LSASS Dump",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": procdump_lsass_dump,
        "severity": "Critical",
        "mitre": "T1003.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_lsass_access_via_procdump.yml",
    },
    {
        "name": "LSASS Dump via Comsvcs.dll MiniDump (rundll32)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": comsvcs_minidump,
        "severity": "Critical",
        "mitre": "T1003.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_lsass_dump_comsvcs.yml",
    },
    {
        "name": "Registry Hive Dump (SAM/SYSTEM/SECURITY)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_dump_sam_hive,
        "severity": "Critical",
        "mitre": "T1003.002, T1003.004, T1003.005",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_reg_dump_sam.yml",
    },
    {
        "name": "NTDS.dit Export via NTDSUtil",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ntdsutil_ntds_dit_export,
        "severity": "Critical",
        "mitre": "T1003.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_ntdsutil_ntds_dit_export.yml",
    },
    {
        "name": "LSASS Dump via Suspicious Tool",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": lsass_dump_via_susp_tool,
        "severity": "Critical",
        "mitre": "T1003.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_lsass_dump_susp_tools.yml",
    },
    {
        "name": "PowerShell Get-Credential / PSCredential Usage",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_get_credential,
        "severity": "Medium",
        "mitre": "T1056.001, T1552",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_powershell_get_credential.yml",
    },
    {
        "name": "PowerShell ConvertTo-SecureString With Plaintext Password",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_convertto_securestring_plaintext,
        "severity": "High",
        "mitre": "T1552.001, T1078",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_powershell_convertto_securestring_plaintext.yml",
    },
    {
        "name": "Findstr Searching for Credentials",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": findstr_credential_search,
        "severity": "High",
        "mitre": "T1552.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_findstr_lsass.yml",
    },
    {
        "name": "DPAPI Master Key Access",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": dpapi_masterkey_access,
        "severity": "High",
        "mitre": "T1555.003, T1552.004",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_dpapi_masterkey_backup.yml",
    },
    {
        "name": "Registry Query on Credential Storage Keys",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": reg_query_credentials,
        "severity": "Medium",
        "mitre": "T1552.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_reg_query_credentials.yml",
    },
    {
        "name": "Credential Manager Enumeration (vaultcmd / cmdkey)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": credential_manager_dump,
        "severity": "Medium",
        "mitre": "T1555.004",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_susp_credential_manager.yml",
    },
    {
        "name": "Rundll32 KeyMgr - Stored Credentials Viewer",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": rundll_keymgr,
        "severity": "High",
        "mitre": "T1555.004",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_rundll32_keymgr.yml",
    },
    {
        "name": "Whoami Privilege Enumeration",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": whoami_priv,
        "severity": "Low",
        "mitre": "T1033, T1069",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_whoami_priv.yml",
    },
    {
        "name": "Whoami Spawned by Suspicious Parent",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": whoami_susp_parent,
        "severity": "High",
        "mitre": "T1033",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_whoami_susp_parent.yml",
    },

# =========================================================
#   RULES : Sysmon Defense Evasion
# =========================================================

  {
        "name": "Process Execution From Suspicious Folder",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": suspicious_execution_path,
        "severity": "Medium",
        "mitre": "T1036, T1105",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_execution_path.yml",
    },
    {
        "name": "Svchost.exe with Non-services.exe Parent",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": susp_svchost_parent,
        "severity": "High",
        "mitre": "T1036.005",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_svchost.yml",
    },
    {
        "name": "System Binary Spawned from Non-legit Parent (Renamed Binary Heuristic)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": renamed_system_binary,
        "severity": "High",
        "mitre": "T1036.003",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_renamed_binary.yml (adapted - ParentImage heuristic only)",
    },
    {
        "name": "Path Traversal Pattern in CommandLine",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": path_traversal_in_commandline,
        "severity": "Medium",
        "mitre": "T1036",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_use_of_dot_dot.yml",
    },
    {
        "name": "Deceptive Double Extension in Image Path",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": deceptive_double_extension,
        "severity": "High",
        "mitre": "T1036.007",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_double_extension.yml",
    },
    {
        "name": "PowerShell Encoded Command Short Flag",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": powershell_encoded_short_flag,
        "severity": "High",
        "mitre": "T1027, T1059.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_encoded.yml",
    },
    {
        "name": "Environment Variable Obfuscation in Shell",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": powershell_env_obfuscation,
        "severity": "Medium",
        "mitre": "T1027, T1059",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_environ_variable.yml",
    },
    {
        "name": "PowerShell Reversed String Obfuscation",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": powershell_reversed_string,
        "severity": "Medium",
        "mitre": "T1027, T1140",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_powershell_reversed_string.yml",
    },
    {
        "name": "TaskKill Targeting AV/EDR Process",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": taskkill_av,
        "severity": "High",
        "mitre": "T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_taskkill.yml",
    },
    {
        "name": "IIS Service Reset / Stop",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": iisreset_stop,
        "severity": "Medium",
        "mitre": "T1489",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_iisreset.yml",
    },
    {
        "name": "TaskManager With Suspicious Parent (T1055)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": taskmgr_susp_parent,
        "severity": "Medium",
        "mitre": "T1036, T1055",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_taskmgr_parent.yml",
    },
    {
        "name": "Executable File Deletion from Shell",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": file_deletion_of_executable,
        "severity": "Medium",
        "mitre": "T1070.004",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_file_deletion.yml",
    },
    {
        "name": "Ping Sleep Primitive Then File Deletion",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ping_then_delete,
        "severity": "High",
        "mitre": "T1070.004, T1497.003",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_ping_delete.yml",
    },
    {
        "name": "Security Service Stop (Net/Sc)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": net_stop_security_service,
        "severity": "High",
        "mitre": "T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_service_stop.yml",
    },
    {
        "name": "SC.EXE Stop or Disable Service",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": sc_stop_or_disable_service,
        "severity": "Medium",
        "mitre": "T1562.001, T1489",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_sc_stop_service.yml",
    },
    {
        "name": "Sleep Primitive via Choice or Timeout (Sandbox Evasion)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": choice_or_timeout_pause,
        "severity": "Low",
        "mitre": "T1497.003",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_choice_pause.yml",
    },
    {
        "name": "Attrib Hiding Files (+h +s +r)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": attrib_hidden_system,
        "severity": "Medium",
        "mitre": "T1564.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_attrib_hidden.yml",
    },
    {
        "name": "PowerShell Execution Policy Env Variable Bypass",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": ps_env_bypass_variables,
        "severity": "Medium",
        "mitre": "T1562.001, T1059.001",
        "killchain": "Defense Evasion",
        "sigma_source": "proc_creation_win_susp_powershell_env_execution_bypass.yml",
    },
    {
        "name": "Cipher.EXE Free Space Wipe (Anti-Forensics)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": cipher_wipe_free_space,
        "severity": "High",
        "mitre": "T1070.004",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_cipher_wipe.yml",
    },
    {
        "name": "Takeown / Icacls Ownership + Everyone Full Access Chain",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": takeown_and_icacls_chain,
        "severity": "Medium",
        "mitre": "T1222.001",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_takeown_and_icacls.yml",
    },
    {
        "name": "Executable Direct From Root Of Drive (C:\\)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": process_from_root_c,
        "severity": "Medium",
        "mitre": "T1036, T1105",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_process_execution_from_root.yml",
    },
    {
        "name": "CMD.EXE With Pipes / Redirects Invoking PowerShell",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": cmd_with_pipes_and_output_redirect,
        "severity": "Medium",
        "mitre": "T1059.003, T1027",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_susp_cmd_pipe_encoded.yml",
    },
    {
        "name": "Rundll32 Executed With No Arguments (Beacon Spawn)",
        "file": "Sysmon_ProcessCreation.csv",
        "logic": rundll32_no_arguments,
        "severity": "High",
        "mitre": "T1218.011, T1055",
        "killchain": "Defense Evasion",
        "sigma_source": " proc_creation_win_rundll32_no_arguments.yml",
    },

# =========================================================
#   RULES : Sysmon Network
# =========================================================

{
        "name": "Communication To Malware Callback Ports",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": malware_callback_port,
        "severity": "High",
        "mitre": "T1571",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_susp_malware_callback_port.yml (Initiated column absent, assumed outbound)",
    },
    {
        "name": "Communication To Uncommon Destination Ports (8080/8888)",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": uncommon_callback_port,
        "severity": "Medium",
        "mitre": "T1571",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_susp_malware_callback_ports_uncommon.yml (Initiated dropped)",
    },
    {
        "name": "Certutil Initiated Network Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": certutil_network_connection,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_certutil_initiated_connection.yml",
    },
    {
        "name": "Suspicious Outbound SMTP Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": outbound_smtp,
        "severity": "Medium",
        "mitre": "T1048.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_susp_outbound_smtp_connections.yml",
    },
    {
        "name": "Uncommon Outbound Kerberos Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": outbound_kerberos,
        "severity": "Medium",
        "mitre": "T1558, T1550.003",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_susp_outbound_kerberos_connection.yml",
    },
    {
        "name": "Potential Remote PowerShell Session (WinRM 5985/5986)",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": outbound_winrm_powershell,
        "severity": "High",
        "mitre": "T1021.006, T1059.001",
        "killchain": "Lateral Movement",
        "sigma_source": " net_connection_win_susp_remote_powershell_session.yml (SourceIsIpv6 filter dropped)",
    },
    {
        "name": "Outbound RDP From Non-Standard Client",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": rdp_outbound_uncommon,
        "severity": "High",
        "mitre": "T1021.001",
        "killchain": "Lateral Movement",
        "sigma_source": " net_connection_win_rdp_outbound_over_non_standard_tools.yml",
    },
    {
        "name": "Notepad.EXE Network Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": notepad_network_connection,
        "severity": "High",
        "mitre": "T1105, T1055",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_notepad.yml",
    },
    {
        "name": "Mobsync.EXE Suspicious Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": mobsync_uncommon_connection,
        "severity": "Medium",
        "mitre": "T1055, T1218",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_susp_outbound_mobsync_connection.yml",
    },
    {
        "name": "Outbound Network Connection Initiated By Script Interpreter",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": script_interpreter_outbound,
        "severity": "High",
        "mitre": "T1105, T1059.005",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_wscript_cscript_outbound_connection.yml",
    },
    {
        "name": "Network Connection Initiated By Regsvr32.EXE",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": regsvr32_network,
        "severity": "Medium",
        "mitre": "T1218.010, T1559.001",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_regsvr32_network_activity.yml",
    },
    {
        "name": "Rundll32 Internet Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": rundll32_network,
        "severity": "Medium",
        "mitre": "T1218.011",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_rundll32_net_connections.yml (ParentImage filter dropped)",
    },
    {
        "name": "Network Connection Initiated Via Finger.EXE",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": finger_network,
        "severity": "High",
        "mitre": "T1071.004, T1059.003",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_finger.yml",
    },
    {
        "name": "Python.EXE Non-Local Network From User Path",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": python_network,
        "severity": "Medium",
        "mitre": "T1105, T1059.006",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_python.yml",
    },
    {
        "name": "WUAUCLT.EXE Suspicious Network Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": wuauclt_network,
        "severity": "High",
        "mitre": "T1218",
        "killchain": "Defense Evasion",
        "sigma_source": " net_connection_win_wuauclt_network_connection.yml",
    },
    {
        "name": "Office Application Outbound to Non-Local IP",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": office_outbound_non_local,
        "severity": "High",
        "mitre": "T1204.002, T1566.001",
        "killchain": "Delivery",
        "sigma_source": " net_connection_win_office_outbound_non_local_ip.yml",
    },
    {
        "name": "Network Connection to Ngrok Tunneling Service",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": ngrok_domain,
        "severity": "High",
        "mitre": "T1567, T1572, T1102",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_ngrok.yml",
    },
    {
        "name": "Network Connection to Mega.nz",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": mega_nz_domain,
        "severity": "Low",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": "net_connection_win_domain_mega_nz.yml",
    },
    {
        "name": "Dropbox API Usage From Non-Dropbox Process",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": dropbox_api_from_non_dropbox,
        "severity": "High",
        "mitre": "T1105, T1567.002",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_dropbox_api.yml",
    },
    {
        "name": "Network Connection to LocalToNet Tunnel Service",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": localtonet_tunnel,
        "severity": "High",
        "mitre": "T1572, T1102",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_localtonet_tunnel.yml",
    },
    {
        "name": "Cloudflared Tunnel Domain",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": cloudflared_tunnel,
        "severity": "High",
        "mitre": "T1572, T1102",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_cloudflared_communication.yml",
    },
    {
        "name": "Microsoft Dev Tunnel Communication",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": devtunnel_ms,
        "severity": "Medium",
        "mitre": "T1572, T1102",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_devtunnels.yml",
    },
    {
        "name": "Portmap Reverse Proxy Communication",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": portmap_io,
        "severity": "High",
        "mitre": "T1090.002",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_portmap.yml",
    },
    {
        "name": "External IP Lookup Service Query",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": ip_lookup_service,
        "severity": "Medium",
        "mitre": "T1016",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_domain_external_ip_lookup.yml",
    },
    {
        "name": "Crypto Mining Pool Communication",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": crypto_mining_pool,
        "severity": "High",
        "mitre": "T1496",
        "killchain": "Actions on Objectives",
        "sigma_source": " net_connection_win_domain_crypto_mining_pools.yml",
    },
    {
        "name": "Telegram API Usage From Non-Browser / Non-Telegram Process",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": telegram_api_non_browser,
        "severity": "High",
        "mitre": "T1102, T1567",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_telegram_api_non_browser_access.yml",
    },
    {
        "name": "Google APIs Access From Non-Browser Process",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": google_api_non_browser,
        "severity": "Medium",
        "mitre": "T1102, T1567.002",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_google_api_non_browser_access.yml",
    },

    {
        "name": "Notion API Suspicious Communication",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": notion_api_susp,
        "severity": "Medium",
        "mitre": "T1102",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_notion_api_susp_communication.yml",
    },

    {
        "name": "Dead Drop Resolver (Paste Service) Access from Non-Browser",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": dead_drop_resolver,
        "severity": "High",
        "mitre": "T1102.001",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_domain_dead_drop_resolvers.yml",
    },

    {
        "name": "File Sharing Domain Access From Suspicious Folder",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": file_sharing_from_susp_folder,
        "severity": "High",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": "net_connection_win_susp_file_sharing_domains_susp_folders.yml",
    },

    {
        "name": "Tor Network Ports (9001/9030/9050/9051)",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": tor_ports_connection,
        "severity": "High",
        "mitre": "T1090.003",
        "killchain": "Command & Control",
    },

    {
        "name": "Executable From Temp/Public/ProgramData Initiating Network Connection",
        "file": "Sysmon_NetworkConnections.csv",
        "logic": binary_from_appdata_temp,
        "severity": "High",
        "mitre": "T1071, T1105",
        "killchain": "Command & Control",
        "sigma_source": " net_connection_win_susp_initiated_uncommon_or_suspicious_locations.yml",
    },

# =========================================================
#   RULES : Sysmon DNS 
# =========================================================

{
        "name": "DNS Query for Anonfiles.com Domain",
        "file": "Sysmon_DNSQueries.csv",
        "logic": anonfiles_dns,
        "severity": "High",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": "dns_query_win_anonymfiles_com.yml",
    },
    {
        "name": "AppX Package Installation Attempts Via AppInstaller.EXE",
        "file": "Sysmon_DNSQueries.csv",
        "logic": appinstaller_dns,
        "severity": "Medium",
        "mitre": "T1105",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_appinstaller.yml",
    },
    {
        "name": "Cloudflared Tunnels Related DNS Requests",
        "file": "Sysmon_DNSQueries.csv",
        "logic": cloudflared_dns,
        "severity": "Medium",
        "mitre": "T1071.001, T1572",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_cloudflared_communication.yml",
    },
    {
        "name": "DNS Query To Common Malware Hosting and Shortener Services",
        "file": "Sysmon_DNSQueries.csv",
        "logic": malware_hosting_and_shorteners,
        "severity": "Medium",
        "mitre": "T1071.004",
        "killchain": "Command & Control",
        "sigma_source": " dns_query_win_common_malware_hosting_services.yml",
    },
    {
        "name": "DNS Query To Devtunnels Domain",
        "file": "Sysmon_DNSQueries.csv",
        "logic": devtunnels_dns,
        "severity": "Medium",
        "mitre": "T1071.001, T1572",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_devtunnels_communication.yml",
    },
    {
        "name": "DNS Server Discovery Via LDAP Query",
        "file": "Sysmon_DNSQueries.csv",
        "logic": dns_server_discovery_via_ldap,
        "severity": "Low",
        "mitre": "T1482",
        "killchain": "Actions on Objectives",
        "sigma_source": "dns_query_win_dns_server_discovery_via_ldap_query.yml",
    },
    {
        "name": "DNS Query To AzureWebsites.NET By Non-Browser Process",
        "file": "Sysmon_DNSQueries.csv",
        "logic": azurewebsites_by_non_browser,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_domain_azurewebsites.yml",
    },
    {
        "name": "DNS Query by Finger Utility",
        "file": "Sysmon_DNSQueries.csv",
        "logic": finger_dns,
        "severity": "High",
        "mitre": "T1071.004, T1059.003",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_finger.yml",
    },
    {
        "name": "Notepad++ Updater DNS Query to Uncommon Domains",
        "file": "Sysmon_DNSQueries.csv",
        "logic": gup_uncommon_domains,
        "severity": "Medium",
        "mitre": "T1195.002, T1557",
        "killchain": "Delivery",
        "sigma_source": "dns_query_win_gup_query_to_uncommon_domains.yml",
    },
    {
        "name": "DNS HybridConnectionManager Service Bus",
        "file": "Sysmon_DNSQueries.csv",
        "logic": hybridconnectionmgr_servicebus,
        "severity": "High",
        "mitre": "T1554",
        "killchain": "Installation",
        "sigma_source": "dns_query_win_hybridconnectionmgr_servicebus.yml",
    },
    {
        "name": "Kerberos Coercion via DNS Object SPN Spoofing",
        "file": "Sysmon_DNSQueries.csv",
        "logic": kerberos_coercion_dns,
        "severity": "High",
        "mitre": "T1557.001, T1187",
        "killchain": "Actions on Objectives",
        "sigma_source": "dns_query_win_kerberos_coercion_via_dns_object_spoofing.yml",
    },
    {
        "name": "Cobalt Strike DNS Beaconing",
        "file": "Sysmon_DNSQueries.csv",
        "logic": cobaltstrike_dns_beacon,
        "severity": "Critical",
        "mitre": "T1071.004",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_mal_cobaltstrike.yml",
    },
    {
        "name": "DNS Query To MEGA Hosting Website",
        "file": "Sysmon_DNSQueries.csv",
        "logic": mega_nz_dns,
        "severity": "Medium",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": "dns_query_win_mega_nz.yml",
    },
    {
        "name": "DNS Query Request To OneLaunch Update Service",
        "file": "Sysmon_DNSQueries.csv",
        "logic": onelaunch_dns,
        "severity": "Low",
        "mitre": "T1056",
        "killchain": "Actions on Objectives",
        "sigma_source": "dns_query_win_onelaunch_update_service.yml",
    },
    {
        "name": "DNS Query Request By QuickAssist.EXE",
        "file": "Sysmon_DNSQueries.csv",
        "logic": quickassist_dns,
        "severity": "Low",
        "mitre": "T1071.001, T1210",
        "killchain": "Lateral Movement",
        "sigma_source": "dns_query_win_quickassist.yml",
    },
    {
        "name": "DNS Query Request By Regsvr32.EXE",
        "file": "Sysmon_DNSQueries.csv",
        "logic": regsvr32_dns,
        "severity": "Medium",
        "mitre": "T1218.010, T1559.001",
        "killchain": "Defense Evasion",
        "sigma_source": " dns_query_win_regsvr32_dns_query.yml",
    },
    {
        "name": "DNS Query To Remote Access Software Domain From Non-Browser App",
        "file": "Sysmon_DNSQueries.csv",
        "logic": rat_domains_from_non_browser,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_remote_access_software_domains_non_browsers.yml",
    },
    {
        "name": "Suspicious DNS Query for IP Lookup Service APIs",
        "file": "Sysmon_DNSQueries.csv",
        "logic": ip_lookup_service_dns,
        "severity": "Medium",
        "mitre": "T1590, T1016",
        "killchain": "Reconnaissance",
        "sigma_source": "dns_query_win_susp_external_ip_lookup.yml",
    },
    {
        "name": "TeamViewer Domain Query By Non-TeamViewer Application",
        "file": "Sysmon_DNSQueries.csv",
        "logic": teamviewer_domain_by_non_teamviewer,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_teamviewer_domain_query_by_uncommon_app.yml",
    },
    {
        "name": "DNS Query for Tor .Onion Address",
        "file": "Sysmon_DNSQueries.csv",
        "logic": tor_onion_dns,
        "severity": "High",
        "mitre": "T1090.003",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_tor_onion_domain_query.yml",
    },

    {
        "name": "DNS Query To Ufile.io",
        "file": "Sysmon_DNSQueries.csv",
        "logic": ufile_io_dns,
        "severity": "Low",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": "dns_query_win_ufile_io_query.yml",
    },

    {
        "name": "DNS Query To Visual Studio Code Tunnels Domain",
        "file": "Sysmon_DNSQueries.csv",
        "logic": vscode_tunnel_dns,
        "severity": "Medium",
        "mitre": "T1071.001",
        "killchain": "Command & Control",
        "sigma_source": "dns_query_win_vscode_tunnel_communication.yml",
    },

# =========================================================
#   RULES : Sysmon Image Load 
# ========================================================= 
 

{
        "name": "Amsi.DLL Loaded Via LOLBIN Process",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": amsi_loaded_by_lolbin,
        "severity": "Medium",
        "mitre": "T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " image_load_dll_amsi_suspicious_process.yml",
    },
    {
        "name": "Suspicious Renamed Comsvcs DLL Loaded By Rundll32 (LSASS Dump)",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": comsvcs_renamed_by_rundll32,
        "severity": "High",
        "mitre": "T1003.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " image_load_dll_comsvcs_load_renamed_version_by_rundll32.yml",
    },
    {
        "name": "CredUI.DLL Loaded By Uncommon Process",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": credui_uncommon_process,
        "severity": "Medium",
        "mitre": "T1056.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " image_load_dll_credui_uncommon_process_load.yml (Image|endswith branch of selection)",
    },
    {
        "name": "Suspicious Unsigned Dbghelp/Dbgcore DLL Loaded",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": dbghelp_dbgcore_unsigned,
        "severity": "High",
        "mitre": "T1003.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " image_load_dll_dbghelp_dbgcore_unsigned_load.yml",
    },
    {
        "name": "Load Of RstrtMgr.DLL By A Suspicious Process (Pre-Ransomware)",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": rstrtmgr_susp_load,
        "severity": "High",
        "mitre": "T1486, T1685",
        "killchain": "Actions on Objectives",
        "sigma_source": " image_load_dll_rstrtmgr_suspicious_load.yml (ImageLoaded branch of selection_img)",
    },
    {
        "name": "Time Travel Debugging Utility Module Load",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": ttd_dll_loaded,
        "severity": "High",
        "mitre": "T1218, T1003.001",
        "killchain": "Defense Evasion",
        "sigma_source": " image_load_dll_tttracer_module_load.yml",
    },
    {
        "name": "Suspicious Volume Shadow Copy Vssapi.dll Load (Ransomware Precursor)",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": vssapi_susp_load,
        "severity": "High",
        "mitre": "T1490",
        "killchain": "Actions on Objectives",
        "sigma_source": " image_load_dll_vssapi_susp_load.yml",
    },
    {
        "name": "HackTool - SharpEvtMute DLL Load (Event Log Suppression)",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": sharpevtmute_load,
        "severity": "High",
        "mitre": "T1685.001, T1562.002",
        "killchain": "Defense Evasion",
        "sigma_source": " image_load_hktl_sharpevtmute.yml",
    },
    {
        "name": "Unsigned Image Loaded Into LSASS Process",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": lsass_unsigned_load,
        "severity": "Medium",
        "mitre": "T1003.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " image_load_lsass_unsigned_image_load.yml",
    },
    {
        "name": "DotNET Assembly DLL Loaded Via Office Application",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": office_dotnet_assembly,
        "severity": "Medium",
        "mitre": "T1204.002",
        "killchain": "Delivery",
        "sigma_source": " image_load_office_dotnet_assembly_dll_load.yml",
    },
    {
        "name": "CLR DLL Loaded Via Office Applications",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": office_clr_dll,
        "severity": "Medium",
        "mitre": "T1204.002",
        "killchain": "Delivery",
        "sigma_source": " image_load_office_dotnet_clr_dll_load.yml",
    },
    {
        "name": "GAC DLL Loaded Via Office Applications",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": office_gac_dll,
        "severity": "High",
        "mitre": "T1204.002",
        "killchain": "Delivery",
        "sigma_source": " image_load_office_dotnet_gac_dll_load.yml",
    },
    {
        "name": "PowerShell Core DLL Loaded Via Office Application",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": office_powershell_dll,
        "severity": "Medium",
        "mitre": "T1059.001, T1204.002",
        "killchain": "Delivery",
        "sigma_source": " image_load_office_powershell_dll_load.yml",
    },
    {
        "name": "Microsoft Excel Add-In (.xll) Loaded From Uncommon Location",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": excel_xll_from_susp_location,
        "severity": "Medium",
        "mitre": "T1204.002, T1137.006",
        "killchain": "Delivery",
        "sigma_source": " image_load_office_excel_xll_susp_load.yml",
    },
    {
        "name": "Remote DLL Load Via Rundll32.EXE (UNC path)",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": rundll32_remote_share_load,
        "severity": "Medium",
        "mitre": "T1218.011, T1204.002",
        "killchain": "Delivery",
        "sigma_source": " image_load_rundll32_remote_share_load.yml",
    },
    {
        "name": "WMI ActiveScriptEventConsumers Activity Via Scrcons.EXE DLL Load",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": scrcons_wmi_scriptconsumer,
        "severity": "Medium",
        "mitre": "T1546.003, T1047",
        "killchain": "Installation",
        "sigma_source": " image_load_scrcons_wmi_scripteventconsumer.yml",
    },
    {
        "name": "PowerShell Core DLL (System.Management.Automation) Loaded By Non-PowerShell",
        "file": "Sysmon_ImageLoaded.csv",
        "logic": pscore_dll_by_non_powershell,
        "severity": "Medium",
        "mitre": "T1059.001",
        "killchain": "Execution",
        "sigma_source": " image_load_dll_system_management_automation_susp_load.yml (ImageLoaded branch of selection)",
    },


# =========================================================
#   RULES : Sysmon Remote Thread 
# ========================================================= 

{
        "name": "CACTUSTORCH Remote Thread Creation (Script -> SysWOW64)",
        "file": "Sysmon_RemoteThread.csv",
        "logic": cactustorch_injection,
        "severity": "High",
        "mitre": "T1055.012, T1059.005, T1059.007",
        "killchain": "Defense Evasion",
        "sigma_source": " create_remote_thread_win_hktl_cactustorch.yml (StartModule null filter dropped)",
    },
    {
        "name": "Potential CobaltStrike Process Injection (StartAddress Signature)",
        "file": "Sysmon_RemoteThread.csv",
        "logic": cobalt_strike_injection,
        "severity": "Critical",
        "mitre": "T1055.001",
        "killchain": "Defense Evasion",
        "sigma_source": " create_remote_thread_win_hktl_cobaltstrike.yml",
    },
    {
        "name": "Remote Thread Created In KeePass.EXE",
        "file": "Sysmon_RemoteThread.csv",
        "logic": keepass_injection,
        "severity": "High",
        "mitre": "T1555.005",
        "killchain": "Actions on Objectives",
        "sigma_source": " create_remote_thread_win_keepass.yml",
    },
    {
        "name": "Remote Thread Creation In Mstsc From Suspicious Location",
        "file": "Sysmon_RemoteThread.csv",
        "logic": mstsc_injection_from_susp_location,
        "severity": "High",
        "mitre": "T1055, T1552",
        "killchain": "Actions on Objectives",
        "sigma_source": " create_remote_thread_win_mstsc_susp_location.yml",
    },
    {
        "name": "Credential Dumping Attempt Via PowerShell Remote Thread Into LSASS",
        "file": "Sysmon_RemoteThread.csv",
        "logic": powershell_injects_lsass,
        "severity": "Critical",
        "mitre": "T1003.001, T1055",
        "killchain": "Actions on Objectives",
        "sigma_source": " create_remote_thread_win_powershell_lsass.yml",
    },
    {
        "name": "Remote Thread Creation Via PowerShell In Uncommon Target",
        "file": "Sysmon_RemoteThread.csv",
        "logic": powershell_injects_susp_targets,
        "severity": "Medium",
        "mitre": "T1055, T1218.011, T1059.001",
        "killchain": "Defense Evasion",
        "sigma_source": " create_remote_thread_win_powershell_susp_targets.yml",
    },
    {
        "name": "Rare Remote Thread Creation By Uncommon Source Image (LOLBin Injector)",
        "file": "Sysmon_RemoteThread.csv",
        "logic": lolbin_source_injection,
        "severity": "High",
        "mitre": "T1055",
        "killchain": "Defense Evasion",
        "sigma_source": " create_remote_thread_win_susp_relevant_source_image.yml",
    },
    {
        "name": "Remote Thread Creation By Uncommon Source Image",
        "file": "Sysmon_RemoteThread.csv",
        "logic": uncommon_source_injection,
        "severity": "Medium",
        "mitre": "T1055",
        "killchain": "Defense Evasion",
        "sigma_source": " create_remote_thread_win_susp_uncommon_source_image.yml",
    },
    {
        "name": "Remote Thread Creation In Uncommon Target Image",
        "file": "Sysmon_RemoteThread.csv",
        "logic": uncommon_target_injection,
        "severity": "Medium",
        "mitre": "T1055.003",
        "killchain": "Defense Evasion",
        "sigma_source": " create_remote_thread_win_susp_uncommon_target_image.yml (StartFunction filters dropped)",
    },
    {
        "name": "Remote Thread Creation Via Ttdinject.exe Proxy",
        "file": "Sysmon_RemoteThread.csv",
        "logic": ttdinject_injection,
        "severity": "High",
        "mitre": "T1127",
        "killchain": "Defense Evasion",
        "sigma_source": " create_remote_thread_win_ttdinjec.yml",
    },

# =========================================================
#   RULES : Sysmon Registry
# ========================================================= 

 {
        "name": "PowerShell Payload In Registry Run Keys (event-based T1547.001)",
        "file": "Sysmon_Registry.csv",
        "logic": ps_in_run_keys,
        "severity": "High",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " registry_set_powershell_in_run_keys.yml",
    },
    {
        "name": "Common Autorun Keys Modification",
        "file": "Sysmon_Registry.csv",
        "logic": common_autorun_keys,
        "severity": "Medium",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " registry_set_asep_reg_keys_modification_common.yml",
    },
    {
        "name": "CurrentVersion Autorun Keys Modification",
        "file": "Sysmon_Registry.csv",
        "logic": currentversion_autoruns,
        "severity": "Medium",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " registry_set_asep_reg_keys_modification_currentversion.yml",
    },
    {
        "name": "Winlogon Notify Key Logon Persistence",
        "file": "Sysmon_Registry.csv",
        "logic": winlogon_notify_key,
        "severity": "High",
        "mitre": "T1547.004",
        "killchain": "Installation",
        "sigma_source": " registry_set_winlogon_notify_key.yml",
    },
    {
        "name": "AMSI Disabled via Registry Modification",
        "file": "Sysmon_Registry.csv",
        "logic": amsi_disabled_via_registry,
        "severity": "High",
        "mitre": "T1685, T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_amsi_disable.yml",
    },
    {
        "name": "Bypass UAC Using Event Viewer",
        "file": "Sysmon_Registry.csv",
        "logic": uac_bypass_eventviewer,
        "severity": "High",
        "mitre": "T1547.010, T1548.002",
        "killchain": "Privilege Escalation",
        "sigma_source": " registry_set_bypass_uac_using_eventviewer.yml",
    },
    {
        "name": "Bypass UAC Using DelegateExecute",
        "file": "Sysmon_Registry.csv",
        "logic": uac_bypass_delegateexecute,
        "severity": "High",
        "mitre": "T1548.002",
        "killchain": "Privilege Escalation",
        "sigma_source": " registry_set_bypass_uac_using_delegateexecute.yml",
    },
    {
        "name": "Bypass UAC Using SilentCleanup Task",
        "file": "Sysmon_Registry.csv",
        "logic": uac_bypass_silentcleanup,
        "severity": "High",
        "mitre": "T1548.002",
        "killchain": "Privilege Escalation",
        "sigma_source": " registry_set_bypass_uac_using_silentcleanup_task.yml",
    },
    {
        "name": "Default RDP Port Changed to Non-Standard Port",
        "file": "Sysmon_Registry.csv",
        "logic": rdp_port_changed,
        "severity": "High",
        "mitre": "T1547.010",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_change_rdp_port.yml",
    },
    {
        "name": "Registry Persistence Via Service in Safe Mode",
        "file": "Sysmon_Registry.csv",
        "logic": service_in_safe_mode,
        "severity": "High",
        "mitre": "T1564.001",
        "killchain": "Defense Evasion",
        "sigma_source": "registry_set_add_load_service_in_safe_mode.yml",
    },
    {
        "name": "Sysmon Driver Altitude Change (Detection Blinding)",
        "file": "Sysmon_Registry.csv",
        "logic": sysmon_altitude_change,
        "severity": "High",
        "mitre": "T1685, T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_change_sysmon_driver_altitude.yml",
    },
    {
        "name": "Application Shim Database Persistence",
        "file": "Sysmon_Registry.csv",
        "logic": shim_database_persistence,
        "severity": "Medium",
        "mitre": "T1546.011",
        "killchain": "Installation",
        "sigma_source": " registry_set_persistence_shim_database.yml",
    },
    {
        "name": "ScreenSaver Registry Key Set by Rundll32",
        "file": "Sysmon_Registry.csv",
        "logic": screensaver_registry_rundll32,
        "severity": "Medium",
        "mitre": "T1218.011, T1546.002",
        "killchain": "Installation",
        "sigma_source": " registry_set_scr_file_executed_by_rundll32.yml",
    },
    {
        "name": "Windows Defender Tampering via Registry Keys",
        "file": "Sysmon_Registry.csv",
        "logic": defender_tamper,
        "severity": "High",
        "mitre": "T1685, T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_windows_defender_tamper.yml",
    },
    {
        "name": "WDigest UseLogonCredential Enabled (Cleartext Cache)",
        "file": "Sysmon_Registry.csv",
        "logic": wdigest_uselogoncredential,
        "severity": "High",
        "mitre": "T1112, T1003.001",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_wdigest_enable_uselogoncredential.yml",
    },
    {
        "name": "Winevt Channel Access Permission Changed",
        "file": "Sysmon_Registry.csv",
        "logic": winevt_channel_access_change,
        "severity": "High",
        "mitre": "T1685.001, T1562.002",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_change_winevt_channelaccess.yml",
    },
    {
        "name": "Service Binary Pointing to Suspicious Folder",
        "file": "Sysmon_Registry.csv",
        "logic": service_binary_susp_folder,
        "severity": "High",
        "mitre": "T1112, T1543.003",
        "killchain": "Installation",
        "sigma_source": " registry_set_creation_service_susp_folder.yml",
    },
    {
        "name": "IFEO Debugger Persistence (Image File Execution Options)",
        "file": "Sysmon_Registry.csv",
        "logic": ifeo_debugger_persistence,
        "severity": "High",
        "mitre": "T1546.012",
        "killchain": "Installation",
        "sigma_source": " registry_set_ifeo_debugger_persistence.yml",
    },
    {
        "name": "LSA Protected Process Light Disabled",
        "file": "Sysmon_Registry.csv",
        "logic": lsa_ppl_disable,
        "severity": "High",
        "mitre": "T1112, T1562.001, T1003.001",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_lsa_disable_ppl.yml",
    },
    {
        "name": "UAC Fully Disabled via Registry",
        "file": "Sysmon_Registry.csv",
        "logic": uac_disable,
        "severity": "High",
        "mitre": "T1548.002",
        "killchain": "Privilege Escalation",
        "sigma_source": " registry_set_disable_uac_registry.yml",
    },
    {
        "name": "SmartScreen Disabled via Registry",
        "file": "Sysmon_Registry.csv",
        "logic": smart_screen_disable,
        "severity": "High",
        "mitre": "T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_disable_smart_screen.yml",
    },
    {
        "name": "Remote Desktop Enabled via Registry (fDenyTSConnections=0)",
        "file": "Sysmon_Registry.csv",
        "logic": rdp_enable,
        "severity": "High",
        "mitre": "T1021.001",
        "killchain": "Lateral Movement",
        "sigma_source": " registry_set_enable_rdp.yml",
    },
    {
        "name": "Windows Defender Exclusion Added",
        "file": "Sysmon_Registry.csv",
        "logic": defender_exclusion_added,
        "severity": "High",
        "mitre": "T1562.001",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_defender_exclusions.yml",
    },
    {
        "name": ".NET ETW Tracing Disabled",
        "file": "Sysmon_Registry.csv",
        "logic": dot_net_etw_tamper,
        "severity": "High",
        "mitre": "T1562.006",
        "killchain": "Defense Evasion",
        "sigma_source": " registry_set_dot_net_etw_tamper.yml",
    },
    {
        "name": "DSRM Admin Login Mode Enabled (AD Credential Access)",
        "file": "Sysmon_Registry.csv",
        "logic": dsrm_tampering,
        "severity": "High",
        "mitre": "T1552.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " registry_set_dsrm_tampering.yml",
    },
    {
        "name": "Event Log File Path Tampering via Registry",
        "file": "Sysmon_Registry.csv",
        "logic": evtx_file_key_tamper,
        "severity": "High",
        "mitre": "T1070.001",
        "killchain": "Defense Evasion",
        "sigma_source": "registry_set_evtx_file_key_tamper.yml",
    },

# =========================================================
#   RULES : Sysmon ads
# ========================================================= 

  {
        "name": "Hidden Executable In NTFS Alternate Data Stream",
        "file": "Sysmon_ADS.csv",
        "logic": ads_hidden_executable,
        "severity": "Medium",
        "mitre": "T1564.004",
        "killchain": "Defense Evasion",
        "sigma_source": "create_stream_hash_ads_executable.yml",
    },
    {
        "name": "HackTool IMPHASH In NTFS Alternate Data Stream",
        "file": "Sysmon_ADS.csv",
        "logic": ads_hacktool_hash,
        "severity": "Critical",
        "mitre": "T1564.004, T1003.001, T1068",
        "killchain": "Actions on Objectives",
        "sigma_source": "create_stream_hash_hktl_generic_download.yml",
    },
    {
        "name": "Regedit.EXE Exporting Registry Key To An Alternate Data Stream",
        "file": "Sysmon_ADS.csv",
        "logic": ads_regedit_export,
        "severity": "High",
        "mitre": "T1564.004",
        "killchain": "Defense Evasion",
        "sigma_source": "create_stream_hash_regedit_export_to_ads.yml",
    },

# =========================================================
#   RULES : Sysmon file delete
# =========================================================

{
        "name": "Backup Files Deleted (Ransomware Precursor)",
        "file": "Sysmon_FileDelete.csv",
        "logic": backup_files_deleted,
        "severity": "High",
        "mitre": "T1490",
        "killchain": "Actions on Objectives",
        "sigma_source": " file_delete_win_delete_backup_file.yml",
    },
    {
        "name": "EventLog EVTX File Deleted",
        "file": "Sysmon_FileDelete.csv",
        "logic": evtx_log_deleted,
        "severity": "High",
        "mitre": "T1070.001",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_event_log_files.yml",
    },
    {
        "name": "Exchange PowerShell Cmdlet History Deleted",
        "file": "Sysmon_FileDelete.csv",
        "logic": exchange_pslog_deleted,
        "severity": "High",
        "mitre": "T1070",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_exchange_powershell_logs.yml",
    },
    {
        "name": "IIS WebServer Access Logs Deleted",
        "file": "Sysmon_FileDelete.csv",
        "logic": iis_access_log_deleted,
        "severity": "Medium",
        "mitre": "T1070",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_iis_access_logs.yml",
    },
    {
        "name": "Process Deletion Of Its Own Executable",
        "file": "Sysmon_FileDelete.csv",
        "logic": process_deletes_own_image,
        "severity": "Medium",
        "mitre": "T1070.004",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_own_image.yml",
    },
    {
        "name": "PowerShell Console History Logs Deleted",
        "file": "Sysmon_FileDelete.csv",
        "logic": ps_history_deleted,
        "severity": "Medium",
        "mitre": "T1070",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_powershell_command_history.yml",
    },
    {
        "name": "Prefetch File Deleted",
        "file": "Sysmon_FileDelete.csv",
        "logic": prefetch_deleted,
        "severity": "High",
        "mitre": "T1070.004",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_prefetch.yml",
    },
    {
        "name": "TeamViewer Log File Deleted",
        "file": "Sysmon_FileDelete.csv",
        "logic": teamviewer_log_deleted,
        "severity": "Low",
        "mitre": "T1070.004",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_teamviewer_logs.yml",
    },
    {
        "name": "Tomcat WebServer Logs Deleted",
        "file": "Sysmon_FileDelete.csv",
        "logic": tomcat_log_deleted,
        "severity": "Medium",
        "mitre": "T1070",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_delete_tomcat_logs.yml",
    },
    {
        "name": "File Deleted Via Sysinternals SDelete",
        "file": "Sysmon_FileDelete.csv",
        "logic": sdelete_signature,
        "severity": "Medium",
        "mitre": "T1070.004",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_sysinternals_sdelete_file_deletion.yml",
    },
    {
        "name": "Unusual File Deletion by Dns.exe",
        "file": "Sysmon_FileDelete.csv",
        "logic": dns_exe_unusual_deletion,
        "severity": "High",
        "mitre": "T1133",
        "killchain": "Actions on Objectives",
        "sigma_source": "file_delete_win_unusual_deletion_by_dns_exe.yml",
    },
    {
        "name": "ADS Zone.Identifier Deleted By Uncommon Application",
        "file": "Sysmon_FileDelete.csv",
        "logic": zone_identifier_deleted_by_uncommon_app,
        "severity": "Medium",
        "mitre": "T1070.004, T1553.005",
        "killchain": "Defense Evasion",
        "sigma_source": " file_delete_win_zone_identifier_ads_uncommon.yml",
    },

# =========================================================
#   RULES : Exfiltration Tools
# =========================================================

{
        "name": "PUA - Rclone Execution (Cloud Exfiltration)",
        "file": "Exfiltration_Tools.csv",
        "logic": rclone_execution,
        "severity": "High",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_pua_rclone_execution.yml",
    },
    {
        "name": "Files Added To An Archive Using Rar.EXE",
        "file": "Exfiltration_Tools.csv",
        "logic": rar_compression,
        "severity": "Low",
        "mitre": "T1560.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_rar_compress_data.yml",
    },
    {
        "name": "Compress Data and Lock With Password Using 7-ZIP",
        "file": "Exfiltration_Tools.csv",
        "logic": sevenzip_password_compression,
        "severity": "Medium",
        "mitre": "T1560.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_7zip_password_compression.yml (Image branch of selection_img)",
    },
    {
        "name": "7Zip Compressing Dump Files (LSASS Dump Staging)",
        "file": "Exfiltration_Tools.csv",
        "logic": sevenzip_dmp_compression,
        "severity": "Medium",
        "mitre": "T1560.001, T1003.001",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_7zip_exfil_dmp_files.yml (Image branch of selection_img)",
    },
    {
        "name": "Email Exfiltration Via PowerShell",
        "file": "Exfiltration_Tools.csv",
        "logic": powershell_email_exfil,
        "severity": "High",
        "mitre": "T1114.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_powershell_email_exfil.yml",
    },
    {
        "name": "Curl File Upload To File Sharing Websites",
        "file": "Exfiltration_Tools.csv",
        "logic": curl_upload_to_sharing_domain,
        "severity": "High",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_curl_upload_file_sharing_websites.yml",
    },
    {
        "name": "Suspicious File Download From File Sharing Domain Via Curl.EXE",
        "file": "Exfiltration_Tools.csv",
        "logic": curl_download_from_sharing_domain,
        "severity": "High",
        "mitre": "T1105",
        "killchain": "Delivery",
        "sigma_source": " proc_creation_win_curl_download_susp_file_sharing_domains.yml",
    },
    {
        "name": "DNS Exfiltration and Tunneling Tools Execution",
        "file": "Exfiltration_Tools.csv",
        "logic": dns_exfiltration_tool,
        "severity": "High",
        "mitre": "T1048.001, T1071.004, T1132.001",
        "killchain": "Command & Control",
        "sigma_source": " proc_creation_win_dns_exfiltration_tools_execution.yml",
    },
    {
        "name": "LOLBAS Data Exfiltration by DataSvcUtil.exe",
        "file": "Exfiltration_Tools.csv",
        "logic": datasvcutil_exfil,
        "severity": "Medium",
        "mitre": "T1567",
        "killchain": "Actions on Objectives",
        "sigma_source": "proc_creation_win_lolbin_data_exfiltration_by_using_datasvcutil.yml",
    },
    {
        "name": "PUA - Restic Backup Tool Execution",
        "file": "Exfiltration_Tools.csv",
        "logic": restic_backup_execution,
        "severity": "High",
        "mitre": "T1048, T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_pua_restic.yml",
    },
    {
        "name": "Query.EXE Session Info Output to File",
        "file": "Exfiltration_Tools.csv",
        "logic": query_session_exfil,
        "severity": "Medium",
        "mitre": "T1033",
        "killchain": "Actions on Objectives",
        "sigma_source": " proc_creation_win_query_session_exfil.yml",
    },
    {
        "name": "AzCopy Exfiltration to Azure Blob Storage",
        "file": "Exfiltration_Tools.csv",
        "logic": azcopy_azure_blob_exfil,
        "severity": "Critical",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " anchored on CISA AA25-203A (Interlock Ransomware) + MITRE T1567.002",
    },
    {
        "name": "MegaSync / MEGAcmd Execution",
        "file": "Exfiltration_Tools.csv",
        "logic": megasync_execution,
        "severity": "High",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " anchored on CISA AA23-320A (BlackBasta) + AA23-075A (LockBit 3.0)",
    },
    {
        "name": "Robocopy Mirror From Staging Folder",
        "file": "Exfiltration_Tools.csv",
        "logic": robocopy_mirror_from_staging,
        "severity": "High",
        "mitre": "T1074.001",
        "killchain": "Actions on Objectives",
        "sigma_source": "anchored on CISA AA23-075A (LockBit) + AA23-158A (Cl0p) + MITRE T1074.001",
    },
    {
        "name": "S5cmd S3 Copy / Sync Exfiltration",
        "file": "Exfiltration_Tools.csv",
        "logic": s5cmd_s3_exfil,
        "severity": "High",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " anchored on Halcyon.ai Interlock report 2024 + MITRE T1567.002",
    },
    {
        "name": "Rclone Configured With Mega Cloud Backend",
        "file": "Exfiltration_Tools.csv",
        "logic": rclone_with_mega_backend,
        "severity": "Critical",
        "mitre": "T1567.002",
        "killchain": "Actions on Objectives",
        "sigma_source": "refinement of proc_creation_win_pua_rclone_execution.yml with Mega backend focus per LockBit/BlackBasta reports",
    },





# =========================================================
#   RULES : Event Log Service Install 
# =========================================================



  {
        "name": "PsExec Service Installation (T1569.002)",
        "file": "Service_Install_Events.csv",
        "logic": psexec_service_install,
        "severity": "Medium",
        "mitre": "T1569.002",
        "killchain": "Execution",
        "sigma_source": " win_system_service_install_sysinternals_psexec.yml (Message-based match, structured fields absent)",
    },
    {
        "name": "PAExec Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": paexec_service_install,
        "severity": "Medium",
        "mitre": "T1569.002",
        "killchain": "Execution",
        "sigma_source": " win_system_service_install_paexec.yml (Message-based match)",
    },
    {
        "name": "RemCom Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": remcom_service_install,
        "severity": "Medium",
        "mitre": "T1569.002",
        "killchain": "Execution",
        "sigma_source": " win_system_service_install_remcom.yml (Message-based match)",
    },
    {
        "name": "CSExec Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": csexec_service_install,
        "severity": "Medium",
        "mitre": "T1569.002",
        "killchain": "Execution",
        "sigma_source": " win_system_service_install_csexecsvc.yml (Message-based match)",
    },
    {
        "name": "smbexec.py Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": smbexec_service_install,
        "severity": "High",
        "mitre": "T1021.002, T1569.002",
        "killchain": "Lateral Movement",
        "sigma_source": " win_system_hack_smbexec.yml (Message-based match)",
    },
    {
        "name": "Cobalt Strike Service Installation Signatures",
        "file": "Service_Install_Events.csv",
        "logic": cobaltstrike_service_install,
        "severity": "Critical",
        "mitre": "T1021.002, T1543.003, T1569.002",
        "killchain": "Lateral Movement",
        "sigma_source": " win_system_cobaltstrike_service_installs.yml (base64offset selection4 dropped, others Message-matched)",
    },
    {
        "name": "PowerShell Script Installed As Service",
        "file": "Service_Install_Events.csv",
        "logic": powershell_installed_as_service,
        "severity": "High",
        "mitre": "T1569.002",
        "killchain": "Execution",
        "sigma_source": " win_system_powershell_script_installed_as_service.yml (Message-based match)",
    },
    {
        "name": "Service Installation in Suspicious Folder",
        "file": "Service_Install_Events.csv",
        "logic": service_install_in_suspicious_folder,
        "severity": "Medium",
        "mitre": "T1543.003",
        "killchain": "Installation",
        "sigma_source": " win_system_susp_service_installation_folder.yml (Message-based match)",
    },
    {
        "name": "Service Installation With Suspicious Folder Pattern (Short Name in Root or ProgramData)",
        "file": "Service_Install_Events.csv",
        "logic": service_install_susp_folder_pattern,
        "severity": "High",
        "mitre": "T1543.003",
        "killchain": "Installation",
        "sigma_source": " win_system_susp_service_installation_folder_pattern.yml (Message-based match)",
    },
    {
        "name": "Suspicious Service Installation Script (Interpreter in Service)",
        "file": "Service_Install_Events.csv",
        "logic": service_install_susp_script,
        "severity": "High",
        "mitre": "T1543.003, T1059",
        "killchain": "Installation",
        "sigma_source": " win_system_susp_service_installation_script.yml (Message-based match)",
    },
    {
        "name": "Uncommon Service Installation Image Path (Named Pipe / Public / Encoded)",
        "file": "Service_Install_Events.csv",
        "logic": service_install_uncommon_path,
        "severity": "Medium",
        "mitre": "T1543.003, T1027",
        "killchain": "Installation",
        "sigma_source": " win_system_service_install_uncommon.yml (Message-based match)",
    },
    {
        "name": "Suspicious Service Installation (Multiple Threat Markers)",
        "file": "Service_Install_Events.csv",
        "logic": service_install_suspicious_markers,
        "severity": "High",
        "mitre": "T1543.003, T1059.001",
        "killchain": "Installation",
        "sigma_source": " win_system_service_install_susp.yml (Message-based match)",
    },
    {
        "name": "HackTool Service Registration",
        "file": "Service_Install_Events.csv",
        "logic": service_install_hacktool,
        "severity": "High",
        "mitre": "T1569.002",
        "killchain": "Execution",
        "sigma_source": " win_system_service_install_hacktools.yml (EID 7036 branch dropped - only 7045 in CSV)",
    },
    {
        "name": "Credential Dumping Tools Service Execution",
        "file": "Service_Install_Events.csv",
        "logic": credential_dumper_service,
        "severity": "Critical",
        "mitre": "T1003, T1569.002",
        "killchain": "Actions on Objectives",
        "sigma_source": " win_system_mal_creddumper.yml (Message-based match)",
    },
    {
        "name": "Moriya Rootkit Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": moriya_rootkit_service,
        "severity": "Critical",
        "mitre": "T1543.003",
        "killchain": "Installation",
        "sigma_source": " win_system_moriya_rootkit.yml",
    },
    {
        "name": "KrbRelayUp Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": krbrelayup_service,
        "severity": "High",
        "mitre": "T1543",
        "killchain": "Privilege Escalation",
        "sigma_source": " win_system_krbrelayup_service_installation.yml",
    },
    {
        "name": "Meterpreter / Cobalt Strike Getsystem via Service",
        "file": "Service_Install_Events.csv",
        "logic": meterpreter_getsystem_service,
        "severity": "High",
        "mitre": "T1134.001, T1134.002",
        "killchain": "Privilege Escalation",
        "sigma_source": " win_system_meterpreter_or_cobaltstrike_getsystem_service_installation.yml (Message-based match)",
    },
    {
        "name": "AnyDesk Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": anydesk_service_install,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " win_system_service_install_anydesk.yml (Message-based match)",
    },
    {
        "name": "MeshAgent Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": mesh_agent_service_install,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " win_system_service_install_mesh_agent.yml (Message-based match)",
    },
    {
        "name": "NetSupport Manager Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": netsupport_manager_service_install,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " win_system_service_install_netsupport_manager.yml (Message-based match)",
    },
    {
        "name": "Remote Utilities (rutserv) Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": remote_utilities_service_install,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " win_system_service_install_remote_utilities.yml (Message-based match)",
    },
    {
        "name": "TacticalRMM Agent Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": tacticalrmm_service_install,
        "severity": "Medium",
        "mitre": "T1219.002",
        "killchain": "Command & Control",
        "sigma_source": " win_system_service_install_tacticalrmm.yml (Message-based match)",
    },
    {
        "name": "RTCore64 Vulnerable Driver Service Installation (BYOVD)",
        "file": "Service_Install_Events.csv",
        "logic": rtcore64_service_install,
        "severity": "High",
        "mitre": "T1068, T1543.003",
        "killchain": "Privilege Escalation",
        "sigma_source": " win_system_susp_rtcore64_service_install.yml",
    },
    {
        "name": "Sliver C2 Default Service Installation",
        "file": "Service_Install_Events.csv",
        "logic": sliver_c2_service_install,
        "severity": "High",
        "mitre": "T1543.003, T1569.002",
        "killchain": "Installation",
        "sigma_source": " win_system_service_install_sliver.yml",
    },
    {
        "name": "TAP Driver Installation (VPN Tunneling)",
        "file": "Service_Install_Events.csv",
        "logic": tap_driver_install,
        "severity": "Medium",
        "mitre": "T1048",
        "killchain": "Exfiltration",
        "sigma_source": "win_system_service_install_tap_driver.yml",
    },


# =========================================================
#   RULES : Event Log Scheduled Tasks
# =========================================================

    {
        "name": "Suspicious Scheduled Task Creation (Path + LOLBin Command)",
        "file": "Scheduled_Task_Events.csv",
        "logic": suspicious_scheduled_task_creation,
        "severity": "High",
        "mitre": "T1053.005",
        "killchain": "Installation",
        "sigma_source": " win_security_susp_scheduled_task_creation.yml ",
    },
    {
        "name": "Suspicious Scheduled Task Update (Path + LOLBin Command)",
        "file": "Scheduled_Task_Events.csv",
        "logic": suspicious_scheduled_task_update,
        "severity": "High",
        "mitre": "T1053.005",
        "killchain": "Installation",
        "sigma_source": " win_security_susp_scheduled_task_update.yml (EID 4702 not in CSV, logic preserved for future)",
    },
    {
        "name": "Important Scheduled Task Deleted or Disabled",
        "file": "Scheduled_Task_Events.csv",
        "logic": important_task_deleted_or_disabled,
        "severity": "High",
        "mitre": "T1053.005, T1489, T1490",
        "killchain": "Defense Evasion",
        "sigma_source": " win_security_susp_scheduled_task_delete_or_disable.yml (EID 4699/4701 not in CSV, logic preserved for future)",
    },
    {
        "name": "Scheduled Task With Encoded PowerShell Command",
        "file": "Scheduled_Task_Events.csv",
        "logic": scheduled_task_with_encoded_powershell,
        "severity": "Critical",
        "mitre": "T1053.005, T1027, T1059.001",
        "killchain": "Installation",
        "sigma_source": " MITRE T1027+T1059.001 mapping over EID 4698 scope",
    },
    {
        "name": "Scheduled Task Requesting SYSTEM Runas Context",
        "file": "Scheduled_Task_Events.csv",
        "logic": scheduled_task_runs_as_system,
        "severity": "High",
        "mitre": "T1053.005, T1068",
        "killchain": "Privilege Escalation",
        "sigma_source": "  MITRE T1068 - schtasks /RU SYSTEM pattern from CISA AA23-075A (LockBit)",
    },
    {
        "name": "Scheduled Task Named After Adversary Framework (Cobalt/Empire/Meterpreter)",
        "file": "Scheduled_Task_Events.csv",
        "logic": scheduled_task_with_adversary_framework_name,
        "severity": "Critical",
        "mitre": "T1053.005",
        "killchain": "Installation",
        "sigma_source": " MITRE Software S0154/S0378/S0658 framework signatures",
    },
    {
        "name": "Scheduled Task With HTTP(S) URL in Command",
        "file": "Scheduled_Task_Events.csv",
        "logic": scheduled_task_download_command,
        "severity": "High",
        "mitre": "T1053.005, T1105",
        "killchain": "Command & Control",
        "sigma_source": " MITRE T1105 mapping over Scheduled Task Actions XML",
    },
    {
        "name": "Scheduled Task With Logon Trigger + Binary In Temp ",
        "file": "Scheduled_Task_Events.csv",
        "logic": scheduled_task_with_logon_trigger_and_binary_in_temp,
        "severity": "High",
        "mitre": "T1053.005, T1547",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547 + T1053.005 combination pattern",
    },

    
# =========================================================
#   RULES : Event wmi persistence
# =========================================================


    {
        "name": "WMI Consumer With PowerShell Download Cradle (DownloadString/DownloadFile)",
        "file": "WMI_CommandLineConsumers.csv",
        "logic": wmi_consumer_downloadstring_combo,
        "severity": "Critical",
        "mitre": "T1546.003, T1105, T1059.001",
        "killchain": "Installation",
        "sigma_source": " sysmon_wmi_susp_scripting.yml (Destination -> CommandLineTemplate field mapping)",
    },
    {
        "name": "WMI Consumer With Suspicious PowerShell/WSH Scripting Flags",
        "file": "WMI_CommandLineConsumers.csv",
        "logic": wmi_consumer_susp_scripting,
        "severity": "High",
        "mitre": "T1546.003, T1059.001, T1059.005",
        "killchain": "Installation",
        "sigma_source": " sysmon_wmi_susp_scripting.yml (Destination -> CommandLineTemplate field mapping)",
    },
    {
        "name": "WMI Consumer Executes LOLBin (powershell/cmd/wscript/mshta/etc)",
        "file": "WMI_CommandLineConsumers.csv",
        "logic": wmi_consumer_with_lolbin,
        "severity": "High",
        "mitre": "T1546.003, T1059",
        "killchain": "Installation",
        "sigma_source": " MITRE T1546.003 + T1059 combination per FireEye WMI report",
    },
    {
        "name": "WMI Consumer Points to Binary in User-Writable Path",
        "file": "WMI_CommandLineConsumers.csv",
        "logic": wmi_consumer_from_writable_path,
        "severity": "High",
        "mitre": "T1546.003, T1036",
        "killchain": "Installation",
        "sigma_source": " MITRE T1546.003 + T1036 (masquerading path)",
    },
    {
        "name": "WMI Consumer Name Masquerading As System Component",
        "file": "WMI_CommandLineConsumers.csv",
        "logic": wmi_consumer_named_after_framework,
        "severity": "Medium",
        "mitre": "T1546.003, T1036.005",
        "killchain": "Installation",
        "sigma_source": " MITRE T1036.005 masquerading pattern applied to WMI subscription names",
    },
    {
        "name": "WMI Consumer Executing Encoded PowerShell",
        "file": "WMI_CommandLineConsumers.csv",
        "logic": wmi_consumer_with_encoded_command,
        "severity": "Critical",
        "mitre": "T1546.003, T1027, T1059.001",
        "killchain": "Installation",
        "sigma_source": " MITRE T1027+T1059.001 combined with T1546.003 subscription context",
    },
 
    {
        "name": "WMI EventFilter With Logon/Boot Trigger (Persistence Primitive)",
        "file": "WMI_EventFilters.csv",
        "logic": wmi_filter_with_logon_trigger,
        "severity": "High",
        "mitre": "T1546.003, T1547",
        "killchain": "Installation",
        "sigma_source": " MITRE T1546.003 canonical persistence pattern (Mandiant M-Trends 2023)",
    },
    {
        "name": "WMI EventFilter in Non-Standard Namespace",
        "file": "WMI_EventFilters.csv",
        "logic": wmi_filter_non_standard_namespace,
        "severity": "Medium",
        "mitre": "T1546.003",
        "killchain": "Installation",
        "sigma_source": " MITRE T1546.003 evasion pattern (namespace hiding)",
    },
    {
        "name": "WMI EventFilter With Short Polling Interval (WITHIN <=10 seconds)",
        "file": "WMI_EventFilters.csv",
        "logic": wmi_filter_short_polling_interval,
        "severity": "Medium",
        "mitre": "T1546.003",
        "killchain": "Installation",
        "sigma_source": " MITRE T1546.003 aggressive polling anomaly",
    },
 
    {
        "name": "WMI Filter-to-Consumer Binding Detected (Active Persistence Hook)",
        "file": "WMI_FilterBindings.csv",
        "logic": wmi_binding_present,
        "severity": "High",
        "mitre": "T1546.003",
        "killchain": "Installation",
        "sigma_source": " sysmon_wmi_event_subscription.yml (Sysmon EID 21 -> snapshot binding presence)",
    },

# =========================================================
#   RULES : Registry persistence
# =========================================================

{
        "name": "Registry Persistence With PowerShell In Run Keys (Snapshot)",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_powershell_in_run,
        "severity": "High",
        "mitre": "T1547.001, T1059.001",
        "killchain": "Installation",
        "sigma_source": "registry_set_powershell_in_run_keys.yml (Details -> ValueData snapshot mapping)",
    },
    {
        "name": "Registry Persistence With LOLBin in Run Keys",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_lolbin_in_run,
        "severity": "High",
        "mitre": "T1547.001, T1218",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547.001 + T1218 combined pattern",
    },
    {
        "name": "Registry Persistence Referencing Script File in Run Keys",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_script_ext_in_run,
        "severity": "High",
        "mitre": "T1547.001, T1059.005, T1059.007",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547.001 + script interpreter TTPs",
    },
    {
        "name": "Registry Persistence Pointing to User-Writable Path",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_suspicious_path_in_run,
        "severity": "Critical",
        "mitre": "T1547.001, T1036",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547.001 + T1036 (Sigma common ASEP path list)",
    },
    {
        "name": "Registry Persistence Containing Encoded PowerShell",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_encoded_ps,
        "severity": "Critical",
        "mitre": "T1547.001, T1027, T1059.001",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547.001 + T1027 encoded PowerShell pattern",
    },
    {
        "name": "Registry Persistence Containing Base64 Fragment (PowerShell IEX / HTTP)",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_base64_fragment,
        "severity": "High",
        "mitre": "T1547.001, T1027",
        "killchain": "Installation",
        "sigma_source": " Sigma base64offset pattern applied to ASEP snapshot",
    },
    {
        "name": "Winlogon Shell / Userinit Modified From Default Value",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_winlogon_shell_modified,
        "severity": "Critical",
        "mitre": "T1547.004",
        "killchain": "Installation",
        "sigma_source": " registry_set_winlogon_notify_key.yml (snapshot equivalent)",
    },
    {
        "name": "Winlogon Notify DLL Persistence",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_winlogon_notify_dll,
        "severity": "Critical",
        "mitre": "T1547.004",
        "killchain": "Installation",
        "sigma_source": " registry_set_winlogon_notify_key.yml (Notify DLL variant)",
    },
    {
        "name": "Registry Persistence Named After Adversary Framework",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_adversary_framework_name,
        "severity": "Critical",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " MITRE Software S0154 (Cobalt Strike) / S0378 (Empire) / S0658 (Meterpreter)",
    },
    {
        "name": "Pre-Flagged Suspicious Registry Persistence (Collector Heuristic)",
        "file": "Registry_Persistence.csv",
        "logic": registry_persistence_pre_flagged_by_collector,
        "severity": "Medium",
        "mitre": "T1547.001, T1547.004",
        "killchain": "Installation",
        "sigma_source": " safety-net using the collector's own Suspicious flag",
    },

# =========================================================
#   RULES : Startup  Folder 
# =========================================================

   {
        "name": "Executable File in Startup Folder",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_contains_executable,
        "severity": "High",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547.001 canonical pattern",
    },
    {
        "name": "Script File in Startup Folder",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_contains_script,
        "severity": "High",
        "mitre": "T1547.001, T1059",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547.001 + T1059 combined",
    },
    {
        "name": "Dangerous Executable-Adjacent Extension in Startup Folder",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_contains_dangerous_ext,
        "severity": "High",
        "mitre": "T1547.001, T1218",
        "killchain": "Installation",
        "sigma_source": " MITRE T1547.001 + T1218 rare-extension pattern",
    },
    {
        "name": "Startup Folder File Masquerading As System Component",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_masquerading_name,
        "severity": "Critical",
        "mitre": "T1547.001, T1036.005",
        "killchain": "Installation",
        "sigma_source": " MITRE T1036.005 masquerading in ASEP",
    },
    {
        "name": "Startup Folder File With Deceptive Double Extension",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_double_extension,
        "severity": "Critical",
        "mitre": "T1547.001, T1036.007",
        "killchain": "Installation",
        "sigma_source": " MITRE T1036.007 double extension pattern",
    },
    {
        "name": "Hidden File in Startup Folder",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_hidden_file,
        "severity": "Medium",
        "mitre": "T1547.001, T1564.001",
        "killchain": "Installation",
        "sigma_source": " MITRE T1564.001 hidden file convention",
    },
    {
        "name": "Recently Created Startup Folder Entry (< 7 days)",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_recently_created,
        "severity": "Medium",
        "mitre": "T1547.001",
        "killchain": "Installation",
        "sigma_source": "fresh-artifact triage heuristic (Mandiant IR playbook)",
    },
    {
        "name": "Startup Folder File With Suspicious Creation/Write Time Mismatch",
        "file": "Startup_Folder.csv",
        "logic": startup_folder_creation_write_mismatch,
        "severity": "Medium",
        "mitre": "T1547.001, T1070.006",
        "killchain": "Defense Evasion",
        "sigma_source": " MITRE T1070.006 timestomp precursor",
    },

] 





