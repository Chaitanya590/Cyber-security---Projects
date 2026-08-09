import os
import sys
import winreg
import subprocess
import re

# Terminal Colors for Windows CMD (requires Windows 10+)
os.system('')  # Enable ANSI escape sequences in cmd.exe
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
CYAN = '\033[96m'
GRAY = '\033[90m'
RESET = '\033[0m'

def print_header():
    print(f"{CYAN}=========================================={RESET}")
    print(f"{CYAN}   Windows Local Security Audit Tool (Python) {RESET}")
    print(f"{CYAN}=========================================={RESET}\n")

def check_always_install_elevated():
    print(f"{YELLOW}[+] Checking AlwaysInstallElevated Registry Settings...{RESET}")
    hkcu_val, hklm_val = 0, 0
    
    # Check HKCU
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"SOFTWARE\Policies\Microsoft\Windows\Installer")
        hkcu_val, _ = winreg.QueryValueEx(key, "AlwaysInstallElevated")
        winreg.CloseKey(key)
    except FileNotFoundError:
        pass

    # Check HKLM
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\Installer")
        hklm_val, _ = winreg.QueryValueEx(key, "AlwaysInstallElevated")
        winreg.CloseKey(key)
    except FileNotFoundError:
        pass

    if hkcu_val == 1 and hklm_val == 1:
        print(f"  {RED}[!] VULNERABLE: AlwaysInstallElevated is enabled in both HKCU and HKLM!{RESET}")
    else:
        print(f"  {GREEN}[-] AlwaysInstallElevated is not enabled.{RESET}")
    print()

def check_unattended_files():
    print(f"{YELLOW}[+] Searching for Unattended Setup Files & Stored Credentials...{RESET}")
    sensitive_paths = [
        r"C:\Windows\Panther\Unattend.xml",
        r"C:\Windows\Panther\Unattended.xml",
        r"C:\Windows\Panther\Unattend\Unattend.xml",
        r"C:\Windows\System32\sysprep\sysprep.xml",
        r"C:\Windows\System32\sysprep.inf"
    ]
    found = False
    for path in sensitive_paths:
        if os.path.exists(path):
            print(f"  {RED}[!] FOUND SENSITIVE FILE: {path}{RESET}")
            found = True
    if not found:
        print(f"  {GREEN}[-] No unattended setup files found.{RESET}")
    print()

def check_powershell_history():
    print(f"{YELLOW}[+] Checking PowerShell Console History File...{RESET}")
    appdata = os.environ.get('APPDATA', '')
    history_path = os.path.join(appdata, r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt")
    
    if os.path.exists(history_path):
        print(f"  {RED}[!] History file found: {history_path}{RESET}")
        print(f"  {GRAY}[*] Inspecting history file for common sensitive keywords...{RESET}")
        keywords = ["pass", "password", "net user", "cred", "secure", "bypass"]
        try:
            with open(history_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    if any(kw in line.lower() for kw in keywords):
                        print(f"      {YELLOW}-> Match found on line {line_num}: {line.strip()}{RESET}")
        except Exception as e:
            print(f"  {RED}[!] Error reading history file: {e}{RESET}")
    else:
        print(f"  {GREEN}[-] PSReadLine history file not present.{RESET}")
    print()

def check_unquoted_service_paths():
    print(f"{YELLOW}[+] Checking for Unquoted Service Paths...{RESET}")
    vulnerable_found = False
    try:
        # Query services via WMIC or PowerShell from Python
        cmd = 'powershell "Get-WmiObject Win32_Service | Select-Object Name, PathName | ConvertTo-Json"'
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
        
        import json
        services = json.loads(result.stdout) if result.stdout else []
        if isinstance(services, dict):  # Single service returned
            services = [services]

        for svc in services:
            pathname = svc.get('PathName')
            if pathname:
                # Check if path contains space, doesn't start with quote, and isn't in C:\Windows
                if ' ' in pathname and not pathname.startswith('"') and not pathname.lower().startswith(r'c:\windows'):
                    print(f"  {RED}[!] VULNERABLE SERVICE: {svc.get('Name')}{RESET}")
                    print(f"      Path: {pathname}")
                    vulnerable_found = True

    except Exception as e:
        print(f"  {RED}[!] Error querying services: {e}{RESET}")

    if not vulnerable_found:
        print(f"  {GREEN}[-] No unquoted service paths found outside C:\\Windows.{RESET}")
    print()

def check_service_permissions():
    print(f"{YELLOW}[+] Auditing Non-System Service Executables for Weak ACLs...{RESET}")
    try:
        cmd = 'powershell "Get-WmiObject Win32_Service | Select-Object Name, PathName | ConvertTo-Json"'
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
        
        import json
        services = json.loads(result.stdout) if result.stdout else []
        if isinstance(services, dict):
            services = [services]

        for svc in services:
            raw_path = svc.get('PathName')
            if raw_path and not raw_path.lower().startswith(r'c:\windows'):
                # Extract clean path before arguments
                match = re.search(r'([a-zA-Z]:\\[^:]+\.(exe|dll))', raw_path, re.IGNORECASE)
                if match:
                    clean_path = match.group(1).replace('"', '').strip()
                    if os.path.exists(clean_path):
                        # Use Windows icacls command to inspect ACL permissions
                        acl_cmd = f'icacls "{clean_path}"'
                        acl_out = subprocess.run(acl_cmd, capture_output=True, text=True, shell=True).stdout
                        
                        # Look for Users or Everyone with Write (W), Modify (M), or Full Control (F)
                        if re.search(r'(Users|Everyone).*?:\(.*?[WMF].*?\)', acl_out, re.IGNORECASE):
                            print(f"  {RED}[!] WEAK PERMISSION DETECTED: {clean_path}{RESET}")
                            print(f"      Service: {svc.get('Name')}")

    except Exception as e:
        print(f"  {RED}[!] Error auditing service permissions: {e}{RESET}")

    print(f"{CYAN}[-] Audit completed.{RESET}")

if __name__ == "__main__":
    if sys.platform != "win32":
        print("This script must be run on Windows.")
        sys.exit(1)
        
    print_header()
    check_always_install_elevated()
    check_unattended_files()
    check_powershell_history()
    check_unquoted_service_paths()
    check_service_permissions()