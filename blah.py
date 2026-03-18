#!/usr/bin/env python3
import subprocess
import time
import sys
import os
import urllib.request
import urllib.error
import base64
import json

# ==========================================
# Built-in ANSI Color Palette
# ==========================================
class C:
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    RESET = '\033[0m'

print(f"{C.CYAN}{C.BOLD}=================================================={C.RESET}")
print(f"{C.CYAN}{C.BOLD}🚀 Initiating Flow Guard SAST (SonarQube) Scan...{C.RESET}")
print(f"{C.CYAN}{C.BOLD}=================================================={C.RESET}")

# 1. Environment & Setup
TOKEN = os.environ.get("FLOWGUARD_SONAR_TOKEN")
if not TOKEN:
    print(f"{C.RED}❌ [Flow Guard] Error: FLOWGUARD_SONAR_TOKEN is not set in GitLab Variables.{C.RESET}")
    sys.exit(1)

def run_scanner():
    print(f"{C.CYAN}[Flow Guard] Running sonar-scanner (Airgap mode)...{C.RESET}")
    command = [
        "sonar-scanner",
        f"-Dsonar.token={TOKEN}",
        "-Dsonar.telemetry.enable=false",
        "-Dsonar.scanner.skipJreProvisioning=true",
        "-Dsonar.scanner.skipNodeProvisioning=true"
    ]
    result = subprocess.run(command)
    if result.returncode != 0:
        print(f"{C.RED}{C.BOLD}❌ [Flow Guard] Scanner failed to execute.{C.RESET}")
        sys.exit(1)

def get_task_details():
    task_file = ".scannerwork/report-task.txt"
    if not os.path.exists(task_file):
        print(f"{C.RED}❌ [Flow Guard] Error: {task_file} not found. Scan did not complete.{C.RESET}")
        sys.exit(1)
        
    details = {}
    with open(task_file, "r") as f:
        for line in f:
            if "=" in line:
                key, value = line.strip().split("=", 1)
                details[key] = value
    return details

def api_get(url):
    """Makes an HTTP GET request using Python's built-in urllib with Basic Auth"""
    req = urllib.request.Request(url)
    auth_string = f"{TOKEN}:".encode("utf-8")
    b64_auth = base64.b64encode(auth_string).decode("utf-8")
    req.add_header("Authorization", f"Basic {b64_auth}")
    
    try:
        with urllib.request.urlopen(req) as response:
            return json.loads(response.read().decode())
    except urllib.error.URLError as e:
        print(f"{C.RED}❌ [Flow Guard] API Request failed for {url}: {e}{C.RESET}")
        return None # Return None instead of exiting so we can try multiple endpoints

def poll_task_status(ce_task_url):
    print(f"{C.YELLOW}⏳ [Flow Guard] Waiting for SonarQube Quality Gate processing...{C.RESET}")
    while True:
        data = api_get(ce_task_url)
        if not data:
            sys.exit(1)
            
        status = data["task"]["status"]
        
        if status == "SUCCESS":
            analysis_id = data["task"]["analysisId"]
            print(f"{C.GREEN}✅ [Flow Guard] Server processing finished! Analysis ID: {analysis_id}{C.RESET}")
            return analysis_id
        elif status in ["FAILED", "CANCELED"]:
            print(f"{C.RED}{C.BOLD}❌ [Flow Guard] Background task failed on the server.{C.RESET}")
            sys.exit(1)
            
        print(f"{C.YELLOW}   ... Task status: {status}. Retrying in 5 seconds...{C.RESET}")
        time.sleep(5)

def fetch_and_print_findings(server_url, project_key):
    print(f"\n{C.YELLOW}📋 [Flow Guard] Fetching modern Issues & Hotspots from SonarQube...{C.RESET}")
    
    all_findings = []
    
    # --- 1. Fetch Standard Issues (Vulnerabilities, Bugs, Code Smells) ---
    issues_url = f"{server_url}/api/issues/search?componentKeys={project_key}&resolved=false&ps=20"
    issues_data = api_get(issues_url)
    
    if issues_data and "issues" in issues_data:
        for issue in issues_data["issues"]:
            # Modern SQ uses 'impacts' array, fallback to 'severity' for older structures
            severity = issue.get("severity", "UNKNOWN")
            if "impacts" in issue and len(issue["impacts"]) > 0:
                severity = issue["impacts"][0].get("severity", severity)
                
            all_findings.append({
                "type": issue.get("type", "ISSUE"),
                "severity": severity,
                "message": issue.get("message", "No description"),
                "component": issue.get("component", ""),
                "line": issue.get("line", "Unknown")
            })

    # --- 2. Fetch Security Hotspots (New Modern Endpoint) ---
    hotspots_url = f"{server_url}/api/hotspots/search?projectKey={project_key}&status=TO_REVIEW&ps=20"
    hotspots_data = api_get(hotspots_url)
    
    if hotspots_data and "hotspots" in hotspots_data:
        for hotspot in hotspots_data["hotspots"]:
            # Hotspots use vulnerabilityProbability instead of standard severities
            prob = hotspot.get("vulnerabilityProbability", "UNKNOWN")
            all_findings.append({
                "type": "SECURITY_HOTSPOT",
                "severity": prob,
                "message": hotspot.get("message", "No description"),
                "component": hotspot.get("component", ""),
                "line": hotspot.get("line", "Unknown")
            })

    # --- 3. Print the Combined Results ---
    if not all_findings:
        print(f"{C.GREEN}No active issues or hotspots found.{C.RESET}")
        return

    print(f"\n{C.RED}{C.BOLD}--- TOP VULNERABILITIES, BUGS & HOTSPOTS ---{C.RESET}")
    for finding in all_findings[:30]: # Limit to top 30 combined
        sev = finding["severity"]
        
        # Color coding based on severity or probability
        if sev in ["CRITICAL", "BLOCKER", "HIGH"]:
            sev_color = C.RED
        elif sev in ["MAJOR", "MEDIUM"]:
            sev_color = C.YELLOW
        else:
            sev_color = C.CYAN
            
        file_path = finding["component"].split(":")[-1] if ":" in finding["component"] else finding["component"]
        
        print(f"{sev_color}[{sev} {finding['type']}]{C.RESET} {file_path} (Line {finding['line']})")
        print(f"    ↳ {finding['message']}\n")

def check_quality_gate(server_url, analysis_id, project_key):
    print(f"{C.CYAN}🔍 [Flow Guard] Evaluating Quality Gate...{C.RESET}")
    qg_url = f"{server_url}/api/qualitygates/project_status?analysisId={analysis_id}"
    data = api_get(qg_url)
    
    if not data:
        sys.exit(1)
        
    status = data["projectStatus"]["status"]
    
    if status == "OK":
        print(f"{C.GREEN}{C.BOLD}=================================================={C.RESET}")
        print(f"{C.GREEN}{C.BOLD}🎉 [Flow Guard] QUALITY GATE PASSED!{C.RESET}")
        print(f"{C.GREEN}{C.BOLD}=================================================={C.RESET}")
        sys.exit(0)
    else:
        print(f"{C.RED}{C.BOLD}=================================================={C.RESET}")
        print(f"{C.RED}{C.BOLD}🛑 [Flow Guard] QUALITY GATE FAILED!{C.RESET}")
        print(f"{C.RED}{C.BOLD}=================================================={C.RESET}")
        print(f"{C.RED}Failing Conditions:{C.RESET}")
        
        for condition in data["projectStatus"]["conditions"]:
            if condition.get("status") == "ERROR":
                metric = condition.get("metricKey")
                actual = condition.get("actualValue", "N/A")
                threshold = condition.get("errorThreshold", "N/A")
                print(f"{C.RED} - {C.BOLD}{metric}{C.RESET}{C.RED}: {actual} (Threshold: {threshold}){C.RESET}")
        
        # Call our new modernized function!
        fetch_and_print_findings(server_url, project_key)
        
        print(f"{C.RED}{C.BOLD}=================================================={C.RESET}")
        print(f"{C.CYAN}👉 To view the full interactive report, visit: {server_url}/dashboard?id={project_key}{C.RESET}")
        sys.exit(1)

if __name__ == "__main__":
    run_scanner()
    
    details = get_task_details()
    ce_task_url = details.get("ceTaskUrl")
    server_url = details.get("serverUrl")
    project_key = details.get("projectKey")
    
    print(f"{C.GREEN}✅ [Flow Guard] Code analyzed and pushed to internal server.{C.RESET}")
    print(f"{C.CYAN}🔗 Task URL: {ce_task_url}{C.RESET}")
    
    analysis_id = poll_task_status(ce_task_url)
    check_quality_gate(server_url, analysis_id, project_key)
