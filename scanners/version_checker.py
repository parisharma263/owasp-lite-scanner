import requests
from risk_engine import risk_score
from scanners.base_scanner import BaseScanner

class VersionChecker(BaseScanner):
    def __init__(self, target):
        super().__init__(target)
        self.results = {
            "name": "Version Check",
            "findings": [],
            "severity": "High",
            "owasp_category": "A06: Vulnerable and Outdated Components"
        }

    def scan(self):
        """
        Checks the Server header for known outdated or vulnerable versions.
        """
        vulnerable_versions = {
            "nginx/1.19.0": "Outdated nginx version. Consider upgrading.",
            "Apache/2.4.49": "Known vulnerable Apache version. Upgrade recommended."
        }
        
        try:
            response = requests.get(self.target, timeout=10)
            server = response.headers.get("Server")
            
            if server:
                print(f"[INFO] Server detected: {server}")
                
                if server in vulnerable_versions:
                    message = f"[ALERT] Outdated server version detected: {server}. {vulnerable_versions[server]}"
                    print(message)
                    self.results["findings"].append(message)
                    risk_score["outdated_version"] = 1
                else:
                    print("[OK] No known outdated version detected.")
            else:
                print("[INFO] Server header not found.")
                
        except requests.exceptions.RequestException as e:
            print(f"[ERROR] Version check failed for {self.target}: {e}")

    def get_results(self):
        return self.results
