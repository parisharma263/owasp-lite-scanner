import requests
import hashlib
import uuid
from risk_engine import risk_score
from scanners.base_scanner import BaseScanner

class AccessControlScanner(BaseScanner):
    def __init__(self, target):
        super().__init__(target)
        self.results = {
            "name": "Broken Access Control",
            "findings": [],
            "severity": "High",
            "owasp_category": "A01: Broken Access Control"
        }

    def scan(self):
        """
        Checks for publicly accessible sensitive paths using baseline hash comparison.
        """
        sensitive_paths = ["/admin", "/dashboard", "/config", "/.git", "/backup"]
        print("\n[+] Checking for sensitive paths...")
    
        try:
            # Step 1: Generate baseline from random path
            random_path = "/" + str(uuid.uuid4())
            baseline_url = self.target.rstrip("/") + random_path
            baseline_response = requests.get(baseline_url, timeout=5)
    
            baseline_hash = hashlib.md5(baseline_response.text.encode()).hexdigest()
    
        except Exception:
            print("[ERROR] Could not establish baseline page.")
            return
    
        # Step 2: Compare each sensitive path against baseline
        for path in sensitive_paths:
            full_url = self.target.rstrip("/") + path
    
            try:
                response = requests.get(full_url, timeout=5)
    
                if response.status_code == 200:
                    response_hash = hashlib.md5(response.text.encode()).hexdigest()
    
                    if response_hash != baseline_hash:
                        message = f"[ALERT] Sensitive path accessible: {path}"
                        print(message)
                        self.results["findings"].append(message)
                        risk_score["broken_access"] = 1
                    else:
                        print(f"[SAFE] {path} behaves like default page")
    
                else:
                    print(f"[SAFE] {path} not accessible")
    
            except Exception:
                print(f"[ERROR] Could not check path {path}")

    def get_results(self):
        return self.results