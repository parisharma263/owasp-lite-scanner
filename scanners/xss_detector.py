import requests
from risk_engine import risk_score
from scanners.base_scanner import BaseScanner

class XSSScanner(BaseScanner):
    def __init__(self, target):
        super().__init__(target)
        self.results = {
            "name": "XSS Analysis",
            "findings": [],
            "severity": "Medium",
            "owasp_category": "A03: Injection"
        }

    def scan(self):
        """
        Very basic reflected XSS detection by checking if a script payload is reflected in the response.
        """
        payload = "<script>alert(1)</script>"
        test_url = f"{self.target}?xss={payload}"
        
        try:
            response = requests.get(test_url, timeout=10)
            
            if payload in response.text:
                message = "[ALERT] Possible Reflected XSS detected!"
                print(message)
                self.results["findings"].append(message)
                risk_score["xss"] = 1
            else:
                print("[OK] No obvious Reflected XSS detected.")
                
        except requests.exceptions.RequestException as e:
            print(f"[ERROR] XSS scan failed for {self.target}: {e}")

    def get_results(self):
        return self.results
