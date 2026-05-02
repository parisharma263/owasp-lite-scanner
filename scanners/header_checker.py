import requests
from risk_engine import risk_score
from scanners.base_scanner import BaseScanner

class HeaderChecker(BaseScanner):
    def __init__(self, target):
        super().__init__(target)
        self.results = {
            "name": "Header Analysis",
            "findings": [],
            "severity": "Low",
            "owasp_category": "A05: Security Misconfiguration"
        }

    def scan(self):
        """
        Scans the target for essential security headers and reports findings.
        """
        security_headers = [
            "X-Frame-Options",
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options"
        ]
        
        try:
            response = requests.get(self.target, timeout=10)
            headers = response.headers
            
            # Check security headers
            for header in security_headers:
                if header in headers:
                    print(f"[OK] {header} is present")
                else:
                    message = f"[WARNING] {header} is missing"
                    print(message)
                    self.results["findings"].append(message)
                    risk_score["missing_headers"] = 1
            
            # Check Server header
            server = headers.get("Server")
            if server:
                print(f"Server header: {server}")
            else:
                print("Server header: Not found")
                
        except requests.exceptions.RequestException as e:
            print(f"[ERROR] Could not connect to {self.target}: {e}")

    def get_results(self):
        return self.results
