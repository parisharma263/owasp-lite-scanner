import requests
from risk_engine import risk_score
from scanners.base_scanner import BaseScanner

class CryptoChecker(BaseScanner):
    def __init__(self, target):
        super().__init__(target)
        self.results = {
            "name": "Cryptographic Configuration",
            "findings": [],
            "severity": "Medium",
            "owasp_category": "A02: Cryptographic Failures"
        }

    def scan(self):
        """
        Analyzes the target for basic cryptographic configurations like HTTPS and HSTS headers.
        """
        print("[+] Running Cryptographic Configuration Check...")

        if self.target.startswith("http://"):
            message = "[ALERT] Site is not using HTTPS."
            print(message)
            self.results["findings"].append(message)
            risk_score["crypto_failure"] = 1

        try:
            response = requests.get(self.target, timeout=5)

            if "Strict-Transport-Security" not in response.headers:
                message = "[WARNING] HSTS header is missing."
                print(message)
                self.results["findings"].append(message)
                risk_score["crypto_failure"] = 1
            else:
                print("[OK] HSTS header present.")

        except Exception:
            print("[INFO] Could not verify TLS configuration.")

    def get_results(self):
        return self.results
