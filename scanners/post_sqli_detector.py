import requests
from risk_engine import risk_score
from scanners.base_scanner import BaseScanner

class PostSQLiScanner(BaseScanner):
    def __init__(self, target):
        super().__init__(target)
        self.results = {
            "name": "POST SQL Injection",
            "findings": [],
            "severity": "None",
            "owasp_category": "A03: Injection"
        }

    def scan(self):
        """
        Checks for POST-based SQL Injection and authentication bypass
        on common login endpoints.
        """
        print("[+] Running POST-based SQL Injection Scan...")

        endpoints = [
            "/rest/user/login",
            "/api/login",
            "/login"
        ]

        headers = {
            "Content-Type": "application/json"
        }

        try:
            for endpoint in endpoints:
                full_url = f"{self.target.rstrip('/')}{endpoint}"

                try:
                    # Step 1: Baseline invalid login
                    normal_payload = {
                        "email": "invalid@test.com",
                        "password": "wrongpassword"
                    }

                    baseline_resp = requests.post(
                        full_url,
                        json=normal_payload,
                        headers=headers,
                        timeout=5
                    )

                    # Step 2: SQLi payload
                    sqli_payload = {
                        "email": "' OR 1=1--",
                        "password": "test"
                    }

                    sqli_resp = requests.post(
                        full_url,
                        json=sqli_payload,
                        headers=headers,
                        timeout=5
                    )

                    # Try parsing JSON safely
                    try:
                        sqli_data = sqli_resp.json()
                    except Exception:
                        sqli_data = {}

                    # -----------------------------
                    # Detection Logic 1:
                    # Confirmed Authentication Bypass
                    # -----------------------------
                    is_authenticated = False

                    if isinstance(sqli_data, dict):
                        if sqli_data.get("authentication") is True:
                            is_authenticated = True
                        elif sqli_data.get("authenticated") is True:
                            is_authenticated = True
                        elif "token" in sqli_data:
                            is_authenticated = True

                    if is_authenticated:
                        message = "Confirmed Authentication Bypass via SQL Injection"
                        print(f"[CRITICAL] {message} at {endpoint}")
                        self.results["findings"].append(message)
                        self.results["severity"] = "Critical"
                        risk_score["sql_injection"] = 1
                        return

                    # -----------------------------
                    # Detection Logic 2:
                    # Suspicious Status Code Change
                    # -----------------------------
                    if (
                        sqli_resp.status_code == 200 and
                        baseline_resp.status_code != 200
                    ):
                        message = (
                            "Suspicious authentication behavior detected "
                            "(status change without successful login)"
                        )
                        print(
                            f"[WARNING] {message} at {endpoint} "
                            f"(Code: {baseline_resp.status_code} -> 200)"
                        )
                        self.results["findings"].append(message)
                        self.results["severity"] = "Medium"
                        return

                    # -----------------------------
                    # Detection Logic 3:
                    # SQL error message in response
                    # -----------------------------
                    if "sql" in sqli_resp.text.lower():
                        message = (
                            f"Possible SQL error-based injection detected at {endpoint}"
                        )
                        print(f"[ALERT] {message}")
                        self.results["findings"].append(message)
                        self.results["severity"] = "High"
                        risk_score["sql_injection"] = 1
                        return

                except requests.exceptions.RequestException:
                    continue

            print("[OK] No obvious POST-based SQL Injection detected.")

        except Exception as e:
            print(f"[ERROR] POST-based SQLi scan failed: {e}")

    def get_results(self):
        return self.results