import requests
from risk_engine import risk_score
from utils import extract_parameter_urls
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from scanners.base_scanner import BaseScanner

class SQLiScanner(BaseScanner):
    def __init__(self, target):
        super().__init__(target)
        self.results = {
            "name": "SQL Injection",
            "findings": [],
            "severity": "",
            "owasp_category": "A03: Injection"
        }

    def scan(self):
        """
        SQL injection detection using error-based and boolean-based testing across multiple parameters.
        """
        # 1. Error-based detection on a generic 'test' parameter
        payload = "' OR '1'='1"
        test_url = f"{self.target}?test={payload}"
        
        sql_errors = [
            "sql syntax",
            "mysql",
            "ORA-",
            "syntax error",
            "ODBC"
        ]
        
        try:
            # Error-based detection
            response = requests.get(test_url, timeout=10)
            content = response.text.lower()
            
            vulnerable = False
            for error in sql_errors:
                if error.lower() in content:
                    vulnerable = True
                    break
            
            if vulnerable:
                message = "[ALERT] Possible Error-based SQL Injection detected!"
                print(message)
                self.results["findings"].append(message)
                risk_score["sql_injection"] = 1
            else:
                print("[OK] No obvious Error-based SQL Injection detected.")

            # 2. Refined Boolean-based detection on extracted URLs with parameters
            parameter_urls = extract_parameter_urls(self.target)
            
            # If target itself has parameters, test it too
            if "?" in self.target:
                parameter_urls.append(self.target)
            
            for url in parameter_urls:
                parsed = urlparse(url)
                query_params = parse_qs(parsed.query)
                
                for param in query_params:
                    original_value = query_params[param][0]
                    
                    true_payload = original_value + " AND 1=1"
                    false_payload = original_value + " AND 1=2"
                    
                    # Test True payload
                    query_params[param] = [true_payload]
                    true_query = urlencode(query_params, doseq=True)
                    true_url = urlunparse(parsed._replace(query=true_query))
                    
                    # Test False payload
                    query_params[param] = [false_payload]
                    false_query = urlencode(query_params, doseq=True)
                    false_url = urlunparse(parsed._replace(query=false_query))
                    
                    try:
                        true_response = requests.get(true_url, timeout=5)
                        false_response = requests.get(false_url, timeout=5)

                        # Use threshold for more reliable detection
                        true_len = len(true_response.text)
                        false_len = len(false_response.text)
                        diff = abs(true_len - false_len)

                        if diff > 20:
                            message = f"[ALERT] Boolean-based SQL Injection detected in parameter: {param} (True: {true_len}, False: {false_len}, Diff: {diff})"
                            print(message)
                            self.results["findings"].append(message)
                            risk_score["sql_injection"] = 1
                            return
                    except:
                        continue
                    finally:
                        # Reset parameter to original value for next iteration
                        query_params[param] = [original_value]

            print("[OK] No obvious Boolean-based SQL Injection detected.")
                
        except requests.exceptions.RequestException as e:
            print(f"[ERROR] SQLi scan failed for {self.target}: {e}")
        finally:
            if self.results["findings"]:
                self.results["severity"] = "Critical"
            else:
                self.results["severity"] = "None"

    def get_results(self):
        return self.results
