"""
Main entry point for the OWASP Lite Scanner.
This module coordinates the scanning process and handles CLI arguments.
"""

from scanners.header_checker import HeaderChecker
from scanners.crypto_checker import CryptoChecker
from scanners.version_checker import VersionChecker
from scanners.sqli_detector import SQLiScanner
from scanners.post_sqli_detector import PostSQLiScanner
from scanners.xss_detector import XSSScanner
from scanners.access_control_checker import AccessControlScanner
from risk_engine import calculate_risk

def main():
    print("==============================")
    print(" OWASP Lite Vulnerability Scanner")
    print("==============================\n")
    
    target = input("Enter target URL or IP: ").strip()
    
    if not (target.startswith("http://") or target.startswith("https://")):
        target = f"http://{target}"
        
    print(f"\nTarget: {target}")
    
    # Initialize scanners
    scanners = [
        HeaderChecker(target),
        CryptoChecker(target),
        VersionChecker(target),
        SQLiScanner(target),
        PostSQLiScanner(target),
        XSSScanner(target),
        AccessControlScanner(target)
    ]
    
    results = []
    
    # Run scanners
    for scanner in scanners:
        scanner.scan()
        results.append(scanner.get_results())
    
    # Calculate and display the final risk report
    calculate_risk()
    
    # Print a structured final summary
    print("\n" + "="*30)
    print("       FINDINGS SUMMARY")
    print("="*30)
    
    has_findings = False
    for res in results:
        if res["findings"]:
            has_findings = True
            print(f"\n[!] {res['name']}")
            print(f"    Severity: {res['severity']}")
            print(f"    Findings: {len(res['findings'])}")
            
    if not has_findings:
        print("\n[+] No vulnerabilities detected by any scanners.")
        
    print("\n" + "="*30)

if __name__ == "__main__":
    main()
