"""
Risk Engine for evaluating discovered vulnerabilities.
Assigns severity scores based on findings.
"""

# Global tracking for discovered risks (0 = not found, 1 = found)
risk_score = {
    "sql_injection": 0,
    "xss": 0,
    "broken_access": 0,
    "outdated_version": 0,
    "missing_headers": 0,
    "crypto_failure": 0
}

def calculate_risk():
    """
    Calculates the total risk score based on active findings and prints a report.
    """
    total_score = 0
    
    # Points assignment logic
    if risk_score["sql_injection"] == 1: total_score += 40
    if risk_score["xss"] == 1: total_score += 30
    if risk_score["broken_access"] == 1: total_score += 25
    if risk_score["outdated_version"] == 1: total_score += 20
    if risk_score["missing_headers"] == 1: total_score += 10
    if risk_score["crypto_failure"] == 1: total_score += 20
    
    print("\n==============================")
    print("       FINAL RISK REPORT")
    print("==============================")
    print(f"\nTotal Score: {total_score}/145")
    
    if total_score > 80:
        print("Risk Level: HIGH")
    elif 40 <= total_score <= 80:
        print("Risk Level: MEDIUM")
    else:
        print("Risk Level: LOW")
    print("==============================\n")
