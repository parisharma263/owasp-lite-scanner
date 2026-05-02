# OWASP Lite Vulnerability Scanner

OWASP Lite Scanner is a lightweight, Python-based web vulnerability scanning tool designed to quickly analyze target URLs or IPs for common security flaws based on the OWASP Top 10. It features a modular architecture with a built-in Risk Engine that aggregates findings and calculates an overall security risk score.

## Features

- **Automated Scanning**: Quickly scans any target URL for multiple vulnerability classes.
- **Risk Engine Integration**: Evaluates all discovered vulnerabilities to provide a unified `HIGH`, `MEDIUM`, or `LOW` risk rating along with a score (out of 145).
- **Modular Scanners**: Includes targeted detectors for specific OWASP vulnerabilities.
- **Structured Reporting**: Generates a clean, readable terminal summary of all findings.

## Vulnerabilities Detected

The scanner coordinates multiple modules to identify the following security issues:
1. **SQL Injection (SQLi)**: Detects vulnerable GET (`SQLiScanner`) and POST (`PostSQLiScanner`) parameters.
2. **Cross-Site Scripting (XSS)**: Identifies parameters prone to reflected XSS (`XSSScanner`).
3. **Broken Access Control**: Checks for unauthorized access to restricted endpoints (`AccessControlScanner`).
4. **Security Misconfigurations**: Validates the presence of essential HTTP security headers (`HeaderChecker`).
5. **Cryptographic Failures**: Tests for weak or missing encryption practices (`CryptoChecker`).
6. **Vulnerable Components**: Detects outdated server software and components (`VersionChecker`).

## Technologies Used

- **Python 3**: Core programming language used to build the scanner and modules.
- **Custom Risk Engine**: Python-based severity scoring mechanism (`risk_engine.py`).
- **Modular Architecture**: Clean separation of scanning logic into individual Python classes.

## Usage

### Prerequisites
Make sure you have Python 3 installed on your system.

### Running the Scanner

1. Navigate to the project directory:
   ```bash
   cd path/to/owasp_lite_scanner
   ```
2. Run the main script:
   ```bash
   python main.py
   ```
3. Enter the target URL or IP when prompted:
   ```text
   ==============================
    OWASP Lite Vulnerability Scanner
   ==============================
   
   Enter target URL or IP: example.com
   ```

### Understanding the Output
The scanner will execute all enabled modules against the target. Once completed, it will output:
1. A **Final Risk Report** detailing the total score and risk level (HIGH, MEDIUM, or LOW).
2. A **Findings Summary** listing out specific vulnerabilities discovered by each scanner module, including the severity and number of findings.
