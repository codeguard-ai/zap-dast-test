# DAST Testing Demo with OWASP ZAP

This project demonstrates **Dynamic Application Security Testing (DAST)** using OWASP ZAP on a deliberately vulnerable FastAPI application. Perfect for understanding how DAST tools work and how to integrate them into your security testing workflow.

## 🎯 What You'll Learn

- **DAST Fundamentals**: Understanding how dynamic security testing works
- **OWASP ZAP**: Using the world's most popular DAST tool
- **Vulnerability Discovery**: How tools automatically find security issues
- **Attack Vectors**: SQL Injection, XSS, RCE, IDOR, and more
- **Automation**: Integrating DAST into CI/CD pipelines

## 🏗️ Project Structure

```
├── app.py                          # Vulnerable FastAPI application
├── requirements.txt                 # Python dependencies
├── templates/                      # HTML templates with vulnerabilities
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   └── admin.html
├── zap_automation.py               # ZAP automation script
├── test_vulnerabilities.py         # Manual vulnerability testing
├── dast_testing_guide.md          # Comprehensive DAST guide
└── README.md                      # This file
```

## 🚀 Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Start the Vulnerable Application

```bash
python app.py
```

The application will be available at: http://localhost:8080

### 3. Explore the Vulnerabilities

Visit the web interface to see the deliberately vulnerable endpoints:

- **Home Page**: http://localhost:8080
- **Login**: http://localhost:8080/login
- **Admin Panel**: http://localhost:8080/admin
- **API Endpoints**: Various vulnerable API endpoints

### 4. Run Manual Vulnerability Tests

```bash
python test_vulnerabilities.py
```

This will demonstrate how DAST tools discover vulnerabilities.

### 5. Run OWASP ZAP DAST Scan

```bash
# Install Docker (if not already installed)
# Then run ZAP scan
python zap_automation.py
```

## 🔍 Vulnerabilities Included

### High Severity
- **SQL Injection**: `/login` endpoint
- **Remote Code Execution**: `/api/execute` endpoint
- **Information Disclosure**: `/api/config`, `/api/sensitive-data`

### Medium Severity
- **Cross-Site Scripting (XSS)**: Search functionality, API endpoints
- **Insecure Direct Object Reference (IDOR)**: User profile access
- **Weak Authentication**: Hardcoded credentials

### Low Severity
- **Missing Security Headers**
- **Information Disclosure** in error messages
- **File Upload Vulnerabilities**

## 🛠️ DAST Testing Process

### Phase 1: Discovery & Crawling
```bash
# ZAP automatically discovers all pages and endpoints
docker run -v $(pwd):/zap/wrk/:rw -t owasp/zap2docker-stable zap-spider.py \
  -t http://localhost:8080 \
  -m 10
```

### Phase 2: Active Scanning
```bash
# ZAP sends malicious payloads to test for vulnerabilities
docker run -v $(pwd):/zap/wrk/:rw -t owasp/zap2docker-stable zap-active-scan.py \
  -t http://localhost:8080 \
  -m 10
```

### Phase 3: Report Generation
```bash
# Generate detailed security report
docker run -v $(pwd):/zap/wrk/:rw -t owasp/zap2docker-stable zap-cli report \
  -o zap-report.html \
  -f html
```

## 📊 Expected DAST Findings

### SQL Injection
- **Endpoint**: `/login`
- **Payload**: `admin' --`
- **Impact**: Authentication bypass

### XSS (Cross-Site Scripting)
- **Endpoint**: `/search`, `/api/reflected-xss`
- **Payload**: `<script>alert('XSS')</script>`
- **Impact**: Client-side code execution

### Remote Code Execution
- **Endpoint**: `/api/execute`
- **Payload**: `whoami`, `ls -la`
- **Impact**: Server command execution

### Information Disclosure
- **Endpoints**: `/api/config`, `/api/users`, `/api/sensitive-data`
- **Impact**: Sensitive data exposure

## 🎯 Manual Testing Examples

### SQL Injection Test
```bash
curl -X POST http://localhost:8080/login \
  -d "username=admin' --&password=anything"
```

### XSS Test
```bash
curl -X POST http://localhost:8080/api/reflected-xss \
  -d "name=<script>alert('XSS')</script>"
```

### RCE Test
```bash
curl -X POST http://localhost:8080/api/execute \
  -d "command=whoami"
```

### Information Disclosure Test
```bash
curl http://localhost:8080/api/config
```

## 🔧 ZAP Automation Features

The `zap_automation.py` script provides:

- **Automated Scanning**: Spider + Active scanning
- **Result Analysis**: Detailed vulnerability analysis
- **Report Generation**: HTML and JSON reports
- **Recommendations**: Actionable security advice

## 📈 Integration with CI/CD

### GitHub Actions Example
```yaml
name: DAST Security Scan
on: [push, pull_request]

jobs:
  dast-scan:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v2
    
    - name: Start vulnerable app
      run: |
        pip install -r requirements.txt
        python app.py &
        sleep 10
    
    - name: Run ZAP baseline scan
      run: |
        docker run -v $(pwd):/zap/wrk/:rw -t owasp/zap2docker-stable zap-baseline.py \
          -t http://localhost:8080 \
          -J zap-report.json \
          -m 10
    
    - name: Upload scan results
      uses: actions/upload-artifact@v2
      with:
        name: zap-results
        path: zap-report.json
```

## 🎓 Learning Objectives

### Understanding DAST
1. **Discovery**: How tools automatically find endpoints
2. **Crawling**: Building a complete site map
3. **Attack Vectors**: Testing for common vulnerabilities
4. **Analysis**: Interpreting scan results

### ZAP Features
1. **Spider**: Automatic page discovery
2. **Active Scanner**: Vulnerability testing
3. **Passive Scanner**: Response analysis
4. **API**: Programmatic control
5. **Reporting**: Detailed security reports

### Security Testing
1. **SQL Injection**: Database query vulnerabilities
2. **XSS**: Client-side script injection
3. **RCE**: Remote code execution
4. **IDOR**: Access control issues
5. **Information Disclosure**: Data exposure

## 🚨 Security Notice

⚠️ **IMPORTANT**: This application is deliberately vulnerable for educational purposes. Never deploy this code in production or on public networks.

## 📚 Additional Resources

- [OWASP ZAP Documentation](https://www.zaproxy.org/docs/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [DAST vs SAST](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

## 🤝 Contributing

Feel free to add more vulnerabilities or improve the testing scripts. This is a learning project, so all contributions are welcome!

## 📄 License

MIT License - Feel free to use this for educational purposes.

---

**Happy Security Testing! 🔒** 