#!/usr/bin/env python3
"""
OWASP ZAP Automation Script for DAST Testing
This script automates ZAP scanning and provides detailed analysis of results.
"""

import subprocess
import json
import time
import os
import requests
from typing import Dict, List, Optional
from dataclasses import dataclass
from datetime import datetime

@dataclass
class Vulnerability:
    """Represents a security vulnerability found by ZAP"""
    name: str
    risk: str  # High, Medium, Low, Informational
    confidence: str  # High, Medium, Low
    description: str
    url: str
    parameter: Optional[str] = None
    evidence: Optional[str] = None
    cwe_id: Optional[str] = None
    wasc_id: Optional[str] = None

class ZAPAutomation:
    """OWASP ZAP automation class for DAST testing"""
    
    def __init__(self, target_url: str, zap_host: str = "localhost", zap_port: int = 8080):
        self.target_url = target_url
        self.zap_host = zap_host
        self.zap_port = zap_port
        self.zap_api_url = f"http://{zap_host}:{zap_port}"
        self.session_id = None
        
    def start_zap_daemon(self) -> bool:
        """Start ZAP daemon using Docker"""
        try:
            cmd = [
                "docker", "run", "-d",
                "-p", f"{self.zap_port}:{self.zap_port}",
                "-v", f"{os.getcwd()}:/zap/wrk/:rw",
                "--name", "zap-daemon",
                "owasp/zap2docker-stable",
                "zap.sh", "-daemon", "-port", str(self.zap_port),
                "-config", "api.disablekey=true"
            ]
            
            print("🚀 Starting ZAP daemon...")
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                print("✅ ZAP daemon started successfully")
                time.sleep(10)  # Wait for ZAP to fully start
                return True
            else:
                print(f"❌ Failed to start ZAP daemon: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"❌ Error starting ZAP daemon: {e}")
            return False
    
    def stop_zap_daemon(self):
        """Stop ZAP daemon"""
        try:
            subprocess.run(["docker", "stop", "zap-daemon"], capture_output=True)
            subprocess.run(["docker", "rm", "zap-daemon"], capture_output=True)
            print("🛑 ZAP daemon stopped")
        except Exception as e:
            print(f"⚠️ Error stopping ZAP daemon: {e}")
    
    def spider_scan(self, max_depth: int = 5) -> bool:
        """Run spider scan to discover all pages"""
        try:
            cmd = [
                "docker", "run", "-v", f"{os.getcwd()}:/zap/wrk/:rw", "-t",
                "owasp/zap2docker-stable", "zap-spider.py",
                "-t", self.target_url,
                "-m", str(max_depth)
            ]
            
            print(f"🕷️ Running spider scan on {self.target_url}...")
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                print("✅ Spider scan completed successfully")
                return True
            else:
                print(f"❌ Spider scan failed: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"❌ Error during spider scan: {e}")
            return False
    
    def active_scan(self, max_duration: int = 10) -> bool:
        """Run active scan to test for vulnerabilities"""
        try:
            cmd = [
                "docker", "run", "-v", f"{os.getcwd()}:/zap/wrk/:rw", "-t",
                "owasp/zap2docker-stable", "zap-active-scan.py",
                "-t", self.target_url,
                "-m", str(max_duration)
            ]
            
            print(f"🔍 Running active scan on {self.target_url}...")
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                print("✅ Active scan completed successfully")
                return True
            else:
                print(f"❌ Active scan failed: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"❌ Error during active scan: {e}")
            return False
    
    def baseline_scan(self) -> bool:
        """Run baseline scan (spider + active scan)"""
        try:
            cmd = [
                "docker", "run", "-v", f"{os.getcwd()}:/zap/wrk/:rw", "-t",
                "owasp/zap2docker-stable", "zap-baseline.py",
                "-t", self.target_url,
                "-J", "zap-report.json",
                "-m", "10"
            ]
            
            print(f"📊 Running baseline scan on {self.target_url}...")
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                print("✅ Baseline scan completed successfully")
                return True
            else:
                print(f"❌ Baseline scan failed: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"❌ Error during baseline scan: {e}")
            return False
    
    def generate_report(self, report_format: str = "html") -> bool:
        """Generate detailed report"""
        try:
            cmd = [
                "docker", "run", "-v", f"{os.getcwd()}:/zap/wrk/:rw", "-t",
                "owasp/zap2docker-stable", "zap-cli", "report",
                "-o", f"zap-report.{report_format}",
                "-f", report_format
            ]
            
            print(f"📄 Generating {report_format.upper()} report...")
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                print(f"✅ Report generated: zap-report.{report_format}")
                return True
            else:
                print(f"❌ Report generation failed: {result.stderr}")
                return False
                
        except Exception as e:
            print(f"❌ Error generating report: {e}")
            return False
    
    def analyze_results(self) -> Dict:
        """Analyze ZAP scan results"""
        try:
            if not os.path.exists("zap-report.json"):
                print("❌ No scan results found. Run a scan first.")
                return {}
            
            with open("zap-report.json", "r") as f:
                data = json.load(f)
            
            analysis = {
                "scan_summary": {
                    "total_vulnerabilities": len(data.get("site", [{}])[0].get("alerts", [])),
                    "high_risk": 0,
                    "medium_risk": 0,
                    "low_risk": 0,
                    "informational": 0
                },
                "vulnerabilities": [],
                "recommendations": []
            }
            
            # Analyze each vulnerability
            for alert in data.get("site", [{}])[0].get("alerts", []):
                vuln = Vulnerability(
                    name=alert.get("name", "Unknown"),
                    risk=alert.get("risk", "Informational"),
                    confidence=alert.get("confidence", "Low"),
                    description=alert.get("description", ""),
                    url=alert.get("url", ""),
                    parameter=alert.get("parameter", ""),
                    evidence=alert.get("evidence", ""),
                    cwe_id=alert.get("cweid", ""),
                    wasc_id=alert.get("wascid", "")
                )
                
                analysis["vulnerabilities"].append(vuln)
                
                # Count by risk level
                risk = vuln.risk.lower()
                if risk == "high":
                    analysis["scan_summary"]["high_risk"] += 1
                elif risk == "medium":
                    analysis["scan_summary"]["medium_risk"] += 1
                elif risk == "low":
                    analysis["scan_summary"]["low_risk"] += 1
                else:
                    analysis["scan_summary"]["informational"] += 1
            
            # Generate recommendations
            analysis["recommendations"] = self._generate_recommendations(analysis["vulnerabilities"])
            
            return analysis
            
        except Exception as e:
            print(f"❌ Error analyzing results: {e}")
            return {}
    
    def _generate_recommendations(self, vulnerabilities: List[Vulnerability]) -> List[str]:
        """Generate actionable recommendations based on findings"""
        recommendations = []
        
        # Check for common high-risk vulnerabilities
        sql_injection = any("sql injection" in v.name.lower() for v in vulnerabilities)
        xss = any("cross-site scripting" in v.name.lower() for v in vulnerabilities)
        rce = any("remote code execution" in v.name.lower() for v in vulnerabilities)
        
        if sql_injection:
            recommendations.append("🔴 CRITICAL: Implement parameterized queries to prevent SQL injection")
        
        if xss:
            recommendations.append("🔴 CRITICAL: Implement input validation and output encoding to prevent XSS")
        
        if rce:
            recommendations.append("🔴 CRITICAL: Remove or secure command execution endpoints")
        
        # General recommendations
        if any(v.risk.lower() == "high" for v in vulnerabilities):
            recommendations.append("🔴 Review and fix all high-risk vulnerabilities immediately")
        
        if any(v.risk.lower() == "medium" for v in vulnerabilities):
            recommendations.append("🟡 Address medium-risk vulnerabilities in next sprint")
        
        recommendations.append("📚 Consider implementing OWASP security guidelines")
        recommendations.append("🔍 Schedule regular security assessments")
        
        return recommendations
    
    def run_full_dast_scan(self) -> Dict:
        """Run complete DAST scan workflow"""
        print("🚀 Starting comprehensive DAST scan...")
        
        # Step 1: Spider scan
        if not self.spider_scan():
            return {"error": "Spider scan failed"}
        
        # Step 2: Active scan
        if not self.active_scan():
            return {"error": "Active scan failed"}
        
        # Step 3: Generate report
        if not self.generate_report():
            return {"error": "Report generation failed"}
        
        # Step 4: Analyze results
        analysis = self.analyze_results()
        
        return analysis

def main():
    """Main function to demonstrate ZAP automation"""
    
    # Initialize ZAP automation
    zap = ZAPAutomation("http://localhost:8080")
    
    print("🎯 DAST Testing with OWASP ZAP")
    print("=" * 50)
    
    # Run full scan
    results = zap.run_full_dast_scan()
    
    if "error" in results:
        print(f"❌ Scan failed: {results['error']}")
        return
    
    # Display results
    print("\n📊 Scan Results Summary")
    print("=" * 30)
    
    summary = results.get("scan_summary", {})
    print(f"Total Vulnerabilities: {summary.get('total_vulnerabilities', 0)}")
    print(f"High Risk: {summary.get('high_risk', 0)}")
    print(f"Medium Risk: {summary.get('medium_risk', 0)}")
    print(f"Low Risk: {summary.get('low_risk', 0)}")
    print(f"Informational: {summary.get('informational', 0)}")
    
    print("\n🔍 Detailed Findings")
    print("=" * 30)
    
    for vuln in results.get("vulnerabilities", []):
        risk_emoji = {"high": "🔴", "medium": "🟡", "low": "🟢", "informational": "ℹ️"}
        print(f"{risk_emoji.get(vuln.risk.lower(), 'ℹ️')} {vuln.name}")
        print(f"   Risk: {vuln.risk} | Confidence: {vuln.confidence}")
        print(f"   URL: {vuln.url}")
        if vuln.description:
            print(f"   Description: {vuln.description[:100]}...")
        print()
    
    print("\n💡 Recommendations")
    print("=" * 30)
    
    for rec in results.get("recommendations", []):
        print(f"• {rec}")
    
    print(f"\n📄 Detailed report saved as: zap-report.html")
    print(f"📊 JSON results saved as: zap-report.json")

if __name__ == "__main__":
    main() 