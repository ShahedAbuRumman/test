from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import re
import os
import warnings

warnings.filterwarnings('ignore')

app = Flask(__name__)
CORS(app)

class VulnerabilityScanner:
    def __init__(self, target_url, timeout=10):
        self.target_url = target_url
        self.timeout = timeout
        self.session = requests.Session()
        self.vulnerabilities = []
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
        }
    
    def scan(self):
        """Run all vulnerability scans"""
        try:
            self.check_ssl_certificate()
            self.check_security_headers()
            self.check_outdated_libraries()
            self.check_sql_injection()
            self.check_xss_vulnerabilities()
            self.check_directory_traversal()
            self.check_sensitive_files()
            self.check_open_redirects()
        except Exception as e:
            self.log_finding("Scan Error", str(e), "Info")
        
        return self.generate_report()
    
    def check_ssl_certificate(self):
        """Check SSL/TLS certificate validity"""
        try:
            if self.target_url.startswith('https'):
                response = self.session.head(self.target_url, verify=True, timeout=self.timeout)
                self.log_finding("✓ SSL Certificate", "Valid SSL certificate detected", "Info")
            else:
                self.log_finding("✗ No HTTPS", "Website does not use HTTPS encryption", "High")
        except requests.exceptions.SSLError:
            self.log_finding("✗ SSL Certificate", "Invalid or expired SSL certificate", "High")
        except Exception as e:
            pass
    
    def check_security_headers(self):
        """Check for missing security headers"""
        try:
            response = self.session.head(self.target_url, headers=self.headers, 
                                        timeout=self.timeout, verify=False)
            headers_to_check = {
                'Strict-Transport-Security': 'HSTS',
                'X-Frame-Options': 'Clickjacking Protection',
                'X-Content-Type-Options': 'MIME Type Sniffing',
                'Content-Security-Policy': 'XSS Protection',
                'X-XSS-Protection': 'XSS Protection Header'
            }
            
            for header, description in headers_to_check.items():
                if header not in response.headers:
                    self.log_finding(
                        f"✗ Missing {header}",
                        f"Missing {description} header",
                        "Medium"
                    )
                else:
                    self.log_finding(
                        f"✓ {header}",
                        f"{description} header present",
                        "Info"
                    )
        except Exception as e:
            pass
    
    def check_outdated_libraries(self):
        """Check for common outdated libraries in responses"""
        try:
            response = self.session.get(self.target_url, headers=self.headers,
                                       timeout=self.timeout, verify=False)
            content = response.text.lower()
            
            outdated_libs = {
                'jquery 1.': 'Outdated jQuery version',
                'bootstrap 2': 'Outdated Bootstrap version',
                'font-awesome 4': 'Outdated Font Awesome'
            }
            
            for lib_pattern, description in outdated_libs.items():
                if lib_pattern in content:
                    self.log_finding(f"✗ {description}", description, "Low")
        except Exception as e:
            pass
    
    def check_sql_injection(self):
        """Check for SQL injection vulnerabilities"""
        payloads = ["' OR '1'='1", "1' UNION SELECT NULL--", "admin'--"]
        
        try:
            sql_errors = ['sql', 'mysql_fetch', 'warning: mysql', 'sql syntax', 'sqlexception']
            
            for payload in payloads:
                test_url = f"{self.target_url}?id={payload}"
                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if any(error in resp.text.lower() for error in sql_errors):
                        self.log_finding(
                            "✗ SQL Injection Detected",
                            f"Potential SQL injection vulnerability found",
                            "Critical"
                        )
                        return
                except:
                    pass
            
            self.log_finding("✓ SQL Injection Check", "No obvious SQL injection detected", "Info")
        except Exception as e:
            pass
    
    def check_xss_vulnerabilities(self):
        """Check for XSS vulnerabilities"""
        xss_payloads = [
            '<script>alert("XSS")</script>',
            '"><script>alert(1)</script>',
            '<img src=x onerror=alert("XSS")>'
        ]
        
        try:
            response = self.session.get(self.target_url, headers=self.headers,
                                       timeout=self.timeout, verify=False)
            
            test_url = self.target_url + ("&" if "?" in self.target_url else "?") + "xss="
            
            for payload in xss_payloads:
                try:
                    resp = self.session.get(test_url + payload, timeout=self.timeout, verify=False)
                    if payload in resp.text:
                        self.log_finding(
                            "✗ XSS Vulnerability",
                            "Potential reflected XSS vulnerability detected",
                            "High"
                        )
                        return
                except:
                    pass
            
            self.log_finding("✓ XSS Check", "No obvious XSS detected", "Info")
        except Exception as e:
            pass
    
    def check_directory_traversal(self):
        """Check for directory traversal vulnerabilities"""
        paths = [
            '../../../etc/passwd',
            '..\\..\\..\\windows\\win.ini',
        ]
        
        try:
            for path in paths:
                test_url = urljoin(self.target_url, path)
                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if 'root:' in resp.text or 'administrator' in resp.text.lower():
                        self.log_finding(
                            "✗ Directory Traversal",
                            "Potential directory traversal vulnerability detected",
                            "Critical"
                        )
                        return
                except:
                    pass
            
            self.log_finding("✓ Directory Traversal Check", "No obvious traversal detected", "Info")
        except Exception as e:
            pass
    
    def check_sensitive_files(self):
        """Check for common sensitive files"""
        sensitive_files = [
            'robots.txt', '.env', '.git/config', 'web.config',
            'config.php', 'wp-config.php', 'settings.py', '.htaccess'
        ]
        
        try:
            found_files = []
            for file in sensitive_files:
                test_url = urljoin(self.target_url, file)
                try:
                    resp = self.session.head(test_url, timeout=self.timeout, verify=False)
                    if resp.status_code == 200:
                        found_files.append(file)
                except:
                    pass
            
            if found_files:
                self.log_finding(
                    "✗ Sensitive Files Exposed",
                    f"Found exposed files: {', '.join(found_files)}",
                    "High"
                )
            else:
                self.log_finding("✓ Sensitive Files Check", "No exposed sensitive files detected", "Info")
        except Exception as e:
            pass
    
    def check_open_redirects(self):
        """Check for open redirect vulnerabilities"""
        try:
            redirect_payloads = ['http://evil.com', 'https://attacker.com']
            
            for payload in redirect_payloads:
                test_url = f"{self.target_url}{'&' if '?' in self.target_url else '?'}redirect={payload}"
                try:
                    resp = self.session.get(test_url, timeout=self.timeout, 
                                           verify=False, allow_redirects=False)
                    
                    if resp.status_code in [301, 302, 303, 307, 308]:
                        if payload in resp.headers.get('Location', ''):
                            self.log_finding(
                                "✗ Open Redirect",
                                "Potential open redirect vulnerability detected",
                                "Medium"
                            )
                            return
                except:
                    pass
            
            self.log_finding("✓ Open Redirect Check", "No obvious open redirects detected", "Info")
        except Exception as e:
            pass
    
    def log_finding(self, title, description, severity):
        """Log a vulnerability finding"""
        self.vulnerabilities.append({
            'title': title,
            'description': description,
            'severity': severity
        })
    
    def generate_report(self):
        """Generate scan report"""
        report = {
            'target': self.target_url,
            'domain': urlparse(self.target_url).netloc,
            'total_issues': len(self.vulnerabilities),
            'vulnerabilities': self.vulnerabilities,
            'severity_breakdown': {
                'Critical': len([v for v in self.vulnerabilities if v['severity'] == 'Critical']),
                'High': len([v for v in self.vulnerabilities if v['severity'] == 'High']),
                'Medium': len([v for v in self.vulnerabilities if v['severity'] == 'Medium']),
                'Low': len([v for v in self.vulnerabilities if v['severity'] == 'Low']),
                'Info': len([v for v in self.vulnerabilities if v['severity'] == 'Info'])
            }
        }
        return report


# Serve the frontend HTML page
@app.route('/')
def home():
    """Serve the main HTML page"""
    try:
        # Look for index.html in the frontend folder
        frontend_path = os.path.join(os.path.dirname(__file__), '..', 'frontend', 'index.html')
        if os.path.exists(frontend_path):
            return send_file(frontend_path)
        else:
            return jsonify({
                'error': 'Frontend file not found. Make sure index.html is in the frontend folder.'
            }), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan', methods=['POST'])
def scan_website():
    """API endpoint to scan a website for vulnerabilities"""
    try:
        data = request.json
        target_url = data.get('url', '').strip()
        
        if not target_url:
            return jsonify({'error': 'URL is required'}), 400
        
        # Ensure URL has protocol
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        # Validate URL format
        try:
            urlparse(target_url)
        except:
            return jsonify({'error': 'Invalid URL format'}), 400
        
        # Run the scanner
        scanner = VulnerabilityScanner(target_url)
        report = scanner.scan()
        
        return jsonify({
            'success': True,
            'report': report
        }), 200
    
    except Exception as e:
        return jsonify({
            'error': str(e),
            'success': False
        }), 500


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'message': 'Vulnerability Scanner Backend is running'
    }), 200


if __name__ == '__main__':
    print("=" * 60)
    print("🔒 Web Vulnerability Scanner Backend")
    print("=" * 60)
    print("✓ Backend is starting...")
    print("✓ Open your browser and go to: http://127.0.0.1:5000")
    print("✓ Press CTRL+C to quit")
    print("=" * 60)
    app.run(debug=True, host='0.0.0.0', port=5000)