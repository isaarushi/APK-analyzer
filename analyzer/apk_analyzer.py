import zipfile
import xml.etree.ElementTree as ET
import json
import re
import os
from analyzer.permissions_checker import PermissionsChecker

class APKAnalyzer:
    def __init__(self, apk_path):
        self.apk_path = apk_path
        self.permissions_checker = PermissionsChecker()
        
    def analyze(self):
        """Main analysis function"""
        results = {
            'file_info': self._get_file_info(),
            'permissions': self._analyze_permissions(),
            'security_issues': self._check_security_issues(),
            'hardcoded_secrets': self._find_hardcoded_secrets(),
            'network_security': self._check_network_security(),
            'risk_score': 0,
            'recommendations': []
        }
        
        # Calculate risk score
        results['risk_score'] = self._calculate_risk_score(results)
        results['recommendations'] = self._generate_recommendations(results)
        
        return results
    
    def _get_file_info(self):
        """Extract basic file information"""
        file_stats = os.stat(self.apk_path)
        
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as apk_zip:
                file_list = apk_zip.namelist()
                
                return {
                    'filename': os.path.basename(self.apk_path),
                    'size': file_stats.st_size,
                    'size_mb': round(file_stats.st_size / (1024 * 1024), 2),
                    'files_count': len(file_list),
                    'has_native_libs': any('lib/' in f for f in file_list),
                    'has_assets': any('assets/' in f for f in file_list)
                }
        except Exception as e:
            return {'error': f'Failed to read APK: {str(e)}'}
    
    def _analyze_permissions(self):
        """Analyze AndroidManifest.xml for permissions"""
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as apk_zip:
                # Try to read AndroidManifest.xml
                try:
                    manifest_data = apk_zip.read('AndroidManifest.xml')
                    # Note: This is binary XML, in a real implementation you'd need aapt or similar
                    # For now, we'll return a placeholder
                    return self._analyze_permissions_fallback(apk_zip)
                except KeyError:
                    return {'error': 'AndroidManifest.xml not found'}
                    
        except Exception as e:
            return {'error': f'Failed to analyze permissions: {str(e)}'}
    
    def _analyze_permissions_fallback(self, apk_zip):
        """Fallback method to analyze permissions by checking common files"""
        dangerous_patterns = [
            'android.permission.CAMERA',
            'android.permission.RECORD_AUDIO',
            'android.permission.ACCESS_FINE_LOCATION',
            'android.permission.READ_CONTACTS',
            'android.permission.SEND_SMS',
            'android.permission.CALL_PHONE',
            'android.permission.WRITE_EXTERNAL_STORAGE',
            'android.permission.INTERNET'
        ]
        
        found_permissions = []
        
        # Search for permissions in various files
        for file_name in apk_zip.namelist():
            if file_name.endswith('.xml') or file_name.endswith('.java') or file_name.endswith('.smali'):
                try:
                    content = apk_zip.read(file_name).decode('utf-8', errors='ignore')
                    for permission in dangerous_patterns:
                        if permission in content and permission not in found_permissions:
                            found_permissions.append(permission)
                except:
                    continue
        
        return {
            'total_permissions': len(found_permissions),
            'dangerous_permissions': found_permissions,
            'risk_analysis': self.permissions_checker.analyze_permissions(found_permissions)
        }
    
    def _check_security_issues(self):
        """Check for common security issues"""
        issues = []
        
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as apk_zip:
                file_list = apk_zip.namelist()
                
                # Check for debug information
                if any('debug' in f.lower() for f in file_list):
                    issues.append({
                        'severity': 'Medium',
                        'issue': 'Debug information found',
                        'description': 'APK contains debug information that could help attackers'
                    })
                
                # Check for unprotected components
                if any('backup' in f.lower() for f in file_list):
                    issues.append({
                        'severity': 'High',
                        'issue': 'Backup files detected',
                        'description': 'Backup files may contain sensitive information'
                    })
                
                # Check for potential malware indicators
                suspicious_files = [f for f in file_list if any(
                    keyword in f.lower() for keyword in ['payload', 'exploit', 'shell', 'backdoor']
                )]
                
                if suspicious_files:
                    issues.append({
                        'severity': 'Critical',
                        'issue': 'Suspicious files detected',
                        'description': f'Found potentially malicious files: {", ".join(suspicious_files[:5])}'
                    })
        
        except Exception as e:
            issues.append({
                'severity': 'Error',
                'issue': 'Analysis failed',
                'description': f'Could not complete security analysis: {str(e)}'
            })
        
        return issues
    
    def _find_hardcoded_secrets(self):
        """Search for hardcoded secrets and sensitive information"""
        secrets = []
        patterns = {
            'API Keys': r'[Aa][Pp][Ii]_?[Kk][Ee][Yy]\s*[:=]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
            'Passwords': r'[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]\s*[:=]\s*["\']([^"\']{6,})["\']',
            'URLs': r'https?://[^\s<>"\']+',
            'Email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'IP Address': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        }
        
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as apk_zip:
                for file_name in apk_zip.namelist():
                    if file_name.endswith(('.xml', '.properties', '.json', '.txt')):
                        try:
                            content = apk_zip.read(file_name).decode('utf-8', errors='ignore')
                            
                            for secret_type, pattern in patterns.items():
                                matches = re.findall(pattern, content, re.IGNORECASE)
                                for match in matches:
                                    if isinstance(match, tuple):
                                        match = match[0] if match[0] else match[1]
                                    
                                    secrets.append({
                                        'type': secret_type,
                                        'file': file_name,
                                        'value': match[:50] + '...' if len(match) > 50 else match
                                    })
                        except:
                            continue
        
        except Exception as e:
            secrets.append({
                'type': 'Error',
                'file': 'N/A',
                'value': f'Failed to scan for secrets: {str(e)}'
            })
        
        return secrets
    
    def _check_network_security(self):
        """Check network security configurations"""
        issues = []
        
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as apk_zip:
                # Check for network security config
                if 'res/xml/network_security_config.xml' not in apk_zip.namelist():
                    issues.append({
                        'severity': 'Medium',
                        'issue': 'No network security configuration',
                        'description': 'App does not define network security configuration'
                    })
                
                # Look for HTTP URLs in resources
                for file_name in apk_zip.namelist():
                    if file_name.endswith('.xml') or file_name.endswith('.properties'):
                        try:
                            content = apk_zip.read(file_name).decode('utf-8', errors='ignore')
                            http_urls = re.findall(r'http://[^\s<>"\']+', content)
                            if http_urls:
                                issues.append({
                                    'severity': 'High',
                                    'issue': 'Insecure HTTP URLs found',
                                    'description': f'Found {len(http_urls)} HTTP URLs in {file_name}'
                                })
                        except:
                            continue
        
        except Exception as e:
            issues.append({
                'severity': 'Error',
                'issue': 'Network analysis failed',
                'description': str(e)
            })
        
        return issues
    
    def _calculate_risk_score(self, results):
        """Calculate overall risk score (0-100)"""
        score = 0
        
        # Permissions risk
        dangerous_perms = len(results['permissions'].get('dangerous_permissions', []))
        score += min(dangerous_perms * 5, 30)
        
        # Security issues
        for issue in results['security_issues']:
            if issue['severity'] == 'Critical':
                score += 25
            elif issue['severity'] == 'High':
                score += 15
            elif issue['severity'] == 'Medium':
                score += 10
        
        # Hardcoded secrets
        score += min(len(results['hardcoded_secrets']) * 5, 20)
        
        # Network security issues
        for issue in results['network_security']:
            if issue['severity'] == 'High':
                score += 10
            elif issue['severity'] == 'Medium':
                score += 5
        
        return min(score, 100)
    
    def _generate_recommendations(self, results):
        """Generate security recommendations"""
        recommendations = []
        
        if results['risk_score'] > 70:
            recommendations.append("High risk application - consider detailed manual review")
        
        if len(results['permissions'].get('dangerous_permissions', [])) > 5:
            recommendations.append("Review if all requested permissions are necessary")
        
        if results['hardcoded_secrets']:
            recommendations.append("Remove hardcoded secrets and use secure storage mechanisms")
        
        if any(issue['severity'] == 'Critical' for issue in results['security_issues']):
            recommendations.append("Address critical security issues immediately")
        
        if not recommendations:
            recommendations.append("No major security issues detected, but regular security reviews are recommended")
        
        return recommendations
