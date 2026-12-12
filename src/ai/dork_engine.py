import re
import os
import json
import time
from typing import Dict, List, Any
from urllib.parse import quote_plus


class DorkEngine:
    """Dork Engine — generates search dorks for finding vulnerabilities.
    
    Supports:
    - Google Dorks (site:, inurl:, intitle:, intext:, filetype:)
    - GitHub Dorks (filename:, extension:, org:, language:)
    - Shodan Dorks (title:, product:, port:, country:)
    - Censys Dorks
    - Fofa Dorks
    
    Use cases:
    - Find exposed admin panels
    - Find leaked credentials
    - Find vulnerable software versions
    - Find exposed APIs
    - Find sensitive files
    - Find specific CVEs
    """

    def __init__(self):
        self.dork_templates = self._build_templates()

    def _build_templates(self) -> Dict:
        """Build dork templates for all vulnerability types."""
        return {
            'admin_panels': {
                'description': 'Find exposed admin panels',
                'google': [
                    'intitle:"admin panel" inurl:/admin',
                    'intitle:"dashboard" inurl:/admin',
                    'intitle:"login" inurl:/admin/login',
                    'intitle:"control panel" inurl:/cpanel',
                    'intitle:"phpMyAdmin" inurl:/phpmyadmin',
                    'intitle:"AdminLTE" inurl:/admin',
                    'intitle:"9router" intext:"dashboard"',
                    'intitle:"Webmin" inurl:/webmin',
                    'intitle:"Cockpit" inurl:/cockpit',
                    'intitle:"Portainer" inurl:/portainer',
                    'intitle:"Jenkins" inurl:/jenkins',
                    'intitle:"Grafana" inurl:/grafana',
                    'intitle:"Kibana" inurl:/kibana',
                    'intitle:"RabbitMQ" inurl:/rabbitmq',
                    'intitle:"Mongo Express" inurl:/mongo',
                    'intitle:"pgAdmin" inurl:/pgadmin',
                    'intitle:"Adminer" inurl:/adminer',
                    'intitle:"phpPgAdmin" inurl:/phppgadmin',
                    'intitle:"Plesk" inurl:8443',
                    'intitle:"ISPConfig" inurl:8080',
                ],
                'shodan': [
                    'title:"admin" port:80,443',
                    'title:"dashboard" port:80,443',
                    'title:"login" inurl:/admin',
                    'title:"phpMyAdmin"',
                    'title:"Jenkins"',
                    'title:"Grafana"',
                    'title:"Kibana"',
                    'title:"Portainer"',
                    'title:"Webmin"',
                    'title:"Cockpit"',
                ],
            },
            'exposed_apis': {
                'description': 'Find exposed API endpoints',
                'google': [
                    'intitle:"API" inurl:/api/v1',
                    'intitle:"Swagger" inurl:/swagger',
                    'intitle:"OpenAPI" inurl:/openapi.json',
                    'intitle:"API Documentation" inurl:/api-docs',
                    'intitle:"GraphQL" inurl:/graphql',
                    'intitle:"GraphiQL" inurl:/graphiql',
                    'intitle:"9router" inurl:/api/',
                    '"api_key" OR "apikey" inurl:/api/',
                    '"access_token" inurl:/api/',
                    '"Bearer" inurl:/api/',
                    'intitle:"REST API" inurl:/api/',
                    'intitle:"gRPC" inurl:/grpc',
                    'intitle:"WebSocket" inurl:/ws',
                    '"openapi":"3.0"',
                    '"swagger":"2.0"',
                ],
                'github': [
                    '"api_key" filename:.env',
                    '"apikey" filename:.env',
                    '"secret_key" filename:.env',
                    '"access_token" filename:.env',
                    '"private_key" filename:.pem',
                    'filename:swagger.json',
                    'filename:openapi.json',
                    'filename:.env "API"',
                    'filename:config.json "apiKey"',
                    'filename:settings.py "SECRET"',
                ],
                'shodan': [
                    'http.component:"swagger"',
                    'http.component:"graphql"',
                    'http.title:"API" port:80,443',
                    'http.title:"Swagger UI"',
                    'http.title:"9router"',
                ],
            },
            'sensitive_files': {
                'description': 'Find exposed sensitive files',
                'google': [
                    'filetype:env "DB_PASSWORD"',
                    'filetype:env "SECRET"',
                    'filetype:env "API_KEY"',
                    'filetype:env "AWS_ACCESS"',
                    'filetype:log "password"',
                    'filetype:sql "INSERT INTO"',
                    'filetype:bak "password"',
                    'filetype:conf "password"',
                    'filetype:yml "password"',
                    'filetype:json "apikey"',
                    'filetype:xml "password"',
                    'filetype:ini "password"',
                    'filetype:properties "password"',
                    'filetype:cfg "password"',
                    'intitle:"index of" ".env"',
                    'intitle:"index of" ".git"',
                    'intitle:"index of" "backup"',
                    'intitle:"index of" "config"',
                    'intitle:"index of" ".svn"',
                    'intitle:"index of" ".DS_Store"',
                    'intitle:"index of" "dump.sql"',
                    'intitle:"index of" "database"',
                    'intitle:"index of" "phpmyadmin"',
                ],
                'github': [
                    'filename:.env "password"',
                    'filename:.env "secret"',
                    'filename:.env "key"',
                    'filename:.env "token"',
                    'filename:.gitconfig',
                    'filename:.npmrc "_auth"',
                    'filename:.dockercfg "auth"',
                    'filename:credentials "password"',
                    'filename:secrets.yml',
                    'filename:database.yml "password"',
                    'filename:wp-config.php "DB_PASSWORD"',
                    'filename:config.php "password"',
                    'filename:settings.py "SECRET"',
                    'filename:application.properties "password"',
                    'filename:.htpasswd',
                    'filename:id_rsa',
                    'filename:id_dsa',
                    'filename:.pem "BEGIN RSA"',
                ],
            },
            'vulnerable_software': {
                'description': 'Find specific vulnerable software versions',
                'google': [
                    'intitle:"Apache" intitle:"Test Page"',
                    'intitle:"IIS" intitle:"Windows Server"',
                    'intitle:"nginx" intitle:"Welcome"',
                    'intitle:"Default Web Page"',
                    'intitle:"It works!" "Apache"',
                    'intitle:"XAMPP" inurl:/xampp',
                    'intitle:"WAMP" inurl:/wamp',
                    'intitle:"MAMP" inurl:/mamp',
                    '"WordPress" inurl:/wp-login.php',
                    'inurl:/wp-admin "WordPress"',
                    '"Joomla" inurl:/administrator',
                    '"Drupal" inurl:/user/login',
                    '"Magento" inurl:/admin',
                    '"PrestaShop" inurl:/admin',
                    '"OpenCart" inurl:/admin',
                    '"WooCommerce" inurl:/wc-admin',
                    '"Shopify" inurl:/admin',
                    '"Laravel" inurl:/telescope',
                    '"Django" inurl:/admin',
                    '"Rails" inurl:/rails',
                ],
                'shodan': [
                    'http.component:"Apache" http.title:"Test Page"',
                    'http.component:"nginx" http.title:"Welcome"',
                    'http.component:"WordPress"',
                    'http.component:"Joomla"',
                    'http.component:"Drupal"',
                    'http.component:"Laravel"',
                    'http.component:"Django"',
                    'http.component:"Express"',
                    'http.component:"9router"',
                    'http.component:"Next.js"',
                ],
            },
            'xss_targets': {
                'description': 'Find XSS-vulnerable parameters',
                'google': [
                    'inurl:q= site:*.com',
                    'inurl:search= site:*.com',
                    'inurl:query= site:*.com',
                    'inurl:keyword= site:*.com',
                    'inurl:term= site:*.com',
                    'inurl:input= site:*.com',
                    'inurl:data= site:*.com',
                    'inurl:value= site:*.com',
                    'inurl:name= site:*.com',
                    'inurl:title= site:*.com',
                    'inurl:page= site:*.com',
                    'inurl:cat= site:*.com',
                    'inurl:id= site:*.com',
                    'inurl:item= site:*.com',
                    'inurl:file= site:*.com',
                ],
            },
            'sqli_targets': {
                'description': 'Find SQLi-vulnerable parameters',
                'google': [
                    'inurl:id= site:*.php',
                    'inurl:cat= site:*.php',
                    'inurl:product_id= site:*.php',
                    'inurl:news_id= site:*.php',
                    'inurl:article_id= site:*.php',
                    'inurl:page_id= site:*.php',
                    'inurl:user_id= site:*.php',
                    'inurl:item_id= site:*.php',
                    'inurl:order_id= site:*.php',
                    'inurl:category_id= site:*.php',
                    '"id=" inurl:*.php?id=',
                    '"Error in query" OR "Query failed"',
                    '"You have an error in your SQL"',
                    '"mysql_fetch" OR "mysqli_error"',
                    '"Warning: mysql_"',
                ],
            },
            'ssrf_targets': {
                'description': 'Find SSRF-vulnerable endpoints',
                'google': [
                    'inurl:url= site:*.com',
                    'inurl:link= site:*.com',
                    'inurl:href= site:*.com',
                    'inurl:src= site:*.com',
                    'inurl:dest= site:*.com',
                    'inurl:redirect= site:*.com',
                    'inurl:next= site:*.com',
                    'inurl:target= site:*.com',
                    'inurl:feed= site:*.com',
                    'inurl:host= site:*.com',
                    'inurl:page= site:*.com',
                    'inurl:uri= site:*.com',
                    'inurl:path= site:*.com',
                    'inurl:continue= site:*.com',
                    'inurl:url= site:*.com inurl:url=http',
                ],
            },
            'idor_targets': {
                'description': 'Find IDOR-vulnerable endpoints',
                'google': [
                    'inurl:/user/ site:*.com',
                    'inurl:/profile/ site:*.com',
                    'inurl:/account/ site:*.com',
                    'inurl:/order/ site:*.com',
                    'inurl:/invoice/ site:*.com',
                    'inurl:/document/ site:*.com',
                    'inurl:/file/ site:*.com',
                    'inurl:/download/ site:*.com',
                    'inurl:/api/users/ site:*.com',
                    'inurl:/api/orders/ site:*.com',
                    'inurl:/api/accounts/ site:*.com',
                    'inurl:/api/documents/ site:*.com',
                ],
            },
            'clickjacking_targets': {
                'description': 'Find clickjacking-vulnerable sites',
                'google': [
                    'inurl:/login site:*.com -"X-Frame-Options"',
                    'inurl:/admin site:*.com -"X-Frame-Options"',
                    'inurl:/dashboard site:*.com -"frame-ancestors"',
                    'inurl:/transfer site:*.com -"X-Frame-Options"',
                    'inurl:/payment site:*.com -"X-Frame-Options"',
                ],
            },
            'otp_virtual_number': {
                'description': 'Find OTP/virtual number services',
                'receive SMS': [
                    'intitle:"receive sms" OR "virtual number"',
                    'intitle:"otp" OR "one time password"',
                    'intitle:"sms verification" OR "phone verify"',
                    'intitle:"virtual phone" OR "disposable number"',
                    '"receive sms online" OR "temp number"',
                    '"free sms" OR "receive otp"',
                    '"virtual sim" OR "eSIM" OR "digital number"',
                    '"sms activate" OR "number rental"',
                    '"bulk sms" OR "mass sms"',
                    '"sms gateway" OR "sms api"',
                ],
            },
            'crypto_finance': {
                'description': 'Find crypto/finance targets',
                'google': [
                    'intitle:"crypto" OR "bitcoin" OR "ethereum" inurl:/admin',
                    'intitle:"wallet" OR "exchange" inurl:/login',
                    'intitle:"trading" OR "forex" inurl:/dashboard',
                    'intitle:"banking" OR "payment" inurl:/login',
                    'intitle:"invoice" OR "billing" inurl:/pay',
                    '"transfer" OR "withdraw" OR "deposit" inurl:/api/',
                    '"balance" OR "wallet" inurl:/api/',
                    '"swap" OR "stake" or "mint" inurl:/api/',
                ],
            },
            'iot_embedded': {
                'title': 'Find IoT/embedded devices',
                'shodan': [
                    'title:"RouterOS"',
                    'title:"MikroTik"',
                    'title:"TP-Link"',
                    'title:"D-Link"',
                    'title:"Netgear"',
                    'title:"ASUS"',
                    'title:"Ubiquiti"',
                    'title:"OpenWrt"',
                    'title:"DD-WRT"',
                    'title:"pfSense"',
                    'title:"OPNsense"',
                    'title:"Router" port:80,443,8080',
                    'product:"GoAhead-Webs"',
                    'product:"Boa"',
                    "product:'mbedthis-boa'",
                ],
            },
        }

    def generate_google_dorks(self, vuln_type: str = None, target: str = None) -> List[str]:
        """Generate Google dorks."""
        dorks = []
        
        if vuln_type and vuln_type in self.dork_templates:
            template = self.dork_templates[vuln_type]
            for dork in template.get('google', []):
                if target:
                    dork = f"{dork} site:{target}"
                dorks.append(dork)
        else:
            for category, template in self.dork_templates.items():
                for dork in template.get('google', [])[:3]:
                    if target:
                        dork = f"{dork} site:{target}"
                    dorks.append(dork)
        
        return dorks

    def generate_github_dorks(self, vuln_type: str = None) -> List[str]:
        """Generate GitHub dorks."""
        dorks = []
        
        if vuln_type and vuln_type in self.dork_templates:
            template = self.dork_templates[vuln_type]
            dorks.extend(template.get('github', []))
        else:
            for category, template in self.dork_templates.items():
                dorks.extend(template.get('github', [])[:3])
        
        return dorks

    def generate_shodan_dorks(self, vuln_type: str = None) -> List[str]:
        """Generate Shodan dorks."""
        dorks = []
        
        if vuln_type and vuln_type in self.dork_templates:
            template = self.dork_templates[vuln_type]
            dorks.extend(template.get('shodan', []))
        else:
            for category, template in self.dork_templates.items():
                dorks.extend(template.get('shodan', [])[:3])
        
        return dorks

    def generate_cve_dorks(self, cve_id: str, product: str = None) -> List[str]:
        """Generate dorks for a specific CVE."""
        dorks = [
            f'"{cve_id}"',
            f'"{cve_id}" site:github.com',
            f'"{cve_id}" site:nvd.nist.gov',
            f'"{cve_id}" site:vuldb.com',
            f'"{cve_id}" exploit',
            f'"{cve_id}" proof of concept',
            f'"{cve_id}" poc',
            f'"{cve_id}" payload',
        ]
        
        if product:
            dorks.extend([
                f'"{cve_id}" "{product}"',
                f'intitle:"{product}" "{cve_id}"',
                f'inurl:/{product} "{cve_id}"',
            ])
        
        return dorks

    def generate_target_dorks(self, domain: str) -> List[str]:
        """Generate dorks for a specific target domain."""
        dorks = [
            f'site:{domain}',
            f'site:{domain} inurl:/admin',
            f'site:{domain} inurl:/login',
            f'site:{domain} inurl:/api',
            f'site:{domain} filetype:env',
            f'site:{domain} filetype:log',
            f'site:{domain} filetype:sql',
            f'site:{domain} filetype:bak',
            f'site:{domain} "password"',
            f'site:{domain} "secret"',
            f'site:{domain} "api_key"',
            f'site:{domain} "token"',
            f'site:{domain} intitle:"index of"',
            f'site:{domain} intitle:"admin"',
            f'site:{domain} intitle:"login"',
            f'site:{domain} inurl:/.env',
            f'site:{domain} inurl:/.git',
            f'site:{domain} inurl:/wp-admin',
            f'site:{domain} inurl:/phpmyadmin',
            f'site:{domain} inurl:/swagger',
            f'site:{domain} inurl:/graphql',
            f'site:{domain} inurl:/debug',
            f'site:{domain} inurl:/config',
            f'site:{domain} inurl:/backup',
            f'site:{domain} inurl:/test',
        ]
        
        return dorks

    def generate_all_dorks(self, target: str = None) -> Dict[str, List[str]]:
        """Generate all dorks organized by category."""
        all_dorks = {}
        
        for category, template in self.dork_templates.items():
            dorks = []
            dorks.extend(template.get('google', [])[:5])
            dorks.extend(template.get('github', [])[:3])
            dorks.extend(template.get('shodan', [])[:3])
            
            if target:
                dorks = [f"{d} site:{target}" for d in dorks if 'site:' not in d]
            
            all_dorks[category] = dorks
        
        return all_dorks

    def search_google(self, dork: str, max_results: int = 10) -> List[str]:
        """Execute a Google dork search (returns URLs)."""
        results = []
        try:
            import requests
            headers = {'User-Agent': 'Mozilla/5.0'}
            url = f"https://www.google.com/search?q={quote_plus(dork)}&num={max_results}"
            resp = requests.get(url, headers=headers, timeout=10)
            
            urls = re.findall(r'url\?q=(https?://[^&]+)', resp.text)
            for u in urls[:max_results]:
                results.append(u)
        except:
            pass
        
        return results

    def get_stats(self) -> Dict:
        total_google = sum(len(t.get('google', [])) for t in self.dork_templates.values())
        total_github = sum(len(t.get('github', [])) for t in self.dork_templates.values())
        total_shodan = sum(len(t.get('shodan', [])) for t in self.dork_templates.values())
        
        return {
            'categories': len(self.dork_templates),
            'google_dorks': total_google,
            'github_dorks': total_github,
            'shodan_dorks': total_shodan,
            'total': total_google + total_github + total_shodan,
        }
