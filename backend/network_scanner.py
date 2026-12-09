# backend/network_scanner.py
import socket
import ssl
import datetime
from urllib.parse import urlparse

def parse_domain(url: str) -> str:
    """Extracts clean domain name from URL."""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    return parsed.hostname or ""

def scan_domain(url: str) -> dict:
    """
    Performs active network scans on a URL:
    1. Resolves DNS to IP.
    2. Conducts SSL/TLS handshake to extract certificate issuer and expiry.
    """
    domain = parse_domain(url)
    
    result = {
        "domain": domain,
        "dns_resolved": False,
        "ip_address": "unresolved",
        "ssl_active": False,
        "ssl_issuer": "unknown",
        "ssl_expiry": "N/A",
        "ssl_days_remaining": -1,
        "active_scan_completed": True
    }
    
    if not domain:
        return result
        
    # 1. DNS Resolution
    try:
        ip = socket.gethostbyname(domain)
        result["dns_resolved"] = True
        result["ip_address"] = ip
    except socket.gaierror:
        result["ip_address"] = "DNS Resolution Failed (Domain Offline or Fake)"
        result["active_scan_completed"] = False
        return result # No need to check SSL if DNS fails
        
    # 2. SSL/TLS check (port 443)
    # Use standard library to connect and fetch cert
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    
    # Fast socket timeout (2 seconds)
    try:
        with socket.create_connection((domain, 443), timeout=2.0) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                
                result["ssl_active"] = True
                
                # Extract Issuer
                issuer = dict(x[0] for x in cert.get('issuer', []))
                common_name = issuer.get('commonName', 'Unknown')
                org_name = issuer.get('organizationName', common_name)
                result["ssl_issuer"] = org_name
                
                # Extract Expiry Date
                # cert['notAfter'] e.g. 'Oct 23 23:59:59 2026 GMT'
                expiry_str = cert.get('notAfter')
                if expiry_str:
                    try:
                        # Parse date string
                        expiry_date = datetime.datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                        result["ssl_expiry"] = expiry_date.strftime("%Y-%m-%d")
                        
                        # Calculate remaining days
                        delta = expiry_date - datetime.datetime.utcnow()
                        result["ssl_days_remaining"] = max(0, delta.days)
                    except Exception:
                        result["ssl_expiry"] = expiry_str
    except Exception as e:
        # Port 443 closed, connection timeout, or SSL validation error
        result["ssl_active"] = False
        
        # Check if it was a self-signed or invalid cert error
        err_msg = str(e).lower()
        if "self signed" in err_msg or "verify failed" in err_msg:
            result["ssl_issuer"] = "Untrusted Self-Signed / Invalid Cert"
        else:
            result["ssl_issuer"] = "No Active SSL Certificate (HTTP Only)"
            
    return result

if __name__ == "__main__":
    # Test scanner
    import sys
    test_url = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    print(f"Scanning {test_url}...")
    print(scan_domain(test_url))
