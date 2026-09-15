import ipaddress
import socket
from urllib.parse import urlparse
from fastapi import HTTPException, status

FORBIDDEN_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("10.0.0.0/8"),       # RFC 1918 Private
    ipaddress.ip_network("172.16.0.0/12"),    # RFC 1918 Private
    ipaddress.ip_network("192.168.0.0/16"),   # RFC 1918 Private
    ipaddress.ip_network("169.254.0.0/16"),   # Cloud Metadata (AWS/GCP/Azure)
    ipaddress.ip_network("::1/128"),          # IPv6 Loopback
    ipaddress.ip_network("fc00::/7"),         # IPv6 Private
]

def validate_public_https_url(url_str: str) -> str:
    """
    Prevents SSRF attacks.
    Ensures the URL uses HTTPS and resolves exclusively to a public, non-cloud-metadata IP.
    """
    parsed = urlparse(url_str)
    
    if parsed.scheme != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SIEM webhook URL must use secure HTTPS protocol."
        )
        
    hostname = parsed.hostname
    if not hostname:
        raise HTTPException(status_code=400, detail="Invalid URL hostname.")

    try:
        # Resolve DNS to physical IP
        ip_addresses = socket.getaddrinfo(hostname, None)
        for item in ip_addresses:
            ip_str = item[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            
            for forbidden in FORBIDDEN_NETWORKS:
                if ip_obj in forbidden:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Access to private or metadata network targets is forbidden."
                    )
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Could not resolve SIEM hostname.")

    return url_str