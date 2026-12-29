import aiohttp
import logging
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

class SecurityTxtScanner:
    """
    Scans domains for security.txt files to determine opt-in status.
    
    security.txt is a standard (RFC 9116) that allows domain owners to
    define security policies and contact information.
    """
    
    SECURITY_TXT_PATHS = [
        "/.well-known/security.txt",
        "/security.txt"
    ]
    
    async def check_opt_in(self, domain: str) -> Optional[Dict[str, Any]]:
        """
        Check if a domain has opted in to automated security testing.
        
        Returns opt-in configuration if found, None otherwise.
        """
        for path in self.SECURITY_TXT_PATHS:
            url = f"https://{domain}{path}"
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, timeout=10) as response:
                        if response.status == 200:
                            content = await response.text()
                            return self._parse_security_txt(content, domain)
            except Exception as e:
                logger.debug(f"Failed to fetch security.txt from {url}: {e}")
                continue
        
        return None
    
    def _parse_security_txt(self, content: str, domain: str) -> Dict[str, Any]:
        """
        Parse security.txt content and extract opt-in configuration.
        
        Looks for specific fields that indicate consent to automated testing:
        - Testing: allowed
        - Automated-Testing: allowed
        - Bug-Bounty: <url>
        """
        opt_in = {
            "domain": domain,
            "automated_testing_allowed": False,
            "bug_bounty_url": None,
            "contact": None
        }
        
        for line in content.split('\n'):
            line = line.strip()
            
            if line.startswith('#') or not line:
                continue
            
            if ':' in line:
                key, value = line.split(':', 1)
                key = key.strip().lower()
                value = value.strip()
                
                if key in ['testing', 'automated-testing']:
                    if value.lower() in ['allowed', 'yes', 'true']:
                        opt_in["automated_testing_allowed"] = True
                
                elif key == 'bug-bounty':
                    opt_in["bug_bounty_url"] = value
                
                elif key == 'contact':
                    opt_in["contact"] = value
        
        return opt_in
