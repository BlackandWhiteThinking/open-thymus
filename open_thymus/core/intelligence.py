import aiohttp
import logging
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class ThreatIntelligenceFeed:
    """Ingests threat intelligence from multiple sources."""
    
    def __init__(self, sources: List[str]):
        self.sources = sources
        self.intel_cache = []
    
    async def fetch_latest_threats(self) -> List[Dict[str, Any]]:
        """Fetch latest threats from all configured sources."""
        threats = []
        
        for source in self.sources:
            try:
                if source == "cisa_kev":
                    threats.extend(await self._fetch_cisa_kev())
                elif source == "mitre_attack":
                    threats.extend(await self._fetch_mitre_attack())
                # Add more sources as needed
            except Exception as e:
                logger.error(f"Failed to fetch from {source}: {e}")
        
        return threats
    
    async def _fetch_cisa_kev(self) -> List[Dict[str, Any]]:
        """Fetch from CISA Known Exploited Vulnerabilities."""
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as response:
                data = await response.json()
                return [
                    {
                        "mitre_id": v.get("cveID"),
                        "source": "cisa_kev",
                        "description": v.get("shortDescription"),
                        "severity": "critical"
                    }
                    for v in data.get("vulnerabilities", [])[:50]  # Limit for testing
                ]
    
    async def _fetch_mitre_attack(self) -> List[Dict[str, Any]]:
        """Fetch from MITRE ATT&CK framework."""
        # Simplified - would need to parse the actual ATT&CK STIX data
        return [
            {
                "mitre_id": "T1190",
                "source": "mitre_attack",
                "description": "Exploit Public-Facing Application",
                "severity": "high"
            },
            {
                "mitre_id": "T1078",
                "source": "mitre_attack",
                "description": "Valid Accounts",
                "severity": "high"
            }
        ]
