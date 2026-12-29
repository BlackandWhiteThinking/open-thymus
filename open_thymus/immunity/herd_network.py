import aiohttp
import logging
from typing import List, Dict, Any
from .antibody import Antibody

logger = logging.getLogger(__name__)

class GlobalImmuneNetwork:
    """
    Decentralized sharing of defensive antibodies.
    
    In production, this would use IPFS, a P2P protocol, or a public registry.
    For now, it uses a simple HTTP-based registry.
    """
    
    def __init__(self, config: Dict[str, Any]):
        self.registry_url = config.get("registry_url", "https://open-thymus-registry.example.com")
        self.node_id = config.get("node_id", "local_node")
    
    async def broadcast_antibody(self, antibody: Antibody):
        """Push a newly discovered fix to the global network."""
        logger.info(f"Broadcasting antibody: {antibody.vulnerability_signature}")
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.registry_url}/antibodies",
                    json=antibody.to_dict(),
                    timeout=30
                ) as response:
                    if response.status == 201:
                        logger.info("Antibody broadcast successful")
                    else:
                        logger.warning(f"Antibody broadcast failed: {response.status}")
        except Exception as e:
            logger.error(f"Failed to broadcast antibody: {e}")
    
    async def fetch_latest_antibodies(self, limit: int = 100) -> List[Antibody]:
        """Pull latest antibodies from the global network."""
        logger.info(f"Fetching latest antibodies from registry")
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"{self.registry_url}/antibodies?limit={limit}",
                    timeout=30
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        antibodies = [Antibody.from_dict(a) for a in data.get("antibodies", [])]
                        logger.info(f"Received {len(antibodies)} antibodies")
                        return antibodies
                    else:
                        logger.warning(f"Failed to fetch antibodies: {response.status}")
                        return []
        except Exception as e:
            logger.error(f"Failed to fetch antibodies: {e}")
            return []
