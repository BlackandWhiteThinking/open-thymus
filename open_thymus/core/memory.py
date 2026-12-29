import json
import os
from typing import Dict, List, Any
from datetime import datetime

class ImmuneMemory:
    """Persistent storage for discovered weaknesses and defensive patches."""
    
    def __init__(self, storage_path: str = "data/memory.json"):
        self.storage_path = storage_path
        self.memory = self._load_memory()
    
    def _load_memory(self) -> Dict[str, Any]:
        if not os.path.exists(self.storage_path):
            return {"weaknesses": [], "antibodies": []}
        
        try:
            with open(self.storage_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            return {"weaknesses": [], "antibodies": []}
    
    def _save_memory(self):
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        with open(self.storage_path, 'w') as f:
            json.dump(self.memory, f, indent=2)
    
    async def store_weakness(self, target: str, technique_id: str, evidence: Dict[str, Any], timestamp: str):
        """Store a discovered weakness."""
        self.memory["weaknesses"].append({
            "target": target,
            "technique_id": technique_id,
            "evidence": evidence,
            "timestamp": timestamp
        })
        self._save_memory()
    
    async def store_antibody(self, antibody_data: Dict[str, Any]):
        """Store a defensive antibody."""
        self.memory["antibodies"].append(antibody_data)
        self._save_memory()
    
    async def get_recent_weaknesses(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent weaknesses."""
        return self.memory["weaknesses"][-limit:]
    
    async def get_antibodies(self) -> List[Dict[str, Any]]:
        """Get all antibodies."""
        return self.memory["antibodies"]
