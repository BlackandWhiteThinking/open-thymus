import os
import json
import logging
from datetime import datetime
from typing import List, Optional

logger = logging.getLogger(__name__)

class AuthorizationError(Exception):
    """Raised when offensive execution is not authorized."""
    pass

class LocalRoEManager:
    """
    Manages local Rules of Engagement for self-hosted OPEN-THYMUS.
    
    SECURITY MODEL: 
    By default, all offensive execution is blocked. The user must explicitly 
    create a local 'roe.json' file defining their own authorized targets.
    """
    
    def __init__(self, roe_file_path: str = "config/roe.json"):
        self.roe_file_path = roe_file_path
        self.roe_data = self._load_roe()

    def _load_roe(self) -> dict:
        if not os.path.exists(self.roe_file_path):
            logger.warning("No RoE file found. All offensive execution is blocked.")
            return {"authorized": False, "targets": [], "techniques": ["*"]}
        
        try:
            with open(self.roe_file_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to parse RoE file: {e}")
            return {"authorized": False, "targets": [], "techniques": ["*"]}

    def validate(self, target: str, technique_id: str) -> bool:
        """
        Hard-stop validation before any offensive test.
        """
        if not self.roe_data.get("authorized", False):
            raise AuthorizationError(
                "OFFENSIVE EXECUTION BLOCKED: No active Rules of Engagement. "
                "Create and configure config/roe.json to authorize local testing."
            )
        
        # Check if target is in authorized list
        authorized_targets = self.roe_data.get("targets", [])
        if not any(target == t or target.endswith(f".{t}") for t in authorized_targets):
            raise AuthorizationError(
                f"OFFENSIVE EXECUTION BLOCKED: Target '{target}' is not in authorized RoE list."
            )
            
        # Check if technique is authorized
        authorized_techniques = self.roe_data.get("techniques", ["*"])
        if "*" not in authorized_techniques and technique_id not in authorized_techniques:
            raise AuthorizationError(
                f"OFFENSIVE EXECUTION BLOCKED: Technique '{technique_id}' is not authorized."
            )
            
        logger.info(f"Authorization validated for target: {target}, technique: {technique_id}")
        return True
