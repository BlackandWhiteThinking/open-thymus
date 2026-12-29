import subprocess
import json
import logging
from typing import Dict, Any, Optional
from dataclasses import dataclass
from .authorization import LocalRoEManager, AuthorizationError

logger = logging.getLogger(__name__)

@dataclass
class OffensiveTestResult:
    """Result of an offensive test execution."""
    success: bool
    evidence: Dict[str, Any]
    technique_id: str
    confidence: float
    execution_time_ms: int

class ARTEXAdapter:
    """
    Open-source plugin to bridge OPEN-THYMUS with local ARTEX execution.
    
    REQUIREMENTS:
    - User must have ARTEX installed locally.
    - User must configure the path to the ARTEX executable in config/settings.json.
    - User must have a valid local RoE (config/roe.json).
    """
    
    def __init__(self, artex_binary_path: str, roe_manager: LocalRoEManager):
        self.artex_binary = artex_binary_path
        self.roe = roe_manager

    async def execute_test(
        self,
        target: str,
        technique: Dict[str, Any],
        constraints: Dict[str, Any]
    ) -> OffensiveTestResult:
        """
        Executes a real, local offensive test against an authorized target.
        """
        # 1. HARD STOP: Validate authorization
        self.roe.validate(target, technique.get("mitre_id", "UNKNOWN"))
        
        technique_id = technique.get("mitre_id", "T0000")
        logger.info(f"Initiating local ARTEX execution for {technique_id} against {target}")
        
        # 2. Build the ARTEX command line arguments
        cmd = [
            self.artex_binary,
            "--target", target,
            "--technique", technique_id,
            "--mode", "proof_of_concept",
            "--rate-limit", str(constraints.get("rate_limit", 5)),
            "--output-format", "json",
            "--timeout", str(constraints.get("timeout_seconds", 300))
        ]
        
        try:
            # 3. Execute locally (No cloud API, no refusals)
            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=constraints.get("timeout_seconds", 300) + 10
            )
            
            # 4. Parse the local ARTEX output
            if process.returncode == 0:
                result_data = json.loads(process.stdout)
                return OffensiveTestResult(
                    success=result_data.get("breach_successful", False),
                    evidence=result_data.get("evidence", {}),
                    technique_id=technique_id,
                    confidence=result_data.get("confidence", 0.8),
                    execution_time_ms=result_data.get("execution_time_ms", 0)
                )
            else:
                logger.warning(f"ARTEX execution failed or blocked: {process.stderr}")
                return OffensiveTestResult(
                    success=False,
                    evidence={"error": process.stderr},
                    technique_id=technique_id,
                    confidence=0.0,
                    execution_time_ms=0
                )
                
        except subprocess.TimeoutExpired:
            logger.error(f"ARTEX execution timed out for {target}")
            return OffensiveTestResult(
                success=False, 
                evidence={"error": "timeout"}, 
                technique_id=technique_id, 
                confidence=0.0, 
                execution_time_ms=0
            )
        except Exception as e:
            logger.error(f"Unexpected error during ARTEX execution: {e}")
            raise
