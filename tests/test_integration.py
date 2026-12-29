import pytest
import asyncio
from open_thymus.core import OPENThymusOrchestrator
from open_thymus.offensive.authorization import LocalRoEManager, AuthorizationError

def test_authorization_blocks_by_default():
    """Test that offensive execution is blocked without RoE."""
    roe_manager = LocalRoEManager(roe_file_path="config/nonexistent.json")
    
    with pytest.raises(AuthorizationError):
        roe_manager.validate("example.com", "T1190")

def test_authorization_allows_with_roe():
    """Test that offensive execution is allowed with valid RoE."""
    roe_manager = LocalRoEManager(roe_file_path="config/roe.example.json")
    
    # Should not raise
    result = roe_manager.validate("example.com", "T1190")
    assert result is True

@pytest.mark.asyncio
async def test_orchestrator_initialization():
    """Test that orchestrator initializes correctly."""
    orchestrator = OPENThymusOrchestrator(config_path="config/settings.example.json")
    assert orchestrator is not None
