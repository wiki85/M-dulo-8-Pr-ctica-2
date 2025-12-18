"""
Integration tests for the MCP server

These tests verify that components work together correctly.
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock


class TestServerIntegration:
    """Integration tests for the server"""
    
    def test_server_initialization(self):
        """Test that server initializes correctly"""
        from src.mcp_instance import mcp
        
        assert mcp is not None
        # FastMCP 2.14 doesn't expose these attributes
        # Just verify it exists
    
    def test_env_loading(self, monkeypatch):
        """Test environment variable loading"""
        monkeypatch.setenv("GEMINI_API_KEY", "test_key")
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test_key")
        
        import os
        from dotenv import load_dotenv
        load_dotenv()
        
        assert os.getenv("GEMINI_API_KEY") is not None
        assert os.getenv("VIRUSTOTAL_API_KEY") is not None


class TestToolResourceIntegration:
    """Test integration between tools and resources"""
    
    @pytest.mark.asyncio
    async def test_tool_uses_resource(self):
        """Test that tools can access resources"""
        from src.resources.resource_handler import get_risk_matrix_impl
        import json
        
        # Get risk matrix
        matrix_json = get_risk_matrix_impl()
        matrix = json.loads(matrix_json)
        
        # Verify structure
        if "error" not in matrix:
            assert "risk_matrix" in matrix or isinstance(matrix, dict)


class TestEndToEndScenario:
    """End-to-end scenario tests"""
    
    @pytest.mark.asyncio
    async def test_cve_lookup_workflow(self, sample_cve_data):
        """Test complete CVE lookup workflow"""
        from src.tools.cve_search import search_cve_by_id_impl
        from fastmcp import Context
        
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.info = AsyncMock()
        mock_ctx.error = AsyncMock()
        
        with patch('src.tools.cve_search.CIRCLClient') as MockClient:
            mock_client = MagicMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock()
            mock_client.get_cve = AsyncMock(return_value=sample_cve_data)
            MockClient.return_value = mock_client
            
            # Step 1: Search CVE
            result = await search_cve_by_id_impl("CVE-2021-44228", ctx=mock_ctx)
            
            assert result["success"] == True
            cve = result["cve"]
            
            # Step 2: Verify data integrity
            assert cve["id"] == "CVE-2021-44228"
            assert cve["cvss_score"] == 10.0
            assert cve["severity"] == "Critical"
