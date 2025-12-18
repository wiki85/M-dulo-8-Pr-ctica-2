"""
Unit tests for MCP Tools
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from fastmcp import Context


class TestCVESearchTools:
    """Tests for CVE search tools"""
    
    @pytest.mark.asyncio
    async def test_search_cve_by_id_success(self, sample_cve_data):
        """Test successful CVE ID search"""
        from src.tools.cve_search import search_cve_by_id_impl
        
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.info = AsyncMock()
        mock_ctx.error = AsyncMock()
        
        with patch('src.tools.cve_search.CIRCLClient') as MockClient:
            mock_client = MagicMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock()
            mock_client.get_cve = AsyncMock(return_value=sample_cve_data)
            MockClient.return_value = mock_client
            
            result = await search_cve_by_id_impl("CVE-2021-44228", ctx=mock_ctx)
            
            assert result["success"] == True
            assert result["cve"]["id"] == "CVE-2021-44228"
            mock_ctx.info.assert_called()
    
    @pytest.mark.asyncio
    async def test_search_cve_by_id_not_found(self):
        """Test CVE not found"""
        from src.tools.cve_search import search_cve_by_id_impl
        
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.info = AsyncMock()
        mock_ctx.error = AsyncMock()
        
        with patch('src.tools.cve_search.CIRCLClient') as MockClient:
            mock_client = MagicMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            # IMPORTANT: __aexit__ must return None to propagate exceptions!
            mock_client.__aexit__ = AsyncMock(return_value=None)
            mock_client.get_cve = AsyncMock(side_effect=ValueError("CVE no encontrado"))
            MockClient.return_value = mock_client
            
            result = await search_cve_by_id_impl("CVE-9999-9999", ctx=mock_ctx)
            
            assert result["success"] == False
            assert "error" in result
            mock_ctx.error.assert_called()
    
    @pytest.mark.asyncio
    async def test_search_cves_by_keyword(self, sample_cve_list):
        """Test CVE keyword search"""
        from src.tools.cve_search import search_cves_by_keyword_impl
        
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.info = AsyncMock()
        
        with patch('src.tools.cve_search.CIRCLClient') as MockClient:
            mock_client = MagicMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock()
            mock_client.search_cves = AsyncMock(return_value={
                "keyword": "log4j",
                "total_found": 50,
                "cves": sample_cve_list
            })
            MockClient.return_value = mock_client
            
            result = await search_cves_by_keyword_impl("log4j", limit=10, ctx=mock_ctx)
            
            assert result["success"] == True
            assert result["results"]["total_found"] == 50
            assert len(result["results"]["cves"]) == 2


class TestAssetScannerTool:
    """Tests for asset scanner tool"""
    
    @pytest.mark.asyncio
    async def test_check_asset_exposure(self, sample_asset_inventory):
        """Test asset exposure check"""
        from src.tools.asset_scanner import check_asset_exposure
        
        mock_ctx = MagicMock(spec=Context)
        mock_ctx.info = AsyncMock()
        
        # Mock CIRCL searches
        with patch('src.tools.asset_scanner.CIRCLClient') as MockClient:
            mock_client = MagicMock()
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock()
            mock_client.search_cves = AsyncMock(return_value={
                "cves": [{"cvss": 8.5}, {"cvss": 7.0}]
            })
            MockClient.return_value = mock_client
            
            result = await check_asset_exposure(
                asset_name="Test Server",
                software_inventory=sample_asset_inventory,
                ctx=mock_ctx
            )
            
            assert result["success"] == True
            assert "risk_score" in result
            assert "vulnerabilities_found" in result
