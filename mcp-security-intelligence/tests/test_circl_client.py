"""
Unit tests for CIRCL API client
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from src.clients.circl_client import CIRCLClient


class TestCIRCLClient:
    """Tests for CIRCLClient"""
    
    @pytest.mark.asyncio
    async def test_get_cve_success(self, sample_cve_data):
        """Test successful CVE retrieval"""
        client = CIRCLClient()
        
        # Mock the HTTP response
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.json = AsyncMock(return_value={
            "id": "CVE-2021-44228",
            "summary": "Apache Log4j2 JNDI features...",
            "cvss": 10.0,
            "vulnerable_product": ["Apache Log4j 2.0-beta9"],
            "references": ["https://nvd.nist.gov"],
            "Published": "2021-12-10",
            "Modified": "2023-12-13",
            "cwe": "CWE-502",
            "access": {"vector": "NETWORK"}
        })
        
        with patch.object(client, 'session') as mock_session:
            mock_session.get = MagicMock(return_value=mock_response)
            mock_session.get.return_value.__aenter__ = AsyncMock(return_value=mock_response)
            mock_session.get.return_value.__aexit__ = AsyncMock()
            
            result = await client.get_cve("CVE-2021-44228")
            
            assert result["id"] == "CVE-2021-44228"
            assert result["cvss_score"] == 10.0
            assert result["severity"] == "Critical"
    
    @pytest.mark.asyncio
    async def test_get_cve_not_found(self):
        """Test CVE not found (404)"""
        client = CIRCLClient()
        
        # Since we removed the runtime check for session, we just need to verify the response handling
        # Using a proper AsyncMock structure for the context manager
        
        mock_response = AsyncMock()
        mock_response.status = 404
        
        # Create a mock that acts as an async context manager
        # The key is that __aenter__ must be async and return the response
        mock_ctx = AsyncMock()
        mock_ctx.__aenter__.return_value = mock_response
        mock_ctx.__aexit__.return_value = None
        
        # Mock the session.get to return this context manager
        with patch.object(client, 'session') as mock_session:
             mock_session.get.return_value = mock_ctx
             
             with pytest.raises(ValueError, match="CVE no encontrado"):
                 await client.get_cve("CVE-9999-9999")
    
    @pytest.mark.asyncio
    async def test_search_cves_success(self, sample_cve_list):
        """Test successful CVE search"""
        client = CIRCLClient()
        
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.json = AsyncMock(return_value={
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-44228",
                        "descriptions": [{"lang": "en", "value": "Log4Shell vulnerability"}],
                        "metrics": {
                            "cvssMetricV31": [{"cvssData": {"baseScore": 10.0}}]
                        },
                        "published": "2021-12-10"
                    }
                }
            ],
            "totalResults": 100
        })
        
        with patch.object(client, 'session') as mock_session:
            mock_session.get = MagicMock(return_value=mock_response)
            mock_session.get.return_value.__aenter__ = AsyncMock(return_value=mock_response)
            mock_session.get.return_value.__aexit__ = AsyncMock()
            
            result = await client.search_cves("log4j", limit=5)
            
            assert result["keyword"] == "log4j"
            assert result["total_found"] == 100
            assert len(result["cves"]) > 0
            assert result["source"] == "NVD"
    
    @pytest.mark.asyncio
    async def test_context_manager(self):
        """Test async context manager"""
        async with CIRCLClient() as client:
            assert client.session is not None
