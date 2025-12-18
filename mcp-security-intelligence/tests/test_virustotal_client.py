
import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from src.clients.virustotal_client import VirusTotalClient
import vt

class TestVirusTotalClient:
    
    @pytest.mark.asyncio
    async def test_get_cve_not_found(self):
        """Test handling of 404 NotFoundError"""
        with patch('src.clients.virustotal_client.vt.Client') as MockClient:
            mock_client_instance = AsyncMock()
            MockClient.return_value = mock_client_instance
            mock_client_instance.__aenter__.return_value = mock_client_instance
            mock_client_instance.__aexit__.return_value = None
            
            # Simulate NotFoundError
            error = vt.error.APIError('NotFoundError', 'Resource not found')
            mock_client_instance.get_object_async.side_effect = error
            
            client = VirusTotalClient(api_key="fake-key")
            result = await client.get_cve_intelligence("CVE-2024-9999")
            
            assert result["exploitation_status"] == "no-data"
            assert "vt_message" in result
            assert "error" not in result
            assert result["malware_samples"] == 0

    @pytest.mark.asyncio
    async def test_get_cve_success(self):
        """Test successful retrieval"""
        with patch('src.clients.virustotal_client.vt.Client') as MockClient:
            mock_client_instance = AsyncMock()
            MockClient.return_value = mock_client_instance
            mock_client_instance.__aenter__.return_value = mock_client_instance
            mock_client_instance.__aexit__.return_value = None
            
            # Mock successful response object
            mock_obj = MagicMock()
            mock_obj.last_analysis_stats = {'malicious': 5, 'suspicious': 0}
            mock_obj.relationships = {'malware': [{'name': 'WannaCry'}]}
            mock_client_instance.get_object_async.return_value = mock_obj
            
            client = VirusTotalClient(api_key="fake-key")
            result = await client.get_cve_intelligence("CVE-2017-0144")
            
            assert "vt_score" in result
            assert result["vt_score"] == 5
            assert "WannaCry" in result["related_malware"]

    @pytest.mark.asyncio
    async def test_get_cve_api_error(self):
        """Test generic API error"""
        with patch('src.clients.virustotal_client.vt.Client') as MockClient:
            mock_client_instance = AsyncMock()
            MockClient.return_value = mock_client_instance
            mock_client_instance.__aenter__.return_value = mock_client_instance
            mock_client_instance.__aexit__.return_value = None
            
            # Simulate ForbiddenError
            error = vt.error.APIError('ForbiddenError', 'Access denied')
            mock_client_instance.get_object_async.side_effect = error
            
            client = VirusTotalClient(api_key="fake-key")
            result = await client.get_cve_intelligence("CVE-2024-9999")
            
            assert "error" in result
            assert "ForbiddenError" in result["error"]

    @pytest.mark.asyncio
    async def test_get_file_reputation(self):
        """Test file hash lookup"""
        with patch('src.clients.virustotal_client.vt.Client') as MockClient:
            mock_client_instance = AsyncMock()
            MockClient.return_value = mock_client_instance
            mock_client_instance.__aenter__.return_value = mock_client_instance
            mock_client_instance.__aexit__.return_value = None
            
            # Mock file object
            mock_obj = MagicMock()
            mock_obj.last_analysis_stats = {'malicious': 50, 'suspicious': 0}
            mock_obj.reputation = -99
            mock_obj.tags = ['malware', 'trojan']
            mock_client_instance.get_object_async.return_value = mock_obj
            
            client = VirusTotalClient(api_key="fake-key")
            result = await client.get_file_reputation("dummy-hash")
            
            assert result["malicious_votes"] == 50
            assert "malware" in result["tags"]
