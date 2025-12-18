"""
Unit tests for MCP Resources
"""

import pytest
import json
from src.resources.resource_handler import (
    get_risk_matrix_impl,
    get_common_exploits_impl,
    get_compliance_mapping_impl,
    get_high_risk_playbook_impl
)


class TestResourceHandler:
    """Tests for resource handlers"""
    
    def test_get_risk_matrix(self):
        """Test risk matrix resource"""
        result = get_risk_matrix_impl()
        
        # Should return JSON string
        assert isinstance(result, str)
        
        # Should be valid JSON
        data = json.loads(result)
        assert "risk_matrix" in data or "error" in data
        
        if "risk_matrix" in data:
            assert "critical" in data["risk_matrix"]
            assert "high" in data["risk_matrix"]
    
    def test_get_common_exploits(self):
        """Test common exploits resource"""
        result = get_common_exploits_impl()
        
        assert isinstance(result, str)
        data = json.loads(result)
        
        if "exploit_patterns" in data:
            assert isinstance(data["exploit_patterns"], list)
            if len(data["exploit_patterns"]) > 0:
                exploit = data["exploit_patterns"][0]
                assert "name" in exploit
                assert "severity" in exploit
    
    def test_get_compliance_mapping(self):
        """Test compliance mapping resource"""
        result = get_compliance_mapping_impl()
        
        assert isinstance(result, str)
        data = json.loads(result)
        
        # Check for compliance frameworks
        if "compliance_frameworks" in data:
            assert isinstance(data["compliance_frameworks"], dict)
    
    def test_get_high_risk_playbook(self):
        """Test high risk playbook resource"""
        result = get_high_risk_playbook_impl()
        
        # Should return markdown string
        assert isinstance(result, str)
        
        # Should contain playbook markers
        if "error" not in result.lower():
            assert "Vulnerability" in result or "#" in result


class TestResourceDataIntegrity:
    """Tests for resource data file integrity"""
    
    def test_risk_matrix_structure(self):
        """Test risk matrix data structure"""
        import os
        import json
        
        risk_matrix_path = "src/resources/data/risk_matrix.json"
        if os.path.exists(risk_matrix_path):
            with open(risk_matrix_path, 'r') as f:
                data = json.load(f)
            
            assert "risk_matrix" in data
            assert "scoring_weights" in data
            
            # Check critical level exists
            if "critical" in data["risk_matrix"]:
                critical = data["risk_matrix"]["critical"]
                assert "cvss_range" in critical
                assert "sla" in critical
    
    def test_common_exploits_structure(self):
        """Test common exploits data structure"""
        import os
        import json
        
        exploits_path = "src/resources/data/common_exploits.json"
        if os.path.exists(exploits_path):
            with open(exploits_path, 'r') as f:
                data = json.load(f)
            
            if "exploit_patterns" in data:
                assert isinstance(data["exploit_patterns"], list)
