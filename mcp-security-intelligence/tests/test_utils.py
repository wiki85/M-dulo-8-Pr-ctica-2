"""
Unit tests for utility helper functions
"""

import pytest
from src.utils.helpers import (
    calculate_severity,
    format_cve_id,
    truncate_text,
    validate_api_key
)


class TestCalculateSeverity:
    """Tests for calculate_severity function"""
    
    def test_critical_severity(self):
        assert calculate_severity(9.5) == "Critical"
        assert calculate_severity(10.0) == "Critical"
    
    def test_high_severity(self):
        assert calculate_severity(7.5) == "High"
        assert calculate_severity(8.9) == "High"
    
    def test_medium_severity(self):
        assert calculate_severity(4.5) == "Medium"
        assert calculate_severity(6.9) == "Medium"
    
    def test_low_severity(self):
        assert calculate_severity(2.0) == "Low"
        assert calculate_severity(3.9) == "Low"
    
    def test_none_severity(self):
        assert calculate_severity(0.0) == "None"
    
    def test_edge_cases(self):
        assert calculate_severity(9.0) == "Critical"
        assert calculate_severity(7.0) == "High"
        assert calculate_severity(4.0) == "Medium"


class TestFormatCveId:
    """Tests for format_cve_id function"""
    
    def test_with_prefix(self):
        assert format_cve_id("CVE-2021-44228") == "CVE-2021-44228"
    
    def test_without_prefix(self):
        assert format_cve_id("2021-44228") == "CVE-2021-44228"
    
    def test_lowercase(self):
        assert format_cve_id("cve-2021-44228") == "CVE-2021-44228"
    
    def test_mixed_case(self):
        assert format_cve_id("CvE-2021-44228") == "CVE-2021-44228"
    
    def test_no_prefix_lowercase(self):
        assert format_cve_id("2024-3094") == "CVE-2024-3094"


class TestTruncateText:
    """Tests for truncate_text function"""
    
    def test_short_text(self):
        text = "Short text"
        assert truncate_text(text, 50) == "Short text"
    
    def test_long_text(self):
        text = "This is a very long text that should be truncated to a shorter length"
        result = truncate_text(text, 30)
        assert len(result) <= 33  # 30 + "..."
        assert result.endswith("...")
    
    def test_exact_length(self):
        text = "Exactly thirty characters!!!!"
        result = truncate_text(text, 30)
        assert result == text
    
    def test_empty_text(self):
        assert truncate_text("", 10) == ""


class TestValidateApiKey:
    """Tests for validate_api_key function"""
    
    def test_valid_key(self):
        assert validate_api_key("valid_key_12345") == True
    
    def test_empty_key(self):
        assert validate_api_key("") == False
    
    def test_none_key(self):
        assert validate_api_key(None) == False
    
    def test_short_key(self):
        # Keys should be at least 10 characters
        assert validate_api_key("short") == False
        assert validate_api_key("exactly10c") == True
