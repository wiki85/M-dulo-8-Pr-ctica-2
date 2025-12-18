"""
Pytest configuration and shared fixtures
"""

import pytest
import os
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

# Mock API keys for testing
os.environ["GEMINI_API_KEY"] = "test_gemini_key_12345"
os.environ["VIRUSTOTAL_API_KEY"] = "test_vt_key_67890"


@pytest.fixture
def mock_env_vars(monkeypatch):
    """Mock environment variables for tests"""
    monkeypatch.setenv("GEMINI_API_KEY", "test_gemini_key")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test_vt_key")


@pytest.fixture
def sample_cve_data():
    """Sample CVE data for testing"""
    return {
        "id": "CVE-2021-44228",
        "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
        "cvss_score": 10.0,
        "severity": "Critical",
        "affected_products": ["Apache Log4j 2.0-beta9 to 2.15.0"],
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
        "published_date": "2021-12-10",
        "last_modified": "2023-12-13",
        "cwe": "CWE-502",
        "access_vector": "NETWORK"
    }


@pytest.fixture
def sample_cve_list():
    """Sample list of CVEs for testing"""
    return [
        {
            "id": "CVE-2021-44228",
            "summary": "Log4Shell vulnerability",
            "cvss": 10.0,
            "severity": "Critical",
            "published": "2021-12-10"
        },
        {
            "id": "CVE-2024-3094",
            "summary": "XZ Utils backdoor",
            "cvss": 9.8,
            "severity": "Critical",
            "published": "2024-03-29"
        }
    ]


@pytest.fixture
def sample_threat_intel():
    """Sample threat intelligence data"""
    return {
        "cve_id": "CVE-2021-44228",
        "exploitation_status": "active",
        "related_malware": ["Mirai", "Muhstik"],
        "threat_actors": ["APT41", "Lazarus"],
        "first_seen": "2021-12-10",
        "last_seen": "2024-01-15",
        "references": []
    }


@pytest.fixture
def sample_asset_inventory():
    """Sample asset software inventory"""
    return [
        {"name": "Apache", "version": "2.4.49"},
        {"name": "OpenSSL", "version": "1.1.1k"},
        {"name": "Log4j", "version": "2.14.1"}
    ]
