"""
Utility functions for Security Intelligence Assistant
"""

from typing import Literal


def calculate_severity(cvss_score: float) -> str:
    """
    Calcula el nivel de severidad basado en el score CVSS
    
    Args:
        cvss_score: Score CVSS (0.0 - 10.0)
    
    Returns:
        str: Nivel de severidad (None, Low, Medium, High, Critical)
    """
    if cvss_score == 0.0:
        return "None"
    elif cvss_score < 4.0:
        return "Low"
    elif cvss_score < 7.0:
        return "Medium"
    elif cvss_score < 9.0:
        return "High"
    else:
        return "Critical"


def format_cve_id(cve_id: str) -> str:
    """
    Normaliza un identificador CVE al formato estándar
    
    Args:
        cve_id: Identificador CVE (puede tener o no el prefijo CVE-)
    
    Returns:
        str: CVE ID normalizado (ej: CVE-2024-1234)
    """
    cve_id = cve_id.strip().upper()
    if not cve_id.startswith("CVE-"):
        cve_id = f"CVE-{cve_id}"
    return cve_id


def truncate_text(text: str, max_length: int) -> str:
    """
    Trunca un texto a una longitud máxima
    
    Args:
        text: Texto a truncar
        max_length: Longitud máxima
    
    Returns:
        str: Texto truncado con "..." si es necesario
    """
    if len(text) <= max_length:
        return text
    return text[:max_length] + "..."


def validate_api_key(api_key: str, service_name: str = "API") -> bool:
    """
    Valida que una API key esté configurada y tenga formato válido
    
    Args:
        api_key: La API key a validar
        service_name: Nombre del servicio (para logging)  
    
    Returns:
        bool: True si la key es válida, False en caso contrario
    """
    if not api_key or len(api_key) < 10:
        return False
    return True
