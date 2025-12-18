#!/usr/bin/env python3
"""
Security Intelligence Assistant - MCP Server
Máster en IA Aplicada a la Ciberseguridad - Módulo 8 Práctica 2

Este servidor MCP proporciona herramientas de análisis de vulnerabilidades
e inteligencia de amenazas para SOC/Blue Team operations.
"""

from fastmcp import FastMCP
import os
import sys
from dotenv import load_dotenv

# Cargar variables de entorno
load_dotenv()

# Importar instancia del servidor MCP desde módulo compartido
# Esto evita imports circulares con tools/resources/prompts
from src.mcp_instance import mcp

# Importar y registrar tools, resources y prompts
# Los decoradores @mcp.tool, @mcp.resource y @mcp.prompt registran automáticamente
from src.tools.cve_search import search_cve_by_id, search_cves_by_keyword
from src.tools.risk_analysis import summarize_cve_risk
from src.tools.asset_scanner import check_asset_exposure
from src.tools.playbook_generator import get_mitigation_playbook
from src.tools.threat_intel import correlate_threat_intelligence, check_file_reputation

from src.resources.resource_handler import (
    get_high_risk_playbook,
    get_risk_matrix,
    get_common_exploits,
    get_compliance_mapping
)

from src.prompts.analyze_asset import analyze_asset_vulnerabilities
from src.prompts.weekly_report import security_weekly_report
from src.prompts.incident_response import incident_response_advisor


def main():
    """Punto de entrada principal del servidor"""
    # Verificar API keys
    if not os.getenv("GEMINI_API_KEY"):
        print("⚠️  WARNING: GEMINI_API_KEY no configurada", file=sys.stderr)
    
    if not os.getenv("VIRUSTOTAL_API_KEY"):
        print("⚠️  WARNING: VIRUSTOTAL_API_KEY no configurada", file=sys.stderr)
    
    print("🚀 Iniciando Security Intelligence Assistant MCP Server...", file=sys.stderr)
    print("📦 FastMCP versión: 2.14+", file=sys.stderr)
    print("📝 Tools: 6 | Resources: 4 | Prompts: 3", file=sys.stderr)
    print("\n✅ Servidor listo para conexiones MCP via STDIO", file=sys.stderr)
    
    # FastMCP en modo STDIO para LM Studio
    # En lugar de mcp.run(), usamos el servidor STDIO directamente
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
