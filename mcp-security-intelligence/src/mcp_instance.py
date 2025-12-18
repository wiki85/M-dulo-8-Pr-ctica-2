"""
Instancia global del servidor FastMCP
Este módulo se importa en server.py y en todos los tools/resources/prompts
para evitar imports circulares
"""

from fastmcp import FastMCP

# Crear instancia del servidor MCP
# FastMCP 2.14+ solo acepta name como parámetro
mcp = FastMCP("Security Intelligence Assistant")
