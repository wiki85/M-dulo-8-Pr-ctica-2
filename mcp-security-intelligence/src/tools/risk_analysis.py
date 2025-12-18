"""
MCP Tool for AI-powered CVE risk analysis using Gemini
"""

from fastmcp import Context
from src.clients.circl_client import CIRCLClient
from src.clients.gemini_client import GeminiClient
from src.utils.helpers import validate_api_key
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


async def summarize_cve_risk_impl(
    cve_id: str,
    asset_context: str = "",
    ctx: Context = None
) -> dict:
    """Implementation of summarize_cve_risk"""
    if ctx:
        await ctx.info(f"🤖 Analizando riesgo de {cve_id} con IA...")
    
    # Verificar que Gemini API key esté configurada
    api_key = os.getenv("GEMINI_API_KEY")
    if not validate_api_key(api_key, "Gemini"):
        error_msg = "Gemini API key no configurada. Configure GEMINI_API_KEY en .env"
        if ctx:
            await ctx.error(f"❌ {error_msg}")
        return {
            "success": False,
            "error": error_msg,
            "cve_id": cve_id
        }
    
    try:
        # Paso 1: Obtener datos técnicos del CVE de CIRCL
        if ctx:
            await ctx.info("📊 Obteniendo datos técnicos de CIRCL...")
        
        async with CIRCLClient() as circl:
            cve_data = await circl.get_cve(cve_id)
        
        # Paso 2: Analizar con Gemini
        if ctx:
            await ctx.info("🧠 Generando análisis con Gemini AI...")
        
        gemini = GeminiClient(api_key)
        analysis = await gemini.analyze_vulnerability(cve_data, asset_context)
        
        if ctx:
            await ctx.info(f"✅ Análisis completado para {cve_id}")
        
        return {
            "success": True,
            "cve_id": cve_id,
            "asset_context": asset_context or "No especificado",
            "technical_data": {
                "cvss_score": cve_data["cvss_score"],
                "severity": cve_data["severity"],
                "cwe": cve_data.get("cwe", "Unknown"),
                "access_vector": cve_data.get("access_vector", "Unknown")
            },
            "ai_analysis": analysis
        }
    
    except ValueError as e:
        # CVE no encontrado
        if ctx:
            await ctx.error(f"❌ {str(e)}")
        return {
            "success": False,
            "error": str(e),
            "cve_id": cve_id
        }
    
    except Exception as e:
        if ctx:
            await ctx.error(f"❌ Error en análisis: {str(e)}")
        return {
            "success": False,
            "error": f"Error al analizar CVE: {str(e)}",
            "cve_id": cve_id
        }


@mcp.tool
async def summarize_cve_risk(
    cve_id: str,
    asset_context: str = "",
    ctx: Context = None
) -> dict:
    """
    Analiza el riesgo de un CVE usando IA (Gemini) para generar un resumen contextualizado.
    
    Combina datos técnicos de CIRCL con análisis de lenguaje natural de Gemini para
    proporcionar un resumen ejecutivo, análisis de riesgo técnico, impacto al negocio
    y recomendaciones de acción priorizadas.
    
    Args:
        cve_id: Identificador CVE (ej: CVE-2024-1234)
        asset_context: Contexto del activo afectado para análisis más preciso
                      (ej: "servidor web público de producción", "base de datos interna")
    
    Returns:
        Análisis estructurado del riesgo con resumen ejecutivo, impacto y recomendaciones
    
    Examples:
        >>> summarize_cve_risk("CVE-2024-3094", "servidor de CI/CD con XZ utils 5.6.0")
        >>> summarize_cve_risk("CVE-2021-44228", "servidor web Java con Log4j")
    """
    return await summarize_cve_risk_impl(cve_id, asset_context, ctx)
