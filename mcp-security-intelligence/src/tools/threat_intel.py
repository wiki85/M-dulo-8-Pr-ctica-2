"""
MCP Tool for threat intelligence correlation using VirusTotal
"""

from fastmcp import Context
from src.clients.virustotal_client import VirusTotalClient
from src.utils.helpers import validate_api_key, format_cve_id
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


async def correlate_threat_intelligence_impl(
    cve_id: str,
    ctx: Context = None
) -> dict:
    """Implementation of correlate_threat_intelligence"""
    if ctx:
        await ctx.info(f"🔍 Consultando VirusTotal para {cve_id}...")
    
    # Normalizar CVE ID
    cve_id = format_cve_id(cve_id)
    
    # Verificar que VirusTotal API key esté configurada
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not validate_api_key(api_key, "VirusTotal"):
        error_msg = "VirusTotal API key no configurada. Configure VIRUSTOTAL_API_KEY en .env"
        if ctx:
            await ctx.error(f"❌ {error_msg}")
        return {
            "success": False,
            "error": error_msg,
            "cve_id": cve_id
        }
    
    try:
        vt_client = VirusTotalClient(api_key)
        threat_data = await vt_client.get_cve_intelligence(cve_id)
        
        # Verificar respuesta "no-data" (404/Not Found handled gracefully)
        if threat_data.get("exploitation_status") == "no-data":
            if ctx:
                msg = threat_data.get("vt_message", "Datos no disponibles en VirusTotal.")
                await ctx.info(f"ℹ️  {msg}")
                # Add explicit links for manual verification
                await ctx.info(f"👉 Verificar manualmente: https://www.virustotal.com/gui/search/{cve_id}")
        
        elif "error" in threat_data:
            if ctx:
                await ctx.error(f"⚠️  {threat_data['error']}")
        else:
            if ctx:
                status = threat_data.get("exploitation_status", "unknown")
                malware_count = threat_data.get("malware_samples", 0)
                
                status_emoji = {
                    "in-the-wild": "🚨",
                    "poc-available": "⚠️",
                    "none-detected": "✅",
                    "no-data": "ℹ️",
                    "unknown": "❓"
                }.get(status, "❓")
                
                await ctx.info(
                    f"{status_emoji} Estado: {status} | "
                    f"Muestras de malware: {malware_count}"
                )
        
        return {
            "success": True,
            **threat_data
        }
    
    except Exception as e:
        if ctx:
            await ctx.error(f"❌ Error al consultar VirusTotal: {str(e)}")
        
        return {
            "success": False,
            "error": f"Error de VirusTotal: {str(e)}",
            "cve_id": cve_id,
            "exploitation_status": "unknown",
            "related_malware": [],
            "malware_samples": 0,
            "threat_actors": [],
            "recent_campaigns": []
        }


@mcp.tool
async def correlate_threat_intelligence(
    cve_id: str,
    ctx: Context = None
) -> dict:
    """
    Correlaciona un CVE con inteligencia de amenazas de VirusTotal.
    
    Proporciona información sobre explotación activa (in-the-wild), malware asociado,
    actores de amenazas conocidos, campañas recientes y score de detección de VT.
    
    Esta tool es CRÍTICA para determinar si una vulnerabilidad está siendo
    activamente explotada en entornos reales.
    
    Args:
        cve_id: Identificador CVE (ej: CVE-2024-1234)
    
    Returns:
        Inteligencia de amenazas incluyendo estado de explotación, malware relacionado,
        threat actors, campañas y métricas de VirusTotal
    
    Examples:
        >>> correlate_threat_intelligence("CVE-2024-3094")  # Backdoor XZ
        >>> correlate_threat_intelligence("CVE-2017-0144")  # EternalBlue
    """
    return await correlate_threat_intelligence_impl(cve_id, ctx)


@mcp.tool
async def check_file_reputation(
    file_hash: str,
    ctx: Context = None
) -> dict:
    """
    Verifica la reputación de un archivo en VirusTotal mediante su hash.
    
    Esta herramienta funciona correctamente con la API gratuita (Standard Tier).
    
    Args:
        file_hash: Hash MD5, SHA1 o SHA256 del archivo
    
    Returns:
        Dict con score de detección, tags y metadatos del archivo
    """
    if ctx:
        await ctx.info(f"🔍 Consultando reputación de archivo: {file_hash}...")
    
    # Verificar API key
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not validate_api_key(api_key, "VirusTotal"):
        error_msg = "VirusTotal API key no configurada."
        if ctx:
            await ctx.error(f"❌ {error_msg}")
        return {"success": False, "error": error_msg}
        
    try:
        vt_client = VirusTotalClient(api_key)
        report = await vt_client.get_file_reputation(file_hash)
        
        if report.get("found", True) is False:
            if ctx:
                await ctx.info(f"ℹ️  Archivo no encontrado en VirusTotal: {file_hash}")
            return {"success": True, "found": False, "hash": file_hash}
            
        if "error" in report:
            if ctx:
                await ctx.error(f"❌ Error: {report['error']}")
            return {"success": False, "error": report['error']}
            
        # Log exitoso
        malicious = report.get('malicious_votes', 0)
        total = report.get('total_votes', 0)
        
        if ctx:
            emoji = "🔴" if malicious > 0 else "mj️"
            await ctx.info(f"{emoji} Detecciones: {malicious}/{total} | Tags: {', '.join(report.get('tags', []))}")
            
        return {
            "success": True,
            "found": True,
            "reputation": report
        }
        
    except Exception as e:
        if ctx:
            await ctx.error(f"❌ Error interno: {str(e)}")
        return {"success": False, "error": str(e)}
