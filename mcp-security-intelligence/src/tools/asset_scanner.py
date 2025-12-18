"""
MCP Tool for checking asset exposure to vulnerabilities
"""

from fastmcp import Context
from src.clients.circl_client import CIRCLClient
from src.utils.helpers import calculate_severity
from typing import List
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


async def check_asset_exposure(
    asset_name: str,
    software_inventory: List[dict],
    ctx: Context = None
) -> dict:
    """
    Verifica la exposición de un activo analizando su inventario de software contra CVEs conocidos.
    
    Args:
        asset_name: Identificador del activo (ej: "Web Server Prod-01")
        software_inventory: Lista de diccionarios con keys 'name' y 'version'
                            ej: [{"name": "Apache", "version": "2.4.40"}]
    
    Returns:
        Dict con el reporte de vulnerabilidades detectadas
    """
    if ctx:
        await ctx.info(f"🔍 Analizando exposición de '{asset_name}'...")
        await ctx.info(f"📦 Inventario: {len(software_inventory)} componentes")
    
    vulnerable_components = []
    total_cves = 0
    max_cvss = 0.0
    
    try:
        async with CIRCLClient() as client:
            for item in software_inventory:
                name = item.get("name", "")
                version = item.get("version", "")
                
                if not name or not version:
                    continue
                
                query = f"{name} {version}"
                if ctx:
                    await ctx.info(f"  🔎 Buscando vulnerabilidades en: {query}")
                
                # Buscar CVEs para este software
                results = await client.search_cves(query, limit=20)
                
                if results.get("total_found", 0) > 0:
                    cves = results.get("cves", [])
                    
                    # Determinar severidad máxima para este componente
                    component_max_cvss = max([cve.get("cvss", 0) for cve in cves], default=0)
                    
                    vulnerable_components.append({
                        "software": name,
                        "version": version,
                        "cves": [cve["id"] for cve in cves[:10]],  # Top 10
                        "cve_count": len(cves),
                        "max_severity": calculate_severity(component_max_cvss),
                        "max_cvss": component_max_cvss
                    })
                    
                    total_cves += len(cves)
                    max_cvss = max(max_cvss, component_max_cvss)
        
        # Calcular risk score (0-100)
        risk_score = _calculate_risk_score(
            vulnerable_components,
            total_cves,
            max_cvss
        )
        
        if ctx:
            await ctx.info(
                f"✅ Análisis completado: {len(vulnerable_components)} componentes vulnerables | "
                f"Score de riesgo: {risk_score}/100"
            )
        
        return {
            "success": True,
            "asset_name": asset_name,
            "total_components": len(software_inventory),
            "vulnerable_components": vulnerable_components,
            "total_cves_found": total_cves,
            "vulnerabilities_found": len(vulnerable_components),
            "risk_score": risk_score,
            "max_cvss": max_cvss,
            "max_severity": calculate_severity(max_cvss),
            "summary": _generate_summary(
                asset_name,
                len(software_inventory),
                len(vulnerable_components),
                risk_score
            )
        }
    
    except Exception as e:
        if ctx:
            await ctx.error(f"❌ Error al analizar asset: {str(e)}")
        
        return {
            "success": False,
            "error": f"Error en análisis: {str(e)}",
            "asset_name": asset_name
        }


def _calculate_risk_score(
    vulnerable_components: List[dict],
    total_cves: int,
    max_cvss: float
) -> int:
    """Calcula un score de riesgo de 0-100"""
    if not vulnerable_components:
        return 0
    
    # Factores de riesgo
    component_factor = min(len(vulnerable_components) * 10, 30)  # Max 30 puntos
    cve_factor = min(total_cves * 2, 30)  # Max 30 puntos
    cvss_factor = int(max_cvss * 4)  # Max 40 puntos (CVSS 10.0 = 40)
    
    return min(component_factor + cve_factor + cvss_factor, 100)


def _generate_summary(
    asset_name: str,
    total_components: int,
    vulnerable_count: int,
    risk_score: int
) -> str:
    """Genera un resumen legible del análisis"""
    risk_level = "CRÍTICO" if risk_score >= 70 else \
                 "ALTO" if risk_score >= 50 else \
                 "MEDIO" if risk_score >= 30 else "BAJO"
    
    return (
        f"El activo '{asset_name}' tiene {vulnerable_count} de {total_components} "
        f"componentes con vulnerabilidades conocidas. "
        f"Nivel de riesgo: {risk_level} ({risk_score}/100)"
    )


# Register tool
_check_asset_exposure_tool = mcp.tool(check_asset_exposure)
