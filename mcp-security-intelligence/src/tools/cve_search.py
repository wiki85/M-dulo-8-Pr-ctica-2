"""
MCP Tools for searching CVEs using CIRCL and NVD
"""

from fastmcp import Context
from src.clients.circl_client import CIRCLClient
from src.utils.helpers import format_cve_id
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


async def search_cve_by_id_impl(cve_id: str, ctx: Context = None) -> dict:
    """
    Implementation of search_cve_by_id
    """
    # Validación básica de formato
    if " " in cve_id.strip() or not any(c.isdigit() for c in cve_id):
        return {
            "success": False,
            "error": f"'{cve_id}' no parece un ID de CVE válido. Para buscar por nombre/keyword, usa la herramienta 'search_cves_by_keyword'.",
            "cve_id": cve_id
        }
        
    if ctx:
        await ctx.info(f"🔍 Buscando información de {cve_id} en CIRCL database...")
    
    try:
        async with CIRCLClient() as client:
            cve_data = await client.get_cve(cve_id)
            
            if ctx:
                await ctx.info(f"✅ CVE encontrado: {cve_data['id']} (Severidad: {cve_data['severity']})")
            
            return {
                "success": True,
                "cve": cve_data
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
        # Error de red u otro
        if ctx:
            await ctx.error(f"❌ Error al consultar CIRCL API: {str(e)}")
        return {
            "success": False,
            "error": f"Error del sistema: {str(e)}",
            "cve_id": cve_id
        }


async def search_cves_by_keyword_impl(keyword: str, limit: int = 10, days_back: int = None, ctx: Context = None) -> dict:
    """
    Implementation of search_cves_by_keyword
    """
    limit = min(limit, 50)
    
    if ctx:
        msg = f"🔍 Buscando CVEs relacionados con '{keyword}'"
        if days_back:
            msg += f" (últimos {days_back} días)"
        msg += "..."
        await ctx.info(msg)
    
    try:
        async with CIRCLClient() as client:
            results = await client.search_cves(keyword, limit, days_back=days_back)
            
            if ctx:
                total = results.get('total_found', 0)
                returned = len(results.get('cves', []))
                await ctx.info(
                    f"✅ Encontrados {total} CVEs, mostrando {returned} resultados"
                )
            
            return {
                "success": True,
                "search_query": keyword,
                "results": results
            }
    
    except Exception as e:
        if ctx:
            await ctx.error(f"❌ Error al buscar CVEs: {str(e)}")
        
        return {
            "success": False,
            "error": f"Error en búsqueda: {str(e)}",
            "search_query": keyword
        }


# Register with MCP decorators
@mcp.tool(name="search_cve_by_id")
async def search_cve_by_id(cve_id: str, ctx: Context) -> dict:
    """
    Busca detalles técnicos de un CVE específico por su ID.
    
    Args:
        cve_id: Identificador del CVE (ej: CVE-2021-44228)
    """
    return await search_cve_by_id_impl(cve_id, ctx)


@mcp.tool(name="search_cves_by_keyword")
async def search_cves_by_keyword(
    keyword: str, 
    limit: int = 10, 
    days_back: int = None,
    ctx: Context = None
) -> dict:
    """
    Busca CVEs relacionados con una palabra clave o nombre de producto.
    
    Args:
        keyword: Palabra clave para buscar (ej: 'apache', 'windows server')
        limit: Máximo de resultados (default 10)
        days_back: Filtrar resultados a los últimos N días (opcional)
    """
    return await search_cves_by_keyword_impl(keyword, limit, days_back, ctx)
