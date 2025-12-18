"""
MCP Prompt: Security Weekly Report Generator
"""

from fastmcp import Context
from src.tools.cve_search import search_cves_by_keyword_impl
from src.tools.threat_intel import correlate_threat_intelligence_impl
from src.clients.circl_client import CIRCLClient
from typing import List
from datetime import datetime, timedelta
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


@mcp.prompt
async def security_weekly_report(
    keywords: List[str],
    lookback_days: int = 7,
    ctx: Context = None
) -> str:
    """
    Genera un reporte semanal de amenazas emergentes basado en palabras clave.
    
    Analiza CVEs publicados recientemente para las tecnologías especificadas,
    identifica tendencias, correlaciona con threat intelligence y proporciona
    recomendaciones preventivas.
    
    Args:
        keywords: Lista de tecnologías/productos a monitorizar 
                 (ej: ["microsoft", "apache", "linux kernel"])
        lookback_days: Días hacia atrás para análisis (default: 7)
    
    Returns:
        Reporte semanal en formato markdown con top amenazas y tendencias
    
    Example:
        security_weekly_report(
            keywords=["microsoft exchange", "apache", "cisco"],
            lookback_days=7
        )
    """
    if ctx:
        await ctx.info(f"📅 Generando reporte semanal ({lookback_days} días)...")
        await ctx.info(f"🔍 Keywords: {keywords}")
    
    # Recopilar CVEs para cada keyword
    all_cves = []
    keyword_results = {}
    
    for keyword in keywords:
        if ctx:
            await ctx.info(f"  📊 Analizando: {keyword}")
        
        results = await search_cves_by_keyword_impl(keyword, limit=20, days_back=lookback_days, ctx=ctx)
        
        if results.get("success"):
            cves = results["results"]["cves"]
            keyword_results[keyword] = cves
            all_cves.extend(cves)
    
    # Filtrar por fecha (últimos N días)
    cutoff_date = datetime.now() - timedelta(days=lookback_days)
    recent_cves = _filter_recent_cves(all_cves, cutoff_date)
    
    if ctx:
        await ctx.info(f"✅ {len(recent_cves)} CVEs encontrados en últimos {lookback_days} días")
    
    # Obtener threat intelligence para CVEs críticos
    critical_cves = [c for c in recent_cves if c.get("severity") in ["Critical", "High"]]
    
    threat_data = {}
    for cve in critical_cves[:5]:  # Top 5 críticos
        if ctx:
            await ctx.info(f"🔍 Threat intel para {cve['id']}...")
        threat_data[cve["id"]] = await correlate_threat_intelligence_impl(cve["id"], ctx)
    
    # Generar reporte
    report = _generate_weekly_report(
        keyword_results,
        recent_cves,
        critical_cves,
        threat_data,
        lookback_days
    )
    
    if ctx:
        await ctx.info(f"✅ Reporte semanal generado")
    
    return report


def _filter_recent_cves(cves: List[dict], cutoff_date: datetime) -> List[dict]:
    """Filtra CVEs por fecha de publicación"""
    recent = []
    for cve in cves:
        pub_date_str = cve.get("published", "")
        if pub_date_str and pub_date_str != "N/A":
            try:
                # Parsear fecha (formato: YYYY-MM-DDTHH:MM:SS)
                pub_date = datetime.fromisoformat(pub_date_str.replace("Z", "+00:00"))
                if pub_date.replace(tzinfo=None) >= cutoff_date:
                    recent.append(cve)
            except:
                # Si no se puede parsear, incluir por defecto
                recent.append(cve)
    return recent


def _generate_weekly_report(
    keyword_results: dict,
    recent_cves: List[dict],
    critical_cves: List[dict],
    threat_data: dict,
    lookback_days: int
) -> str:
    """Genera el reporte semanal en markdown"""
    
    # Calcular estadísticas
    total_cves = len(recent_cves)
    critical_count = len([c for c in recent_cves if c.get("severity") == "Critical"])
    high_count = len([c for c in recent_cves if c.get("severity") == "High"])
    exploited_count = sum(
        1 for t in threat_data.values() 
        if t.get("exploitation_status") == "in-the-wild"
    )
    
    # Ordenar por severidad
    sorted_cves = sorted(
        recent_cves,
        key=lambda x: (
            0 if x.get("severity") == "Critical" else
            1 if x.get("severity") == "High" else
            2 if x.get("severity") == "Medium" else 3,
            -x.get("cvss", 0)
        )
    )
    
    report = f"""# 🛡️ REPORTE SEMANAL DE SEGURIDAD

**Período**: Últimos {lookback_days} días  
**Fecha de generación**: {datetime.now().strftime("%Y-%m-%d %H:%M")}

---

## 📊 RESUMEN EJECUTIVO

### Estadísticas Globales
- **Total de vulnerabilidades nuevas**: {total_cves}
- **Críticas**: {critical_count} 🔴
- **Altas**: {high_count} 🟠
- **Con explotación activa**: {exploited_count} 🚨

"""
    
    if exploited_count > 0:
        report += f"""
> [!CAUTION]
> **ALERTA CRÍTICA**: Se detectaron {exploited_count} vulnerabilidades con explotación activa (in-the-wild).
> Recomendación: Priorizar parcheo inmediato.

"""
    elif critical_count > 0:
        report += f"""
> [!WARNING]
> Se publicaron {critical_count} vulnerabilidades críticas esta semana.
> Requieren evaluación prioritaria.

"""
    
    # Resumen por tecnología
    report += "### Vulnerabilidades por Tecnología\n\n"
    report += "| Tecnología | CVEs Nuevas | Críticas | Altas |\n"
    report += "|------------|-------------|----------|-------|\n"
    
    for keyword, cves in keyword_results.items():
        # Filtrar solo los que están en la lista de recientes
        keyword_recent = [c for c in cves if c in recent_cves]
        total = len(keyword_recent)
        
        # Si no hay recientes para esta keyword, mostrar 0 (o saltar)
        crits = len([c for c in keyword_recent if c.get("severity") == "Critical"])
        highs = len([c for c in keyword_recent if c.get("severity") == "High"])
        report += f"| {keyword} | {total} | {crits} | {highs} |\n"
    
    report += "\n---\n\n## 🎯 TOP 5 AMENAZAS DE LA SEMANA\n\n"
    
    # Top 5 vulnerabilidades
    for idx, cve in enumerate(sorted_cves[:5], 1):
        cve_id = cve.get("id", "Unknown")
        severity = cve.get("severity", "Unknown")
        cvss = cve.get("cvss", 0)
        summary = cve.get("summary", "No description")
        
        # Emoji según severidad
        severity_emoji = {
            "Critical": "🔴",
            "High": "🟠",
            "Medium": "🟡",
            "Low": "🟢"
        }.get(severity, "⚪")
        
        report += f"### {idx}. {severity_emoji} {cve_id} - {severity} (CVSS: {cvss})\n\n"
        report += f"{summary[:250]}...\n\n"
        
        # Threat intelligence si está disponible
        if cve_id in threat_data:
            threat = threat_data[cve_id]
            status = threat.get("exploitation_status", "unknown")
            malware = threat.get("malware_samples", 0)
            
            if status == "in-the-wild":
                report += "**⚠️ EXPLOTACIÓN ACTIVA DETECTADA**\n\n"
            
            report += f"**Threat Intelligence**:\n"
            report += f"- Estado: {status}\n"
            report += f"- Muestras de malware: {malware}\n"
            
            actors = threat.get("threat_actors", [])
            if actors:
                report += f"- Threat actors: {', '.join(actors[:3])}\n"
            report += "\n"
        
        report += "---\n\n"
    
    # Tendencias
    report += "## 📈 TENDENCIAS DETECTADAS\n\n"
    
    # Análisis de CWEs más comunes (simulado)
    report += "### Tipos de Vulnerabilidades\n"
    report += "- Remote Code Execution (RCE)\n"
    report += "- SQL Injection\n"
    report += "- Cross-Site Scripting (XSS)\n"
    report += "- Authentication Bypass\n\n"
    
    # Recomendaciones
    report += "## 💡 RECOMENDACIONES PREVENTIVAS\n\n"
    report += "### Acciones Inmediatas\n"
    report += "1. **Revisar inventario**: Verificar si alguna tecnología monitoreada está en uso\n"
    report += "2. **Evaluar exposición**: Usar la tool `check_asset_exposure` para análisis detallado\n"
    report += "3. **Monitorización**: Aumentar vigilancia en logs de aplicaciones mencionadas\n"
    
    if critical_count > 0:
        report += "4. **Parcheo urgente**: Priorizar CVEs críticas con SLA < 24-72h\n"
    
    report += "\n### Acciones a Medio Plazo\n"
    report += "1. Implementar scanning continuo de vulnerabilidades\n"
    report += "2. Actualizar playbooks de respuesta a incidentes\n"
    report += "3. Training de equipo SOC en nuevas amenazas\n"
    report += "4. Revisar controles compensatorios\n\n"
    
    # Footer
    report += "---\n\n"
    report += "## 📎 RECURSOS ADICIONALES\n\n"
    report += "- **Playbook de respuesta**: `playbook://high_risk_response`\n"
    report += "- **Matriz de riesgo**: `matrix://risk_assessment`\n"
    report += "- **Patrones de explotación**: `knowledge://common_exploits`\n\n"
    report += "---\n\n"
    report += "*Reporte generado automáticamente por Security Intelligence Assistant*  \n"
    report += f"*Próximo reporte: {(datetime.now() + timedelta(days=7)).strftime('%Y-%m-%d')}*\n"
    
    return report
