"""
MCP Prompt: Análisis completo de vulnerabilidades de un activo
"""

from fastmcp import Context
from src.tools.cve_search import search_cve_by_id_impl
from src.tools.risk_analysis import summarize_cve_risk_impl
from src.tools.threat_intel import correlate_threat_intelligence_impl
from src.resources.resource_handler import get_risk_matrix_impl
from typing import List
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


@mcp.prompt
async def analyze_asset_vulnerabilities(
    asset_name: str,
    cve_list: List[str],
    asset_criticality: str = "medium",
    ctx: Context = None
) -> str:
    """
    Genera un análisis completo de vulnerabilidades para un activo específico.
    
    Este prompt orquesta múltiples tools y resources para proporcionar un análisis
    integral que incluye:
    - Detalles técnicos de cada CVE
    - Análisis de riesgo contextualizado con IA
    - Correlación con threat intelligence
    - Priorización basada en matriz de riesgo
    - Recomendaciones de mitigación
    
    Args:
        asset_name: Nombre del activo (ej: "Servidor Web de Producción")
        cve_list: Lista de CVE IDs detectados en el activo
        asset_criticality: Criticidad del activo (low/medium/high/critical)
    
    Returns:
        Informe completo en formato markdown
    
    Example:
        analyze_asset_vulnerabilities(
            asset_name="Servidor Web Principal",
            cve_list=["CVE-2024-1234", "CVE-2023-5678"],
            asset_criticality="critical"
        )
    """
    if ctx:
        await ctx.info(f"📊 Iniciando análisis completo de '{asset_name}'...")
        await ctx.info(f"🎯 CVEs a analizar: {len(cve_list)}")
    
    # Fase 1: Obtener matriz de riesgo
    risk_matrix_json = get_risk_matrix_impl()
    risk_matrix = json.loads(risk_matrix_json)
    
    # Fase 2: Analizar cada CVE
    cve_analyses = []
    
    for cve_id in cve_list:
        if ctx:
            await ctx.info(f"🔍 Analizando {cve_id}...")
        
        # Obtener datos técnicos
        cve_details = await search_cve_by_id_impl(cve_id, ctx)
        
        if not cve_details.get("success"):
            continue
        
        cve_data = cve_details["cve"]
        
        # Análisis con IA
        ai_analysis = await summarize_cve_risk_impl(
            cve_id,
            asset_context=f"{asset_name} (criticidad: {asset_criticality})",
            ctx=ctx
        )
        
        # Threat intelligence
        threat_intel = await correlate_threat_intelligence_impl(cve_id, ctx)
        
        cve_analyses.append({
            "cve_id": cve_id,
            "technical": cve_data,
            "ai_analysis": ai_analysis.get("ai_analysis", {}),
            "threat_intel": threat_intel
        })
    
    # Fase 3: Generar informe
    report = _generate_comprehensive_report(
        asset_name,
        asset_criticality,
        cve_analyses,
        risk_matrix
    )
    
    if ctx:
        await ctx.info(f"✅ Análisis completado. Informe generado con {len(cve_analyses)} CVEs")
    
    return report


def _generate_comprehensive_report(
    asset_name: str,
    asset_criticality: str,
    cve_analyses: List[dict],
    risk_matrix: dict
) -> str:
    """Genera el informe completo en markdown"""
    
    # Calcular estadísticas
    total_cves = len(cve_analyses)
    critical_count = sum(1 for c in cve_analyses if c["technical"]["severity"] == "Critical")
    high_count = sum(1 for c in cve_analyses if c["technical"]["severity"] == "High")
    exploited_count = sum(
        1 for c in cve_analyses 
        if c.get("threat_intel", {}).get("exploitation_status") == "in-the-wild"
    )
    
    report = f"""# 🛡️ INFORME DE ANÁLISIS DE VULNERABILIDADES

## Activo Analizado
- **Nombre**: {asset_name}
- **Criticidad**: {asset_criticality.upper()}
- **Fecha de análisis**: {_get_timestamp()}

---

## 📊 RESUMEN EJECUTIVO

### Estadísticas Globales
- **Total de vulnerabilidades**: {total_cves}
- **Críticas**: {critical_count}
- **Altas**: {high_count}
- **Explotadas activamente (in-the-wild)**: {exploited_count}

### Evaluación de Riesgo General
"""
    
    if exploited_count > 0:
        report += f"""
> [!CAUTION]
> **RIESGO CRÍTICO**: Se detectaron {exploited_count} vulnerabilidades con explotación activa.
> Requiere acción INMEDIATA.
"""
    elif critical_count > 0:
        report += f"""
> [!WARNING]
> **RIESGO ALTO**: {critical_count} vulnerabilidades críticas detectadas.
> Se recomienda parcheo en < 24-72 horas.
"""
    else:
        report += """
> [!IMPORTANT]
> Vulnerabilidades detectadas requieren atención según matriz de riesgo.
"""
    
    report += "\n\n---\n\n## 🎯 PRIORIZACIÓN DE VULNERABILIDADES\n\n"
    
    # Ordenar por prioridad (explotadas primero, luego por CVSS)
    sorted_cves = sorted(
        cve_analyses,
        key=lambda x: (
            0 if x.get("threat_intel", {}).get("exploitation_status") == "in-the-wild" else 1,
            -x["technical"]["cvss_score"]
        )
    )
    
    for idx, analysis in enumerate(sorted_cves, 1):
        cve_id = analysis["cve_id"]
        tech = analysis["technical"]
        ai = analysis.get("ai_analysis", {})
        threat = analysis.get("threat_intel", {})
        
        report += f"""### {idx}. {cve_id} - {tech['severity']} (CVSS: {tech['cvss_score']})

**Estado de Explotación**: {_format_exploitation_status(threat.get('exploitation_status', 'unknown'))}

#### Descripción Técnica
{tech.get('description', 'N/A')[:300]}...

#### Análisis de Riesgo (IA)
**Resumen Ejecutivo**: {ai.get('executive_summary', 'No disponible')}

**Impacto al Negocio**: {ai.get('business_impact', 'No disponible')}

**Explotabilidad**: {ai.get('exploitability', 'No disponible')}

#### Inteligencia de Amenazas
- **Muestras de malware asociadas**: {threat.get('malware_samples', 0)}
- **Actores de amenaza**: {', '.join(threat.get('threat_actors', [])) or 'Ninguno identificado'}
- **Campañas recientes**: {', '.join(threat.get('recent_campaigns', [])) or 'Ninguna identificada'}

#### Acciones Recomendadas
"""
        
        actions = ai.get('recommended_actions', [])
        if actions:
            for action in actions[:5]:
                report += f"- {action}\n"
        else:
            report += "- Consultar vendor advisory para parches\n"
            report += "- Implementar controles compensatorios\n"
        
        # SLA basado en matriz de riesgo
        severity_lower = tech['severity'].lower()
        sla = risk_matrix.get("risk_matrix", {}).get(severity_lower, {}).get("sla", "Consultar matriz de riesgo")
        report += f"\n**SLA de mitigación sugerido**: {sla}\n\n---\n\n"
    
    # Sección final: Próximos pasos
    report += """## 📋 PRÓXIMOS PASOS

### Acciones Inmediatas (0-24h)
1. Revisar vulnerabilidades marcadas como "in-the-wild"
2. Implementar controles compensatorios para CVEs críticos
3. Coordinar con equipos de DevOps/IT para ventanas de parcheo
4. Activar monitorización intensiva en el activo

### Acciones a Corto Plazo (1-7 días)
1. Aplicar parches según priorización
2. Verificar efectividad de mitigaciones
3. Actualizar inventario de software
4. Documentar lecciones aprendidas

### Cumplimiento Normativo
- **RGPD**: Si hay exposición de datos personales, evaluar necesidad de notificación
- **PCI-DSS**: Validar cumplimiento de tiempos de parcheo
- **ISO 27001**: Actualizar registro de gestión de vulnerabilidades (A.12.6.1)

---

## 📎 RECURSOS ADICIONALES

- Matriz de riesgo completa: `matrix://risk_assessment`
- Playbook de respuesta: `playbook://high_risk_response`
- Patrones de explotación: `knowledge://common_exploits`
- Cumplimiento normativo: `standards://compliance_mapping`

---

*Informe generado por Security Intelligence Assistant MCP*  
*Powered by CIRCL Vulnerability DB + Gemini AI + VirusTotal*
"""
    
    return report


def _format_exploitation_status(status: str) -> str:
    """Formatea el estado de explotación con emojis"""
    status_map = {
        "in-the-wild": "🚨 **EXPLOTACIÓN ACTIVA** - Detectado en entornos reales",
        "poc-available": "⚠️ **POC DISPONIBLE** - Exploit público existente",
        "none-detected": "✅ **NO DETECTADO** - Sin evidencia de explotación",
        "no-data": "ℹ️ **SIN DATOS** - No hay información en VirusTotal",
        "unknown": "❓ **DESCONOCIDO** - Estado no determinado"
    }
    return status_map.get(status, status)


def _get_timestamp() -> str:
    """Obtiene timestamp actual"""
    from datetime import datetime
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
