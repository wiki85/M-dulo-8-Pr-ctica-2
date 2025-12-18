"""
MCP Prompt: Incident Response Advisor
"""

from fastmcp import Context
from src.tools.cve_search import search_cve_by_id_impl
from src.tools.risk_analysis import summarize_cve_risk_impl
from src.tools.threat_intel import correlate_threat_intelligence_impl
from src.tools.playbook_generator import get_mitigation_playbook_impl
from src.resources.resource_handler import get_risk_matrix_impl, get_compliance_mapping_impl
from typing import List, Literal
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


@mcp.prompt
async def incident_response_advisor(
    cve_id: str,
    incident_status: Literal["detected", "confirmed", "contained", "resolved"],
    affected_systems: List[str],
    ctx: Context = None
) -> str:
    """
    Proporciona guía paso a paso para respuesta a incidentes relacionados con un CVE.
    
    Adapta las recomendaciones según la fase del incidente y proporciona:
    - Checklist de acciones según estado
    - Stakeholders a notificar
    - Evidencias a preservar
    - Comunicación interna/externa
    - Requisitos de cumplimiento normativo
    
    Args:
        cve_id: Identificador del CVE causante del incidente
        incident_status: Fase actual del incidente
        affected_systems: Lista de sistemas afectados
    
    Returns:
        Guía de respuesta a incidentes en formato markdown interactivo
    
    Example:
        incident_response_advisor(
            cve_id="CVE-2024-1234",
            incident_status="detected",
            affected_systems=["web-prod-01", "api-server-03"]
        )
    """
    if ctx:
        await ctx.info(f"🚨 Generando guía de respuesta a incidente...")
        await ctx.info(f"📍 CVE: {cve_id} | Estado: {incident_status}")
        await ctx.info(f"💻 Sistemas afectados: {len(affected_systems)}")
    
    # Obtener información del CVE
    cve_data_result = await search_cve_by_id_impl(cve_id, ctx)
    
    if not cve_data_result.get("success"):
        return f"❌ Error: No se pudo obtener información de {cve_id}"
    
    cve_data = cve_data_result["cve"]
    
    # Análisis de riesgo con IA
    if ctx:
        await ctx.info("🧠 Analizando riesgo con IA...")
    
    risk_analysis = await summarize_cve_risk_impl(
        cve_id,
        asset_context=f"Incidente activo en {len(affected_systems)} sistemas",
        ctx=ctx
    )
    
    # Threat intelligence
    if ctx:
        await ctx.info("🔍 Consultando threat intelligence...")
    
    threat_intel = await correlate_threat_intelligence_impl(cve_id, ctx)
    
    # Obtener playbook de mitigación
    urgency = _determine_urgency(cve_data["severity"], incident_status)
    playbook_result = await get_mitigation_playbook_impl(cve_id, urgency, ctx)
    
    # Obtener compliance mapping
    compliance_json = get_compliance_mapping_impl()
    compliance_data = json.loads(compliance_json)
    
    # Generar guía de respuesta
    guide = _generate_incident_response_guide(
        cve_id,
        cve_data,
        incident_status,
        affected_systems,
        risk_analysis,
        threat_intel,
        playbook_result,
        compliance_data
    )
    
    if ctx:
        await ctx.info(f"✅ Guía de respuesta a incidente generada")
    
    return guide


def _determine_urgency(severity: str, status: str) -> str:
    """Determina urgencia basada en severidad y estado del incidente"""
    if severity == "Critical" or status == "detected":
        return "immediate"
    elif severity == "High" or status == "confirmed":
        return "planned"
    else:
        return "low-priority"


def _generate_incident_response_guide(
    cve_id: str,
    cve_data: dict,
    incident_status: str,
    affected_systems: List[str],
    risk_analysis: dict,
    threat_intel: dict,
    playbook_result: dict,
    compliance_data: dict
) -> str:
    """Genera la guía completa de respuesta a incidentes"""
    
    severity = cve_data["severity"]
    cvss = cve_data["cvss_score"]
    description = cve_data.get("description", "N/A")
    
    exploitation_status = threat_intel.get("exploitation_status", "unknown")
    ai_analysis = risk_analysis.get("ai_analysis", {})
    
    # Header
    guide = f"""# 🚨 GUÍA DE RESPUESTA A INCIDENTE

## 📋 Información del Incidente

**CVE ID**: {cve_id}  
**Severidad**: {severity} (CVSS: {cvss})  
**Estado del Incidente**: {incident_status.upper()}  
**Sistemas Afectados**: {len(affected_systems)}  
**Timestamp**: {_get_timestamp()}

"""
    
    # Alerta de explotación activa
    if exploitation_status == "in-the-wild":
        guide += """
> [!CAUTION]
> **⚠️ EXPLOTACIÓN ACTIVA DETECTADA**  
> Esta vulnerabilidad está siendo explotada activamente en entornos reales.
> Se requiere respuesta INMEDIATA.

"""
    
    # Descripción técnica
    guide += f"""---

## 🔍 ANÁLISIS TÉCNICO

### Descripción de la Vulnerabilidad
{description[:400]}...

### Evaluación de Riesgo (IA)
**Resumen Ejecutivo**: {ai_analysis.get('executive_summary', 'No disponible')}

**Impacto al Negocio**: {ai_analysis.get('business_impact', 'No disponible')}

**Explotabilidad**: {ai_analysis.get('exploitability', 'No disponible')}

### Inteligencia de Amenazas
- **Estado de explotación**: {exploitation_status}
- **Muestras de malware**: {threat_intel.get('malware_samples', 0)}
- **Threat actors conocidos**: {', '.join(threat_intel.get('threat_actors', [])) or 'Ninguno'}

---

## 📍 SISTEMAS AFECTADOS

"""
    
    for idx, system in enumerate(affected_systems, 1):
        guide += f"{idx}. `{system}`\n"
    
    guide += "\n---\n\n"
    
    # Checklist según fase del incidente
    guide += f"## ✅ CHECKLIST DE ACCIONES - FASE: {incident_status.upper()}\n\n"
    
    if incident_status == "detected":
        guide += _get_detection_phase_checklist(severity, exploitation_status)
    elif incident_status == "confirmed":
        guide += _get_confirmation_phase_checklist(severity)
    elif incident_status == "contained":
        guide += _get_containment_phase_checklist()
    elif incident_status == "resolved":
        guide += _get_resolution_phase_checklist()
    
    # Stakeholders
    guide += "\n---\n\n## 👥 NOTIFICACIONES Y ESCALACIÓN\n\n"
    guide += _get_stakeholder_notifications(severity, incident_status)
    
    # Evidencias
    guide += "\n---\n\n## 📊 PRESERVACIÓN DE EVIDENCIAS\n\n"
    guide += """### Datos a Recolectar
- [ ] Logs de sistema (antes, durante y después del incidente)
- [ ] Capturas de tráfico de red (si aplica)
- [ ] Hashes de archivos modificados
- [ ] Procesos en ejecución en momento de detección
- [ ] Timeline de eventos
- [ ] Snapshots de configuraciones

### Herramientas Recomendadas
- SIEM logs export
- Volatility (memory forensics)
- Wireshark/tcpdump (network capture)
- Forensic imaging tools

"""
    
    # Cumplimiento normativo
    guide += "---\n\n## ⚖️ CUMPLIMIENTO NORMATIVO\n\n"
    guide += _get_compliance_requirements(severity, compliance_data)
    
    # Comunicación
    guide += "\n---\n\n## 📢 PLAN DE COMUNICACIÓN\n\n"
    guide += _get_communication_plan(severity, incident_status, exploitation_status)
    
    # Acciones recomendadas de IA
    if ai_analysis.get("recommended_actions"):
        guide += "\n---\n\n## 💡 RECOMENDACIONES DE MITIGACIÓN (IA)\n\n"
        for action in ai_analysis.get("recommended_actions", []):
            guide += f"- {action}\n"
        guide += "\n"
    
    # Link al playbook completo
    if playbook_result.get("success"):
        guide += "---\n\n## 📋 PLAYBOOK DETALLADO\n\n"
        guide += "Para ver el playbook completo de mitigación, ejecutar:\n"
        guide += f"```\nget_mitigation_playbook(\"{cve_id}\", urgency=\"{_determine_urgency(severity, incident_status)}\")\n```\n\n"
    
    # Footer
    guide += "---\n\n## 📎 RECURSOS ADICIONALES\n\n"
    guide += f"- **CVE Details**: https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id}\n"
    guide += f"- **CIRCL Database**: https://vulnerability.circl.lu/\n"
    guide += "- **Playbook de respuesta**: `playbook://high_risk_response`\n"
    guide += "- **Matriz de riesgo**: `matrix://risk_assessment`\n"
    guide += "- **Compliance**: `standards://compliance_mapping`\n\n"
    
    guide += "---\n\n"
    guide += "*Guía generada por Security Intelligence Assistant*  \n"
    guide += f"*Actualizado: {_get_timestamp()}*\n"
    
    return guide


def _get_detection_phase_checklist(severity: str, exploitation_status: str) -> str:
    """Checklist para fase de detección"""
    checklist = """### 🔎 Acciones de Detección (0-2 horas)

#### Verificación Inmediata
- [ ] **Confirmar alerta**: Validar que no es falso positivo
- [ ] **Aislar evidencia**: Preservar logs y estado actual
- [ ] **Identificar scope**: ¿Cuántos sistemas están afectados?
- [ ] **Evaluar criticidad**: Usar matriz de riesgo para priorizar

"""
    
    if severity == "Critical" or exploitation_status == "in-the-wild":
        checklist += """#### Acciones Urgentes (Alta Prioridad)
- [ ] **Activar war room**: Convocar equipo de respuesta
- [ ] **Notificar CISO**: Escalación inmediata
- [ ] **Implementar contención temporal**: Firewall rules, segmentación
- [ ] **Aumentar monitorización**: Activar alertas en SIEM

"""
    
    checklist += """#### Documentación
- [ ] Crear ticket de incidente en sistema de tracking
- [ ] Iniciar timeline de eventos
- [ ] Asignar incident commander
- [ ] Documentar estado inicial de sistemas

"""
    
    return checklist


def _get_confirmation_phase_checklist(severity: str) -> str:
    """Checklist para fase de confirmación"""
    return """### ✔️ Acciones de Confirmación (2-8 horas)

#### Análisis Técnico
- [ ] **Validar vectores de ataque**: ¿Cómo ocurrió la explotación?
- [ ] **Identificar IOCs**: Indicators of Compromise
- [ ] **Revisar logs**: Buscar evidencia de actividad maliciosa
- [ ] **Correlacionar eventos**: SIEM, IDS/IPS, firewalls

#### Evaluación de Impacto
- [ ] **Datos comprometidos**: ¿Qué información fue accedida?
- [ ] **Sistemas afectados**: Inventory completo
- [ ] **Persistencia**: ¿Se instaló backdoor/malware?
- [ ] **Movimiento lateral**: ¿Compromiso de otros sistemas?

#### Contención
- [ ] **Implementar controles**: WAF rules, IPS signatures
- [ ] **Aislar sistemas críticos**: Segmentación de red
- [ ] **Deshabilitar cuentas**: Si hay compromiso de credenciales
- [ ] **Bloquear IPs/dominios**: Basado en threat intel

"""


def _get_containment_phase_checklist() -> str:
    """Checklist para fase de contención"""
    return """### 🛡️ Acciones de Contención (8-24 horas)

#### Remediación
- [ ] **Aplicar parches**: Según testing previo
- [ ] **Limpiar malware**: Si se detectó
- [ ] **Restaurar desde backup**: Sistemas comprometidos
- [ ] **Rotar credenciales**: Todas las potencialmente expuestas

#### Verificación
- [ ] **Escaneo de vulnerabilidades**: Confirmar mitigación
- [ ] **Hunting de amenazas**: Buscar persistencia
- [ ] **Validar funcionalidad**: Sistemas operativos
- [ ] **Monitoreo continuo**: 24-48h post-mitigación

#### Fortalecimiento
- [ ] **Implementar controles adicionales**: Compensatory controls
- [ ] **Actualizar detecciones**: SIEM rules, IDS signatures
- [ ] **Training de equipo**: Lecciones aprendidas
- [ ] **Revisar procedimientos**: Actualizar runbooks

"""


def _get_resolution_phase_checklist() -> str:
    """Checklist para fase de resolución"""
    return """### ✅ Acciones de Resolución (Post-Incidente)

#### Cierre de Incidente
- [ ] **Validar mitigación completa**: No hay actividad maliciosa
- [ ] **Documentar timeline final**: Evento completo
- [ ] **Archivar evidencias**: Según retención policy
- [ ] **Cerrar ticket**: Con resolución documentada

#### Post-Mortem
- [ ] **Reunión de lecciones aprendidas**: Todos los stakeholders
- [ ] **Root cause analysis**: ¿Por qué ocurrió?
- [ ] **Identificar gaps**: Controles, procesos, herramientas
- [ ] **Plan de mejora**: Acciones correctivas

#### Reportes
- [ ] **Informe técnico**: Para equipo de seguridad
- [ ] **Informe ejecutivo**: Para management
- [ ] **Informe de cumplimiento**: Si es requerido (RGPD, etc.)
- [ ] **Actualizar métricas**: MTTD, MTTR, etc.

"""


def _get_stakeholder_notifications(severity: str, status: str) -> str:
    """Genera plan de notificaciones"""
    notifications = """### Notificaciones Requeridas

#### Inmediatas (0-1h)
"""
    
    if severity in ["Critical", "High"]:
        notifications += "- [x] Security Operations Center (SOC) Lead\n"
        notifications += "- [x] Incident Commander\n"
        notifications += "- [x] On-call Security Engineer\n"
    
    if severity == "Critical":
        notifications += "- [x] CISO\n"
        notifications += "- [x] CTO\n"
    
    notifications += "\n#### Dentro de 4 horas\n"
    notifications += "- [ ] System Owners (sistemas afectados)\n"
    notifications += "- [ ] DevOps/IT Management\n"
    
    if severity == "Critical":
        notifications += "- [ ] CEO/Board (para críticos)\n"
        notifications += "- [ ] Legal/Compliance\n"
    
    notifications += "\n#### Dentro de 24 horas\n"
    notifications += "- [ ] Usuarios afectados (si aplica)\n"
    notifications += "- [ ] Clientes/Partners (si hay impacto)\n"
    notifications += "- [ ] Autoridades regulatorias (RGPD: 72h)\n\n"
    
    return notifications


def _get_compliance_requirements(severity: str, compliance_data: dict) -> str:
    """Genera requisitos de cumplimiento"""
    requirements = """### Obligaciones Legales y Normativas

"""
    
    # RGPD
    if severity in ["Critical", "High"]:
        rgpd = compliance_data["frameworks"]["RGPD"]
        requirements += f"""#### RGPD (Protección de Datos)
- **Notificación de brecha**: {rgpd['vulnerability_management']['breach_notification']}
- **Artículo aplicable**: {rgpd['vulnerability_management']['article_32']}
- **Acción**: Evaluar si hay compromiso de datos personales

"""
    
    # PCI-DSS
    pci = compliance_data["frameworks"]["PCI_DSS"]
    requirements += f"""#### PCI-DSS (Si aplica a sistemas de pago)
- **Requisito**: {pci['vulnerability_management']['requirement_6']}
- **SLA Crítico**: {pci['vulnerability_management']['patch_requirements']['critical']}
- **SLA Alto**: {pci['vulnerability_management']['patch_requirements']['high']}

"""
    
    # ISO 27001
    iso = compliance_data["frameworks"]["ISO27001"]
    requirements += f"""#### ISO 27001
- **Control**: {iso['vulnerability_management']['A.12.6.1']}
- **Acción**: Documentar en registro de incidentes de seguridad

"""
    
    return requirements


def _get_communication_plan(severity: str, status: str, exploitation_status: str) -> str:
    """Plan de comunicación"""
    plan = """### Comunicación Interna

#### Mensaje Inicial (Template)
```
ASUNTO: [SEVERITY] - Incidente de Seguridad - [CVE-ID]

Equipo,

Se ha detectado un incidente de seguridad relacionado con [CVE-ID].

ESTADO: [STATUS]
SISTEMAS AFECTADOS: [N sistemas]
IMPACTO: [Descripción breve]

ACCIONES EN CURSO:
- [Acción 1]
- [Acción 2]

PRÓXIMA ACTUALIZACIÓN: [Timeframe]

Incident Commander: [Nombre]
```

"""
    
    if exploitation_status == "in-the-wild":
        plan += """### Comunicación Externa (Si es necesario)

> [!WARNING]
> **Consultar con Legal/PR antes de comunicación externa**

#### Clientes/Partners
- Preparar comunicado con hechos verificados
- No especular sobre causa raíz si aún no se confirmó
- Proporcionar timeline de resolución estimado
- Ofrecer canales de contacto para dudas

#### Autoridades
- RGPD: Notificación en 72h si hay brecha de datos
- Preparar documentación de evidencias
- Coordinar con equipo legal

"""
    
    return plan


def _get_timestamp() -> str:
    """Timestamp actual"""
    from datetime import datetime
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
