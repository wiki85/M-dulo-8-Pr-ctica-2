"""
MCP Tool for generating mitigation playbooks
"""

from fastmcp import Context
from src.clients.circl_client import CIRCLClient
from typing import Literal
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


async def get_mitigation_playbook_impl(
    cve_id: str,
    urgency: Literal["immediate", "planned", "low-priority"] = "planned",
    ctx: Context = None
) -> dict:
    """Implementation of get_mitigation_playbook"""
    if ctx:
        await ctx.info(f"📋 Generando playbook de mitigación para {cve_id}...")
    
    try:
        # Obtener datos del CVE para personalizar el playbook
        async with CIRCLClient() as client:
            cve_data = await client.get_cve(cve_id)
        
        severity = cve_data["severity"]
        cvss = cve_data["cvss_score"]
        
        # Generar playbook basado en severidad y urgencia
        playbook = _generate_playbook_content(cve_id, cve_data, urgency)
        
        # Determinar timeline
        timeline = _get_timeline(urgency, severity)
        
        # Recursos necesarios
        resources = _get_required_resources(severity, urgency)
        
        if ctx:
            await ctx.info(f"✅ Playbook generado | Timeline: {timeline}")
        
        return {
            "success": True,
            "cve_id": cve_id,
            "urgency": urgency,
            "severity": severity,
            "cvss_score": cvss,
            "playbook_content": playbook,
            "estimated_time": timeline,
            "required_resources": resources,
            "created_at": _get_timestamp()
        }
    
    except ValueError as e:
        if ctx:
            await ctx.error(f"❌ {str(e)}")
        return {
            "success": False,
            "error": str(e),
            "cve_id": cve_id
        }
    
    except Exception as e:
        if ctx:
            await ctx.error(f"❌ Error al generar playbook: {str(e)}")
        return {
            "success": False,
            "error": str(e),
            "cve_id": cve_id
        }


@mcp.tool
async def get_mitigation_playbook(
    cve_id: str,
    urgency: Literal["immediate", "planned", "low-priority"] = "planned",
    ctx: Context = None
) -> dict:
    """
    Genera un playbook de mitigación personalizado para un CVE específico.
    
    Crea un plan de acción detallado basado en la severidad del CVE y el nivel
    de urgencia especificado, incluyendo pasos de mitigación, recursos necesarios,
    tiempo estimado y plan de rollback.
    
    Args:
        cve_id: Identificador CVE
        urgency: Nivel de urgencia ('immediate': <24h, 'planned': <72h, 'low-priority': <30d)
    
    Returns:
        Playbook en formato markdown con pasos específicos, timeline y recursos
    
    Examples:
        >>> get_mitigation_playbook("CVE-2024-1234", urgency="immediate")
        >>> get_mitigation_playbook("CVE-2023-5678", urgency="planned")
    """
    return await get_mitigation_playbook_impl(cve_id, urgency, ctx)


def _generate_playbook_content(cve_id: str, cve_data: dict, urgency: str) -> str:
    """Genera el contenido del playbook en markdown"""
    severity = cve_data["severity"]
    cvss = cve_data["cvss_score"]
    description = cve_data.get("description", "N/A")
    
    urgency_config = {
        "immediate": {"sla": "24 horas", "priority": "P0 - CRÍTICO"},
        "planned": {"sla": "72 horas", "priority": "P1 - ALTO"},
        "low-priority": {"sla": "30 días", "priority": "P2 - MEDIO"}
    }
    
    config = urgency_config[urgency]
    
    playbook = f"""# Playbook de Mitigación: {cve_id}

## 📊 Información de la Vulnerabilidad

- **CVE ID**: {cve_id}
- **Severidad**: {severity}
- **CVSS Score**: {cvss}
- **Prioridad**: {config['priority']}
- **SLA de Mitigación**: {config['sla']}

### Descripción
{description[:300]}...

---

## 🎯 Fase 1: Evaluación Inicial (0-2 horas)

### Objetivos
- Identificar todos los sistemas afectados
- Evaluar criticidad de activos impactados
- Determinar ventanas de mantenimiento

### Checklist
- [ ] Ejecutar escaneo de inventario de software
- [ ] Identificar sistemas con versión vulnerable
- [ ] Clasificar sistemas por criticidad (Critical/High/Medium/Low)
- [ ] Verificar si hay explotación activa (consultar threat intel)
- [ ] Documentar lista de sistemas afectados

### Herramientas
- Asset inventory scanner
- Vulnerability scanner (Nessus, Qualys, OpenVAS)
- SIEM logs

---

## 🔧 Fase 2: Contención Temporal ({_get_containment_time(urgency)})

"""
    
    if urgency == "immediate":
        playbook += """### Acciones Inmediatas (Alta Prioridad)
- [ ] **Implementar reglas de firewall** para bloquear vectores de ataque
- [ ] **Aislar sistemas críticos** de red externa si es posible
- [ ] **Activar monitorización intensiva** de sistemas afectados
- [ ] **Implementar WAF rules** si es vulnerabilidad web
- [ ] **Deshabilitar funcionalidad vulnerable** (si es viable operativamente)

### Comunicación
- [ ] Notificar a CISO y equipo ejecutivo
- [ ] Activar war room con equipos de SecOps, DevOps, NetOps
- [ ] Preparar comunicado para stakeholders

"""
    else:
        playbook += """### Acciones de Contención
- [ ] Implementar controles compensatorios (firewall rules, IDS/IPS)
- [ ] Aumentar monitorización en sistemas afectados
- [ ] Preparar plan de parcheo

"""
    
    playbook += f"""---

## 🛡️ Fase 3: Remediación (Testing + Deployment)

### 3.1 Testing ({_get_testing_time(urgency)})
- [ ] Descargar parches/actualizaciones oficiales
- [ ] Validar checksums y firmas digitales
- [ ] Probar en entorno de desarrollo
- [ ] Probar en entorno de staging
- [ ] Ejecutar regression tests
- [ ] Documentar resultados de testing

### 3.2 Deployment ({_get_deployment_time(urgency)})
- [ ] Crear backup completo de sistemas afectados
- [ ] Preparar plan de rollback
- [ ] Coordinar ventana de mantenimiento
- [ ] Aplicar parches en entorno de producción (priorizando sistemas críticos)
- [ ] Verificar funcionalidad post-parcheo
- [ ] Monitorizar logs y métricas

### 3.3 Rollback Plan (Si algo falla)
1. Detener deployment inmediatamente
2. Restaurar desde backup
3. Verificar funcionalidad del sistema
4. Activar controles compensatorios temporales
5. Analizar causa raíz del fallo
6. Ajustar plan y reintentar

---

## 📊 Fase 4: Verificación (Post-Deployment)

- [ ] Ejecutar vulnerability scan para confirmar mitigación
- [ ] Revisar logs de aplicación y sistema
- [ ] Verificar métricas de rendimiento
- [ ] Confirmar que no hay degradación de servicio
- [ ] Actualizar inventario de software

---

## 📝 Fase 5: Documentación y Post-Mortem

- [ ] Documentar todos los sistemas parchados
- [ ] Actualizar registro de vulnerabilidades
- [ ] Crear informe de incidente
- [ ] Realizar reunión de post-mortem
- [ ] Identificar lecciones aprendidas
- [ ] Actualizar runbooks y procedimientos

### Métricas a Reportar
- Tiempo total de mitigación
- Número de sistemas afectados/parchados
- Downtime total (si aplica)
- Incidentes relacionados detectados

---

## ⚠️ Consideraciones Especiales

### Cumplimiento Normativo
- RGPD: Si hay exposición de datos personales
- PCI-DSS: Si afecta sistemas de pago
- ISO 27001: Actualizar registro de riesgos
- SOC 2: Documentar en controles de cambios

### Escalación
- **Nivel 1** (0-4h): Equipo SOC/SecOps
- **Nivel 2** (4-8h): Security Manager + DevOps Lead
- **Nivel 3** (>8h): CISO + CTO + Stakeholders

---

## 🔗 Referencias

- CVE Details: https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id}
- CIRCL Database: https://vulnerability.circl.lu/
- Vendor Security Advisory: [Verificar página oficial]

---

**Generado**: {_get_timestamp()}  
**Válido hasta**: [SLA: {config['sla']}]
"""
    
    return playbook


def _get_timeline(urgency: str, severity: str) -> str:
    """Determina el timeline basado en urgencia y severidad"""
    timelines = {
        "immediate": "Menos de 24 horas",
        "planned": "2-3 días",
        "low-priority": "7-30 días"
    }
    return timelines.get(urgency, "A determinar")


def _get_required_resources(severity: str, urgency: str) -> list:
    """Determina recursos necesarios"""
    base_resources = [
        "Equipo SOC/SecOps",
        "Acceso a sistemas de producción",
        "Ventana de mantenimiento aprobada"
    ]
    
    if urgency == "immediate":
        base_resources.extend([
            "War room activo",
            "Escalación a CISO/CTO",
            "Recursos de DevOps on-call"
        ])
    
    if severity in ["Critical", "High"]:
        base_resources.extend([
            "Backup systems ready",
            "Equipo de comunicación corporativa",
            "Legal/Compliance review"
        ])
    
    return base_resources


def _get_containment_time(urgency: str) -> str:
    """Tiempo de contención"""
    times = {
        "immediate": "2-4 horas",
        "planned": "12-24 horas",
        "low-priority": "48 horas"
    }
    return times.get(urgency, "TBD")


def _get_testing_time(urgency: str) -> str:
    """Tiempo de testing"""
    times = {
        "immediate": "4-8 horas",
        "planned": "1-2 días",
        "low-priority": "3-5 días"
    }
    return times.get(urgency, "TBD")


def _get_deployment_time(urgency: str) -> str:
    """Tiempo de deployment"""
    times = {
        "immediate": "4-8 horas",
        "planned": "1-2 días",
        "low-priority": "3-7 días"
    }
    return times.get(urgency, "TBD")


def _get_timestamp() -> str:
    """Obtiene timestamp actual"""
    from datetime import datetime
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
