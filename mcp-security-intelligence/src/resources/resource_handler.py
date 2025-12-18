"""
MCP Resources handler for Security Intelligence Assistant
"""

from fastmcp import Context
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from src.mcp_instance import mcp


# Rutas a archivos de recursos
RESOURCES_DIR = os.path.join(os.path.dirname(__file__), "data")
PLAYBOOKS_DIR = os.path.join(os.path.dirname(__file__), "playbooks")


# Implementations (Testable)
def get_high_risk_playbook_impl() -> str:
    """Implementation of get_high_risk_playbook"""
    playbook_path = os.path.join(PLAYBOOKS_DIR, "high_risk_response.md")
    try:
        with open(playbook_path, 'r', encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return _get_default_high_risk_playbook()

def get_risk_matrix_impl() -> str:
    """Implementation of get_risk_matrix"""
    matrix_path = os.path.join(RESOURCES_DIR, "risk_matrix.json")
    try:
        with open(matrix_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return json.dumps(data, indent=2, ensure_ascii=False)
    except FileNotFoundError:
        return json.dumps({"error": "Risk matrix file not found"}, indent=2)

def get_common_exploits_impl() -> str:
    """Implementation of get_common_exploits"""
    exploits_path = os.path.join(RESOURCES_DIR, "common_exploits.json")
    try:
        with open(exploits_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return json.dumps(data, indent=2, ensure_ascii=False)
    except FileNotFoundError:
        return json.dumps({"error": "Common exploits file not found"}, indent=2)

def get_compliance_mapping_impl() -> str:
    """Implementation of get_compliance_mapping"""
    compliance_data = {
        "frameworks": {
             "RGPD": {
                "description": "Reglamento General de Protección de Datos",
                "vulnerability_management": {
                    "article_32": "Seguridad del tratamiento",
                    "requirements": [
                        "Implementar medidas técnicas apropiadas",
                        "Evaluación regular de eficacia de medidas",
                        "Gestión de vulnerabilidades y parches"
                    ],
                    "breach_notification": "72 horas desde conocimiento de brecha"
                }
            },
            "PCI_DSS": {
                "description": "Payment Card Industry Data Security Standard",
                "vulnerability_management": {
                    "requirement_6": "Desarrollar y mantener sistemas seguros",
                    "6.1": "Establecer proceso para identificar vulnerabilidades",
                    "6.2": "Asegurar que todos los componentes estén protegidos de vulnerabilidades conocidas",
                    "patch_requirements": {
                        "critical": "30 días máximo",
                        "high": "90 días máximo"
                    },
                    "scanning": "Trimestral y después de cambios significativos"
                }
            },
            "ISO27001": {
                "description": "Sistema de Gestión de Seguridad de la Información",
                "vulnerability_management": {
                    "A.12.6.1": "Gestión de vulnerabilidades técnicas",
                    "requirements": [
                        "Obtener información sobre vulnerabilidades",
                        "Evaluar exposición a vulnerabilidades",
                        "Tomar medidas apropiadas",
                        "Seguimiento de las medidas tomadas"
                    ],
                    "A.18.2.3": "Revisión técnica del cumplimiento"
                }
            },
            "ENS": {
                "description": "Esquema Nacional de Seguridad (España)",
                "vulnerability_management": {
                    "op.exp.8": "Gestión de vulnerabilidades",  
                    "op.pl.2": "Arquitectura de seguridad",
                    "niveles": {
                        "alto": "Análisis continuo y aplicación inmediata de parches críticos",
                        "medio": "Análisis periódico y aplicación programada",
                        "bajo": "Análisis y aplicación según disponibilidad"
                    }
                }
            },
            "NIST": {
                "description": "National Institute of Standards and Technology",
                "cybersecurity_framework": {
                    "ID.RA-1": "Identificación de vulnerabilidades de activos",
                    "PR.IP-12": "Plan de gestión de vulnerabilidades",
                    "PR.MA-1": "Mantenimiento y reparación de activos",
                    "DE.CM-8": "Escaneo de vulnerabilidades"
                }
            }
        },
        "best_practices": [
            "Mantener inventario actualizado de activos",
            "Implementar proceso de patch management",
            "Realizar vulnerability scanning regular",
            "Priorizar basándose en riesgo",
            "Documentar excepciones y compensating controls",
            "Mantener registro de auditoría de acciones"
        ]
    }
    return json.dumps(compliance_data, indent=2, ensure_ascii=False)


# MCP Registration
@mcp.resource("playbook://high_risk_response")
def get_high_risk_playbook() -> str:
    """
    Playbook de respuesta para vulnerabilidades críticas y de alto riesgo.
    
    Proporciona un procedimiento paso a paso para la gestión de vulnerabilidades
    críticas, desde detección hasta post-mortem.
    """
    return get_high_risk_playbook_impl()

@mcp.resource("matrix://risk_assessment")
def get_risk_matrix() -> str:
    """
    Matriz de evaluación de riesgos para priorización de vulnerabilidades.
    
    Incluye criterios de severidad, SLAs, escalación y pesos de scoring.
    Útil para clasificar y priorizar CVEs según impacto al negocio.
    """
    return get_risk_matrix_impl()

@mcp.resource("knowledge://common_exploits")
def get_common_exploits() -> str:
    """
    Base de conocimiento de patrones de explotación comunes.
    
    Incluye información sobre SQL Injection, RCE, XSS, y otros ataques frecuentes,
    con reglas de detección, mitigaciones y ejemplos de CVEs.
    """
    return get_common_exploits_impl()

@mcp.resource("standards://compliance_mapping")
def get_compliance_mapping() -> str:
    """
    Mapeo de controles de cumplimiento normativo para gestión de vulnerabilidades.
    
    Incluye requisitos de RGPD, PCI-DSS, ISO27001 y ENS relevantes para
    la gestión de vulnerabilidades y parches de seguridad.
    """
    return get_compliance_mapping_impl()


def _get_default_high_risk_playbook() -> str:
    """Retorna un playbook por defecto si el archivo no existe"""
    return """# Playbook: Respuesta a Vulnerabilidad de Alto Riesgo

## 🚨 Fase 1: Detección y Evaluación (0-2h)

### Acciones Inmediatas
- [ ] Identificar todos los sistemas afectados
- [ ] Verificar nivel de exposición (externa/interna)
- [ ] Evaluar criticidad de datos/servicios en riesgo
- [ ] Consultar threat intelligence (VirusTotal, etc.)
- [ ] Determinar si hay explotación activa

### Comunicación Inicial
- [ ] Notificar a Security Manager
- [ ] Informar a propietarios de sistemas afectados
- [ ] Escalar a CISO si es crítico

## 🔧 Fase 2: Contención Inmediata (2-8h)

### Medidas de Protección
- [ ] Implementar reglas de firewall/WAF
- [ ] Aislar sistemas críticos si es necesario
- [ ] Activar monitorización intensiva
- [ ] Implementar controles compensatorios

### Documentación
- [ ] Registrar todas las acciones tomadas
- [ ] Documentar sistemas afectados
- [ ] Crear timeline del incidente

## 🛡️ Fase 3: Parcheo y Remediación

### Testing
- [ ] Probar parche en desarrollo
- [ ] Validar en staging
- [ ] Plan de rollback preparado

### Deployment
- [ ] Crear backups
- [ ] Aplicar parches priorizando sistemas críticos
- [ ] Verificar funcionalidad post-parcheo

## 📊 Fase 4: Post-Mortem

- [ ] Documentar lecciones aprendidas
- [ ] Actualizar runbooks
- [ ] Reportar métricas
- [ ] Actualizar controles preventivos
"""
