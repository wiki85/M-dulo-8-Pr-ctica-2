"""
Google Gemini API Client para análisis de vulnerabilidades con IA
"""

import google.generativeai as genai
import os
from typing import Dict, Any, Optional


class GeminiClient:
    """Cliente para Google Gemini API"""
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Inicializa el cliente Gemini
        
        Args:
            api_key: API key de Gemini (si no se proporciona, se lee de env)
        """
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        
        if not self.api_key:
            raise ValueError(
                "GEMINI_API_KEY no configurada. "
                "Configúrala en .env o pásala al constructor"
            )
        
        genai.configure(api_key=self.api_key)
        # Updated to Gemini 2.5 Flash (Standard for late 2025)
        self.model = genai.GenerativeModel('gemini-2.5-flash')
    
    async def analyze_vulnerability(
        self,
        cve_data: Dict[str, Any],
        asset_context: str = ""
    ) -> Dict[str, Any]:
        """
        Analiza una vulnerabilidad usando Gemini para contexto adicional
        
        Args:
            cve_data: Datos técnicos del CVE
            asset_context: Contexto del activo (ej: "servidor web público")
        
        Returns:
            Análisis estructurado de la vulnerabilidad
        """
        prompt = self._build_analysis_prompt(cve_data, asset_context)
        
        try:
            response = self.model.generate_content(prompt)
            analysis_text = response.text
            
            # Parsear la respuesta para estructurarla
            return {
                "executive_summary": self._extract_section(
                    analysis_text, "RESUMEN EJECUTIVO"
                ),
                "technical_risk": self._extract_section(
                    analysis_text, "RIESGO TÉCNICO"
                ),
                "business_impact": self._extract_section(
                    analysis_text, "IMPACTO AL NEGOCIO"
                ),
                "exploitability": self._extract_section(
                    analysis_text, "EXPLOTABILIDAD"
                ),
                "recommended_actions": self._extract_list(
                    analysis_text, "ACCIONES RECOMENDADAS"
                ),
                "full_analysis": analysis_text
            }
        
        except Exception as e:
            return {
                "error": f"Error al analizar con Gemini: {str(e)}",
                "executive_summary": "No disponible",
                "technical_risk": "No disponible",
                "business_impact": "No disponible",
                "exploitability": "No disponible",
                "recommended_actions": []
            }
    
    def _build_analysis_prompt(
        self,
        cve_data: Dict[str, Any],
        asset_context: str
    ) -> str:
        """Construye el prompt para Gemini"""
        
        context_part = f"\n\nCONTEXTO DEL ACTIVO: {asset_context}" if asset_context else ""
        
        return f"""Actúa como un analista senior de SOC/Blue Team especializado en gestión de vulnerabilidades.

Analiza la siguiente vulnerabilidad CVE y proporciona un análisis estructurado:

CVE ID: {cve_data.get('id', 'Unknown')}
CVSS Score: {cve_data.get('cvss_score', 'N/A')}
Severidad: {cve_data.get('severity', 'Unknown')}
Descripción Técnica: {cve_data.get('description', 'N/A')}
Productos Afectados: {', '.join(cve_data.get('affected_products', [])[:5])}
CWE: {cve_data.get('cwe', 'Unknown')}
Vector de Acceso: {cve_data.get('access_vector', 'Unknown')}{context_part}

Proporciona un análisis estructurado con las siguientes secciones:

## RESUMEN EJECUTIVO
(2-3 frases en lenguaje no técnico para stakeholders C-level)

## RIESGO TÉCNICO
(Análisis técnico detallado de la vulnerabilidad y su mecanismo de explotación)

## IMPACTO AL NEGOCIO
(Consecuencias potenciales en términos de negocio: pérdida de datos, interrupciones, cumplimiento normativo, reputación)

## EXPLOTABILIDAD
(Probabilidad de explotación: complejidad, requisitos, existencia de exploits públicos)

## ACCIONES RECOMENDADAS
1. [Primera acción prioritaria]
2. [Segunda acción]
3. [Tercera acción]
(Mínimo 3, máximo 5 acciones concretas y priorizadas)

Sé conciso pero preciso. Usa terminología de ciberseguridad apropiada."""
    
    def _extract_section(self, text: str, section_name: str) -> str:
        """Extrae una sección del análisis de Gemini"""
        try:
            start_marker = f"## {section_name}"
            if start_marker not in text:
                return "No disponible"
            
            start = text.find(start_marker) + len(start_marker)
            # Buscar el siguiente ## o el final del texto
            next_section = text.find("##", start)
            if next_section == -1:
                section_text = text[start:]
            else:
                section_text = text[start:next_section]
            
            return section_text.strip()
        except:
            return "No disponible"
    
    def _extract_list(self, text: str, section_name: str) -> list[str]:
        """Extrae una lista de items de una sección"""
        try:
            section = self._extract_section(text, section_name)
            lines = section.split('\n')
            
            items = []
            for line in lines:
                line = line.strip()
                # Buscar líneas que empiecen con números o bullets
                if line and (line[0].isdigit() or line.startswith('-') or line.startswith('•')):
                    # Remover el marcador
                    clean_line = line.lstrip('0123456789.-•* ').strip()
                    if clean_line:
                        items.append(clean_line)
            
            return items if items else ["No hay recomendaciones disponibles"]
        
        except:
            return ["Error al extraer recomendaciones"]
