"""
VirusTotal API Client para threat intelligence
"""

import vt
import os
from typing import Dict, Any, Optional, List


class VirusTotalClient:
    """Cliente para VirusTotal API v3"""
    
    def __init__(self, api_key: Optional[str] = None):
        """
        Inicializa el cliente VirusTotal
        
        Args:
            api_key: API key de VirusTotal (si no se proporciona, se lee de env)
        """
        self.api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY")
        
        if not self.api_key:
            raise ValueError(
                "VIRUSTOTAL_API_KEY no configurada. "
                "Configúrala en .env o pásala al constructor"
            )
    
    async def get_cve_intelligence(self, cve_id: str) -> Dict[str, Any]:
        """
        Obtiene inteligencia de amenazas para un CVE desde VirusTotal
        
        Args:
            cve_id: Identificador CVE (ej: CVE-2024-1234)
        
        Returns:
            Diccionario con inteligencia de amenazas
        """
        # Normalizar CVE ID
        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"
        
        try:
            async with vt.Client(self.api_key) as client:
                # Buscar el CVE en VirusTotal
                cve_obj = await client.get_object_async(f"/vulnerabilities/{cve_id}")
                
                # Extraer información relevante
                return {
                    "cve_id": cve_id,
                    "exploitation_status": self._get_exploitation_status(cve_obj),
                    "related_malware": self._get_related_malware(cve_obj),
                    "malware_samples": self._get_malware_count(cve_obj),
                    "threat_actors": self._get_threat_actors(cve_obj),
                    "recent_campaigns": self._get_campaigns(cve_obj),
                    "vt_score": self._get_vt_score(cve_obj),
                    "first_submission": self._get_first_submission(cve_obj),
                    "references": self._get_references(cve_obj)
                }
        
        except vt.error.APIError as e:
            if e.code == "NotFoundError":
                return {
                    "cve_id": cve_id,
                    "exploitation_status": "no-data",
                    "vt_message": "CVE not indexed in VirusTotal (Standard Tier limitation or no linked samples).",
                    "related_malware": [],
                    "malware_samples": 0,
                    "threat_actors": [],
                    "recent_campaigns": [],
                    "vt_score": 0,
                    "first_submission": "N/A",
                    "references": []
                }
            else:
                return {
                    "cve_id": cve_id,
                    "error": f"Error de VirusTotal API ({e.code}): {e.message}",
                    "exploitation_status": "unknown",
                    "related_malware": [],
                    "malware_samples": 0,
                    "threat_actors": [],
                    "recent_campaigns": [],
                    "vt_score": 0
                }
        
        except Exception as e:
            return {
                "cve_id": cve_id,
                "error": f"Error al consultar VirusTotal: {str(e)}",
                "exploitation_status": "unknown",
                "related_malware": [],
                "malware_samples": 0,
                "threat_actors": [],
                "recent_campaigns": []
            }
    
    def _get_exploitation_status(self, cve_obj) -> str:
        """Determina el estado de explotación"""
        try:
            # Verificar si hay muestras de malware asociadas
            if hasattr(cve_obj, 'relationships'):
                malware_count = len(cve_obj.relationships.get('malware', []))
                if malware_count > 10:
                    return "in-the-wild"
                elif malware_count > 0:
                    return "poc-available"
            
            # Verificar referencias a exploits
            if hasattr(cve_obj, 'references'):
                refs = str(cve_obj.references).lower()
                if 'exploit' in refs or 'metasploit' in refs:
                    return "poc-available"
            
            return "none-detected"
        except:
            return "unknown"
    
    def _get_related_malware(self, cve_obj) -> List[str]:
        """Obtiene nombres de malware relacionado"""
        try:
            if hasattr(cve_obj, 'relationships'):
                malware = cve_obj.relationships.get('malware', [])
                return [m.get('name', 'Unknown') for m in malware[:10]]
            return []
        except:
            return []
    
    def _get_malware_count(self, cve_obj) -> int:
        """Cuenta el número de muestras de malware"""
        try:
            if hasattr(cve_obj, 'relationships'):
                return len(cve_obj.relationships.get('malware', []))
            return 0
        except:
            return 0
    
    def _get_threat_actors(self, cve_obj) -> List[str]:
        """Obtiene actores de amenazas conocidos"""
        try:
            if hasattr(cve_obj, 'threat_actors'):
                return list(cve_obj.threat_actors)[:5]
            return []
        except:
            return []
    
    def _get_campaigns(self, cve_obj) -> List[str]:
        """Obtiene campañas relacionadas"""
        try:
            if hasattr(cve_obj, 'campaigns'):
                return list(cve_obj.campaigns)[:5]
            return []
        except:
            return []
    
    def _get_vt_score(self, cve_obj) -> int:
        """Obtiene el score de detección de VT"""
        try:
            if hasattr(cve_obj, 'last_analysis_stats'):
                stats = cve_obj.last_analysis_stats
                return stats.get('malicious', 0) + stats.get('suspicious', 0)
            return 0
        except:
            return 0
    
    def _get_first_submission(self, cve_obj) -> str:
        """Obtiene fecha de primera sumisión"""
        try:
            if hasattr(cve_obj, 'first_submission_date'):
                return str(cve_obj.first_submission_date)
            return "N/A"
        except:
            return "N/A"
    
    def _get_references(self, cve_obj) -> List[str]:
        """Obtiene referencias"""
        try:
            if hasattr(cve_obj, 'references'):
                return list(cve_obj.references)[:5]
            return []
        except:
            return []
            return []
    
    async def get_file_reputation(self, file_hash: str) -> Dict[str, Any]:
        """
        Obtiene reputación de un archivo por su hash
        
        Args:
            file_hash: MD5, SHA1 o SHA256 del archivo
        """
        try:
            async with vt.Client(self.api_key) as client:
                file_obj = await client.get_object_async(f"/files/{file_hash}")
                
                stats = file_obj.last_analysis_stats
                malicious = stats.get('malicious', 0)
                
                return {
                    "hash": file_hash,
                    "malicious_votes": malicious,
                    "suspicious_votes": stats.get('suspicious', 0),
                    "total_votes": sum(stats.values()),
                    "reputation_score": file_obj.reputation,
                    "tags": list(file_obj.tags)[:5] if hasattr(file_obj, 'tags') else [],
                    "names": list(file_obj.names)[:3] if hasattr(file_obj, 'names') else [],
                    "size": file_obj.size if hasattr(file_obj, 'size') else 0,
                    "type_description": file_obj.type_description if hasattr(file_obj, 'type_description') else "Unknown"
                }
                
        except vt.error.APIError as e:
            if e.code == "NotFoundError":
                return {
                    "hash": file_hash,
                    "error": "File not found in VirusTotal",
                    "found": False
                }
            raise e
        except Exception as e:
            return {
                "hash": file_hash,
                "error": str(e),
                "found": False
            }
