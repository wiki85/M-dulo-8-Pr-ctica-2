"""
CIRCL Vulnerability Database API Client
https://vulnerability.circl.lu/api/
"""

import aiohttp
from typing import Dict, List, Any, Optional
from src.utils.helpers import calculate_severity, format_cve_id, truncate_text


class CIRCLClient:
    """Cliente para la API de CIRCL Vulnerability Database"""
    
    # Updated: Using correct API endpoint
    BASE_URL = "https://cve.circl.lu/api"
    
    def __init__(self):
        """Inicializa el cliente CIRCL"""
        self.session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        """Context manager entry"""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit"""
        if self.session:
            await self.session.close()
    
    async def get_cve(self, cve_id: str) -> Dict[str, Any]:
        """
        Obtiene información detallada de un CVE
        
        Args:
            cve_id: Identificador CVE (ej: CVE-2024-1234)
        
        Returns:
            Diccionario con información del CVE
        
        Raises:
            ValueError: Si el CVE no existe
            aiohttp.ClientError: Si hay error de conexión
        """
        cve_id = format_cve_id(cve_id)
        url = f"{self.BASE_URL}/cve/{cve_id}"
        
        # Auto-create session if needed (for backwards compatibility)
        if not self.session:
            self.session = aiohttp.ClientSession()
        
        async with self.session.get(url) as response:
            if response.status == 404:
                raise ValueError(f"CVE no encontrado: {cve_id}")
            elif response.status != 200:
                raise aiohttp.ClientError(
                    f"Error al consultar CIRCL API: {response.status}"
                )
            
            data = await response.json()
            
            data = await response.json()
            
            # Procesar respuesta (CVE JSON 5.1 compatibility)
            cna_container = data.get("containers", {}).get("cna", {})
            cve_meta = data.get("cveMetadata", {})
            
            # 1. Descripción
            description = "N/A"
            if cna_container:
                descriptions = cna_container.get("descriptions", [])
                for desc in descriptions:
                    if desc.get("lang") == "en":
                        description = desc.get("value", "")
                        break
            else:
                # Fallback legacy
                description = data.get("summary", "N/A")

            # 2. CVSS Score
            cvss_score = 0.0
            metrics_found = False
            
            def extract_cvss(metrics_list):
                 for metric in metrics_list:
                    if "cvssV3_1" in metric:
                        return metric["cvssV3_1"].get("baseScore", 0.0)
                    elif "cvssV3_0" in metric:
                        return metric["cvssV3_0"].get("baseScore", 0.0)
                 return 0.0

            # Try CNA first
            if cna_container and "metrics" in cna_container:
                val = extract_cvss(cna_container["metrics"])
                if val > 0:
                    cvss_score = val
                    metrics_found = True

            # Try ADP (Authorized Data Publisher) if not found in CNA
            if not metrics_found:
                 adp_container = data.get("containers", {}).get("adp", [])
                 for adp in adp_container:
                     if "metrics" in adp:
                         val = extract_cvss(adp["metrics"])
                         if val > 0:
                             cvss_score = val
                             metrics_found = True
                             break

            if not metrics_found:
                 # Fallback legacy
                cvss_score = data.get("cvss", 0.0)

            # 3. Affected Products
            affected = []
            if cna_container:
                for product in cna_container.get("affected", []):
                    vendor = product.get("vendor", "")
                    prod_name = product.get("product", "")
                    versions = [v.get("version", "") for v in product.get("versions", [])]
                    ver_str = ", ".join(versions) if versions else "all versions"
                    affected.append(f"{vendor} {prod_name} ({ver_str})")
            else:
                # Fallback legacy
                affected = data.get("vulnerable_product", [])

            # 4. References   
            references = []
            if cna_container:
                references = [ref.get("url") for ref in cna_container.get("references", [])]
            else:
                references = data.get("references", [])

            return {
                "id": cve_meta.get("cveId", cve_id),
                "description": description,
                "cvss_score": cvss_score,
                "severity": calculate_severity(cvss_score),
                "affected_products": affected[:15],
                "references": references[:5],
                "published_date": cve_meta.get("datePublished", data.get("Published", "N/A")),
                "last_modified": cve_meta.get("dateUpdated", data.get("Modified", "N/A")),
                "cwe": "Unknown",  # JSON 5.1 handling for CWE is complex, keeping simple
                "access_vector": "Unknown",
            }
    
    async def search_cves(
        self, 
        keyword: str, 
        limit: int = 10,
        days_back: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Busca CVEs por palabra clave usando NVD API
        
        Args:
            keyword: Palabra clave o nombre de producto
            limit: Número máximo de resultados
            days_back: Filtra resultados a los últimos N días
        
        Returns:
            Diccionario con resultados de búsqueda
        """
        # CIRCL no tiene endpoint público de búsqueda, usamos NVD
        nvd_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": min(limit, 100)  # Use larger limit if possible, NVD allows more
        }
        
        if days_back:
            from datetime import datetime, timedelta, timezone
            # NVD format: YYYY-MM-DDThh:mm:ss.SSS
            end_date = datetime.now(timezone.utc)
            start_date = end_date - timedelta(days=days_back)
            
            # Remove microseconds limits errors, keep milliseconds as strictly required by NVD sometimes
            params["pubStartDate"] = start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
            params["pubEndDate"] = end_date.strftime("%Y-%m-%dT%H:%M:%S.000")
        
        # Always try to sort by publication date to get newest first?
        # NVD doesn't support sortBy with keywordSearch well sometimes, but date filtering is safer.
        
        if not self.session:
            self.session = aiohttp.ClientSession()
        
        try:
            async with self.session.get(nvd_url, params=params, timeout=10) as response:
                if response.status != 200:
                    return {
                        "keyword": keyword,
                        "total_found": 0,
                        "cves": [],
                        "error": f"Error en búsqueda NVD: {response.status}"
                    }
                
                data = await response.json()
                vulnerabilities = data.get("vulnerabilities", [])
                
                cves = []
                for vuln in vulnerabilities[:limit]:
                    cve_data = vuln.get("cve", {})
                    cve_id = cve_data.get("id", "Unknown")
                    
                    # Obtener descripción
                    descriptions = cve_data.get("descriptions", [])
                    description = ""
                    for desc in descriptions:
                        if desc.get("lang") == "en":
                            description = desc.get("value", "")
                            break
                    
                    # Obtener CVSS score (preferir v3.1, luego v3.0, luego v2.0)
                    metrics = cve_data.get("metrics", {})
                    cvss = 0.0
                    
                    if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                        cvss = metrics["cvssMetricV31"][0].get("cvssData", {}).get("baseScore", 0.0)
                    elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
                        cvss = metrics["cvssMetricV30"][0].get("cvssData", {}).get("baseScore", 0.0)
                    elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                        cvss = metrics["cvssMetricV2"][0].get("cvssData", {}).get("baseScore", 0.0)
                    
                    cves.append({
                        "id": cve_id,
                        "summary": truncate_text(description, 150),
                        "cvss": cvss,
                        "severity": calculate_severity(cvss),
                        "published": cve_data.get("published", "N/A")
                    })
                
                return {
                    "keyword": keyword,
                    "total_found": data.get("totalResults", len(cves)),
                    "cves": cves,
                    "source": "NVD"  # Indicar que viene de NVD
                }
                
        except Exception as e:
            return {
                "keyword": keyword,
                "total_found": 0,
                "cves": [],
                "error": f"Error en búsqueda: {str(e)}"
            }
    
    async def get_recent_cves(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Obtiene los CVEs más recientes
        
        Args:
            limit: Número de CVEs a obtener
        
        Returns:
            Lista de CVEs recientes
        """
        url = f"{self.BASE_URL}/last"
        
        if not self.session:
            self.session = aiohttp.ClientSession()
        
        async with self.session.get(url) as response:
            if response.status != 200:
                return []
            
            data = await response.json()
            results = data[:limit] if isinstance(data, list) else []
            
            cves = []
            for cve in results:
                cvss = cve.get("cvss", 0.0)
                cves.append({
                    "id": cve.get("id", "Unknown"),
                    "summary": truncate_text(cve.get("summary", ""), 150),
                    "cvss": cvss,
                    "severity": calculate_severity(cvss),
                    "published": cve.get("Published", "N/A")
                })
            
            return cves
