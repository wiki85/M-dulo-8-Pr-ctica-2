# 🛡️ Security Intelligence Assistant - MCP Server

> **Máster en IA Aplicada a la Ciberseguridad - Módulo 8 Práctica 2**

Servidor MCP (Model Context Protocol) para análisis de vulnerabilidades e inteligencia de amenazas, diseñado para operaciones SOC/Blue Team.

## 📋 Descripción

Este proyecto implementa un servidor MCP completo que combina:
- **CIRCL Vulnerability Database**: Base de datos de CVEs
- **Gemini AI**: Análisis contextual con inteligencia artificial  
- **VirusTotal**: Inteligencia de amenazas en tiempo real
- **FastMCP**: Framework production-ready de MCP

### Características Principales

✅ **6 Tools Avanzadas**:
1. `search_cve_by_id` - Búsqueda detallada de CVEs
2. `search_cves_by_keyword` - Búsqueda por palabra clave
3. `summarize_cve_risk` - Análisis con IA (Gemini)
4. `check_asset_exposure` - Verificación de exposición de activos
5. `get_mitigation_playbook` - Generación de playbooks
6. `correlate_threat_intelligence` - Correlación con VirusTotal
7. `check_file_reputation` - Verificación de hashes (Free Tier friendly)

✅ **4 Resources Estructurados**:
- `playbook://high_risk_response` - Playbook de respuesta
- `matrix://risk_assessment` - Matriz de riesgo
- `knowledge://common_exploits` - Base de conocimiento
- `standards://compliance_mapping` - Cumplimiento normativo

✅ **3 Prompts Integrales**:
- `analyze_asset_vulnerabilities` - Análisis completo de activos
- `security_weekly_report` - Reporte semanal (Implementado)
- `incident_response_advisor` - Advisor de respuesta (Implementado)

## 🚀 Requisitos Previos

### Software Necesario
- **Python 3.12+**  (verificar con `python3 --version`)
- **Claude Desktop** (MCP Host)
- **API Keys** (ver sección de configuración)

### API Keys Requeridas

1. **Gemini API** (Google):
   - Crear en: https://makersuite.google.com/app/apikey
   - Requiere cuenta Google (puedes usar tu cuenta Pro de Gemini)

2. **VirusTotal API** (Obligatoria):
   - Registrarse en: https://www.virustotal.com/gui/join-us
   - API Key gratuita con 500 requests/día

## ⚙️ Instalación

### Paso 1: Clonar/Navegar al Proyecto

```bash
cd "/Users/wiki/Documents/My Project/Master AI in Cyber/Módulo 8 Práctica 2/mcp-security-intelligence"
```

### Paso 2: Crear Entorno Virtual

```bash
# Crear entorno virtual con Python 3.12
python3.12 -m venv venv

# Activar entorno virtual
source venv/bin/activate  # En macOS/Linux
```

### Paso 3: Instalar Dependencias

```bash
pip install -r requirements.txt
```

### Paso 4: Configurar Variables de Entorno

```bash
# Copiar archivo de ejemplo
cp .env.example .env

# Editar .env con tus API keys
nano .env  # o usar tu editor preferido
```

Contenido del `.env`:
```env
GEMINI_API_KEY=tu_gemini_api_key_aqui
VIRUSTOTAL_API_KEY=tu_virustotal_api_key_aqui
LOG_LEVEL=INFO
```

### Paso 5: Configurar Claude Desktop

Editar el archivo de configuración de Claude Desktop:

```bash
nano ~/Library/Application\ Support/Claude/claude_desktop_config.json
```

Añadir esta configuración:

```json
{
  "mcpServers": {
    "security-intelligence": {
      "command": "python3",
      "args": [
        "-m",
        "fastmcp",
        "run",
        "/Users/wiki/Documents/My Project/Master AI in Cyber/Módulo 8 Práctica 2/mcp-security-intelligence/server.py"
      ],
      "env": {
        "PYTHONPATH": "/Users/wiki/Documents/My Project/Master AI in Cyber/Módulo 8 Práctica 2/mcp-security-intelligence"
      }
    }
  }
}
```

> **Nota**: Reemplazar las rutas absolutas y API keys con tus valores reales.

### Paso 6: Reiniciar Claude Desktop

Cerrar completamente Claude Desktop y volver a abrirlo para que cargue la nueva configuración.

## 🧪 Verificación de Instalación

### Prueba Manual

Dentro del proyecto, activar el entorno virtual y ejecutar:

```bash
python3 server.py
```

Deberías ver:
```
🚀 Iniciando Security Intelligence Assistant MCP Server...
📦 Versión: 1.0.0
📝 Descripción: MCP Server para análisis de vulnerabilidades y threat intelligence

✅ Servidor listo para conexiones MCP
```

### Prueba con Claude Desktop

1. Abrir Claude Desktop
2. Iniciar una conversación
3. Buscar el ícono 🔌 (MCP tools)
4. Verificar que aparece "security-intelligence" con las 6 tools

## 📖 Uso

### Ejemplo 1: Buscar un CVE Específico

```
Busca información sobre CVE-2024-3094 (backdoor en XZ Utils)
```

El asistente usará la tool `search_cve_by_id` automáticamente.

### Ejemplo 2: Análisis con IA

```
Analiza el riesgo de CVE-2021-44228 (Log4Shell) en el contexto de un servidor web Java de producción
```

Usará `summarize_cve_risk` con Gemini para análisis contextual.

### Ejemplo 3: Threat Intelligence

```
Verifica si CVE-2024-3094 está siendo explotado activamente
```

Usará `correlate_threat_intelligence` con VirusTotal.

### Ejemplo 4: Threat Intelligence (Compatible Free Tier)

Para usuarios con API Key gratuita que no pueden consultar CVEs directamente:

```
Verifica la reputación del archivo con hash: 44d88612fea8a8f36de82e1278abb02f (EICAR Test File)
```

Usará `check_file_reputation` que funciona perfectamente en el plan Standard.

### Ejemplo 5: Prompt Completo (Recomendado)

```
Ejecuta analyze_asset_vulnerabilities para el "Servidor Web Principal" con los CVEs: CVE-2024-1234, CVE-2023-5678. Criticidad del activo: high
```

Generará un informe ejecutivo completo combinando todas las tools y resources.

### Ejemplo 5: Consultar Resources

```
Muéstrame la matriz de evaluación de riesgos
```

Retornará el contenido de `matrix://risk_assessment`.

## 📁 Estructura del Proyecto

```
mcp-security-intelligence/
├── server.py                    # Punto de entrada MCP
├── requirements.txt             # Dependencias Python
├── .env.example                 # Template de configuración
├── .gitignore
│
├── src/
│   ├── tools/                   # 6 MCP Tools
│   │   ├── cve_search.py        # Tools 1-2 (CIRCL)
│   │   ├── risk_analysis.py     # Tool 3 (Gemini)
│   │   ├── asset_scanner.py     # Tool 4
│   │   ├── playbook_generator.py # Tool 5
│   │   └── threat_intel.py      # Tool 6 (VirusTotal)
│   │
│   ├── resources/               # 4 MCP Resources
│   │   ├── resource_handler.py  # Handler con decoradores @mcp.resource
│   │   └── data/
│   │       ├── risk_matrix.json
│   │       └── common_exploits.json
│   │
│   ├── prompts/                 # 3 MCP Prompts
│   │   ├── analyze_asset.py     # Prompt principal
│   │   ├── weekly_report.py     # Prompt 2
│   │   └── incident_response.py # Prompt 3
│   │
│   ├── clients/                 # Clientes API
│   │   ├── circl_client.py
│   │   ├── gemini_client.py
│   │   └── virustotal_client.py
│   │
│   └── utils/                   # Utilidades
│       └── helpers.py
│
├── tests/                       # Test suite (pytest)
└── docs/                        # Documentación adicional
```

## 🔧 Troubleshooting

### Error: API Key no configurada

```
❌ WARNING: GEMINI_API_KEY no configurada
```

**Solución**: Verificar que el archivo `.env` existe y contiene las API keys correctas.

### Error: Módulo no encontrado

```
ModuleNotFoundError: No module named 'fastmcp'
```

**Solución**: Activar el entorno virtual y reinstalar dependencias:
```bash
source venv/bin/activate
pip install -r requirements.txt
```

### Error: Claude Desktop no detecta el servidor

**Solución**:
1. Verificar que el path en `claude_desktop_config.json` es absoluto y correcto
2. Revisar que no hay errores de sintaxis JSON
3. Reiniciar Claude Desktop completamente (Cmd+Q y volver a abrir)

### Error: Rate limit de VirusTotal

```
Error: API rate limit exceeded
```

**Solución**: La versión gratuita de VirusTotal permite 500 req/día. Esperar 24h o upgradearpara más requests.

## 🎓 Cumplimiento de Requisitos

### Requisitos Mínimos (Práctica)
- ✅ Mínimo 3 tools → **6 tools implementadas**
- ✅ Mínimo 2 resources → **4 resources**
- ✅ Mínimo 1 prompt → **3 prompts (1 completo + 2 placeholders)**
- ✅ Ejecución local → **Sí**
- ✅ Uso de API ciberseguridad → **CIRCL + VirusTotal**
- ✅ MCP Host local → **Claude Desktop**

### Extras Valorables
- ✅ Manejo robusto de errores (try-catch, logging, validaciones)
- ✅ Uso de IA (Gemini para análisis contextual)
- ✅ Framework recomendado por profesor (FastMCP 2.0)
- ✅ Código profesional (async/await, type hints, docstrings)
- ✅ Documentación completa

## 📚 Referencias

- [FastMCP Documentation](https://gofastmcp.com)
- [Model Context Protocol](https://modelcontextprotocol.io)
- [CIRCL Vulnerability Database](https://vulnerability.circl.lu/api/)
- [VirusTotal API](https://developers.virustotal.com/reference/overview)
- [Gemini API](https://ai.google.dev/docs)

## 👤 Autor

**Práctica desarrollada para:**
- Máster en Inteligencia Artificial Aplicada a la Ciberseguridad
- Módulo 8: Diseño y Publicación de Interfaces para Herramientas IA
- Práctica 2: Desarrollo de un MCP Server

---

## 📝 Notas de Implementación

- **Python Version**: 3.12+ (última versión estable)
- **Framework**: FastMCP 2.0 (recomendado por profesor)
- **Arquitectura**: Async/await completo
- **Type Safety**: Type hints en todas las funciones
- **Error Handling**: Try-catch con logging contextual
- **Testing**: Suite completa implementada (pytest) covering core logic

**Estado**: ✅ Core funcionalidad completa | ✅ Testing implementado (37/37 passed)

