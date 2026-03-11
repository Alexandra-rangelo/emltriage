# 🔍 emltriage — Herramienta de Análisis de Correos para Auditoría

**Herramienta DFIR para análisis forense de correos electrónicos con IA**

Desarrollado y adaptado por **IQsec** para flujos de trabajo de auditoría y respuesta a incidentes de seguridad (DFIR). Esta herramienta permite la extracción determinista de artefactos de correo electrónico, salida estructurada con verificación criptográfica y una capa de narrativa asistida por IA orientada a la disciplina de evidencias.

---

## 🎯 ¿Para qué sirve esta herramienta?

emltriage analiza archivos `.eml` (correos electrónicos) y extrae:

- **Cabeceras de red** (saltos SMTP, IPs en ruta)
- **Autenticación** (SPF, DKIM, DMARC)
- **IOCs** (Indicators of Compromise): dominios, IPs, URLs, hashes
- **Adjuntos** con análisis de malware
- **Narrativa IA** sobre el correo analizado
- **Inteligencia de amenazas** (CTI) con fuentes externas (VirusTotal, AbuseIPDB)

---

## 🚀 Instalación Rápida (Mac/Linux)

### Requisitos previos
- Python 3.11+ (`python3 --version`)
- Git

### Opción 1: Instalación Manual (Recomendada)

```bash
# Clona el repositorio
git clone https://github.com/TU_USUARIO/emltriage-auditoria.git
cd emltriage-auditoria/emltriage

# Crea entorno virtual
python3 -m venv venv
source venv/bin/activate

# Instala dependencias base
pip install -r requirements.txt

# Instala emltriage
pip install -e .
```

### Opción 2: Con soporte de IA

```bash
# Después de activar el entorno virtual
pip install -r requirements.txt
pip install -r requirements-ai.txt
pip install -e .
```

### Opción 3: Docker (Sin dependencias)

```bash
cd emltriage
docker-compose up -d
```

---

## ⚙️ Configuración Post-Instalación

### 1. Variables de entorno (API Keys opcionales)

```bash
# En la carpeta emltriage/
cp .env.example .env

# Editar .env con tus claves:
# OPENAI_API_KEY=sk-...
# ANTHROPIC_API_KEY=sk-ant-...
# VIRUSTOTAL_API_KEY=...
# ABUSEIPDB_API_KEY=...
```

### 2. Configurar Ollama (IA local — por defecto)

```bash
# Instalar Ollama desde https://ollama.com
curl -fsSL https://ollama.com/install.sh | sh

# Descargar modelo
ollama pull llama3.1

# Iniciar servidor Ollama
ollama serve
```

---

## 🎯 Uso para Auditoría

### Análisis básico de un correo sospechoso

```bash
source venv/bin/activate
emltriage analyze correo_sospechoso.eml -o ./resultados
```

### Análisis completo con CTI + IA

```bash
# Fase 1: Extracción de artefactos
emltriage analyze correo.eml -o ./output

# Fase 2: Enriquecimiento CTI
emltriage cti ./output/iocs.json -o ./output \
  --watchlist ./watchlists/ \
  --online

# Fase 3: Narrativa IA
emltriage ai ./output/artifacts.json -o ./output \
  --cti ./output/cti.json \
  --auth ./output/auth_results.json
```

### Análisis en lote (múltiples correos)

```bash
emltriage batch ./carpeta_correos/ -o ./resultados --jsonl
```

### Con IA en la nube (OpenAI / Anthropic)

```bash
export OPENAI_API_KEY="sk-..."
emltriage ai ./output/artifacts.json -o ./output \
  --provider openai \
  --model gpt-4
```

---

## 📁 Estructura de Salida

```
output/
├── artifacts.json          # Artefactos extraídos del correo
├── iocs.json               # IOCs normalizados (IPs, dominios, URLs, hashes)
├── auth_results.json       # Resultados SPF / DKIM / DMARC
├── report.md               # Reporte determinista (Fase 1)
├── manifest.json           # Hashes e integridad de archivos
├── cti.json                # Enriquecimiento CTI (Fase 2)
├── ai_report.json          # Análisis IA (Fase 3)
├── ai_report.md            # Narrativa del correo generada por IA
├── attachments/            # Adjuntos extraídos
│   ├── <id>_documento.pdf
│   └── <id>_imagen.png
├── body_1.txt              # Cuerpo del correo en texto plano
└── body_2.html             # Cuerpo del correo en HTML
```

---

## 🔑 API Keys Opcionales

La herramienta funciona **100% offline**. Las siguientes claves son opcionales para enriquecimiento en línea:

| Proveedor      | Variable de Entorno        | Obtener clave en                        |
|----------------|----------------------------|-----------------------------------------|
| OpenAI         | `OPENAI_API_KEY`           | https://platform.openai.com             |
| Anthropic      | `ANTHROPIC_API_KEY`        | https://console.anthropic.com           |
| VirusTotal     | `VIRUSTOTAL_API_KEY`       | https://www.virustotal.com              |
| AbuseIPDB      | `ABUSEIPDB_API_KEY`        | https://www.abuseipdb.com               |

---

## 🐛 Solución de Problemas

### Error de versión de Python
```bash
python3 --version  # Debe ser 3.11 o superior

# Si es inferior, usar pyenv:
pyenv install 3.11
pyenv local 3.11
```

### Ollama no encontrado
```bash
# Verificar si está corriendo
curl http://localhost:11434/api/tags

# Si no está corriendo
ollama serve

# Descargar modelo
ollama pull llama3.1
```

### Error de permisos
```bash
chmod +x install.sh
bash install.sh
```

### Problemas con Docker
```bash
docker-compose down
docker-compose build --no-cache
docker-compose up -d

# Ver logs
docker-compose logs -f emltriage
```

---

## 📚 Documentación Interna

- [Guía de Instalación](./emltriage/docs/installation.md)
- [Guía de Uso](./emltriage/docs/usage.md)
- [Arquitectura del Sistema](./emltriage/docs/architecture.md)
- [Implementación Fase 1 - Extracción](./emltriage/docs/phase1_completion.md)
- [Implementación Fase 2 - CTI](./emltriage/docs/phase2_completion.md)
- [Implementación Fase 3 - IA Narrativa](./emltriage/docs/phase3_completion.md)

---

## ⚖️ Licencia y Créditos

- **Adaptado por**: IQsec — Equipo de Auditoría y Ciberseguridad
- **Licencia**: MIT
- **Basado en**: emltriage (herramienta DFIR de análisis de correos)
- **Dependencias principales**:
  - [Pydantic](https://pydantic.dev/) — Validación de esquemas
  - [Typer](https://typer.tiangolo.com/) — CLI
  - [Rich](https://rich.readthedocs.io/) — Salida enriquecida en terminal
  - [Ollama](https://ollama.com) — IA local

---

> **¿Listo para analizar correos sospechosos?** Activa el entorno virtual y ejecuta:
> ```bash
> source venv/bin/activate
> emltriage analyze correo.eml -o ./output
> ```
