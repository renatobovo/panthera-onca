<div align="center">

<img src="frontend/assets/panthera-logo.jpg" alt="Logotipo Panthera onca" width="120" style="border-radius: 20px;" />

# Panthera onca — Plataforma Operativa de Malla de Ciberseguridad

**Cockpit Unificado de Ciberdefensa · Control Plane CSMA 2027 · Multi-Empresa y Multisectorial · Sala Espacial XR**

[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-F59E0B.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9+-3776AB.svg)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![Pruebas](https://img.shields.io/badge/pytest-81%20passed-10B981.svg)](backend/tests/)
[![i18n](https://img.shields.io/badge/i18n-ES--ES%20%7C%20EN--US%20%7C%20PT--BR-06B6D4.svg)](frontend/i18n.js)
[![Spatial XR](https://img.shields.io/badge/XR-MediaPipe%2021--Puntos-8B5CF6.svg)](frontend/spatial_webcam.js)

[**🇺🇸 English**](README.md) · [**🇧🇷 Português**](README.pt-BR.md) · [**🇪🇸 Español**](README.es-ES.md)

</div>

---

## Resumen Ejecutivo

**Panthera onca** reemplaza los silos de seguridad aislados por una plataforma operativa unificada, interoperable y de **código abierto (MIT)**, inspirada en el **jaguar del Pantanal (*Panthera onca*)** — ágil, perceptivo y resiliente.

Diseñada para **corporaciones, gobiernos, defensa y aeroespacial, ONGs, universidades y escuelas (K-12)**, integra gobernanza ejecutiva, **26 agentes autónomos agnósticos a IA** (**8 proveedores**: OpenAI, Anthropic, Gemini, Azure, Bedrock, Ollama, vLLM y `AI-LOCAL`), **23 líneas base regulatorias globales segregadas**, **verificación criptográfica de SBOM**, **compartición STIX 2.1 / MISP / TAXII 2.1**, **backups inmutables con Break-the-Glass** y **Sala de Operación Espacial (XR)**.

> **Frontend 100% Air-Gapped (SRI SHA-384) · Matriz ONU ISIC Rev. 4 / GICS · Kit TLS 1.3/mTLS · 21 Vistas · 229 Endpoints REST · 114 Pruebas Aprobadas**

> **Especificación Técnica Completa:** [SPECIFICATION.md](SPECIFICATION.md) · [CAPABILITIES.md](CAPABILITIES.md) · [EDITIONS.md](EDITIONS.md) · [SECURITY.md](SECURITY.md)

> **Sin Lock-In de Proveedor · Self-Hosted · 19 Vistas Especializadas · 133+ Endpoints REST · 33 Informes Exportables**

---

## Capacidades Principales y Módulos

| Área | Aspectos Destacados |
| :--- | :--- |
| **Portafolio Multi-Empresa y Especialización Sectorial** | Gestiona **múltiples organizaciones en un solo entorno** en **6 categorías** (*Corporativo, Gobierno, ONGs, Universidades, Escuelas K-12, Defensa y Aeroespacial*) y **12 perfiles sectoriales** (incl. *CMMC 2.0 / NIST 800-171 / DO-326A / ITAR-EAR*). El botón **Especializar** aprovisiona controles GRC, riesgos y activos CTEM reales con **plan de adopción de 90 días**. |
| **Regulación Global Segregada y Personalizador CISO** | **3 niveles segregados** (*Estándar, Crítico Regulado, Soberano/Defensa*), **23 normas globales** (`BR/US/EU/UK/APAC/GLOBAL`), **10 fuentes oficiales monitoreadas**, colector **JSON / RSS-Atom XML (anti-XXE)**, adopción de alertas y personalizador CISO (`ANPD 3d`, `DFARS 72h`, `NIS2 24h/72h`, `CERT-In 6h`). |
| **Jornada Guiada Institucional** | Checklist vivo de **6 etapas**, ingestión inteligente con **auto-detección de formato**, clasificación **`CUI/Restricted`**, verificación de SBOM firmado y ciclo **Identificar → Contener → Corregir** (`dry_run` y real, auditado en **SHA-256**). |
| **26 Agentes y Runtime Universal de IA** | **12 Seguridad, 6 ITSM, 4 Dev Auto-Fix y 4 Cloud/Infra Ops** ejecutándose en **cualquier servicio de IA** con BYOK Fernet, techo `CUI/Restricted` y redacción de PII. |
| **Hub Threat Intel (STIX 2.1 / MISP / TAXII 2.1)** | Recolecta hallazgos internos (*ITDR, Incidentes, CTEM/KEV, Pentest, SBOM manipulado*) con **TLP 2.0**, filtro anti-IP privada y protección SSRF. |
| **Visibilidad Completa (8 Dominios)** | Matriz en vivo de salud operativa de extremo a extremo: *SOC/XDR*, *CTEM/Red Team*, *Identidad/Zero Trust/ITDR*, *SASE/DevSecOps/PQC*, *GRC/LGPD/SoD*, *18 Agentes IA e ITSM*, *Resiliencia/Bóveda/DR* y *Panthera Academy* — con estado SHA-256, conectores activos, volumen OCSF y conflictos SoD. |
| **Sala de Operación Espacial (XR Híbrida)** | Manipulación directa: arrastra, pellizca/escala, apila, descarta y restaura ventanas flotantes en vivo (*Incidentes, CVEs, ITDR, Malla, GRC y Pre-Risk Ético*). Incluye **seguimiento local MediaPipe de 21 puntos para ambas manos vía webcam** (índice = cursor, pellizco rápido = seleccionar ítem y activar **botones de acción reales por tema**, pellizco con 2 manos = escalar, gesto `←/→` = scrubbing de línea de tiempo, puño = play/pause), **monitor de fatiga *Gorilla Arm***, filtro de ruido ambiental, voz local y atajos de precisión. |
| **Mapa Interactivo 360° de la Malla CSMA** | Topología orbital SVG animada con paneo, zoom, nodos arrastrables, ondas de sonar, radar rotativo, paquetes en tránsito, telemetría de volumen y alta/baja de conectores desde el propio mapa. |
| **18 Agentes Autónomos y Estudio Dev Auto-Fix** | **8 Agentes de Seguridad** (*GRC/LGPD, Blue/SOAR, ITDR/CAEP, Red/CTEM, SASE, DevSecOps, IA/PQC, Resiliencia/SoD*), **6 Agentes ITSM/TI** por función (*Service Desk, IAM, Infra/SRE, Redes/SASE, CAB/Cambios, SLA Guardian*) y **4 Agentes Dev** con **Estudio Auto-Fix SAST/OWASP** (*Python, JS/TS, Dockerfile* con parches encadenados y `unified_diff`). |
| **Panthera Copilot IA** | Asistente en lenguaje natural con **guardrail anti-prompt-injection**, consultas en vivo, orquestación de los 26 agentes, intenciones separadas para Academy/Resiliencia y visión de portafolio en **ES-ES, EN-US y PT-BR**. |
| **Descubrimiento Universal de Nube e Infra** | **14 perfiles** (*AWS, Azure, GCP, OCI, IBM Cloud, Alibaba Cloud, Kubernetes, Docker/OpenShift, VMware vSphere, Proxmox/KVM, On-Prem/AD, Edge/Firewall, SaaS/IdP y Bases de Datos*) + **Asistente de Conectores en 3 Pasos** con **12 plantillas listas** y mapeo OCSF v1.2. |
| **Resiliencia y Bóveda** *(Pestaña Dedicada)* | SQLite endurecido (`WAL`, `synchronous=FULL`, `foreign_keys=ON`, `secure_delete=ON`, permisos `0o600`), **backups inmutables cifrados con Fernet (AES-128-CBC + HMAC-SHA256)** con detección de alteración de 1 bit, **Break-the-Glass** auditado (TTL, justificación obligatoria, token único SHA-256 y alerta ejecutiva), **Panic Lockdown** y pruebas DR/ransomware (`RTO/RPO`). |
| **Panthera Academy (LMS)** *(Pestaña Dedicada)* | **10 cursos interactivos** (*6 Conceptos Actuales + 4 Guías por Rol*), reproductor integrado, quizzes evaluados en servidor, **certificados PDF verificables (`CERT-PO-*`)** y **campañas de phishing/concienciación**. |
| **ITSM Automático y Envío a Pares** | Integración bidireccional (*ServiceNow, Jira SM, GLPI*, webhook HMAC-SHA256), **generación automática de tickets** con **sugerencias de resolución y comandos CLI**, y envío multicanal (*Email, Teams, Slack, PagerDuty, Webhook*). |
| **Centro de Informes (33 Informes)** | Exportación unificada en **CSV** (UTF-8 BOM + **protección CWE-1236**), **JSON**, **Markdown** y **HTML/PDF imprimible**, respetando RBAC — además de plantillas CSV de ingestión. |
| **Presentación Ejecutiva Integrada** | Deck interactivo de **6 diapositivas** dentro de la plataforma con KPIs en vivo, atajos (`←`/`→`/`ESC`), saltos directos y **selector dinámico de 8 industrias**. |
| **Internacionalización y Motion Design** | Traducción **ES-ES / EN-US / PT-BR** sin pérdida, zonas horarias dinámicas (`Intl.DateTimeFormat`) y sistema de microinteracciones compatible con `prefers-reduced-motion`. |

---

## Cobertura de los 9 Criterios de Ciberseguridad

| Pilar | Criterio | Controles Implementados |
| :--- | :--- | :--- |
| **1. Arquitecturas Fundamentales** | **Zero Trust** | Evaluador continuo de acceso, Passkeys FIDO2, salud de dispositivo y mínimo privilegio |
| | **CSMA** | Identity Fabric (CAEP/SSF), bus OCSF v1.2, compilador OPA/Rego y mapa orbital 360° |
| **2. Modelos Operativos y Nube** | **SASE y SSE** | Políticas y telemetría para **SD-WAN, FWaaS, SWG, CASB y ZTNA** |
| | **DevSecOps / Shift-Left** | **SAST, SCA/SBOM, Container, IaC y Secrets** + **SARIF 2.1.0**, **CycloneDX SBOM** y Auto-Fix |
| **3. Gestión Proactiva y Respuesta** | **CTEM (5 Etapas)** | `Scoping → Discovery → Prioritization → Validation → Mobilization`, CVEs reales CISA KEV + EPSS, BAS y MITRE ATT&CK v16.1 (14 tácticas) |
| | **XDR y SOAR** | Ingestión multidominio (`Endpoint, Network, Server, Cloud, Identity`) y playbooks automáticos |
| | **ITDR** | Protección de identidades humanas y de máquina (`API Key, Service Account, Bot, AI Agent`) con CAEP |
| **4. Gobernanza y Factor Humano** | **Frameworks + LGPD** | **NIST CSF 2.0**, **ISO/IEC 27001:2022**, **NIS2 / DORA**, **LGPD**, **Risk Register**, **SoD (8 roles)** y **auditoría SHA-256** |
| | **Cultura y Resiliencia** | **Panthera Academy** (10 cursos + certificados), phishing, backups inmutables Fernet, Break-the-Glass y DR |

---

## Inicio Rápido

### Opción 1 — Ejecución Local (Backend + Frontend unificados)

```bash
git clone https://github.com/renatobovo/panthera-onca.git
cd panthera-onca/backend

python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- **Cockpit Web:** `http://127.0.0.1:8000`
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **Healthcheck:** `http://127.0.0.1:8000/health`
- **Acceso dev por defecto:** `admin` / `PantheraSec2027!` *(solo cuando `ALLOW_DEMO_MODE=True`)*

### Opción 2 — Docker Compose

```bash
cp .env.example .env
# Define SECRET_KEY e ITSM_WEBHOOK_SECRET robustos (>= 32 caracteres)
# Configura ALLOW_DEMO_MODE=False, ENVIRONMENT=production, DEBUG=False

docker compose up -d --build
# Frontend (Nginx): http://127.0.0.1:3000
# Backend API:      http://127.0.0.1:8000/docs
```

### Pruebas Automatizadas

```bash
cd backend
.venv/bin/python -m pytest -q
# Resultado: 81 passed (100%)
```

---

## Seguridad y Preparación para Producción

Ninguna plataforma es "100% inviolable". **Panthera onca** aplica **defensa en profundidad** (JWT/Passkey RBAC, SoD en 8 roles, bloqueo ante fuerza bruta, rate limit, cabeceras `COOP`/`CORP`/`nosniff`/`DENY`, `Permissions-Policy: camera=(self), microphone=(self), geolocation=()`, sanitización CWE-1236, cadena SHA-256, SQLite endurecido, backups Fernet inmutables, Break-the-Glass y Panic Lockdown).

Para **producción corporativa o SaaS multi-tenant**, se recomienda:
1. `ALLOW_DEMO_MODE=False`, `ENVIRONMENT=production`, `DEBUG=False` y secretos en KMS/HSM.
2. **PostgreSQL gestionado** con **Row-Level Security (RLS)** por `org_code` para aislamiento estricto.
3. **TLS 1.3**, SSO/MFA corporativo real (**Entra ID / Keycloak / eduGAIN**), backups **WORM externos** y reenvío continuo al SIEM.

---

## Documentación y Licencia

- [README (English — EN-US)](README.md)
- [README (Português — PT-BR)](README.pt-BR.md)
- [Política de Seguridad (SECURITY.md)](SECURITY.md)
- [Guía de Contribución (CONTRIBUTING.md)](CONTRIBUTING.md)
- [Código de Conducta (CODE_OF_CONDUCT.md)](CODE_OF_CONDUCT.md)
- [Historial de Versiones (CHANGELOG.md)](CHANGELOG.md)
- [Avisos de Terceros (THIRD_PARTY_NOTICES.md)](THIRD_PARTY_NOTICES.md)
- [Licencia MIT (LICENSE)](LICENSE)
