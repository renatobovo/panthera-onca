"""Multi-Company Portfolio, Industry Specialization & Complete Operations Visibility Service."""

import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.vault import check_db_security_pragmas
from app.models.academy import TrainingCourse, TrainingEnrollment
from app.models.agents import AgentExecutionLog, AutonomousSecurityAgent
from app.models.architecture import AIAgentControl, PQCMigrationAsset, ZeroTrustPolicy
from app.models.connectors import SecurityConnector
from app.models.csma import IdentityFabricNode, OCSFSecurityEvent, PolicyAsCodeRule
from app.models.defensive import SecurityIncident, ThreatIntelIndicator
from app.models.governance_ops import DispatchMessage, ITSMTicket
from app.models.grc import ControlStatus, GRCControl, GRCRisk
from app.models.offensive import ExposureVulnerability, PentestFinding
from app.models.organizations import Organization
from app.models.platform_pillars import (
    AwarenessCampaign,
    CTEMAsset,
    DevSecOpsPipelineRun,
    ITDRThreatEvent,
    ResilienceTest,
    SaseEdgePolicy,
)
from app.models.resilience_btg import BreakGlassSession, EncryptedBackupRecord
from app.services.sod_service import append_chained_audit_log, evaluate_sod_matrix, verify_audit_chain


ENTITY_CATEGORIES: Dict[str, Dict[str, Any]] = {
    "corporate": {
        "key": "corporate",
        "label": "Corporativo / Empresas",
        "icon": "🏢",
        "budget_profile": "Escalonável (SMB → Enterprise)",
        "focus": "Continuidade de negócio, SLA executivo, conformidade regulatória e automação SOC/ITSM.",
        "phase_plan": {
            "d1_7": ["Conectar IdP (Entra/Okta/Keycloak) e SIEM/XDR via Wizard 3 passos.", "Ativar RBAC/SoD para CISO, SOC, Red Team, Arquitetura e Auditoria.", "Configurar snapshot criptografado imutável no Cofre."],
            "d8_30": ["Executar Descoberta Universal (AWS/Azure/GCP/On-Prem).", "Ativar os 18 agentes em modo co_pilot e geração automática de tickets ITSM.", "Aplicar especialização setorial (GRC + Riscos + CTEM)."],
            "d31_90": ["Promover playbooks SOAR e Auto-Fix DevSecOps para produção.", "Concluir trilhas por papel na Panthera Academy com certificado.", "Agendar testes trimestrais de DR/Ransomware e auditoria SHA-256."],
        },
    },
    "government": {
        "key": "government",
        "label": "Governo & Setor Público",
        "icon": "🏛️",
        "budget_profile": "Open-Source Ready (MIT) • Sem lock-in",
        "focus": "Soberania de dados, transparência, conformidade LGPD/PPSI, auditoria independente e resiliência de serviços ao cidadão.",
        "phase_plan": {
            "d1_7": ["Implantação self-hosted isolada com SQLite endurecido ou PostgreSQL governamental.", "Habilitar trilha de auditoria SHA-256 imutável e segregação de funções (Controladoria/TIC).", "Mapear sistemas essenciais de atendimento ao cidadão."],
            "d8_30": ["Aplicar pacote de controles PPSI/SGD, Decreto 11.491 e LGPD Setor Público.", "Integrar GLPI/ServiceNow público e alertas para DPO/Encarregado.", "Inventariar ativos legados e VPNs/Edge via Descoberta Universal."],
            "d31_90": ["Testar planos de continuidade/DR contra indisponibilidade e ransomware.", "Capacitar servidores públicos e TI na Panthera Academy (anti-phishing).", "Publicar relatórios executivos de conformidade para órgãos de controle."],
        },
    },
    "nonprofit": {
        "key": "nonprofit",
        "label": "Entidades sem Fins Lucrativos (ONGs)",
        "icon": "🌱",
        "budget_profile": "Custo Zero de Licença (MIT) • Ferramentas Open-Source",
        "focus": "Proteção máxima com equipe enxuta: dados de doadores/beneficiários, anti-ransomware, MFA e transparência para conselhos.",
        "phase_plan": {
            "d1_7": ["Ativar licença MIT self-hosted + conectores open-source (Wazuh, Trivy, OpenVAS, Keycloak).", "Proteger contas administrativas com Passkey/MFA e Break-the-Glass.", "Criar primeiro backup criptografado imutável."],
            "d8_30": ["Aplicar controles CIS Controls v8 IG1 e LGPD (Doadores & Beneficiários).", "Rodar simulações simples de phishing e capacitação rápida da equipe/voluntários.", "Configurar tickets leves (GLPI/GitHub/Jira) para remediação guiada."],
            "d31_90": ["Automatizar monitoramento diário com agentes em modo assistido.", "Gerar relatório executivo PDF/CSV para conselho fiscal e financiadores.", "Revisar acessos de voluntários e parceiros trimestralmente."],
        },
    },
    "university": {
        "key": "university",
        "label": "Universidades & Pesquisa",
        "icon": "🎓",
        "budget_profile": "Federado (RNP/eduGAIN) • Open-Source + Cloud",
        "focus": "Ambientes abertos/BYOD, proteção de propriedade intelectual, laboratórios de pesquisa, dados acadêmicos e resposta rápida a incidentes.",
        "phase_plan": {
            "d1_7": ["Segmentar campi, Wi-Fi BYOD, laboratórios e sistemas acadêmicos no Mapa CSMA.", "Integrar SSO federado (eduGAIN/SAML/OIDC) e políticas Zero Trust.", "Ativar monitoramento de identidades de pesquisadores e bots/APIs."],
            "d8_30": ["Aplicar especialização Universitária (LGPD + Propriedade Intelectual + FERPA).", "Executar descoberta em clusters Kubernetes/HPC, VMware e servidores de pesquisa.", "Ativar DevSecOps Auto-Fix para repositórios de laboratórios e sistemas internos."],
            "d31_90": ["Incluir alunos/pesquisadores nos cursos da Panthera Academy como extensão.", "Realizar simulações BAS/MITRE controladas com equipe de TI/CSIRT acadêmico.", "Testar restore imutável de bancos de pesquisa e LMS (Moodle/Canvas)."],
        },
    },
    "school": {
        "key": "school",
        "label": "Escolas & Educação Básica (K-12)",
        "icon": "🏫",
        "budget_profile": "Simples & Acessível • Gestão Centralizada de Rede",
        "focus": "LGPD Art. 14 (crianças e adolescentes), filtro de navegação seguro, proteção de diários/notas, backups anti-ransomware e treinamento docente.",
        "phase_plan": {
            "d1_7": ["Cadastrar cada unidade escolar ou campus no painel multi-empresa.", "Ativar políticas Safe-Web/SWG para proteção de menores e bloqueio de phishing.", "Criar backups criptografados dos sistemas de matrícula, notas e prontuários."],
            "d8_30": ["Aplicar especialização K-12 (LGPD Art. 14, consentimento parental e acesso mínimo).", "Capacitar professores, secretaria e direção via Panthera Academy (zero jargão).", "Configurar alertas claros de segurança para a equipe de TI escolar."],
            "d31_90": ["Simular recuperação de desastres no início de cada semestre letivo.", "Revisar permissões de aplicativos educacionais de terceiros (CASB).", "Emitir relatório anual de proteção de dados para pais, conselho e mantenedora."],
        },
    },
    "defense_aerospace": {
        "key": "defense_aerospace",
        "label": "Defesa, Aeroespacial & Espaço",
        "icon": "🛡️",
        "budget_profile": "Self-Hosted / Air-Gapped Ready • Roadmap HSM FIPS 140-3",
        "focus": "Apoio à prontidão CMMC 2.0, NIST SP 800-171/172, DO-326A/DO-356A, AS9100D e checklist ITAR/EAR com rotulagem CUI, verificação de SBOM assinado e operação sem CDNs externos.",
        "phase_plan": {
            "d1_7": ["Implantar em modo self-hosted air-gapped usando assets locais (frontend/vendor) sem CDNs externos.", "Classificar ativos e lotes de telemetria como Public, Internal, CUI ou Restricted.", "Ativar SoD estrito, Break-the-Glass auditado e cadeia de auditoria SHA-256."],
            "d8_30": ["Aplicar especialização Defesa/Aeroespacial (CMMC 2.0, NIST 800-171, DO-326A/DO-356A, AS9100D).", "Validar assinaturas criptográficas de SBOMs CycloneDX (Ed25519/ECDSA/Cosign) antes do deploy.", "Executar checklist ITAR/EAR de pessoas autorizadas e soberania de residência."],
            "d31_90": ["Conduzir simulação de aeronavegabilidade/SIL (ED-202A) e tabletop DFARS 7012.", "Planejar migração criptográfica PQC (FIPS 203/204) e acoplamento a HSM validado FIPS 140-3.", "Submeter evidências a avaliação formal C3PAO / autoridade certificadora (FAA/ANAC/EASA)."],
        },
    },
}


SECTOR_PROFILES: Dict[str, Dict[str, Any]] = {
    "finance": {
        "sector_key": "finance",
        "entity_category": "corporate",
        "icon": "🏦",
        "name": "Bancos & Serviços Financeiros",
        "tagline": "Proteção transacional, prevenção a fraude, Open Finance e conformidade bancária contínua.",
        "frameworks": ["PCI-DSS 4.0", "BACEN 4.893", "SOX", "DORA", "LGPD"],
        "key_risks": "Sequestro de APIs Pix/Open Finance, fraude de identidade/ATO, indisponibilidade de core bancário e exfiltração de dados.",
        "recommended_modules": ["csma", "blue", "grc", "resilience", "audit"],
        "recommended_connectors": ["Entra ID", "CrowdStrike", "Cloudflare WAF", "ServiceNow", "Splunk"],
        "kpis_focus": ["Latência CAEP < 50ms", "Cobertura PCI-DSS 4.0", "RTO Core Banking < 15m"],
        "academy_focus": "Prevenção a fraude, ITDR/APIs financeiras e resposta a incidentes críticos.",
        "special_controls": [
            {"id": "FIN-BACEN-01", "framework": "BACEN 4.893", "category": "Govern", "title": "Política de Segurança Cibernética & Gestão de Nuvem Crítica", "score": 88.0, "status": "compliant"},
            {"id": "FIN-PCI-02", "framework": "PCI-DSS 4.0", "category": "Protect", "title": "Tokenização e Segmentação de Ambiente de Cartões (CDE)", "score": 84.0, "status": "partial"},
        ],
        "special_risks": [
            {"code": "RSK-FIN-01", "title": "Comprometimento de API Open Finance / Pix", "category": "Cyber Operational", "likelihood": 3, "impact": 5, "tier": "Critical"},
        ],
        "special_ctem_assets": [
            {"code": "AST-FIN-CORE", "name": "Gateway Pix & Open Finance API", "type": "API", "risk": 86.0},
        ],
    },
    "healthcare": {
        "sector_key": "healthcare",
        "entity_category": "corporate",
        "icon": "🏥",
        "name": "Saúde, Hospitais & Laboratórios",
        "tagline": "Proteção de prontuários eletrônicos, dispositivos médicos (IoMT) e continuidade assistencial.",
        "frameworks": ["LGPD (Dados Sensíveis)", "HIPAA", "ISO/IEC 27001:2022", "NIST CSF 2.0"],
        "key_risks": "Ransomware paralisando atendimento clínico, vazamento de exames/PEP e equipamentos IoMT expostos.",
        "recommended_modules": ["resilience", "red", "blue", "grc", "academy"],
        "recommended_connectors": ["Wazuh XDR", "Qualys", "Okta", "Veeam/Vault", "GLPI"],
        "kpis_focus": ["Backups Imutáveis Verificados 100%", "Segmentação IoMT", "Taxa de Reporte Phishing > 75%"],
        "academy_focus": "Phishing clínico, sigilo médico (LGPD Art. 11) e continuidade sem prontuário digital.",
        "special_controls": [
            {"id": "HLT-LGPD-01", "framework": "LGPD (Dados Sensíveis)", "category": "Protect", "title": "Criptografia e Controle de Acesso ao Prontuário Eletrônico (PEP)", "score": 82.0, "status": "partial"},
            {"id": "HLT-IOMT-02", "framework": "ISO/IEC 27001:2022", "category": "Protect", "title": "Microsegmentação de Rede para Equipamentos Médicos (IoMT)", "score": 74.0, "status": "partial"},
        ],
        "special_risks": [
            {"code": "RSK-HLT-01", "title": "Parada de Atendimento por Ransomware em PEP", "category": "Cyber Operational", "likelihood": 4, "impact": 5, "tier": "Critical"},
        ],
        "special_ctem_assets": [
            {"code": "AST-HLT-PEP", "name": "Cluster Prontuário Eletrônico (PEP)", "type": "Server", "risk": 84.0},
        ],
    },
    "retail": {
        "sector_key": "retail",
        "entity_category": "corporate",
        "icon": "🛒",
        "name": "Varejo & E-Commerce",
        "tagline": "Disponibilidade em picos sazonais, proteção antifraude de checkout e governança de dados de clientes.",
        "frameworks": ["PCI-DSS 4.0", "LGPD (Lei 13.709/2018)", "ISO/IEC 27001:2022"],
        "key_risks": "Ataques Magecart/Skimming, Credential Stuffing, DDoS em datas críticas e falhas em APIs de parceiros.",
        "recommended_modules": ["sase", "red", "blue", "connectors", "itsm"],
        "recommended_connectors": ["Cloudflare WAF", "Snyk", "Trivy", "Datadog", "Jira SM"],
        "kpis_focus": ["Uptime Checkout 99.99%", "Bloqueio Bots/WAF", "Zero Chaves Expostas em CI/CD"],
        "academy_focus": "Segurança de e-commerce, checkout seguro e proteção contra engenharia social em lojas.",
        "special_controls": [
            {"id": "RET-PCI-01", "framework": "PCI-DSS 4.0", "category": "Detect", "title": "Monitoramento de Integridade de Scripts de Pagamento (SRI/CSP)", "score": 79.0, "status": "partial"},
        ],
        "special_risks": [
            {"code": "RSK-RET-01", "title": "Skimming Digital (Magecart) em Checkout Web", "category": "Cyber Operational", "likelihood": 3, "impact": 5, "tier": "High"},
        ],
        "special_ctem_assets": [
            {"code": "AST-RET-CHK", "name": "E-Commerce Checkout & Payments Edge", "type": "API", "risk": 78.0},
        ],
    },
    "industrial": {
        "sector_key": "industrial",
        "entity_category": "corporate",
        "icon": "⚡",
        "name": "Indústria, Energia & OT/ICS",
        "tagline": "Convergência segura TI/OT/Edge evitando propagação lateral até plantas industriais e sistemas SCADA.",
        "frameworks": ["IEC 62443", "NIS2 / DORA", "ISO/IEC 27001:2022", "NIST CSF 2.0"],
        "key_risks": "Movimentação lateral TI→OT, vulnerabilidades em controladores legados e parada fabril por ransomware.",
        "recommended_modules": ["mesh", "arch", "resilience", "connectors", "blue"],
        "recommended_connectors": ["Claroty/Nozomi", "Zeek", "Fortinet", "Wazuh", "ServiceNow"],
        "kpis_focus": ["Isolamento Zona DMZ TI/OT", "Cobertura de Ativos ICS", "Panic Lockdown Pronto"],
        "academy_focus": "Consciência operacional em planta industrial e segurança de acesso remoto de fornecedores.",
        "special_controls": [
            {"id": "IND-62443-01", "framework": "IEC 62443", "category": "Protect", "title": "Segmentação de Zonas e Conduítes entre TI Corporativa e OT/SCADA", "score": 76.0, "status": "partial"},
            {"id": "IND-REM-02", "framework": "IEC 62443", "category": "Protect", "title": "Acesso Remoto Privilegiado Temporário para Manutenção de Planta", "score": 81.0, "status": "compliant"},
        ],
        "special_risks": [
            {"code": "RSK-IND-01", "title": "Propagação Lateral TI→OT Afetando Linha Fabril", "category": "Cyber Operational", "likelihood": 3, "impact": 5, "tier": "Critical"},
        ],
        "special_ctem_assets": [
            {"code": "AST-IND-SCADA", "name": "Gateway DMZ Industrial / SCADA", "type": "Server", "risk": 83.0},
        ],
    },
    "technology": {
        "sector_key": "technology",
        "entity_category": "corporate",
        "icon": "💻",
        "name": "Tecnologia, Cloud & SaaS",
        "tagline": "DevSecOps Shift-Left, segurança multi-cloud, governança de IA generativa e prontidão pós-quântica (PQC).",
        "frameworks": ["SOC 2 Type II", "ISO/IEC 27001:2022", "CSA STAR", "LGPD"],
        "key_risks": "Supply chain (SBOM/dependências), vazamento de secrets, prompt injection em IA e misconfiguration cloud.",
        "recommended_modules": ["sase", "agents", "arch", "connectors", "red"],
        "recommended_connectors": ["GitHub Actions", "AWS Security Hub", "GCP SCC", "Trivy", "Semgrep"],
        "kpis_focus": ["Gates CI/CD Bloqueando Críticos", "Auto-Fix SAST", "AI Guardrails 100% Ativos"],
        "academy_focus": "Secure Coding OWASP, DevSecOps, AI Security e Zero Trust para engenheiros.",
        "special_controls": [
            {"id": "TEC-SOC2-01", "framework": "SOC 2 Type II", "category": "Protect", "title": "Gates Automatizados SAST, SCA/SBOM e Secrets em Pull Requests", "score": 90.0, "status": "compliant"},
        ],
        "special_risks": [
            {"code": "RSK-TEC-01", "title": "Exfiltração de Secrets ou Prompt Injection em Produto IA", "category": "AI Governance", "likelihood": 3, "impact": 4, "tier": "High"},
        ],
        "special_ctem_assets": [
            {"code": "AST-TEC-LLM", "name": "Serviço de Inferência AI / API SaaS", "type": "AI Model", "risk": 72.0},
        ],
    },
    "telecom": {
        "sector_key": "telecom",
        "entity_category": "corporate",
        "icon": "📡",
        "name": "Telecom & Infraestrutura Crítica",
        "tagline": "Resiliência de backbone, edge distribuído, visibilidade de tráfego e conformidade regulatória nacional.",
        "frameworks": ["NIS2 / DORA", "ANATEL Res. 740", "ISO/IEC 27001:2022"],
        "key_risks": "DDoS volumétrico, sequestro BGP, intrusão em equipamentos de borda/core 5G e interrupção de serviço.",
        "recommended_modules": ["mesh", "sase", "blue", "resilience", "audit"],
        "recommended_connectors": ["Zeek", "Cloudflare", "BGP Monitor", "Splunk", "ServiceNow"],
        "kpis_focus": ["Detecção Edge < 30s", "MTTD Anomalia BGP", "SLA Disponibilidade Core"],
        "academy_focus": "Segurança 5G/Edge, resposta coordenada NOC/SOC e conformidade regulatória.",
        "special_controls": [
            {"id": "TEL-ANATEL-01", "framework": "ANATEL Res. 740", "category": "Govern", "title": "Notificação e Resposta Coordenada a Incidentes em Rede Crítica", "score": 83.0, "status": "compliant"},
        ],
        "special_risks": [
            {"code": "RSK-TEL-01", "title": "Ataque DDoS / Indisponibilidade em Backbone Edge", "category": "Cyber Operational", "likelihood": 4, "impact": 4, "tier": "High"},
        ],
        "special_ctem_assets": [
            {"code": "AST-TEL-EDGE", "name": "PoP Core BGP / Gateway 5G Edge", "type": "Cloud Workload", "risk": 79.0},
        ],
    },
    "logistics": {
        "sector_key": "logistics",
        "entity_category": "corporate",
        "icon": "🚜",
        "name": "Logística, Transporte & Agronegócio",
        "tagline": "Segurança de frota, telemetria IoT/GPS, integração com parceiros de cadeia e proteção contra ransomware.",
        "frameworks": ["ISO 28000", "ISO/IEC 27001:2022", "LGPD (Lei 13.709/2018)"],
        "key_risks": "Comprometimento de ERP/WMS, spoofing de dispositivos IoT/GPS e paradas na cadeia de suprimentos.",
        "recommended_modules": ["connectors", "mesh", "resilience", "itsm", "blue"],
        "recommended_connectors": ["Fortinet", "AWS IoT", "Wazuh", "GLPI", "OpenVAS"],
        "kpis_focus": ["Disponibilidade WMS/ERP", "Saúde IoT/Edge", "Backup Offline Operacional"],
        "academy_focus": "Engenharia social em faturamento/frete (BEC) e proteção de dispositivos móveis em campo.",
        "special_controls": [
            {"id": "LOG-28000-01", "framework": "ISO 28000", "category": "Protect", "title": "Autenticação Mútua e Telemetria Segura para Gateways IoT/Frota", "score": 75.0, "status": "partial"},
        ],
        "special_risks": [
            {"code": "RSK-LOG-01", "title": "Fraude BEC em Ordem de Frete e Parada de WMS", "category": "Third-Party", "likelihood": 3, "impact": 4, "tier": "High"},
        ],
        "special_ctem_assets": [
            {"code": "AST-LOG-WMS", "name": "ERP / WMS & Telemetria de Frota", "type": "Server", "risk": 74.0},
        ],
    },
    "government": {
        "sector_key": "government",
        "entity_category": "government",
        "icon": "🏛️",
        "name": "Governo & Setor Público",
        "tagline": "Soberania digital, conformidade PPSI/LGPD, auditoria matemática SHA-256 e proteção de serviços ao cidadão.",
        "frameworks": ["PPSI / SGD", "LGPD Setor Público", "Decreto 11.491", "ISO/IEC 27001:2022", "NIST CSF 2.0"],
        "key_risks": "Vazamento de bases de cidadãos, ransomware em serviços essenciais, desfiguração de portais e falta de auditoria.",
        "recommended_modules": ["audit", "grc", "iam", "resilience", "reports"],
        "recommended_connectors": ["Keycloak", "Wazuh", "GLPI", "OpenVAS", "Proxmox/VMware"],
        "kpis_focus": ["Integridade Cadeia SHA-256 100%", "Conformidade PPSI", "0 Conflitos SoD"],
        "academy_focus": "Segurança para servidores públicos, atendimento LGPD/ANPD e anti-phishing institucional.",
        "special_controls": [
            {"id": "GOV-PPSI-01", "framework": "PPSI / SGD", "category": "Govern", "title": "Programa de Privacidade e Segurança da Informação (PPSI) Ativo", "score": 78.0, "status": "partial"},
            {"id": "GOV-LGPD-02", "framework": "LGPD Setor Público", "category": "Protect", "title": "Transparência, Minimização e Controle de Acesso a Bases de Cidadãos", "score": 82.0, "status": "compliant"},
            {"id": "GOV-AUD-03", "framework": "Decreto 11.491", "category": "Detect", "title": "Trilha Imutável Auditável por Órgãos de Controle Interno/Externo", "score": 91.0, "status": "compliant"},
        ],
        "special_risks": [
            {"code": "RSK-GOV-01", "title": "Indisponibilidade de Portal de Serviços ao Cidadão / Vazamento de CPF", "category": "Compliance", "likelihood": 3, "impact": 5, "tier": "Critical"},
        ],
        "special_ctem_assets": [
            {"code": "AST-GOV-CIT", "name": "Portal de Serviços ao Cidadão & Gov.br SSO", "type": "API", "risk": 80.0},
        ],
    },
    "nonprofit": {
        "sector_key": "nonprofit",
        "entity_category": "nonprofit",
        "icon": "🌱",
        "name": "Entidades sem Fins Lucrativos (ONGs & Fundações)",
        "tagline": "Cibersegurança acessível (MIT Open-Source) protegendo doadores, beneficiários e reputação institucional.",
        "frameworks": ["CIS Controls v8 IG1", "LGPD (Doadores & Beneficiários)", "ISO/IEC 27001 Lite"],
        "key_risks": "Phishing/BEC desviando doações, vazamento de dados de pessoas vulneráveis e ransomware sem verba para resgate.",
        "recommended_modules": ["academy", "resilience", "iam", "grc", "reports"],
        "recommended_connectors": ["Keycloak", "Wazuh", "OpenVAS", "GLPI", "Backups Vault"],
        "kpis_focus": ["MFA em 100% das Contas", "Backup Imutável Semanal", "Adesão Anti-Phishing > 85%"],
        "academy_focus": "Boas práticas práticas para times enxutos e voluntários, segurança de doações e privacidade.",
        "special_controls": [
            {"id": "NGO-CIS-01", "framework": "CIS Controls v8 IG1", "category": "Protect", "title": "Higiene Básica: Inventário, MFA e Revisão de Acessos de Voluntários", "score": 76.0, "status": "partial"},
            {"id": "NGO-LGPD-02", "framework": "LGPD (Doadores & Beneficiários)", "category": "Protect", "title": "Proteção Criptográfica da Base de Doadores e Dados Sociais", "score": 80.0, "status": "compliant"},
        ],
        "special_risks": [
            {"code": "RSK-NGO-01", "title": "Desvio de Doações via Phishing/BEC ou Ransomware em ERP Social", "category": "Cyber Operational", "likelihood": 3, "impact": 4, "tier": "High"},
        ],
        "special_ctem_assets": [
            {"code": "AST-NGO-DON", "name": "Plataforma de Captação & CRM de Doadores", "type": "SaaS", "risk": 69.0},
        ],
    },
    "university": {
        "sector_key": "university",
        "entity_category": "university",
        "icon": "🎓",
        "name": "Universidades & Centros de Pesquisa",
        "tagline": "Equilíbrio entre colaboração acadêmica aberta (BYOD/eduGAIN) e proteção rigorosa de pesquisa e alunos.",
        "frameworks": ["LGPD (Estudantes/Pesquisa)", "RNP / eduGAIN", "FERPA", "NIST CSF 2.0"],
        "key_risks": "Espionagem/exfiltração de pesquisa, comprometimento de clusters HPC/BYOD, abuso de credenciais estudantis e phishing.",
        "recommended_modules": ["csma", "mesh", "academy", "sase", "resilience"],
        "recommended_connectors": ["eduGAIN/OIDC", "Zeek", "Trivy", "VMware/K8s", "GLPI"],
        "kpis_focus": ["Segmentação Wi-Fi BYOD vs Pesquisa", "Segurança LMS (Moodle)", "Identidades Federadas"],
        "academy_focus": "Segurança de pesquisa, proteção de PI, phishing acadêmico e uso seguro de IA.",
        "special_controls": [
            {"id": "UNI-FED-01", "framework": "RNP / eduGAIN", "category": "Protect", "title": "SSO Federado com Políticas Condicionais para Alunos e Pesquisadores", "score": 81.0, "status": "compliant"},
            {"id": "UNI-IP-02", "framework": "NIST CSF 2.0", "category": "Protect", "title": "Isolamento de Rede e Controle de Acesso em Laboratórios de Pesquisa / HPC", "score": 72.0, "status": "partial"},
        ],
        "special_risks": [
            {"code": "RSK-UNI-01", "title": "Exfiltração de Propriedade Intelectual ou Ataque Lateral via BYOD", "category": "Cyber Operational", "likelihood": 4, "impact": 4, "tier": "High"},
        ],
        "special_ctem_assets": [
            {"code": "AST-UNI-LMS", "name": "LMS Acadêmico (Moodle/Canvas) & Repositório de Pesquisa", "type": "Cloud Workload", "risk": 75.0},
        ],
    },
    "school": {
        "sector_key": "school",
        "entity_category": "school",
        "icon": "🏫",
        "name": "Escolas & Educação Básica (K-12)",
        "tagline": "Ambiente digital seguro para crianças e adolescentes, proteção de dados escolares (LGPD Art. 14) e fácil operação.",
        "frameworks": ["LGPD Art. 14 (Menores)", "Safe-Web / CIPA", "ISO/IEC 27001 Lite", "CIS Controls IG1"],
        "key_risks": "Exposição de dados de menores, acessos indevidos/malware em dispositivos escolares e ransomware em sistemas de notas.",
        "recommended_modules": ["academy", "sase", "resilience", "grc", "iam"],
        "recommended_connectors": ["Cloudflare Safe-Web", "Google Workspace/M365", "Wazuh", "Backups Vault"],
        "kpis_focus": ["Conformidade LGPD Art. 14", "Filtro Safe-Web Ativo", "Treinamento Docente Concluído"],
        "academy_focus": "Segurança digital para professores, prevenção a phishing escolar e proteção de menores.",
        "special_controls": [
            {"id": "SCH-LGPD-01", "framework": "LGPD Art. 14 (Menores)", "category": "Govern", "title": "Consentimento Parental e Minimização de Dados de Estudantes Menores", "score": 85.0, "status": "compliant"},
            {"id": "SCH-WEB-02", "framework": "Safe-Web / CIPA", "category": "Protect", "title": "Filtragem DNS/SWG e Proteção Contra Conteúdo Malicioso na Rede Escolar", "score": 80.0, "status": "compliant"},
            {"id": "SCH-BKP-03", "framework": "CIS Controls IG1", "category": "Recover", "title": "Backup Imutável de Matrículas, Diários de Classe e Histórico Escolar", "score": 74.0, "status": "partial"},
        ],
        "special_risks": [
            {"code": "RSK-SCH-01", "title": "Exposição de Dados de Crianças/Adolescentes ou Sequestro de Diário Escolar", "category": "Compliance", "likelihood": 3, "impact": 5, "tier": "Critical"},
        ],
        "special_ctem_assets": [
            {"code": "AST-SCH-SIS", "name": "Sistema Acadêmico, Matrículas & Portal dos Pais", "type": "SaaS", "risk": 71.0},
        ],
    },
    "defense_aerospace": {
        "sector_key": "defense_aerospace",
        "entity_category": "defense_aerospace",
        "icon": "🛡️",
        "name": "Defesa, Aeroespacial & Sistemas Críticos",
        "tagline": "Prontidão operacional para CMMC 2.0, NIST SP 800-171, DO-326A/DO-356A, AS9100D e controle ITAR/EAR com operação air-gapped.",
        "frameworks": ["CMMC 2.0 (L2/L3)", "NIST SP 800-171 Rev 2", "DO-326A / DO-356A", "ITAR / EAR", "AS9100D", "NIST SP 800-53 Rev 5"],
        "key_risks": "Exfiltração de CUI/dados técnicos controlados (ITAR/EAR), adulteração de firmware/SBOM aviônico, comprometimento de bancada SIL/OT e ausência de isolamento air-gapped.",
        "recommended_modules": ["archlab", "audit", "resilience", "sase", "ingest"],
        "recommended_connectors": ["Keycloak/PKI", "Wazuh Air-Gap", "Cosign/Sigstore", "Zeek", "Hardware HSM (Roadmap)"],
        "kpis_focus": ["SBOM Assinado Verificado 100%", "Zero Dependência CDN (Air-Gap)", "Cobertura CMMC 2.0 / 800-171"],
        "academy_focus": "Manuseio de CUI, segurança de cadeia de suprimentos (SBOM/SLSA), controle de exportação ITAR/EAR e resposta DFARS.",
        "readiness_disclaimer": "Este perfil estrutura controles e evidências para preparação de auditoria. NÃO substitui certificação formal C3PAO, aprovação FAA/ANAC/EASA (DO-326A) ou validação criptográfica FIPS 140-3 em HSM.",
        "itar_ear_checklist": [
            {"id": "ITAR-01", "domain": "Sovereignty", "item": "Acesso a dados técnicos CUI/ITAR restrito a pessoas autorizadas (prevenção de deemed export)."},
            {"id": "ITAR-02", "domain": "Data Residency", "item": "Armazenamento e backups mantidos exclusivamente em território/jurisdição aprovada (self-hosted/GovCloud)."},
            {"id": "ITAR-03", "domain": "Classification", "item": "Marcação explícita Public / Internal / CUI / Restricted em lotes de ingestão e dossiês de arquitetura."},
            {"id": "ITAR-04", "domain": "Air-Gap", "item": "Interface web sem CDNs externos (assets em frontend/vendor com integridade SRI SHA-384)."},
            {"id": "ITAR-05", "domain": "Supply Chain", "item": "Assinatura criptográfica (Ed25519/ECDSA/RSA/Cosign) verificada antes da promoção de SBOM e artefatos."},
            {"id": "ITAR-06", "domain": "Cryptography", "item": "Plano documentado de migração para HSM validado FIPS 140-3 e algoritmos PQC (FIPS 203/204)."},
            {"id": "ITAR-07", "domain": "Incident Reporting", "item": "Procedimento de notificação rápida de incidentes envolvendo CUI (ex.: janela de 72h DFARS 252.204-7012)."},
            {"id": "ITAR-08", "domain": "Configuration", "item": "Trilha de auditoria imutável SHA-256 e controle de configuração AS9100D para baseline de software."},
        ],
        "special_controls": [
            {"id": "DEF-CMMC-01", "framework": "CMMC 2.0 (L2/L3)", "category": "Protect", "title": "AC.L2-3.1.1 / 3.1.3: Controle de Fluxo e Fronteiras de Informação CUI", "score": 78.0, "status": "partial"},
            {"id": "DEF-800171-02", "framework": "NIST SP 800-171 Rev 2", "category": "Protect", "title": "3.13.11: Criptografia de CUI em Trânsito/Repouso (Roadmap HSM FIPS 140-3)", "score": 68.0, "status": "partial"},
            {"id": "DEF-DO326-03", "framework": "DO-326A / DO-356A", "category": "Govern", "title": "ED-202A: Avaliação de Risco de Aeronavegabilidade e Isolamento de Domínios Aviônicos", "score": 72.0, "status": "partial"},
            {"id": "DEF-ITAR-04", "framework": "ITAR / EAR", "category": "Govern", "title": "Segregação por Pessoa Autorizada (Deemed Export) & Soberania de Residência", "score": 66.0, "status": "partial"},
            {"id": "DEF-AS9100-05", "framework": "AS9100D", "category": "Govern", "title": "Controle de Configuração, Rastreabilidade de Artefatos & Baseline de Engenharia", "score": 81.0, "status": "compliant"},
            {"id": "DEF-SC-06", "framework": "NIST SP 800-171 Rev 2", "category": "Protect", "title": "Verificação Criptográfica de SBOM CycloneDX & Proveniência (Ed25519/ECDSA/Cosign)", "score": 79.0, "status": "partial"},
            {"id": "DEF-AIRGAP-07", "framework": "CMMC 2.0 (L2/L3)", "category": "Protect", "title": "Operação Offline / Air-Gapped com Assets Self-Hosted e SRI SHA-384", "score": 86.0, "status": "compliant"},
            {"id": "DEF-80053-08", "framework": "NIST SP 800-53 Rev 5", "category": "Detect", "title": "AU-9 / IR-6: Auditoria Encadeada SHA-256 e Prontidão de Notificação DFARS 7012", "score": 88.0, "status": "compliant"},
        ],
        "special_risks": [
            {"code": "RSK-DEF-01", "title": "Exfiltração de CUI / Dados Técnicos ITAR-EAR ou Deemed Export Indevido", "category": "Compliance", "likelihood": 3, "impact": 5, "tier": "Critical"},
            {"code": "RSK-DEF-02", "title": "Adulteração de Cadeia de Suprimentos Aviônica / SBOM Sem Assinatura Válida (DO-326A)", "category": "Cyber Operational", "likelihood": 3, "impact": 5, "tier": "Critical"},
        ],
        "special_ctem_assets": [
            {"code": "AST-DEF-CUI", "name": "Repositório de Engenharia & Dados Técnicos CUI / ITAR", "type": "Server", "risk": 88.0},
            {"code": "AST-DEF-AVIONICS", "name": "Gateway de Bancada SIL / Segmento Aviônico (DO-326A)", "type": "Container", "risk": 85.0},
        ],
    },
}


SEED_ORGANIZATIONS: List[Dict[str, Any]] = [
    {
        "org_code": "ORG-FIN-01",
        "name": "Banco Atlântico Digital S.A.",
        "entity_category": "corporate",
        "sector_key": "finance",
        "parent_group": "Holding Corporativa",
        "country": "Brasil",
        "environment_tier": "Production",
        "dpo_contact": "dpo@bancoatlantico.example",
        "security_lead": "CISO Mariana Costa",
        "endpoints_count": 4800,
        "users_count": 6200,
        "posture_score": 86.4,
        "compliance_score": 88.2,
        "active_incidents_count": 2,
        "open_critical_cves": 1,
        "risk_level": "Low",
        "adoption_status": "Mature",
        "notes": "Operação bancária multi-cloud com foco em Open Finance, Pix, PCI-DSS 4.0 e BACEN 4.893.",
    },
    {
        "org_code": "ORG-IND-02",
        "name": "Usina Verde Energia & Indústria",
        "entity_category": "corporate",
        "sector_key": "industrial",
        "parent_group": "Holding Corporativa",
        "country": "Brasil",
        "environment_tier": "Production",
        "dpo_contact": "privacidade@usinaverde.example",
        "security_lead": "Head OT/IT Ricardo Alves",
        "endpoints_count": 2150,
        "users_count": 3100,
        "posture_score": 78.1,
        "compliance_score": 76.5,
        "active_incidents_count": 3,
        "open_critical_cves": 4,
        "risk_level": "Medium",
        "adoption_status": "Operational",
        "notes": "Planta industrial híbrida TI/OT com gateways SCADA e microsegmentação IEC 62443.",
    },
    {
        "org_code": "ORG-GOV-03",
        "name": "Secretaria Digital Municipal",
        "entity_category": "government",
        "sector_key": "government",
        "parent_group": "Rede Pública & Consórcio",
        "country": "Brasil",
        "environment_tier": "Production",
        "dpo_contact": "encarregado@prefeitura.gov.example",
        "security_lead": "Dir. TIC Carlos Mendes",
        "endpoints_count": 3400,
        "users_count": 5800,
        "posture_score": 71.6,
        "compliance_score": 74.0,
        "active_incidents_count": 2,
        "open_critical_cves": 3,
        "risk_level": "High",
        "adoption_status": "Onboarding",
        "notes": "Serviços ao cidadão, portais de transparência, LGPD Setor Público e adequação PPSI/SGD.",
    },
    {
        "org_code": "ORG-NGO-04",
        "name": "Instituto Raízes do Cerrado (ONG)",
        "entity_category": "nonprofit",
        "sector_key": "nonprofit",
        "parent_group": "Rede Social & Impacto",
        "country": "Brasil",
        "environment_tier": "Field",
        "dpo_contact": "dados@raizescerrado.org.example",
        "security_lead": "Coord. TI Ana Oliveira",
        "endpoints_count": 180,
        "users_count": 420,
        "posture_score": 68.5,
        "compliance_score": 70.2,
        "active_incidents_count": 1,
        "open_critical_cves": 2,
        "risk_level": "Medium",
        "adoption_status": "Pilot",
        "notes": "Entidade sem fins lucrativos usando stack MIT Open-Source para proteger doadores e projetos sociais.",
    },
    {
        "org_code": "ORG-UNI-05",
        "name": "Universidade Federal do Horizonte",
        "entity_category": "university",
        "sector_key": "university",
        "parent_group": "Consórcio Educacional",
        "country": "Brasil",
        "environment_tier": "Campus",
        "dpo_contact": "dpo@ufh.edu.example",
        "security_lead": "CSIRT Acadêmico Prof. Lima",
        "endpoints_count": 7200,
        "users_count": 18500,
        "posture_score": 74.3,
        "compliance_score": 72.8,
        "active_incidents_count": 4,
        "open_critical_cves": 5,
        "risk_level": "High",
        "adoption_status": "Operational",
        "notes": "Multi-campus com Wi-Fi BYOD, laboratórios HPC, LMS acadêmico e federação eduGAIN.",
    },
    {
        "org_code": "ORG-SCH-06",
        "name": "Colégio Integrado Futuro (K-12)",
        "entity_category": "school",
        "sector_key": "school",
        "parent_group": "Consórcio Educacional",
        "country": "Brasil",
        "environment_tier": "Campus",
        "dpo_contact": "lgpd@colegiofuturo.edu.example",
        "security_lead": "Coord. EdTech Júlia Santos",
        "endpoints_count": 620,
        "users_count": 2100,
        "posture_score": 72.9,
        "compliance_score": 77.4,
        "active_incidents_count": 0,
        "open_critical_cves": 1,
        "risk_level": "Low",
        "adoption_status": "Onboarding",
        "notes": "Ensino básico focado em LGPD Art. 14 (menores), filtro Safe-Web e capacitação docente.",
    },
    {
        "org_code": "ORG-HLT-07",
        "name": "Hospital Metropolitano Vida Plena",
        "entity_category": "corporate",
        "sector_key": "healthcare",
        "parent_group": "Holding Corporativa",
        "country": "Brasil",
        "environment_tier": "Production",
        "dpo_contact": "dpo@vidaplena.med.example",
        "security_lead": "CISO Clínica Dra. Beatriz Rocha",
        "endpoints_count": 2900,
        "users_count": 4600,
        "posture_score": 81.4,
        "compliance_score": 83.2,
        "active_incidents_count": 2,
        "open_critical_cves": 2,
        "risk_level": "High",
        "adoption_status": "Operational",
        "notes": "[ISIC Rev. 4: Q, C-21/32 | GICS: Saúde] Prontuário HL7/FHIR, IoMT em UTI, LGPD Art. 11 e backups imutáveis.",
    },
    {
        "org_code": "ORG-RET-08",
        "name": "Rede Varejo OmniBrasil S.A.",
        "entity_category": "corporate",
        "sector_key": "retail",
        "parent_group": "Holding Corporativa",
        "country": "Brasil",
        "environment_tier": "Production",
        "dpo_contact": "privacidade@omnibrasil.example",
        "security_lead": "Head AppSec Marcelo Costa",
        "endpoints_count": 5100,
        "users_count": 11200,
        "posture_score": 79.8,
        "compliance_score": 82.0,
        "active_incidents_count": 1,
        "open_critical_cves": 3,
        "risk_level": "Medium",
        "adoption_status": "Operational",
        "notes": "[ISIC Rev. 4: G, I, N, R | GICS: Consumo] E-commerce, PDVs, PCI-DSS 4.0.1 e proteção anti-skimming.",
    },
    {
        "org_code": "ORG-TEC-09",
        "name": "CloudForge Sistemas & IA Ltda.",
        "entity_category": "corporate",
        "sector_key": "technology",
        "parent_group": "Holding Corporativa",
        "country": "Brasil",
        "environment_tier": "Cloud",
        "dpo_contact": "security@cloudforge.example",
        "security_lead": "VP Security Fernanda Lima",
        "endpoints_count": 980,
        "users_count": 1240,
        "posture_score": 89.6,
        "compliance_score": 91.5,
        "active_incidents_count": 0,
        "open_critical_cves": 1,
        "risk_level": "Low",
        "adoption_status": "Mature",
        "notes": "[ISIC Rev. 4: J, C-26, L | GICS: Tecnologia] SaaS multi-cloud, SOC 2 Type II, EU AI Act, SBOM assinado Cosign.",
    },
    {
        "org_code": "ORG-TEL-10",
        "name": "FibraSul Telecomunicações S.A.",
        "entity_category": "corporate",
        "sector_key": "telecom",
        "parent_group": "Infraestrutura Crítica",
        "country": "Brasil",
        "environment_tier": "Production",
        "dpo_contact": "lgpd@fibrasul.net.example",
        "security_lead": "Dir. Segurança Rede Thiago Nunes",
        "endpoints_count": 6400,
        "users_count": 8200,
        "posture_score": 80.5,
        "compliance_score": 84.1,
        "active_incidents_count": 2,
        "open_critical_cves": 2,
        "risk_level": "High",
        "adoption_status": "Operational",
        "notes": "[ISIC Rev. 4: J (61) | GICS: Comunicação] Backbone BGP, core 5G, ANATEL Res. 740 e proteção anti-DDoS.",
    },
    {
        "org_code": "ORG-LOG-11",
        "name": "TransPorto Agro & Logística S.A.",
        "entity_category": "corporate",
        "sector_key": "logistics",
        "parent_group": "Infraestrutura Crítica",
        "country": "Brasil",
        "environment_tier": "Production",
        "dpo_contact": "compliance@transporto.example",
        "security_lead": "Coord. Cyber OT Pedro Martins",
        "endpoints_count": 1850,
        "users_count": 3200,
        "posture_score": 76.2,
        "compliance_score": 75.8,
        "active_incidents_count": 1,
        "open_critical_cves": 3,
        "risk_level": "Medium",
        "adoption_status": "Onboarding",
        "notes": "[ISIC Rev. 4: A, F, H | GICS: Industriais] Terminais portuários, WMS, commodities agrícolas e ISO 28000.",
    },
    {
        "org_code": "ORG-DEF-12",
        "name": "AeroDefesa Sistemas Espaciais S.A.",
        "entity_category": "defense_aerospace",
        "sector_key": "defense_aerospace",
        "parent_group": "Defesa & Soberania",
        "country": "Brasil",
        "environment_tier": "Air-Gap",
        "dpo_contact": "seguranca.cui@aerodefesa.example",
        "security_lead": "ISSO / CISO Eng. Roberto Castro",
        "endpoints_count": 1420,
        "users_count": 2150,
        "posture_score": 91.2,
        "compliance_score": 92.8,
        "active_incidents_count": 0,
        "open_critical_cves": 0,
        "risk_level": "Low",
        "adoption_status": "Mature",
        "notes": "[ISIC Rev. 4: O (8422), C-30, C-26 | GICS: Aerospace & Defense] Enclave CUI air-gapped, CMMC 2.0, DO-326A/AS9100D, ITAR/EAR, AI-LOCAL.",
    },
]


def serialize_org(org: Organization) -> Dict[str, Any]:
    from app.services.isic_gics_taxonomy_service import SECTOR_TO_ISIC
    prof = SECTOR_PROFILES.get(org.sector_key, SECTOR_PROFILES["technology"])
    cat = ENTITY_CATEGORIES.get(org.entity_category, ENTITY_CATEGORIES["corporate"])
    tax = SECTOR_TO_ISIC.get(org.sector_key, {"isic_codes": "J", "gics_sector": "Tecnologia da Informação"})
    try:
        frameworks = json.loads(org.primary_frameworks_json or "[]")
    except Exception:
        frameworks = []
    if not frameworks:
        frameworks = prof["frameworks"]
    return {
        "id": org.id,
        "org_code": org.org_code,
        "name": org.name,
        "entity_category": org.entity_category,
        "entity_category_label": cat["label"],
        "entity_icon": cat["icon"],
        "sector_key": org.sector_key,
        "sector_name": prof["name"],
        "sector_icon": prof["icon"],
        "isic_codes": tax["isic_codes"],
        "gics_sector": tax["gics_sector"],
        "parent_group": org.parent_group,
        "country": org.country,
        "environment_tier": org.environment_tier,
        "dpo_contact": org.dpo_contact,
        "security_lead": org.security_lead,
        "endpoints_count": org.endpoints_count,
        "users_count": org.users_count,
        "posture_score": round(float(org.posture_score or 0.0), 1),
        "compliance_score": round(float(org.compliance_score or 0.0), 1),
        "active_incidents_count": int(org.active_incidents_count or 0),
        "open_critical_cves": int(org.open_critical_cves or 0),
        "risk_level": org.risk_level,
        "adoption_status": org.adoption_status,
        "primary_frameworks": frameworks,
        "recommended_modules": prof["recommended_modules"],
        "specialization_applied_count": int(org.specialization_applied_count or 0),
        "notes": org.notes,
        "is_active": bool(org.is_active),
        "created_at": org.created_at.isoformat() if org.created_at else None,
        "updated_at": org.updated_at.isoformat() if org.updated_at else None,
    }


def seed_organizations(db: Session) -> None:
    created = False
    for row in SEED_ORGANIZATIONS:
        existing = db.query(Organization).filter(Organization.org_code == row["org_code"]).first()
        if existing:
            continue
        prof = SECTOR_PROFILES.get(row["sector_key"], SECTOR_PROFILES["technology"])
        db.add(Organization(
            org_code=row["org_code"],
            name=row["name"],
            entity_category=row["entity_category"],
            sector_key=row["sector_key"],
            parent_group=row["parent_group"],
            country=row["country"],
            environment_tier=row["environment_tier"],
            dpo_contact=row["dpo_contact"],
            security_lead=row["security_lead"],
            endpoints_count=row["endpoints_count"],
            users_count=row["users_count"],
            posture_score=row["posture_score"],
            compliance_score=row["compliance_score"],
            active_incidents_count=row["active_incidents_count"],
            open_critical_cves=row["open_critical_cves"],
            risk_level=row["risk_level"],
            adoption_status=row["adoption_status"],
            primary_frameworks_json=json.dumps(prof["frameworks"], ensure_ascii=False),
            notes=row["notes"],
            is_active=True,
        ))
        created = True
    if created:
        db.commit()


def apply_sector_specialization(
    db: Session,
    org: Organization,
    actor_username: str,
    actor_role: str,
) -> Dict[str, Any]:
    """Provisions real GRC controls, Risk Register entries and CTEM assets tailored to the org's sector."""
    prof = SECTOR_PROFILES.get(org.sector_key, SECTOR_PROFILES["technology"])
    controls_created = 0
    risks_created = 0
    assets_created = 0

    for c in prof.get("special_controls", []):
        cid = f"{org.org_code}-{c['id']}"
        exists = db.query(GRCControl).filter(GRCControl.control_id == cid).first()
        if not exists:
            db.add(GRCControl(
                framework=c["framework"],
                category=c["category"],
                control_id=cid,
                title=f"[{org.name}] {c['title']}",
                description=f"Controle especializado para o setor {prof['name']} ({ENTITY_CATEGORIES[org.entity_category]['label']}).",
                status=c.get("status", ControlStatus.PARTIAL.value),
                compliance_score=c.get("score", 75.0),
                assigned_owner=org.security_lead or org.name,
                is_critical=True,
            ))
            controls_created += 1

    for r in prof.get("special_risks", []):
        rcode = f"{org.org_code}-{r['code']}"
        exists = db.query(GRCRisk).filter(GRCRisk.risk_code == rcode).first()
        if not exists:
            inh = float(r["likelihood"] * r["impact"])
            res = round(max(2.0, inh * 0.5), 1)
            db.add(GRCRisk(
                risk_code=rcode,
                title=f"[{org.name}] {r['title']}",
                description=f"Risco setorial provisionado automaticamente ({prof['name']}).",
                category=r.get("category", "Cyber Operational"),
                likelihood=r["likelihood"],
                impact=r["impact"],
                inherent_score=inh,
                residual_score=res,
                risk_tier=r.get("tier", "High"),
                treatment="Mitigate",
                status="Open",
                owner=org.security_lead or "CISO Office",
                mitigation_plan=f"Executar módulos recomendados: {', '.join(prof['recommended_modules'])}.",
            ))
            risks_created += 1

    for a in prof.get("special_ctem_assets", []):
        acode = f"{org.org_code}-{a['code']}"
        exists = db.query(CTEMAsset).filter(CTEMAsset.asset_code == acode).first()
        if not exists:
            db.add(CTEMAsset(
                asset_code=acode,
                name=f"[{org.name}] {a['name']}",
                asset_type=a.get("type", "API"),
                environment=org.environment_tier or "Production",
                exposure_surface="Internet-Facing",
                ctem_stage="Scoping",
                risk_score=a.get("risk", 75.0),
                open_exposures_count=1,
                owner=org.security_lead or org.name,
                source_tool="Sector Specialization Engine",
            ))
            assets_created += 1

    org.primary_frameworks_json = json.dumps(prof["frameworks"], ensure_ascii=False)
    org.specialization_applied_count = int(org.specialization_applied_count or 0) + 1
    if org.adoption_status == "Pilot":
        org.adoption_status = "Onboarding"

    append_chained_audit_log(
        db=db,
        actor_username=actor_username,
        actor_role=actor_role,
        action="APPLY_SECTOR_SPECIALIZATION",
        resource_type="ORGANIZATION",
        resource_id=org.org_code,
        details=(
            f"Applied sector '{org.sector_key}' to {org.name}: "
            f"+{controls_created} GRC controls, +{risks_created} risks, +{assets_created} CTEM assets."
        ),
    )
    db.commit()
    db.refresh(org)

    return {
        "success": True,
        "org_code": org.org_code,
        "sector_key": org.sector_key,
        "sector_name": prof["name"],
        "frameworks_applied": prof["frameworks"],
        "controls_created": controls_created,
        "risks_created": risks_created,
        "ctem_assets_created": assets_created,
        "already_provisioned": controls_created == 0 and risks_created == 0 and assets_created == 0,
        "organization": serialize_org(org),
    }


def build_adoption_plan(org: Organization) -> Dict[str, Any]:
    prof = SECTOR_PROFILES.get(org.sector_key, SECTOR_PROFILES["technology"])
    cat = ENTITY_CATEGORIES.get(org.entity_category, ENTITY_CATEGORIES["corporate"])
    return {
        "org_code": org.org_code,
        "name": org.name,
        "entity_category": org.entity_category,
        "entity_category_label": cat["label"],
        "sector_key": org.sector_key,
        "sector_name": prof["name"],
        "budget_profile": cat["budget_profile"],
        "strategic_focus": cat["focus"],
        "adoption_status": org.adoption_status,
        "frameworks": prof["frameworks"],
        "recommended_connectors": prof["recommended_connectors"],
        "recommended_modules": prof["recommended_modules"],
        "kpis_focus": prof["kpis_focus"],
        "academy_focus": prof["academy_focus"],
        "roadmap_90_days": [
            {"phase": "Fase 1 — Dia 1 a 7 (Fundação & Blindagem)", "steps": cat["phase_plan"]["d1_7"]},
            {"phase": "Fase 2 — Dia 8 a 30 (Visibilidade & Especialização)", "steps": cat["phase_plan"]["d8_30"]},
            {"phase": "Fase 3 — Dia 31 a 90 (Automação & Governança Contínua)", "steps": cat["phase_plan"]["d31_90"]},
        ],
    }


def compute_portfolio_summary(
    db: Session,
    entity_category: Optional[str] = None,
    sector_key: Optional[str] = None,
) -> Dict[str, Any]:
    q = db.query(Organization).filter(Organization.is_active == True)  # noqa: E712
    all_orgs = q.order_by(Organization.posture_score.desc()).all()
    orgs = all_orgs
    if entity_category:
        orgs = [o for o in orgs if o.entity_category == entity_category]
    if sector_key:
        orgs = [o for o in orgs if o.sector_key == sector_key]

    total = len(orgs)
    avg_posture = round(sum(o.posture_score for o in orgs) / total, 1) if total else 0.0
    avg_compliance = round(sum(o.compliance_score for o in orgs) / total, 1) if total else 0.0
    total_endpoints = sum(int(o.endpoints_count or 0) for o in orgs)
    total_users = sum(int(o.users_count or 0) for o in orgs)
    total_incidents = sum(int(o.active_incidents_count or 0) for o in orgs)
    total_cves = sum(int(o.open_critical_cves or 0) for o in orgs)

    by_category: Dict[str, Dict[str, Any]] = {}
    for ckey, cmeta in ENTITY_CATEGORIES.items():
        subset = [o for o in all_orgs if o.entity_category == ckey]
        by_category[ckey] = {
            "key": ckey,
            "label": cmeta["label"],
            "icon": cmeta["icon"],
            "count": len(subset),
            "avg_posture": round(sum(x.posture_score for x in subset) / len(subset), 1) if subset else 0.0,
            "incidents": sum(int(x.active_incidents_count or 0) for x in subset),
        }

    by_sector: List[Dict[str, Any]] = []
    seen_sectors = sorted({o.sector_key for o in orgs})
    for sk in seen_sectors:
        subset = [o for o in orgs if o.sector_key == sk]
        sp = SECTOR_PROFILES.get(sk, SECTOR_PROFILES["technology"])
        by_sector.append({
            "sector_key": sk,
            "sector_name": sp["name"],
            "icon": sp["icon"],
            "count": len(subset),
            "avg_posture": round(sum(x.posture_score for x in subset) / len(subset), 1),
            "avg_compliance": round(sum(x.compliance_score for x in subset) / len(subset), 1),
            "critical_cves": sum(int(x.open_critical_cves or 0) for x in subset),
        })

    best_org = serialize_org(orgs[0]) if orgs else None
    priority_org = serialize_org(sorted(orgs, key=lambda x: (x.posture_score, -x.open_critical_cves))[0]) if orgs else None

    return {
        "total_organizations": total,
        "total_all_organizations": len(all_orgs),
        "avg_posture_score": avg_posture,
        "avg_compliance_score": avg_compliance,
        "total_endpoints": total_endpoints,
        "total_users": total_users,
        "total_active_incidents": total_incidents,
        "total_open_critical_cves": total_cves,
        "categories_covered": sum(1 for v in by_category.values() if v["count"] > 0),
        "sectors_covered": len({o.sector_key for o in all_orgs}),
        "by_category": by_category,
        "by_sector": by_sector,
        "best_performer": best_org,
        "priority_attention": priority_org,
        "organizations": [serialize_org(o) for o in orgs],
    }


def compute_full_operations_center(db: Session, org_code: Optional[str] = None) -> Dict[str, Any]:
    """Complete 8-domain security operations visibility across the entire platform."""
    active_org = None
    if org_code:
        found = db.query(Organization).filter(Organization.org_code == org_code).first()
        if found:
            active_org = serialize_org(found)

    incidents = db.query(SecurityIncident).all()
    open_inc = sum(1 for i in incidents if (i.status or "").lower() not in ("resolved", "closed", "contained"))
    iocs = db.query(ThreatIntelIndicator).all()
    blocked_iocs = sum(1 for x in iocs if x.is_blocked)

    cves = db.query(ExposureVulnerability).all()
    kev_open = sum(
        1 for v in cves
        if getattr(v, "is_in_cisa_kev", False) and (getattr(v, "fix_verification_status", "") or "").lower() != "fix verified"
    )
    ctem = db.query(CTEMAsset).all()
    findings = db.query(PentestFinding).all()

    id_nodes = db.query(IdentityFabricNode).all()
    itdr = db.query(ITDRThreatEvent).all()
    open_itdr = sum(1 for e in itdr if e.response_status == "Detected")
    zt_pols = db.query(ZeroTrustPolicy).all()
    opa_pols = db.query(PolicyAsCodeRule).all()
    drift = sum(1 for p in opa_pols if p.drift_detected)

    sase = db.query(SaseEdgePolicy).all()
    dso = db.query(DevSecOpsPipelineRun).all()
    dso_pass = sum(1 for r in dso if r.gate_status == "Passed")
    pqc = db.query(PQCMigrationAsset).all()
    ai_ctrl = db.query(AIAgentControl).all()

    controls = db.query(GRCControl).all()
    grc_avg = round(sum(c.compliance_score for c in controls) / len(controls), 1) if controls else 0.0
    risks = db.query(GRCRisk).all()
    open_risks = sum(1 for r in risks if r.status != "Closed")
    sod = evaluate_sod_matrix(db)
    chain = verify_audit_chain(db)

    agents = db.query(AutonomousSecurityAgent).all()
    agent_runs = db.query(AgentExecutionLog).count()
    tickets = db.query(ITSMTicket).all()
    open_tickets = sum(1 for t in tickets if (t.status or "").lower() not in ("resolved", "closed"))
    dispatches = db.query(DispatchMessage).count()

    backups = db.query(EncryptedBackupRecord).all()
    verified_bkp = sum(1 for b in backups if b.last_verified_status == "Verified")
    active_btg = db.query(BreakGlassSession).filter(BreakGlassSession.status == "Active").count()
    dr_tests = db.query(ResilienceTest).all()
    dr_pass = sum(1 for t in dr_tests if (t.result or "").lower() == "passed")
    db_sec = check_db_security_pragmas()

    courses_count = db.query(TrainingCourse).count()
    certs_count = db.query(TrainingEnrollment).filter(TrainingEnrollment.certificate_code.isnot(None)).count()
    campaigns = db.query(AwarenessCampaign).all()
    avg_report = round(sum(c.report_rate_pct for c in campaigns) / len(campaigns), 1) if campaigns else 0.0

    connectors = db.query(SecurityConnector).all()
    online_conn = sum(1 for c in connectors if c.status == "Connected")
    ocsf_events = db.query(OCSFSecurityEvent).count()

    def _status(score: float) -> str:
        return "Healthy" if score >= 80 else ("Attention" if score >= 65 else "Critical")

    domains = [
        {
            "key": "soc_xdr",
            "name": "SOC / XDR & Resposta SOAR",
            "icon": "shield",
            "color": "blue",
            "tab": "blue",
            "agent": "AGT-BLUE-01",
            "score": round(max(40.0, 96.0 - open_inc * 5.0), 1),
            "metric_primary": f"{open_inc} ativos",
            "metric_secondary": f"{blocked_iocs}/{len(iocs)} IoCs bloqueados",
        },
        {
            "key": "ctem_red",
            "name": "CTEM, Red Team & BAS",
            "icon": "target",
            "color": "red",
            "tab": "red",
            "agent": "AGT-RED-01",
            "score": round(max(45.0, 92.0 - kev_open * 4.5), 1),
            "metric_primary": f"{len(ctem)} ativos CTEM",
            "metric_secondary": f"{kev_open} KEV abertas • {len(findings)} achados",
        },
        {
            "key": "identity_itdr",
            "name": "Identidade, Zero Trust & ITDR",
            "icon": "fingerprint",
            "color": "emerald",
            "tab": "csma",
            "agent": "AGT-ITDR-01",
            "score": round(max(50.0, 94.0 - open_itdr * 6.0 - drift * 4.0), 1),
            "metric_primary": f"{len(id_nodes)} identidades",
            "metric_secondary": f"{open_itdr} ITDR • {len(zt_pols)} ZT • {drift} drift",
        },
        {
            "key": "sase_devsecops",
            "name": "SASE, Edge, DevSecOps & PQC",
            "icon": "cloud-cog",
            "color": "cyan",
            "tab": "sase",
            "agent": "AGT-DEV-FIX-02",
            "score": round((dso_pass / max(1, len(dso))) * 50 + 42, 1) if dso else 78.0,
            "metric_primary": f"{len(sase)} políticas SASE",
            "metric_secondary": f"{dso_pass}/{len(dso)} gates OK • {len(pqc)} PQC • {len(ai_ctrl)} AI",
        },
        {
            "key": "grc_sod",
            "name": "GRC, Riscos, LGPD & SoD",
            "icon": "clipboard-check",
            "color": "purple",
            "tab": "grc",
            "agent": "AGT-GRC-01",
            "score": grc_avg,
            "metric_primary": f"{len(controls)} controles",
            "metric_secondary": f"{open_risks} riscos abertos • {sod.get('total_role_conflicts', 0)} conflitos SoD",
        },
        {
            "key": "agents_itsm",
            "name": "Agentes IA & ITSM Automático",
            "icon": "bot",
            "color": "pink",
            "tab": "agents",
            "agent": "18 Agentes",
            "score": round(min(98.0, 75.0 + min(20.0, agent_runs * 0.5)), 1),
            "metric_primary": f"{len(agents)} agentes ({agent_runs} exec.)",
            "metric_secondary": f"{open_tickets} tickets abertos • {dispatches} disparos",
        },
        {
            "key": "resilience_vault",
            "name": "Resiliência, Cofre & Break-the-Glass",
            "icon": "lock-keyhole",
            "color": "amber",
            "tab": "resilience",
            "agent": "AGT-RES-01",
            "score": round(min(100.0, 65.0 + (15 if db_sec.get("wal_mode") else 0) + (10 if verified_bkp > 0 else 0) + (10 if dr_pass == len(dr_tests) and dr_tests else 5)), 1),
            "metric_primary": f"{verified_bkp}/{len(backups)} bkp verificados",
            "metric_secondary": f"{dr_pass}/{len(dr_tests)} DR OK • {active_btg} BTG ativo",
        },
        {
            "key": "academy_culture",
            "name": "Panthera Academy & Cultura",
            "icon": "graduation-cap",
            "color": "indigo",
            "tab": "academy",
            "agent": "LMS / Cultura",
            "score": round(min(100.0, 60.0 + avg_report * 0.4 + certs_count * 4.0), 1),
            "metric_primary": f"{courses_count} cursos ativos",
            "metric_secondary": f"{certs_count} certif. • {avg_report}% reporte phishing",
        },
    ]
    for d in domains:
        d["status"] = _status(d["score"])

    overall_ops_score = round(sum(d["score"] for d in domains) / len(domains), 1)
    return {
        "active_organization": active_org,
        "overall_operations_score": overall_ops_score,
        "audit_chain_valid": bool(chain.get("valid")),
        "audit_records_checked": int(chain.get("checked_records", 0)),
        "connectors_online": online_conn,
        "connectors_total": len(connectors),
        "ocsf_events_count": ocsf_events,
        "sod_conflicts": int(sod.get("total_role_conflicts", 0)),
        "domains": domains,
    }
