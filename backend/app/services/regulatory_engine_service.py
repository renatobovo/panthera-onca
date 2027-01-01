"""Global Segregated Regulatory Baselines, Evolution Feed & CISO Operation Customizer."""

import json
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.time_utils import utc_now_naive
from app.models.grc import ControlStatus, GRCControl, GRCRisk
from app.models.regulatory import OperationProfile, RegulatoryBaseline, RegulatorySyncRun
from app.services.artifact_signature_service import verify_artifact_signature
from app.services.sod_service import append_chained_audit_log

OPERATIONAL_TIERS: Dict[str, Dict[str, Any]] = {
    "standard": {
        "key": "standard",
        "label": "Adoção Universal (Padrão)",
        "icon": "🟢",
        "badge_color": "emerald",
        "audience": "PMEs, ONGs, escolas, startups, varejo geral e equipes enxutas.",
        "autonomy_ceiling": "autonomous",
        "classification_floor": "Internal",
        "air_gap_required": False,
        "signed_sbom_required": False,
        "dual_approval_btg": False,
        "focus": "Adoção rápida (MIT Open-Source), baixo atrito, MFA/Passkey, backup anti-ransomware, higiene CIS IG1 e privacidade básica (LGPD/GDPR).",
    },
    "regulated_critical": {
        "key": "regulated_critical",
        "label": "Setores Críticos & Regulados",
        "icon": "🟠",
        "badge_color": "amber",
        "audience": "Bancos/Open Finance, Saúde, Energia/OT, Telecom, Seguros, Aviação Civil e SaaS Enterprise.",
        "autonomy_ceiling": "co_pilot",
        "classification_floor": "CUI",
        "air_gap_required": False,
        "signed_sbom_required": True,
        "dual_approval_btg": True,
        "focus": "Controles cirúrgicos por mercado/jurisdição, SLAs formais de notificação (24h–72h / 3d úteis / 6h), isolamento multi-tenant, SBOM verificado e evidência auditável contínua.",
    },
    "sovereign_defense": {
        "key": "sovereign_defense",
        "label": "Governamental, Defesa & Soberano",
        "icon": "🔴",
        "badge_color": "red",
        "audience": "Governo Federal/Estadual, Defesa, Espaço, Agências Reguladoras e Infraestrutura Crítica Nacional.",
        "autonomy_ceiling": "co_pilot",
        "classification_floor": "Restricted",
        "air_gap_required": True,
        "signed_sbom_required": True,
        "dual_approval_btg": True,
        "focus": "Isolamento air-gapped estrito (zero CDN), rotulagem ABAC CUI/Restricted, controle ITAR/EAR (deemed export), SBOM assinado obrigatório, trilha imutável e roadmap HSM FIPS 140-3 + PQC.",
    },
}

REGIONS: Dict[str, str] = {
    "BR": "Brasil / LATAM",
    "US": "Estados Unidos",
    "EU": "União Europeia",
    "UK": "Reino Unido",
    "APAC": "Ásia-Pacífico (SG/JP/AU/IN)",
    "GLOBAL": "Padrões Globais",
}

CURATED_BASELINES: List[Dict[str, Any]] = [
    # --- BRASIL / LATAM ---
    {
        "baseline_code": "BR-LGPD-2024",
        "name": "LGPD (Lei 13.709/2018) + Res. ANPD nº 15/2024",
        "authority": "ANPD (Autoridade Nacional de Proteção de Dados)",
        "region": "BR",
        "countries_csv": "Brasil",
        "sectors_csv": "all",
        "operational_tier": "standard",
        "baseline_version": "2024.2",
        "previous_version": "2018.1",
        "effective_date": "2024-04-26",
        "incident_sla": "3 dias úteis (ANPD & titulares — Res. 15/2024)",
        "privacy_scope": "Dados pessoais, sensíveis (Art. 11), menores (Art. 14), direitos (Art. 18) e RIPD.",
        "crypto_residency_mandate": "Medidas técnicas adequadas (Art. 46); retenção de logs de acesso e registro de incidente por 5 anos.",
        "delta_summary": "Res. ANPD 15/2024 fixou prazo formal de 3 dias úteis para comunicação de incidentes relevantes e obrigação de manter registro por 5 anos.",
        "impact_level": "High",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "BR-LGPD-INC", "category": "Respond", "title": "Notificação de incidente à ANPD em até 3 dias úteis e registro por 5 anos"},
            {"id": "BR-LGPD-ART14", "category": "Protect", "title": "Consentimento parental e minimização para crianças e adolescentes (Art. 14)"},
        ],
        "evolution_history": [
            {"date": "2018-08-14", "version": "2018.1", "note": "Sanção da Lei 13.709/2018 (LGPD)."},
            {"date": "2024-04-26", "version": "2024.2", "note": "Resolução CD/ANPD nº 15/2024: prazo de 3 dias úteis e critérios de risco relevante."},
        ],
        "source_reference": "https://www.gov.br/anpd/pt-br",
    },
    {
        "baseline_code": "BR-BACEN-4893",
        "name": "CMN Res. 4.893 / BCB Res. 85 (Cibersegurança & Nuvem Financeira)",
        "authority": "Banco Central do Brasil (BACEN / CMN)",
        "region": "BR",
        "countries_csv": "Brasil",
        "sectors_csv": "finance",
        "operational_tier": "regulated_critical",
        "baseline_version": "2025.1",
        "previous_version": "2021.1",
        "effective_date": "2021-07-01",
        "incident_sla": "Imediato / relatório formal ao BACEN conforme criticidade",
        "privacy_scope": "Sigilo bancário (LC 105), Open Finance, Pix e contratos de terceiros em nuvem.",
        "crypto_residency_mandate": "Política de contratação em nuvem com direito de auditoria, localização de dados e continuidade.",
        "delta_summary": "Foco ampliado em governança de terceiros/nuvem, testes de intrusão anuais e proteção de APIs Pix/Open Finance.",
        "impact_level": "Critical",
        "status": "Active",
        "mandatory_controls": [
            {"id": "BR-BCB-CLD", "category": "Govern", "title": "Avaliação prévia e direito de auditoria em provedores de nuvem crítica"},
            {"id": "BR-BCB-INC", "category": "Respond", "title": "Plano de resposta, testes anuais e reporte formal ao BACEN"},
        ],
        "evolution_history": [
            {"date": "2018-04-26", "version": "4.658", "note": "Primeira norma CMN de cibersegurança e nuvem."},
            {"date": "2021-07-01", "version": "4.893", "note": "Consolidação CMN 4.893 e BCB 85 para IPs e bancos."},
        ],
        "source_reference": "https://www.bcb.gov.br",
    },
    {
        "baseline_code": "BR-ANATEL-740",
        "name": "ANATEL Res. 740 (Cibersegurança em Telecomunicações)",
        "authority": "ANATEL",
        "region": "BR",
        "countries_csv": "Brasil",
        "sectors_csv": "telecom",
        "operational_tier": "regulated_critical",
        "baseline_version": "2024.1",
        "previous_version": "2020.1",
        "effective_date": "2020-12-21",
        "incident_sla": "Notificação imediata em incidentes com impacto relevante ao usuário",
        "privacy_scope": "Sigilo de telecomunicações e dados de assinantes.",
        "crypto_residency_mandate": "Requisitos mínimos de fornecedores 5G/core e avaliação de risco de cadeia de suprimentos.",
        "delta_summary": "Ênfase em cadeia de suprimentos de infraestrutura 5G e notificação coordenada NOC/SOC.",
        "impact_level": "High",
        "status": "Active",
        "mandatory_controls": [
            {"id": "BR-TEL-SUP", "category": "Govern", "title": "Due diligence de fornecedores críticos de rede/5G e firmware assinado"},
        ],
        "evolution_history": [
            {"date": "2020-12-21", "version": "2020.1", "note": "Publicação do R-Ciber (Res. 740)."},
        ],
        "source_reference": "https://www.gov.br/anatel/pt-br",
    },
    {
        "baseline_code": "BR-PPSI-2025",
        "name": "PPSI / SGD 2.0 & Decreto 11.491 (Governo Federal & Setor Público)",
        "authority": "SGD / GSI / Ministério da Gestão",
        "region": "BR",
        "countries_csv": "Brasil",
        "sectors_csv": "government,university",
        "operational_tier": "sovereign_defense",
        "baseline_version": "2.0",
        "previous_version": "1.0",
        "effective_date": "2025-01-15",
        "incident_sla": "Notificação ao CTIR Gov (conforme IN GSI 1/3)",
        "privacy_scope": "Bases de cidadãos, transparência ativa (LAI) e minimização no setor público.",
        "crypto_residency_mandate": "Soberania digital, preferência por soluções auditáveis e trilha imutável para TCU/CGU.",
        "delta_summary": "PPSI 2.0 expandiu controles de privacidade, gestão de vulnerabilidades e maturidade Zero Trust para órgãos públicos.",
        "impact_level": "Critical",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "BR-PPSI-AUD", "category": "Detect", "title": "Trilha imutável SHA-256 pronta para auditoria CGU/TCU e reporte CTIR Gov"},
            {"id": "BR-PPSI-ZT", "category": "Protect", "title": "Evolução de maturidade Zero Trust e MFA em sistemas governamentais"},
        ],
        "evolution_history": [
            {"date": "2023-03-01", "version": "1.0", "note": "Instituição do PPSI / Framework PPSI."},
            {"date": "2025-01-15", "version": "2.0", "note": "Atualização PPSI 2.0 com controles de IA, cadeia de suprimentos e privacidade."},
        ],
        "source_reference": "https://www.gov.br/governodigital/pt-br",
    },
    # --- ESTADOS UNIDOS ---
    {
        "baseline_code": "US-CMMC-20",
        "name": "CMMC 2.0 Final Rule (32 CFR Part 170)",
        "authority": "U.S. DoD / Cyber AB",
        "region": "US",
        "countries_csv": "Estados Unidos",
        "sectors_csv": "defense_aerospace",
        "operational_tier": "sovereign_defense",
        "baseline_version": "2.0-Final",
        "previous_version": "1.0",
        "effective_date": "2024-12-16",
        "incident_sla": "72h (DFARS 252.204-7012 / DIBNet)",
        "privacy_scope": "FCI (Federal Contract Information) e CUI (Controlled Unclassified Information).",
        "crypto_residency_mandate": "FIPS 140-2/140-3 para proteção de CUI e fronteiras de enclave rigorosamente isoladas.",
        "delta_summary": "Regra final 32 CFR Part 170 oficializou Níveis 1/2/3 e avaliação C3PAO para contratos com CUI.",
        "impact_level": "Critical",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "US-CMMC-CUI", "category": "Protect", "title": "Segmentação de enclave CUI, fluxo controlado e MFA phishing-resistant"},
            {"id": "US-CMMC-DFARS", "category": "Respond", "title": "Preservação forense e relato de incidentes CUI em até 72h (DFARS 7012)"},
        ],
        "evolution_history": [
            {"date": "2020-01-31", "version": "1.0", "note": "CMMC 1.0 (5 níveis)."},
            {"date": "2024-12-16", "version": "2.0-Final", "note": "Regra final 32 CFR Part 170 com 3 níveis alinhados ao NIST 800-171/172."},
        ],
        "source_reference": "https://dodcio.defense.gov/CMMC/",
    },
    {
        "baseline_code": "US-NIST-800171",
        "name": "NIST SP 800-171 Rev 3 (Proteção de CUI)",
        "authority": "NIST (National Institute of Standards and Technology)",
        "region": "US",
        "countries_csv": "Estados Unidos,Global",
        "sectors_csv": "defense_aerospace,government,university",
        "operational_tier": "sovereign_defense",
        "baseline_version": "Rev 3",
        "previous_version": "Rev 2",
        "effective_date": "2024-05-14",
        "incident_sla": "72h para sistemas federais/CUI",
        "privacy_scope": "CUI em sistemas não-federais e pesquisa financiada.",
        "crypto_residency_mandate": "97 requisitos (alinhados ao SP 800-53 Rev 5), nova família de Supply Chain Risk Management (SCRM).",
        "delta_summary": "Transição Rev 2 → Rev 3 introduziu parâmetros definidos pela organização (ODPs) e família dedicada de risco na cadeia de suprimentos.",
        "impact_level": "Critical",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "US-171-SCRM", "category": "Govern", "title": "Gestão de risco de cadeia de suprimentos (SBOM assinado & proveniência)"},
            {"id": "US-171-ODP", "category": "Protect", "title": "Definição formal de parâmetros de organização (ODPs) alinhados ao 800-53 Rev 5"},
        ],
        "evolution_history": [
            {"date": "2020-02-21", "version": "Rev 2", "note": "110 requisitos em 14 famílias."},
            {"date": "2024-05-14", "version": "Rev 3", "note": "97 requisitos harmonizados com NIST 800-53 Rev 5 + família SR (Supply Chain)."},
        ],
        "source_reference": "https://csrc.nist.gov/pubs/sp/800/171/r3/final",
    },
    {
        "baseline_code": "US-ITAR-EAR",
        "name": "ITAR (22 CFR 120–130) & EAR (15 CFR 730–774)",
        "authority": "U.S. Dept. of State (DDTC) & Commerce (BIS)",
        "region": "US",
        "countries_csv": "Estados Unidos,Global",
        "sectors_csv": "defense_aerospace",
        "operational_tier": "sovereign_defense",
        "baseline_version": "2025.1",
        "previous_version": "2023.1",
        "effective_date": "2025-01-01",
        "incident_sla": "Voluntary/mandatory disclosure DDTC/BIS conforme violação",
        "privacy_scope": "Controle de exportação e deemed export (acesso por nacionalidade/pessoa autorizada).",
        "crypto_residency_mandate": "Soberania territorial estrita, criptografia ponta a ponta e proibição de replicação em regiões não autorizadas.",
        "delta_summary": "Endurecimento contínuo de regras de acesso remoto/cloud a dados técnicos USML e semicondutores/IA de uso dual.",
        "impact_level": "Critical",
        "status": "Active",
        "mandatory_controls": [
            {"id": "US-ITAR-DE", "category": "Govern", "title": "Controle de acesso por pessoa autorizada (deemed export) em repositórios técnicos"},
        ],
        "evolution_history": [
            {"date": "2020-03-25", "version": "2020.1", "note": "Exclusão criptográfica end-to-end para envio em nuvem sob condições estritas."},
            {"date": "2025-01-01", "version": "2025.1", "note": "Controles adicionais para IA, espaço e cadeias de semicondutores."},
        ],
        "source_reference": "https://www.pmddtc.state.gov",
    },
    {
        "baseline_code": "US-SEC-CYBER",
        "name": "SEC Cybersecurity Disclosure Rule (Item 1.05 Form 8-K)",
        "authority": "U.S. Securities and Exchange Commission (SEC)",
        "region": "US",
        "countries_csv": "Estados Unidos",
        "sectors_csv": "finance,technology,retail,industrial,telecom,logistics",
        "operational_tier": "regulated_critical",
        "baseline_version": "2023.12",
        "previous_version": "2018.0",
        "effective_date": "2023-12-18",
        "incident_sla": "4 dias úteis após determinação de materialidade",
        "privacy_scope": "Empresas listadas em bolsa dos EUA (incluindo ADR/emissores estrangeiros 6-K).",
        "crypto_residency_mandate": "Governança de conselho e avaliação anual documentada de riscos cibernéticos materiais.",
        "delta_summary": "Tornou obrigatória a divulgação de incidentes cibernéticos materiais em até 4 dias úteis.",
        "impact_level": "High",
        "status": "Active",
        "mandatory_controls": [
            {"id": "US-SEC-8K", "category": "Respond", "title": "Fluxo de escalação executiva e determinação de materialidade (< 4 dias úteis)"},
        ],
        "evolution_history": [
            {"date": "2023-12-18", "version": "2023.12", "note": "Vigência da regra final de divulgação SEC Form 8-K Item 1.05."},
        ],
        "source_reference": "https://www.sec.gov",
    },
    {
        "baseline_code": "US-HIPAA-SEC",
        "name": "HIPAA Security Rule / HITECH",
        "authority": "U.S. HHS / OCR",
        "region": "US",
        "countries_csv": "Estados Unidos",
        "sectors_csv": "healthcare",
        "operational_tier": "regulated_critical",
        "baseline_version": "2025-NPRM",
        "previous_version": "2013-Omnibus",
        "effective_date": "2025-01-06",
        "incident_sla": "60 dias (notificação de violação de ePHI)",
        "privacy_scope": "ePHI (dados protegidos de saúde) e contratos BAA com fornecedores.",
        "crypto_residency_mandate": "Proposta 2025 torna MFA, criptografia e segmentação de rede obrigatórios (removendo 'addressable').",
        "delta_summary": "Atualização NPRM propõe tornar criptografia, MFA, inventário anual e testes semestrais mandatórios contra ransomware hospitalar.",
        "impact_level": "Critical",
        "status": "Upcoming",
        "mandatory_controls": [
            {"id": "US-HIPAA-MFA", "category": "Protect", "title": "MFA, criptografia de ePHI e segmentação obrigatória de IoMT"},
        ],
        "evolution_history": [
            {"date": "2013-03-26", "version": "2013-Omnibus", "note": "Regra Omnibus de responsabilidade de Business Associates."},
            {"date": "2025-01-06", "version": "2025-NPRM", "note": "Proposta HHS modernizando Security Rule contra ransomware."},
        ],
        "source_reference": "https://www.hhs.gov/hipaa/",
    },
    # --- UNIÃO EUROPEIA ---
    {
        "baseline_code": "EU-NIS2",
        "name": "NIS2 Directive (EU 2022/2555)",
        "authority": "ENISA / Autoridades Nacionais UE",
        "region": "EU",
        "countries_csv": "União Europeia (27 países)",
        "sectors_csv": "finance,healthcare,industrial,telecom,logistics,technology,government,defense_aerospace",
        "operational_tier": "regulated_critical",
        "baseline_version": "2024.10",
        "previous_version": "NIS1-2016",
        "effective_date": "2024-10-17",
        "incident_sla": "24h alerta inicial / 72h notificação formal / 30d relatório final",
        "privacy_scope": "Serviços essenciais e importantes com responsabilidade direta da alta gestão.",
        "crypto_residency_mandate": "Criptografia, gestão de vulnerabilidades, cadeia de suprimentos e MFA obrigatórios (Art. 21).",
        "delta_summary": "Transposição nacional obrigatória ampliando escopo de entidades e introduzindo SLA rigoroso de 24h/72h.",
        "impact_level": "Critical",
        "status": "Active",
        "mandatory_controls": [
            {"id": "EU-NIS2-24H", "category": "Respond", "title": "Fluxo de alerta inicial em 24h e notificação completa em 72h (CSIRT nacional)"},
            {"id": "EU-NIS2-SUP", "category": "Govern", "title": "Avaliação de segurança na cadeia de suprimentos (Art. 21)"},
        ],
        "evolution_history": [
            {"date": "2016-07-06", "version": "NIS1-2016", "note": "Primeira Diretiva NIS."},
            {"date": "2024-10-17", "version": "2024.10", "note": "Prazo de transposição da NIS2 nos Estados-membros."},
        ],
        "source_reference": "https://www.enisa.europa.eu",
    },
    {
        "baseline_code": "EU-DORA",
        "name": "DORA — Digital Operational Resilience Act (EU 2022/2554)",
        "authority": "ESAs (EBA, EIOPA, ESMA)",
        "region": "EU",
        "countries_csv": "União Europeia",
        "sectors_csv": "finance,technology",
        "operational_tier": "regulated_critical",
        "baseline_version": "2025.01",
        "previous_version": "Draft-RTS",
        "effective_date": "2025-01-17",
        "incident_sla": "4h após classificação (até 24h) / 72h intermediário",
        "privacy_scope": "Resiliência operacional digital de bancos, seguradoras, criptoativos e ICT Third-Party Providers.",
        "crypto_residency_mandate": "Registro completo de provedores ICT, testes avançados TLPT (Threat-Led Penetration Testing) e estratégia de saída.",
        "delta_summary": "Aplicação plena desde jan/2025 exigindo registro RoI (Register of Information) e testes de resiliência TLPT.",
        "impact_level": "Critical",
        "status": "Active",
        "mandatory_controls": [
            {"id": "EU-DORA-TLPT", "category": "Identify", "title": "Testes de intrusão guiados por ameaça (TLPT / Red Team) e gestão de risco ICT"},
        ],
        "evolution_history": [
            {"date": "2023-01-16", "version": "Draft-RTS", "note": "Entrada em vigor com período de adequação de 24 meses."},
            {"date": "2025-01-17", "version": "2025.01", "note": "Aplicação obrigatória em toda a UE."},
        ],
        "source_reference": "https://www.eiopa.europa.eu",
    },
    {
        "baseline_code": "EU-GDPR",
        "name": "GDPR — General Data Protection Regulation (EU 2016/679)",
        "authority": "EDPB / Autoridades Supervisoras UE",
        "region": "EU",
        "countries_csv": "União Europeia / EEE",
        "sectors_csv": "all",
        "operational_tier": "standard",
        "baseline_version": "2025.1",
        "previous_version": "2018.05",
        "effective_date": "2018-05-25",
        "incident_sla": "72h para Autoridade Supervisora (Art. 33)",
        "privacy_scope": "Privacy by Design & Default (Art. 25), transferências internacionais (SCCs), DPIA (Art. 35).",
        "crypto_residency_mandate": "Pseudonimização e criptografia proporcionais ao risco (Art. 32).",
        "delta_summary": "Fiscalização intensificada em transferências internacionais, consentimento e IA/profiling.",
        "impact_level": "High",
        "status": "Active",
        "mandatory_controls": [
            {"id": "EU-GDPR-PBD", "category": "Protect", "title": "Privacy by Design & Default (Art. 25) e notificação 72h (Art. 33)"},
        ],
        "evolution_history": [
            {"date": "2018-05-25", "version": "2018.05", "note": "Aplicação plena do GDPR."},
        ],
        "source_reference": "https://edpb.europa.eu",
    },
    {
        "baseline_code": "EU-CRA-AI",
        "name": "EU Cyber Resilience Act (CRA) & EU AI Act (High-Risk)",
        "authority": "Comissão Europeia / AI Office",
        "region": "EU",
        "countries_csv": "União Europeia",
        "sectors_csv": "technology,industrial,defense_aerospace,healthcare,finance",
        "operational_tier": "regulated_critical",
        "baseline_version": "2026.09",
        "previous_version": "2024.12",
        "effective_date": "2026-09-11",
        "incident_sla": "24h para vulnerabilidades ativamente exploradas (ENISA)",
        "privacy_scope": "Produtos com elementos digitais (SBOM obrigatório) e sistemas de IA de alto risco.",
        "crypto_residency_mandate": "SBOM CycloneDX/SPDX legível por máquina, correções de segurança e guardrails de IA documentados.",
        "delta_summary": "Obrigação de notificação de vulnerabilidades ativamente exploradas a partir de set/2026 e SBOM contínuo.",
        "impact_level": "High",
        "status": "Upcoming",
        "mandatory_controls": [
            {"id": "EU-CRA-SBOM", "category": "Protect", "title": "Geração e verificação de SBOM assinado e reporte ENISA de CVEs exploradas"},
        ],
        "evolution_history": [
            {"date": "2024-08-01", "version": "AI-Act", "note": "Entrada em vigor do EU AI Act."},
            {"date": "2024-12-10", "version": "CRA-2024", "note": "Entrada em vigor do Cyber Resilience Act."},
            {"date": "2026-09-11", "version": "2026.09", "note": "Obrigações de reporte de vulnerabilidades CRA."},
        ],
        "source_reference": "https://digital-strategy.ec.europa.eu",
    },
    # --- REINO UNIDO ---
    {
        "baseline_code": "UK-NCSC-CAF",
        "name": "UK NCSC CAF v3.2 & UK GDPR / ICO",
        "authority": "NCSC / ICO (Reino Unido)",
        "region": "UK",
        "countries_csv": "Reino Unido",
        "sectors_csv": "government,telecom,industrial,finance,healthcare,defense_aerospace",
        "operational_tier": "regulated_critical",
        "baseline_version": "3.2",
        "previous_version": "3.1",
        "effective_date": "2024-04-01",
        "incident_sla": "72h (ICO / UK GDPR) e aviso rápido ao NCSC",
        "privacy_scope": "Resiliência de serviços essenciais (OES) e dados pessoais britânicos.",
        "crypto_residency_mandate": "Controles objetivos A1–D2 (governança, proteção, detecção e recuperação).",
        "delta_summary": "CAF v3.2 reforçou governança de conselho, MFA resistente a phishing e resiliência contra ransomware.",
        "impact_level": "High",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "UK-CAF-C1", "category": "Detect", "title": "Monitoramento de segurança correlacionado e exercícios de resposta NCSC CAF"},
        ],
        "evolution_history": [
            {"date": "2024-04-01", "version": "3.2", "note": "Publicação do NCSC CAF v3.2."},
        ],
        "source_reference": "https://www.ncsc.gov.uk/collection/caf",
    },
    # --- ÁSIA-PACÍFICO ---
    {
        "baseline_code": "APAC-CERTIN-DPDP",
        "name": "India CERT-In Directions & DPDP Act",
        "authority": "CERT-In / MeitY (Índia)",
        "region": "APAC",
        "countries_csv": "Índia",
        "sectors_csv": "technology,finance,telecom,healthcare,industrial",
        "operational_tier": "regulated_critical",
        "baseline_version": "2024.1",
        "previous_version": "2022.04",
        "effective_date": "2022-06-27",
        "incident_sla": "6 horas (CERT-In — um dos SLAs mais curtos do mundo!)",
        "privacy_scope": "Dados pessoais digitais (DPDP Act) e sincronização NTP + retenção de logs 180 dias.",
        "crypto_residency_mandate": "Logs de TIC retidos por 180 dias em jurisdição indiana com NTP sincronizado.",
        "delta_summary": "SLA agressivo de 6h para relato de incidentes exige triagem automatizada XDR/SOAR e runbook dedicado.",
        "impact_level": "Critical",
        "status": "Active",
        "mandatory_controls": [
            {"id": "IN-CERT-6H", "category": "Respond", "title": "Pipeline de triagem e notificação CERT-In em janela máxima de 6 horas"},
        ],
        "evolution_history": [
            {"date": "2022-06-27", "version": "2022.04", "note": "Diretrizes CERT-In 6h e retenção de logs 180d."},
            {"date": "2023-08-11", "version": "DPDP", "note": "Aprovação do DPDP Act."},
        ],
        "source_reference": "https://www.cert-in.org.in",
    },
    {
        "baseline_code": "APAC-MAS-TRM",
        "name": "Singapore MAS TRM / CSA CCoP 2.0 & Australia Essential Eight",
        "authority": "MAS / CSA (SG) & ACSC (AU)",
        "region": "APAC",
        "countries_csv": "Singapura,Austrália,Japão",
        "sectors_csv": "finance,telecom,industrial,technology,government",
        "operational_tier": "regulated_critical",
        "baseline_version": "2024.2",
        "previous_version": "2021.1",
        "effective_date": "2024-03-01",
        "incident_sla": "1h (MAS preliminar) / 2h (CSA CII) / 12h (AU SOCI crítico)",
        "privacy_scope": "Serviços financeiros críticos, infraestrutura CII e gestão de risco tecnológico APAC.",
        "crypto_residency_mandate": "Hardening de aplicações, patch < 48h para críticas (Essential Eight ML3) e MFA universal.",
        "delta_summary": "Convergência regional exigindo resposta em horas, patch acelerado e visibilidade contínua de nuvem.",
        "impact_level": "High",
        "status": "Active",
        "mandatory_controls": [
            {"id": "APAC-E8-PATCH", "category": "Protect", "title": "Correção de vulnerabilidades críticas expostas em < 48h (Essential Eight)"},
        ],
        "evolution_history": [
            {"date": "2023-11-01", "version": "2023.11", "note": "Revisão Essential Eight ACSC."},
            {"date": "2024-03-01", "version": "2024.2", "note": "Integração de requisitos CCoP 2.0 e MAS TRM."},
        ],
        "source_reference": "https://www.mas.gov.sg",
    },
    # --- PADRÕES GLOBAIS ---
    {
        "baseline_code": "GLB-NIST-CSF2",
        "name": "NIST Cybersecurity Framework (CSF) 2.0",
        "authority": "NIST",
        "region": "GLOBAL",
        "countries_csv": "Global",
        "sectors_csv": "all",
        "operational_tier": "standard",
        "baseline_version": "2.0",
        "previous_version": "1.1",
        "effective_date": "2024-02-26",
        "incident_sla": "Definido pelo perfil organizacional",
        "privacy_scope": "Alinhado ao NIST Privacy Framework.",
        "crypto_residency_mandate": "Nova função Govern (GV) transversal incluindo cadeia de suprimentos (GV.SC).",
        "delta_summary": "CSF 2.0 adicionou a 6ª função 'Govern' e ampliou aplicabilidade para todo porte/setor.",
        "impact_level": "High",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "GLB-CSF2-GV", "category": "Govern", "title": "Estratégia cibernética aprovada pela liderança e governança de cadeia (GV.SC)"},
        ],
        "evolution_history": [
            {"date": "2018-04-16", "version": "1.1", "note": "NIST CSF 1.1 (5 funções)."},
            {"date": "2024-02-26", "version": "2.0", "note": "NIST CSF 2.0 com nova função Govern."},
        ],
        "source_reference": "https://www.nist.gov/cyberframework",
    },
    {
        "baseline_code": "GLB-ISO-27001",
        "name": "ISO/IEC 27001:2022 + ISO/IEC 27701 (Privacidade)",
        "authority": "ISO / IEC",
        "region": "GLOBAL",
        "countries_csv": "Global",
        "sectors_csv": "all",
        "operational_tier": "standard",
        "baseline_version": "2022+Amd1",
        "previous_version": "2013",
        "effective_date": "2024-02-23",
        "incident_sla": "Conforme Anexo A.5.24–A.5.28",
        "privacy_scope": "Extensão PIMS (ISO 27701) para controladores e operadores de PII.",
        "crypto_residency_mandate": "Anexo A reorganizado em 93 controles (4 temas) + 11 novos controles (Threat Intel, Cloud, DLP, Masking).",
        "delta_summary": "Prazo final de transição 2013→2022 (out/2025) e emenda climática Amd 1:2024.",
        "impact_level": "High",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "GLB-ISO-A57", "category": "Detect", "title": "Inteligência de ameaças (A.5.7) e segurança em nuvem (A.5.23)"},
        ],
        "evolution_history": [
            {"date": "2022-10-25", "version": "2022", "note": "Nova edição ISO/IEC 27001:2022."},
            {"date": "2024-02-23", "version": "2022+Amd1", "note": "Inclusão da Emenda 1:2024."},
        ],
        "source_reference": "https://www.iso.org",
    },
    {
        "baseline_code": "GLB-PCI-401",
        "name": "PCI-DSS v4.0.1 (Pagamentos & Cartões)",
        "authority": "PCI SSC",
        "region": "GLOBAL",
        "countries_csv": "Global",
        "sectors_csv": "finance,retail",
        "operational_tier": "regulated_critical",
        "baseline_version": "4.0.1",
        "previous_version": "4.0",
        "effective_date": "2025-03-31",
        "incident_sla": "Imediato para bandeiras/adquirentes",
        "privacy_scope": "Dados do titular do cartão (CHD) e integridade de scripts de pagamento (Req. 6.4.3 / 11.6.1).",
        "crypto_residency_mandate": "Requisitos futuros obrigatórios desde 31/mar/2025 (MFA em todo acesso ao CDE, scripts SRI/CSP).",
        "delta_summary": "4.0.1 trouxe esclarecimentos e ativou os requisitos 'future-dated' a partir de março de 2025.",
        "impact_level": "Critical",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "GLB-PCI-643", "category": "Protect", "title": "Inventário e integridade de scripts de checkout (Req. 6.4.3 / 11.6.1)"},
        ],
        "evolution_history": [
            {"date": "2022-03-31", "version": "4.0", "note": "Lançamento PCI-DSS v4.0."},
            {"date": "2024-06-11", "version": "4.0.1", "note": "Revisão v4.0.1 com esclarecimentos de escopo."},
            {"date": "2025-03-31", "version": "4.0.1-Full", "note": "Todos os requisitos futuros tornam-se obrigatórios."},
        ],
        "source_reference": "https://www.pcisecuritystandards.org",
    },
    {
        "baseline_code": "GLB-IEC-62443",
        "name": "IEC 62443-3-3 / 4-2 (OT / ICS / Energia & Manufatura)",
        "authority": "IEC / ISA",
        "region": "GLOBAL",
        "countries_csv": "Global",
        "sectors_csv": "industrial,defense_aerospace,logistics",
        "operational_tier": "regulated_critical",
        "baseline_version": "2024.1",
        "previous_version": "2018",
        "effective_date": "2024-01-01",
        "incident_sla": "Imediato em parada/risco de segurança física (Safety)",
        "privacy_scope": "Zonas e conduítes entre TI corporativa e redes OT/SCADA/PLC.",
        "crypto_residency_mandate": "Níveis de segurança SL-1 a SL-4 e acesso remoto privilegiado just-in-time.",
        "delta_summary": "Adoção ampliada como referência global para convergência TI/OT e diretrizes NIS2 industriais.",
        "impact_level": "Critical",
        "status": "Active",
        "mandatory_controls": [
            {"id": "GLB-OT-ZONE", "category": "Protect", "title": "Segmentação de zonas/conduítes e DMZ industrial (SL-2/SL-3)"},
        ],
        "evolution_history": [
            {"date": "2018-08-01", "version": "2018", "note": "Edição 62443-4-2 componentes IACS."},
        ],
        "source_reference": "https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards",
    },
    {
        "baseline_code": "GLB-DO326A",
        "name": "DO-326A / DO-356A (ED-202A) & AS9100D (Aeroespacial)",
        "authority": "RTCA / EUROCAE / IAQG",
        "region": "GLOBAL",
        "countries_csv": "Global",
        "sectors_csv": "defense_aerospace",
        "operational_tier": "sovereign_defense",
        "baseline_version": "2025.1",
        "previous_version": "2014",
        "effective_date": "2014-08-01",
        "incident_sla": "Escalação imediata para engenharia de aeronavegabilidade / autoridade civil",
        "privacy_scope": "Segurança cibernética de sistemas embarcados e integridade de configuração aeroespacial.",
        "crypto_residency_mandate": "Assinatura criptográfica de software/firmware carregado em aeronave e isolamento de domínios críticos.",
        "delta_summary": "Integração de requisitos SBOM e gestão contínua de vulnerabilidades de componentes COTS em programas aeronáuticos.",
        "impact_level": "Critical",
        "status": "Active",
        "mandatory_controls": [
            {"id": "GLB-DO-AIRW", "category": "Govern", "title": "Avaliação de risco de aeronavegabilidade e assinatura de pacotes aviônicos"},
        ],
        "evolution_history": [
            {"date": "2014-08-01", "version": "DO-326A", "note": "Publicação do Airworthiness Security Process Specification."},
            {"date": "2018-06-21", "version": "DO-356A", "note": "Métodos e considerações de segurança de aeronavegabilidade."},
        ],
        "source_reference": "https://www.rtca.org",
    },
    {
        "baseline_code": "GLB-CIS-V81",
        "name": "CIS Critical Security Controls v8.1",
        "authority": "Center for Internet Security (CIS)",
        "region": "GLOBAL",
        "countries_csv": "Global",
        "sectors_csv": "all",
        "operational_tier": "standard",
        "baseline_version": "8.1",
        "previous_version": "8.0",
        "effective_date": "2024-06-25",
        "incident_sla": "Conforme Grupo de Implementação (IG1/IG2/IG3)",
        "privacy_scope": "153 salvaguardas priorizadas para defesa prática (IG1 essencial para PMEs/ONGs/Escolas).",
        "crypto_residency_mandate": "Mapeamento atualizado com NIST CSF 2.0 (Govern) e segurança de API/IA.",
        "delta_summary": "CIS v8.1 adicionou mapeamento direto com a função Govern do NIST CSF 2.0 e esclareceu salvaguardas de governança.",
        "impact_level": "Medium",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "GLB-CIS-IG1", "category": "Protect", "title": "Higiene essencial IG1: inventário, MFA, patch e backups offline"},
        ],
        "evolution_history": [
            {"date": "2021-05-18", "version": "8.0", "note": "18 controles em 3 Implementation Groups."},
            {"date": "2024-06-25", "version": "8.1", "note": "Alinhamento com NIST CSF 2.0."},
        ],
        "source_reference": "https://www.cisecurity.org/controls",
    },
    {
        "baseline_code": "GLB-NIST-PQC",
        "name": "NIST Pós-Quântico (FIPS 203 ML-KEM, 204 ML-DSA, 205 SLH-DSA)",
        "authority": "NIST",
        "region": "GLOBAL",
        "countries_csv": "Global",
        "sectors_csv": "defense_aerospace,government,finance,telecom,technology",
        "operational_tier": "regulated_critical",
        "baseline_version": "FIPS-2024.08",
        "previous_version": "Draft-2023",
        "effective_date": "2024-08-13",
        "incident_sla": "Inventário criptográfico contínuo (mitigação Harvest-Now-Decrypt-Later)",
        "privacy_scope": "Proteção de dados com longa vida útil de sigilo (defesa, saúde, finanças).",
        "crypto_residency_mandate": "Transição híbrida TLS 1.3 X25519MLKEM768 e planejamento de PKI ML-DSA até 2030/2035.",
        "delta_summary": "Publicação final dos padrões FIPS 203/204/205 em ago/2024 disparou cronogramas globais de inventário CBOM/PQC.",
        "impact_level": "High",
        "status": "Updated",
        "mandatory_controls": [
            {"id": "GLB-PQC-CBOM", "category": "Identify", "title": "Inventário criptográfico (CBOM) e plano de transição híbrida ML-KEM/ML-DSA"},
        ],
        "evolution_history": [
            {"date": "2023-08-24", "version": "Draft-2023", "note": "Rascunhos públicos NIST PQC."},
            {"date": "2024-08-13", "version": "FIPS-2024.08", "note": "Padrões finais FIPS 203, 204 e 205 publicados."},
        ],
        "source_reference": "https://csrc.nist.gov/projects/post-quantum-cryptography",
    },
]


def _upsert_baseline(db: Session, item: Dict[str, Any], sig_status: str = "curated") -> str:
    """Insert or update a RegulatoryBaseline. Returns 'added', 'updated', or 'unchanged'."""
    code = item["baseline_code"]
    existing = db.query(RegulatoryBaseline).filter(RegulatoryBaseline.baseline_code == code).first()
    controls_json = json.dumps(item.get("mandatory_controls", []), ensure_ascii=False)
    history_json = json.dumps(item.get("evolution_history", []), ensure_ascii=False)
    now = utc_now_naive()

    if not existing:
        db.add(RegulatoryBaseline(
            baseline_code=code,
            name=item["name"],
            authority=item.get("authority", "Regulator"),
            region=item.get("region", "GLOBAL").upper(),
            countries_csv=item.get("countries_csv", "Global"),
            sectors_csv=item.get("sectors_csv", "all"),
            operational_tier=item.get("operational_tier", "regulated_critical"),
            baseline_version=item.get("baseline_version", "1.0"),
            previous_version=item.get("previous_version"),
            effective_date=item.get("effective_date"),
            incident_sla=item.get("incident_sla", "72h"),
            privacy_scope=item.get("privacy_scope"),
            crypto_residency_mandate=item.get("crypto_residency_mandate"),
            delta_summary=item.get("delta_summary"),
            mandatory_controls_json=controls_json,
            evolution_history_json=history_json,
            status=item.get("status", "Active"),
            impact_level=item.get("impact_level", "High"),
            source_reference=item.get("source_reference"),
            signature_status=sig_status,
            last_synced_at=now,
        ))
        return "added"

    changed = (
        existing.baseline_version != item.get("baseline_version", existing.baseline_version)
        or existing.delta_summary != item.get("delta_summary", existing.delta_summary)
        or existing.incident_sla != item.get("incident_sla", existing.incident_sla)
        or existing.status != item.get("status", existing.status)
    )
    if changed:
        existing.previous_version = existing.baseline_version
        existing.baseline_version = item.get("baseline_version", existing.baseline_version)
        existing.name = item.get("name", existing.name)
        existing.delta_summary = item.get("delta_summary", existing.delta_summary)
        existing.incident_sla = item.get("incident_sla", existing.incident_sla)
        existing.effective_date = item.get("effective_date", existing.effective_date)
        existing.crypto_residency_mandate = item.get("crypto_residency_mandate", existing.crypto_residency_mandate)
        existing.mandatory_controls_json = controls_json
        existing.evolution_history_json = history_json
        existing.status = "Updated"
        existing.signature_status = sig_status
        existing.last_synced_at = now
        return "updated"

    existing.last_synced_at = now
    return "unchanged"


def seed_regulatory_baselines(db: Session) -> None:
    if db.query(RegulatoryBaseline).count() == 0:
        for item in CURATED_BASELINES:
            _upsert_baseline(db, item, sig_status="curated")
        db.add(RegulatorySyncRun(
            sync_id=f"RSYNC-SEED-{uuid.uuid4().hex[:5].upper()}",
            sync_mode="offline_curated",
            source_label="Panthera Curated Global Catalog (2024–2026)",
            baselines_checked=len(CURATED_BASELINES),
            baselines_added=len(CURATED_BASELINES),
            baselines_updated=0,
            signature_status="curated",
            summary=f"Carga inicial de {len(CURATED_BASELINES)} linhas de base globais (BR, US, EU, UK, APAC, GLOBAL).",
            triggered_by="system_seed",
        ))
        db.commit()


def sync_curated_baselines(db: Session, actor: str, actor_role: str) -> Dict[str, Any]:
    added = updated = 0
    for item in CURATED_BASELINES:
        res = _upsert_baseline(db, item, sig_status="curated")
        if res == "added":
            added += 1
        elif res == "updated":
            updated += 1
    sync_id = f"RSYNC-{uuid.uuid4().hex[:6].upper()}"
    summary = f"Catálogo regulatório global sincronizado (offline-safe): {len(CURATED_BASELINES)} verificadas, +{added} novas, {updated} atualizadas."
    db.add(RegulatorySyncRun(
        sync_id=sync_id,
        sync_mode="offline_curated",
        source_label="Panthera Curated Global Catalog",
        baselines_checked=len(CURATED_BASELINES),
        baselines_added=added,
        baselines_updated=updated,
        signature_status="curated",
        summary=summary,
        triggered_by=actor,
    ))
    append_chained_audit_log(db, actor, actor_role, "REGULATORY_SYNC", "REGULATORY", sync_id, summary)
    db.commit()
    return {
        "sync_id": sync_id,
        "sync_mode": "offline_curated",
        "baselines_checked": len(CURATED_BASELINES),
        "baselines_added": added,
        "baselines_updated": updated,
        "summary": summary,
    }


def ingest_custom_regulatory_pack(
    db: Session,
    source_label: str,
    baselines: List[Dict[str, Any]],
    signature_bundle: Optional[Dict[str, Any]],
    actor: str,
    actor_role: str,
) -> Dict[str, Any]:
    """Ingest custom JSON regulatory feed / air-gapped signed baseline update pack."""
    if not baselines:
        raise ValueError("O pacote regulatório deve conter ao menos 1 linha de base.")
    sig_info = verify_artifact_signature(baselines, signature_bundle) if signature_bundle else {"status": "unsigned", "verified": False}
    if sig_info["status"] == "invalid":
        raise ValueError("Assinatura do pacote regulatório INVÁLIDA — ingestão rejeitada para proteção da baseline!")

    added = updated = alerts_created = 0
    from app.services.regulatory_monitor_service import record_regulatory_alert
    for raw in baselines:
        if not raw.get("baseline_code") or not raw.get("name"):
            raise ValueError("Cada item precisa de 'baseline_code' e 'name'.")
        res = _upsert_baseline(db, raw, sig_status=sig_info["status"])
        if res == "added":
            added += 1
            if record_regulatory_alert(
                db, "custom_pack", raw["name"], raw.get("authority", source_label),
                raw.get("region", "GLOBAL").upper(), raw.get("sectors_csv", "all"),
                raw.get("operational_tier", "regulated_critical"), "new_regulation",
                raw.get("impact_level", "High"),
                raw.get("delta_summary") or f"Nova regulamentação ingerida via {source_label}.",
                baseline_code=raw["baseline_code"], detected_version=raw.get("baseline_version"),
                detected_sla=raw.get("incident_sla"), reference_url=raw.get("source_reference"),
            ):
                alerts_created += 1
        elif res == "updated":
            updated += 1
            if record_regulatory_alert(
                db, "custom_pack", f"[Atualização] {raw['name']}", raw.get("authority", source_label),
                raw.get("region", "GLOBAL").upper(), raw.get("sectors_csv", "all"),
                raw.get("operational_tier", "regulated_critical"), "version_update",
                raw.get("impact_level", "High"),
                raw.get("delta_summary") or f"Versão atualizada para {raw.get('baseline_version')}.",
                baseline_code=raw["baseline_code"], detected_version=raw.get("baseline_version"),
                detected_sla=raw.get("incident_sla"), reference_url=raw.get("source_reference"),
            ):
                alerts_created += 1

    sync_id = f"RSYNC-PACK-{uuid.uuid4().hex[:5].upper()}"
    summary = f"Pacote customizado '{source_label}' ingerido [sig:{sig_info['status']}]: {len(baselines)} verificadas, +{added} novas, {updated} atualizadas, {alerts_created} alerta(s)."
    db.add(RegulatorySyncRun(
        sync_id=sync_id,
        sync_mode="custom_pack",
        source_label=source_label[:150],
        baselines_checked=len(baselines),
        baselines_added=added,
        baselines_updated=updated,
        signature_status=sig_info["status"],
        summary=summary,
        triggered_by=actor,
    ))
    append_chained_audit_log(db, actor, actor_role, "REGULATORY_PACK_INGEST", "REGULATORY", sync_id, summary)
    db.commit()
    return {
        "sync_id": sync_id,
        "source_label": source_label,
        "signature_verification": sig_info,
        "baselines_checked": len(baselines),
        "baselines_added": added,
        "baselines_updated": updated,
        "alerts_created": alerts_created,
        "summary": summary,
    }


def serialize_baseline(b: RegulatoryBaseline) -> Dict[str, Any]:
    return {
        "baseline_code": b.baseline_code,
        "name": b.name,
        "authority": b.authority,
        "region": b.region,
        "region_label": REGIONS.get(b.region, b.region),
        "countries": [c.strip() for c in (b.countries_csv or "").split(",") if c.strip()],
        "sectors": [s.strip() for s in (b.sectors_csv or "").split(",") if s.strip()],
        "operational_tier": b.operational_tier,
        "tier_label": OPERATIONAL_TIERS.get(b.operational_tier, {}).get("label", b.operational_tier),
        "baseline_version": b.baseline_version,
        "previous_version": b.previous_version,
        "effective_date": b.effective_date,
        "incident_sla": b.incident_sla,
        "privacy_scope": b.privacy_scope,
        "crypto_residency_mandate": b.crypto_residency_mandate,
        "delta_summary": b.delta_summary,
        "mandatory_controls": json.loads(b.mandatory_controls_json or "[]"),
        "evolution_history": json.loads(b.evolution_history_json or "[]"),
        "status": b.status,
        "impact_level": b.impact_level,
        "source_reference": b.source_reference,
        "signature_status": b.signature_status,
        "last_synced_at": b.last_synced_at.isoformat() if b.last_synced_at else None,
    }


def serialize_profile(p: OperationProfile) -> Dict[str, Any]:
    tier_info = OPERATIONAL_TIERS.get(p.operational_tier, OPERATIONAL_TIERS["regulated_critical"])
    return {
        "profile_code": p.profile_code,
        "operation_name": p.operation_name,
        "description": p.description,
        "operational_tier": p.operational_tier,
        "tier_label": tier_info["label"],
        "tier_icon": tier_info["icon"],
        "regions": json.loads(p.regions_json or "[]"),
        "sector_key": p.sector_key,
        "data_types": json.loads(p.data_types_json or "[]"),
        "exposure": p.exposure,
        "data_classification_floor": p.data_classification_floor,
        "autonomy_ceiling": p.autonomy_ceiling,
        "matched_baselines": json.loads(p.matched_baselines_json or "[]"),
        "notification_slas": json.loads(p.notification_slas_json or "[]"),
        "privacy_requirements": json.loads(p.privacy_requirements_json or "[]"),
        "recommended_modules": json.loads(p.recommended_modules_json or "[]"),
        "recommended_operators": json.loads(p.recommended_operators_json or "[]"),
        "readiness_score": round(float(p.readiness_score or 0.0), 1),
        "applied_controls_count": int(p.applied_controls_count or 0),
        "created_by": p.created_by,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


def _infer_operation_attributes(
    description: str,
    regions: List[str],
    sector_key: Optional[str],
    data_types: List[str],
    exposure: str,
    preferred_tier: Optional[str],
) -> Dict[str, Any]:
    txt = f"{description} {' '.join(data_types)} {sector_key or ''}".lower()

    # Infer sector when omitted
    inferred_sector = sector_key
    if not inferred_sector:
        if any(k in txt for k in ("defesa", "defense", "aero", "aviôn", "avionic", "satélite", "itar", "cmmc", "militar", "espaço")):
            inferred_sector = "defense_aerospace"
        elif any(k in txt for k in ("governo", "gov", "prefeitura", "ministério", "público", "ppsi", "cidadão")):
            inferred_sector = "government"
        elif any(k in txt for k in ("banco", "pix", "finance", "open finance", "pagamento", "cartão", "seguro", "fintech")):
            inferred_sector = "finance"
        elif any(k in txt for k in ("hospital", "saúde", "health", "prontuário", "pep", "clínica", "iomt", "hipaa")):
            inferred_sector = "healthcare"
        elif any(k in txt for k in ("energia", "usina", "scada", "plc", "ot ", "indústria", "fábrica", "iec 62443")):
            inferred_sector = "industrial"
        elif any(k in txt for k in ("telecom", "5g", "backbone", "operadora", "anatel")):
            inferred_sector = "telecom"
        elif any(k in txt for k in ("escola", "k-12", "infantil", "ensino básico", "alunos menores")):
            inferred_sector = "school"
        elif any(k in txt for k in ("universidade", "faculdade", "pesquisa", "campus", "edugain")):
            inferred_sector = "university"
        elif any(k in txt for k in ("ong", "sem fins lucrativos", "nonprofit", "doações", "fundação")):
            inferred_sector = "nonprofit"
        elif any(k in txt for k in ("varejo", "e-commerce", "checkout", "loja")):
            inferred_sector = "retail"
        else:
            inferred_sector = "technology"

    # Infer regions when omitted
    inferred_regions = [r.upper() for r in (regions or []) if r]
    if not inferred_regions:
        if any(k in txt for k in ("brasil", "brazil", "lgpd", "anpd", "bacen", "pix", "ppsi", "anatel")):
            inferred_regions.append("BR")
        if any(k in txt for k in ("eua", "usa", "us ", "estados unidos", "cmmc", "itar", "hipaa", "sec", "dfars", "fedramp")):
            inferred_regions.append("US")
        if any(k in txt for k in ("europa", "eu ", "ue ", "portugal", "espanha", "alemanha", "frança", "gdpr", "nis2", "dora", "ai act", "cra")):
            inferred_regions.append("EU")
        if any(k in txt for k in ("reino unido", "uk", "londres", "ncsc", "ico")):
            inferred_regions.append("UK")
        if any(k in txt for k in ("índia", "india", "cert-in", "singapura", "austrália", "japão", "apac")):
            inferred_regions.append("APAC")
    if "GLOBAL" not in inferred_regions:
        inferred_regions.append("GLOBAL")

    # Determine segregated operational tier
    if preferred_tier in OPERATIONAL_TIERS:
        tier = preferred_tier
    elif inferred_sector in ("defense_aerospace", "government") or any(k in txt for k in ("itar", "ear", "cui", "cmmc", "classificad", "air-gap", "soberan")):
        tier = "sovereign_defense"
    elif inferred_sector in ("finance", "healthcare", "industrial", "telecom") or any(k in txt for k in ("dora", "nis2", "pci", "hipaa", "sec", "cert-in", "scada", "ot/ics")):
        tier = "regulated_critical"
    else:
        tier = "standard"

    return {"sector_key": inferred_sector, "regions": list(dict.fromkeys(inferred_regions)), "tier": tier, "txt": txt}


def customize_operation(
    db: Session,
    operation_name: str,
    description: str,
    regions: List[str],
    sector_key: Optional[str],
    data_types: List[str],
    exposure: str,
    preferred_tier: Optional[str],
    apply_controls: bool,
    actor: str,
    actor_role: str,
) -> Dict[str, Any]:
    """Build (and optionally apply) a surgical, segregated global operation profile for a CISO/operator."""
    inf = _infer_operation_attributes(description, regions, sector_key, data_types, exposure, preferred_tier)
    tier = inf["tier"]
    sector = inf["sector_key"]
    regs = inf["regions"]
    txt = inf["txt"]
    tier_meta = OPERATIONAL_TIERS[tier]

    # Match relevant baselines from DB
    all_b = db.query(RegulatoryBaseline).all()
    matched: List[RegulatoryBaseline] = []
    for b in all_b:
        if b.region not in regs:
            continue
        secs = {s.strip() for s in (b.sectors_csv or "").split(",")}
        if "all" in secs or sector in secs:
            matched.append(b)

    # Sort: critical / sovereign first
    tier_rank = {"sovereign_defense": 0, "regulated_critical": 1, "standard": 2}
    matched.sort(key=lambda x: (tier_rank.get(x.operational_tier, 3), x.region, x.baseline_code))

    slas = [{"baseline": b.baseline_code, "name": b.name, "sla": b.incident_sla, "region": b.region} for b in matched if b.incident_sla]

    # Tailor security & privacy requirements
    privacy_reqs = ["Minimização de dados & Privacy by Design (coleta estrita)"]
    if "BR" in regs:
        privacy_reqs.append("LGPD: DPO designado, RIPD para alto risco e aviso à ANPD em 3 dias úteis (Res. 15/2024)")
    if "EU" in regs:
        privacy_reqs.append("GDPR: Art. 25 Privacy by Design, DPIA (Art. 35) e notificação 72h (Art. 33)")
    if "UK" in regs:
        privacy_reqs.append("UK GDPR / ICO: registro RoPA e notificação 72h")
    if "US" in regs and sector == "healthcare":
        privacy_reqs.append("HIPAA: criptografia obrigatória de ePHI, MFA e contratos BAA")
    if any(k in txt for k in ("criança", "adolescente", "menor", "k-12", "escola", "children")):
        privacy_reqs.append("LGPD Art. 14 / COPPA: consentimento parental verificável e acesso mínimo")
    if any(k in txt for k in ("ia", "ai", "llm", "rag", "modelo")):
        privacy_reqs.append("EU AI Act / AI Guardrails: defesa anti-prompt-injection, trilha de prompts e supervisão humana")
    if tier == "sovereign_defense":
        privacy_reqs.append("Soberania & CUI: rotulagem ABAC (CUI/Restricted), prevenção de deemed export (ITAR/EAR) e residência territorial")

    # Tailor recommended modules & operators
    modules = ["cockpit", "grc", "audit", "resilience"]
    operators = ["AGT-GRC-01", "AGT-ARCH-01", "AGT-OPS-K8S-03"]
    if tier == "standard":
        modules += ["academy", "iam"]
        operators += ["AGT-ITSM-01"]
    elif tier == "regulated_critical":
        modules += ["blue", "red", "sase", "itsm", "connectors", "archlab"]
        operators += ["AGT-SASE-01", "AGT-DEV-SAST-01", "AGT-OPS-AWS-01", "AGT-OPS-AZG-02"]
    else:  # sovereign_defense
        modules += ["archlab", "ingest", "blue", "resilience", "audit"]
        operators += ["AGT-DEV-IAC-04", "AGT-DEV-SAST-01"]

    # Deterministic readiness estimate based on existing controls & tier strictness
    existing_ctrls = {c.control_id for c in db.query(GRCControl.control_id).all()}
    total_req = sum(len(json.loads(b.mandatory_controls_json or "[]")) for b in matched) or 1
    found = 0
    for b in matched:
        for mc in json.loads(b.mandatory_controls_json or "[]"):
            if any(mc["id"] in cid for cid in existing_ctrls):
                found += 1
    base_readiness = round(min(96.0, 52.0 + (found / total_req) * 44.0), 1)

    profile_code = f"OP-{sector[:4].upper()}-{uuid.uuid4().hex[:5].upper()}"
    prof = OperationProfile(
        profile_code=profile_code,
        operation_name=operation_name.strip(),
        description=description.strip(),
        operational_tier=tier,
        regions_json=json.dumps(regs),
        sector_key=sector,
        data_types_json=json.dumps(data_types or []),
        exposure=exposure,
        data_classification_floor=tier_meta["classification_floor"],
        autonomy_ceiling=tier_meta["autonomy_ceiling"],
        matched_baselines_json=json.dumps([b.baseline_code for b in matched]),
        notification_slas_json=json.dumps(slas, ensure_ascii=False),
        privacy_requirements_json=json.dumps(privacy_reqs, ensure_ascii=False),
        recommended_modules_json=json.dumps(list(dict.fromkeys(modules))),
        recommended_operators_json=json.dumps(list(dict.fromkeys(operators))),
        readiness_score=base_readiness,
        applied_controls_count=0,
        created_by=actor,
    )
    db.add(prof)
    db.flush()

    applied_controls = 0
    applied_risks = 0
    if apply_controls:
        for b in matched:
            for mc in json.loads(b.mandatory_controls_json or "[]"):
                cid = f"{profile_code}-{mc['id']}"
                if not db.query(GRCControl).filter(GRCControl.control_id == cid).first():
                    db.add(GRCControl(
                        framework=b.name[:100],
                        category=mc.get("category", "Protect"),
                        control_id=cid,
                        title=f"[{operation_name[:40]}] {mc['title']}",
                        description=f"Controle cirúrgico exigido por {b.baseline_code} (v{b.baseline_version}) — SLA: {b.incident_sla}",
                        status=ControlStatus.PARTIAL.value,
                        compliance_score=70.0 if tier == "sovereign_defense" else 76.0,
                        assigned_owner=actor,
                        is_critical=(b.impact_level == "Critical"),
                    ))
                    applied_controls += 1
        rcode = f"{profile_code}-RSK-REG"
        if not db.query(GRCRisk).filter(GRCRisk.risk_code == rcode).first():
            db.add(GRCRisk(
                risk_code=rcode,
                title=f"[{operation_name[:40]}] Não conformidade regulatória ({', '.join(regs)})",
                description=f"Risco consolidado de descumprimento das {len(matched)} linhas de base aplicáveis ao perfil {tier}.",
                category="Compliance",
                likelihood=3,
                impact=5 if tier != "standard" else 3,
                inherent_score=15.0 if tier != "standard" else 9.0,
                residual_score=7.5 if tier != "standard" else 4.5,
                risk_tier="Critical" if tier == "sovereign_defense" else ("High" if tier == "regulated_critical" else "Medium"),
                treatment="Mitigate",
                status="Open",
                owner=actor,
                mitigation_plan=f"Executar controles provisionados ({applied_controls}) e revisar SLAs de notificação.",
            ))
            applied_risks += 1
        prof.applied_controls_count = applied_controls

    append_chained_audit_log(
        db, actor, actor_role, "CUSTOMIZE_OPERATION_PROFILE", "OPERATION_PROFILE", profile_code,
        f"Tier={tier}; sector={sector}; regions={','.join(regs)}; baselines={len(matched)}; applied_controls={applied_controls}",
    )
    db.commit()
    db.refresh(prof)

    return {
        "profile": serialize_profile(prof),
        "tier_details": tier_meta,
        "matched_baselines_detail": [serialize_baseline(b) for b in matched],
        "applied_controls_created": applied_controls,
        "applied_risks_created": applied_risks,
    }
