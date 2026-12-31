"""Global Sector & Industry Taxonomy Service (UN ISIC Rev. 4 Sections A-U, Section C 10-33, GICS & Equivalences).

Provides authoritative mapping from global economic/financial classifications directly to
Panthera onca's segregated operational tiers, sector packs, cyber risks, and compliance baselines.
"""

from typing import Any, Dict, List, Optional

ISIC_SECTIONS: List[Dict[str, Any]] = [
    {
        "isic_code": "A",
        "section_name": "Agricultura, silvicultura e pesca",
        "gics_sector": "Consumo Básico (Consumer Staples)",
        "global_industries": "Produção de commodities agrícolas (soja, trigo, milho, café, cacau), pecuária industrial, silvicultura, pesca marítima e aquicultura.",
        "panthera_sector_key": "logistics",
        "operational_tier": "standard",
        "primary_frameworks": ["ISO 28000", "ISO/IEC 27001:2022", "LGPD / GDPR"],
        "key_cyber_risks": "Ransomware em ERPs agrícolas, spoofing GPS/IoT de maquinário e fraude BEC em trading.",
    },
    {
        "isic_code": "B",
        "section_name": "Indústrias extrativas (Mining & Quarrying)",
        "gics_sector": "Energia e Materiais (Energy / Materials)",
        "global_industries": "Extração de petróleo bruto e gás natural, mineração de carvão, minérios metálicos (ferro, cobre, lítio, terras raras, ouro) e minerais não metálicos.",
        "panthera_sector_key": "industrial",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["IEC 62443", "NIS2", "TSA Pipeline Directives", "ISO/IEC 27001:2022"],
        "key_cyber_risks": "Movimentação lateral TI→OT em plantas remotas, sabotagem de SCADA e indisponibilidade de escoamento.",
    },
    {
        "isic_code": "C",
        "section_name": "Indústrias de transformação (Manufacturing)",
        "gics_sector": "Industriais, Consumo e Tecnologia",
        "global_industries": "Siderurgia, metalurgia, petroquímica, farmacêutica, semicondutores, eletrônicos, automotiva, aeroespacial, defesa, máquinas pesadas, alimentos, têxtil e calçados.",
        "panthera_sector_key": "industrial",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["IEC 62443", "DO-326A / AS9100D (Div. 30)", "CMMC 2.0", "NIS2 / CRA"],
        "key_cyber_risks": "Espionagem industrial/IP, parada de fábrica por ransomware e adulteração de firmware/SBOM (24 divisões ISIC 10–33).",
    },
    {
        "isic_code": "D",
        "section_name": "Eletricidade, gás, vapor e ar-condicionado",
        "gics_sector": "Utilidade Pública (Utilities)",
        "global_industries": "Geração de energia (hidrelétrica, nuclear, térmica, solar, eólica), redes de transmissão, distribuição de gás natural e climatização distrital.",
        "panthera_sector_key": "industrial",
        "operational_tier": "sovereign_defense",
        "primary_frameworks": ["IEC 62443", "NERC CIP", "NIS2", "ONS / ANEEL"],
        "key_cyber_risks": "Ataque direcionado a subestações/DCS/smart grids e interrupção sistêmica de energia.",
    },
    {
        "isic_code": "E",
        "section_name": "Água, esgoto, gestão de resíduos e descontaminação",
        "gics_sector": "Utilidade Pública / Industriais",
        "global_industries": "Captação e tratamento de água, saneamento básico, coleta e reciclagem de resíduos sólidos/perigosos e remediação ambiental.",
        "panthera_sector_key": "industrial",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["IEC 62443", "NIS2", "NIST CSF 2.0", "AWWA Cyber Guidance"],
        "key_cyber_risks": "Manipulação de CLPs químicos em estações de tratamento e acesso remoto inseguro.",
    },
    {
        "isic_code": "F",
        "section_name": "Construção (Construction)",
        "gics_sector": "Industriais / Imobiliário",
        "global_industries": "Construção de edifícios residenciais e comerciais, engenharia civil pesada (pontes, túneis, ferrovias, portos) e serviços especializados de obra.",
        "panthera_sector_key": "logistics",
        "operational_tier": "standard",
        "primary_frameworks": ["ISO/IEC 27001:2022", "CIS Controls v8.1", "LGPD / GDPR"],
        "key_cyber_risks": "Fraude em pagamentos de fornecedores (BEC) e roubo de projetos BIM/CAD.",
    },
    {
        "isic_code": "G",
        "section_name": "Comércio atacadista e varejista; reparação de veículos",
        "gics_sector": "Consumo Discricionário e Básico",
        "global_industries": "Comércio internacional (trading), redes de varejo físico, supermercados, e-commerce global, distribuição de combustíveis e manutenção automotiva.",
        "panthera_sector_key": "retail",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["PCI-DSS 4.0.1", "LGPD / GDPR", "ISO/IEC 27001:2022"],
        "key_cyber_risks": "Skimming digital (Magecart), credential stuffing, DDoS em picos sazonais e indisponibilidade de PDV.",
    },
    {
        "isic_code": "H",
        "section_name": "Transporte e armazenagem",
        "gics_sector": "Industriais (Industrials)",
        "global_industries": "Navegação marítima de contêineres, transporte aéreo de cargas e passageiros, ferrovias, transporte rodoviário, dutovias, portos, aeroportos e logística 3PL.",
        "panthera_sector_key": "logistics",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["ISO 28000", "NIS2", "IMO MSC-FAL.1", "TSA Rail/Aviation"],
        "key_cyber_risks": "Paralisação de portos/WMS/aeroportos por ransomware e spoofing de rastreamento.",
    },
    {
        "isic_code": "I",
        "section_name": "Alojamento e alimentação",
        "gics_sector": "Consumo Discricionário (Consumer Discretionary)",
        "global_industries": "Redes hoteleiras globais, resorts, restaurantes, fast-food, catering (aviação/eventos) e serviços de alimentação.",
        "panthera_sector_key": "retail",
        "operational_tier": "standard",
        "primary_frameworks": ["PCI-DSS 4.0.1", "LGPD / GDPR", "CIS Controls v8.1"],
        "key_cyber_risks": "Vazamento de dados de reservas/hóspedes, phishing sazonal e malware em terminais POS.",
    },
    {
        "isic_code": "J",
        "section_name": "Informação e comunicação",
        "gics_sector": "Tecnologia da Informação e Comunicações",
        "global_industries": "Desenvolvimento de software, computação em nuvem (cloud), cibersegurança, telecomunicações, cabos submarinos, mídia, streaming e editoração.",
        "panthera_sector_key": "technology",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["SOC 2 Type II", "ISO/IEC 27001:2022", "EU CRA / AI Act", "ANATEL Res. 740", "CSA STAR"],
        "key_cyber_risks": "Comprometimento de supply chain (SBOM/CI-CD), misconfiguration multi-cloud, sequestro BGP e prompt injection em IA.",
    },
    {
        "isic_code": "K",
        "section_name": "Atividades financeiras e de seguros",
        "gics_sector": "Financeiro (Financials)",
        "global_industries": "Bancos comerciais e de investimento, bancos centrais, fundos de investimento (private equity, hedge funds), seguradoras, resseguradoras e meios de pagamento.",
        "panthera_sector_key": "finance",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["BACEN CMN 4.893", "EU DORA", "PCI-DSS 4.0.1", "SOX / SEC 8-K", "MAS TRM"],
        "key_cyber_risks": "Fraude em APIs Pix/Open Finance, ATO, exfiltração financeira e interrupção de liquidação.",
    },
    {
        "isic_code": "L",
        "section_name": "Atividades imobiliárias (Real Estate)",
        "gics_sector": "Imobiliário (Real Estate)",
        "global_industries": "Incorporação imobiliária, fundos imobiliários globais (REITs), gestão de propriedades comerciais, galpões logísticos e data centers.",
        "panthera_sector_key": "technology",
        "operational_tier": "standard",
        "primary_frameworks": ["ISO/IEC 27001:2022", "SOC 2 Type II (Data Centers)", "LGPD / GDPR"],
        "key_cyber_risks": "Comprometimento de BMS/HVAC predial, segurança física/acesso e fraude em transferências.",
    },
    {
        "isic_code": "M",
        "section_name": "Atividades profissionais, científicas e técnicas",
        "gics_sector": "Industriais / Saúde / Tecnologia",
        "global_industries": "Pesquisa e desenvolvimento (P&D), biotecnologia, engenharia consultiva, arquitetura, auditoria, contabilidade, advocacia e publicidade.",
        "panthera_sector_key": "university",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["ISO/IEC 27001:2022", "NIST SP 800-171 (P&D)", "LGPD / GDPR", "SOC 2"],
        "key_cyber_risks": "Espionagem de propriedade intelectual/patentes, vazamento de dados de clientes e engenharia social.",
    },
    {
        "isic_code": "N",
        "section_name": "Atividades administrativas e serviços complementares",
        "gics_sector": "Industriais (Industrials)",
        "global_industries": "Leasing de aeronaves e equipamentos, recursos humanos e recrutamento global, agências de viagens, segurança privada e terceirização (facilities).",
        "panthera_sector_key": "retail",
        "operational_tier": "standard",
        "primary_frameworks": ["ISO/IEC 27001:2022", "CIS Controls v8.1", "LGPD / GDPR"],
        "key_cyber_risks": "Abuso de credenciais terceirizadas, phishing de RH/folha e risco de cadeia de fornecedores.",
    },
    {
        "isic_code": "O",
        "section_name": "Administração pública, defesa e seguridade social",
        "gics_sector": "Setor Público (Não listado)",
        "global_industries": "Governos nacionais e locais, forças armadas, diplomacia, regulação econômica, sistema judiciário e previdência estatal.",
        "panthera_sector_key": "defense_aerospace",
        "operational_tier": "sovereign_defense",
        "primary_frameworks": ["CMMC 2.0", "NIST SP 800-171 Rev 3", "ITAR / EAR", "PPSI 2.0 / Dec. 11.491", "UK NCSC CAF", "NIS2"],
        "key_cyber_risks": "Operações APT estatais, exfiltração de CUI/dados de cidadãos, ransomware em serviços públicos e soberania digital.",
    },
    {
        "isic_code": "P",
        "section_name": "Educação",
        "gics_sector": "Consumo Discricionário / Setor Público",
        "global_industries": "Universidades, escolas, ensino técnico, plataformas globais de ensino à distância (edtech) e treinamento corporativo.",
        "panthera_sector_key": "school",
        "operational_tier": "standard",
        "primary_frameworks": ["LGPD Art. 14 (Menores)", "FERPA", "eduGAIN / RNP", "CIS Controls v8.1 IG1"],
        "key_cyber_risks": "Exposição de dados de estudantes menores, redes abertas/BYOD e ransomware em diários/LMS.",
    },
    {
        "isic_code": "Q",
        "section_name": "Saúde humana e serviços sociais",
        "gics_sector": "Saúde (Health Care)",
        "global_industries": "Hospitais, redes de clínicas, laboratórios de diagnóstico, telemedicina, assistência residencial e serviços sociais.",
        "panthera_sector_key": "healthcare",
        "operational_tier": "regulated_critical",
        "primary_frameworks": ["HIPAA / HITECH", "LGPD Art. 11 (Sensíveis)", "ISO/IEC 27001:2022", "NIS2"],
        "key_cyber_risks": "Ransomware paralisando atendimento clínico, exposição de PEP/ePHI e equipamentos IoMT vulneráveis.",
    },
    {
        "isic_code": "R",
        "section_name": "Artes, cultura, esporte e recreação",
        "gics_sector": "Serviços de Comunicação / Consumo",
        "global_industries": "Indústria cinematográfica e de jogos (gaming), música, ligas esportivas profissionais, museus, parques temáticos e entretenimento ao vivo.",
        "panthera_sector_key": "retail",
        "operational_tier": "standard",
        "primary_frameworks": ["PCI-DSS 4.0.1", "LGPD / GDPR", "CIS Controls v8.1"],
        "key_cyber_risks": "DDoS em eventos/lançamentos, fraude em bilheteria e vazamento pré-lançamento de mídia.",
    },
    {
        "isic_code": "S",
        "section_name": "Outras atividades de serviços",
        "gics_sector": "Consumo / Terceiro Setor",
        "global_industries": "Organizações internacionais, sindicatos, associações empresariais, ONGs, reparação de eletrônicos e serviços pessoais.",
        "panthera_sector_key": "nonprofit",
        "operational_tier": "standard",
        "primary_frameworks": ["CIS Controls v8.1 IG1", "LGPD (Doadores/Beneficiários)", "ISO/IEC 27001 Lite"],
        "key_cyber_risks": "Desvio de doações via phishing/BEC, equipes enxutas e ransomware sem backup offline.",
    },
    {
        "isic_code": "T",
        "section_name": "Serviços domésticos",
        "gics_sector": "Informal / Familiar",
        "global_industries": "Emprego doméstico e produção de bens/serviços pelas famílias para consumo próprio (relevante no PIB de economias em desenvolvimento).",
        "panthera_sector_key": "nonprofit",
        "operational_tier": "standard",
        "primary_frameworks": ["CIS Controls IG1 (Higiene Básica)", "LGPD / Privacidade"],
        "key_cyber_risks": "Engenharia social pessoal, golpes digitais móveis e proteção de dispositivos domésticos.",
    },
    {
        "isic_code": "U",
        "section_name": "Organismos internacionais e instituições extraterritoriais",
        "gics_sector": "Supranacional",
        "global_industries": "ONU, FMI, Banco Mundial, OMC, bancos multilaterais de desenvolvimento e missões diplomáticas.",
        "panthera_sector_key": "government",
        "operational_tier": "sovereign_defense",
        "primary_frameworks": ["ISO/IEC 27001:2022", "NIST CSF 2.0", "NIST SP 800-53 Rev 5", "Air-Gap / Soberania"],
        "key_cyber_risks": "Espionagem diplomática/APT, soberania extraterritorial de dados e necessidade de trilha SHA-256 imutável.",
    },
]

# Official 24 divisions of UN ISIC Rev. 4 Section C (Manufacturing: ISIC 10 to 33)
MANUFACTURING_DIVISIONS_C: List[Dict[str, Any]] = [
    {"division": "10", "group": "Alimentos e Bebidas", "name": "Fabricação de produtos alimentícios", "tier": "regulated_critical", "profile": "TI/OT Fabril"},
    {"division": "11", "group": "Alimentos e Bebidas", "name": "Fabricação de bebidas", "tier": "standard", "profile": "TI/OT Fabril"},
    {"division": "12", "group": "Tabaco", "name": "Fabricação de produtos do fumo/tabaco", "tier": "standard", "profile": "TI/OT Fabril"},
    {"division": "13", "group": "Têxtil, Vestuário e Couro", "name": "Fabricação de produtos têxteis", "tier": "standard", "profile": "TI/OT Fabril"},
    {"division": "14", "group": "Têxtil, Vestuário e Couro", "name": "Confecção de artigos do vestuário e acessórios", "tier": "standard", "profile": "TI/Supply Chain"},
    {"division": "15", "group": "Têxtil, Vestuário e Couro", "name": "Preparação de couros e fabricação de calçados", "tier": "standard", "profile": "TI/Supply Chain"},
    {"division": "16", "group": "Madeira e Papel", "name": "Fabricação de produtos de madeira e cortiça", "tier": "standard", "profile": "TI/OT Fabril"},
    {"division": "17", "group": "Madeira e Papel", "name": "Fabricação de celulose, papel e produtos de papel", "tier": "regulated_critical", "profile": "OT/DCS"},
    {"division": "18", "group": "Mídia Impressa", "name": "Impressão e reprodução de gravações/mídia", "tier": "standard", "profile": "TI/IP"},
    {"division": "19", "group": "Energia & Refino", "name": "Coque, derivados de petróleo e biocombustíveis", "tier": "sovereign_defense", "profile": "OT/SCADA Crítico"},
    {"division": "20", "group": "Química & Farma", "name": "Fabricação de produtos químicos", "tier": "regulated_critical", "profile": "OT/SIS Segurança Física"},
    {"division": "21", "group": "Química & Farma", "name": "Produtos farmoquímicos e farmacêuticos", "tier": "regulated_critical", "profile": "GxP/FDA/ANVISA + PI"},
    {"division": "22", "group": "Polímeros", "name": "Fabricação de produtos de borracha e plástico", "tier": "standard", "profile": "TI/OT Fabril"},
    {"division": "23", "group": "Minerais Não Metálicos", "name": "Vidro, cimento, cerâmica e minerais não metálicos", "tier": "standard", "profile": "TI/OT Fabril"},
    {"division": "24", "group": "Metalurgia", "name": "Metalurgia básica (aço, alumínio, metais preciosos e não ferrosos)", "tier": "regulated_critical", "profile": "OT/IEC 62443"},
    {"division": "25", "group": "Metalurgia", "name": "Produtos de metal (estruturas, caldeiraria, ferramentas)", "tier": "standard", "profile": "TI/OT Fabril"},
    {"division": "26", "group": "Alta Tecnologia", "name": "Informática, eletrônicos e ópticos (semicondutores, sensores)", "tier": "sovereign_defense", "profile": "SBOM/IP/EAR/CUI"},
    {"division": "27", "group": "Energia & Elétrica", "name": "Equipamentos elétricos (motores, transformadores, baterias)", "tier": "regulated_critical", "profile": "OT/Supply Chain"},
    {"division": "28", "group": "Máquinas", "name": "Máquinas e equipamentos mecânicos", "tier": "regulated_critical", "profile": "OT/CAD/IP"},
    {"division": "29", "group": "Automotivo", "name": "Veículos automotores, reboques e carrocerias", "tier": "regulated_critical", "profile": "ISO/SAE 21434 + OT"},
    {"division": "30", "group": "Aeroespacial, Naval & Defesa", "name": "Outros equipamentos de transporte (aeroespacial, naval, ferroviário, motocicletas)", "tier": "sovereign_defense", "profile": "DO-326A / CMMC / ITAR"},
    {"division": "31", "group": "Móveis", "name": "Fabricação de móveis", "tier": "standard", "profile": "TI/Supply Chain"},
    {"division": "32", "group": "Diversos & Médicos", "name": "Produtos diversos (instrumentos médicos/odontológicos, joalheria, brinquedos)", "tier": "regulated_critical", "profile": "FDA/ANVISA IoMT + SBOM"},
    {"division": "33", "group": "Manutenção Industrial", "name": "Manutenção, reparação e instalação de máquinas e equipamentos", "tier": "regulated_critical", "profile": "Acesso Remoto OT/ZTNA"},
]

GLOBAL_EQUIVALENCES: List[Dict[str, str]] = [
    {
        "standard": "ISIC Rev. 4 (ONU)",
        "scope": "Global (Governos & Bancos Centrais)",
        "structure": "21 Seções (A–U) • 88 Divisões • 238 Grupos • 419 Classes",
        "usage": "Cálculo de PIB mundial e estatísticas econômicas (a CNAE brasileira deriva diretamente da ISIC).",
    },
    {
        "standard": "CNAE 2.3 (IBGE / Receita Federal)",
        "scope": "Brasil",
        "structure": "Derivada diretamente da ISIC Rev. 4",
        "usage": "Registro empresarial, tributação, licenciamento regulatório e mapeamento setorial nacional.",
    },
    {
        "standard": "NAICS (US / CA / MX)",
        "scope": "América do Norte (EUA, Canadá e México)",
        "structure": "20 Setores • códigos de 2 a 6 dígitos",
        "usage": "Contratos federais, estatísticas econômicas e classificação CISA/DoD.",
    },
    {
        "standard": "NACE Rev. 2 (Eurostat)",
        "scope": "União Europeia / EEE",
        "structure": "21 Seções (A–U) alinhadas à ISIC Rev. 4",
        "usage": "Aplicabilidade de diretivas europeias como NIS2, DORA e CRA.",
    },
    {
        "standard": "GICS (MSCI / S&P) & ICB (FTSE)",
        "scope": "Mercados Financeiros Globais (NYSE, Nasdaq, B3, LSE, TSE, SSE)",
        "structure": "11 Setores · 25 Grupos Industriais · 74 Indústrias · 163 Subindústrias",
        "usage": "Classificação de empresas listadas em bolsa, índices, análise de risco ESG/Cyber e SEC 8-K.",
    },
]

# Quick lookup: Panthera sector_key -> primary ISIC codes & GICS
SECTOR_TO_ISIC: Dict[str, Dict[str, str]] = {
    "finance": {"isic_codes": "K", "gics_sector": "Financeiro (Financials)"},
    "healthcare": {"isic_codes": "Q, C-21/32", "gics_sector": "Saúde (Health Care)"},
    "retail": {"isic_codes": "G, I, N, R", "gics_sector": "Consumo Discricionário e Básico"},
    "industrial": {"isic_codes": "B, C, D, E", "gics_sector": "Energia, Materiais, Utilities & Industriais"},
    "technology": {"isic_codes": "J, C-26, L", "gics_sector": "Tecnologia da Informação e Comunicações"},
    "telecom": {"isic_codes": "J (61)", "gics_sector": "Serviços de Comunicação"},
    "logistics": {"isic_codes": "A, F, H", "gics_sector": "Industriais / Consumo Básico"},
    "government": {"isic_codes": "O, U", "gics_sector": "Setor Público / Supranacional"},
    "defense_aerospace": {"isic_codes": "O (8422), C-30, C-26", "gics_sector": "Industriais (Aerospace & Defense)"},
    "university": {"isic_codes": "P (8530), M", "gics_sector": "Educação / P&D"},
    "school": {"isic_codes": "P (8510–8521)", "gics_sector": "Educação Básica (K-12)"},
    "nonprofit": {"isic_codes": "S, T", "gics_sector": "Terceiro Setor / Social"},
}


def filter_isic_sections(
    q: Optional[str] = None,
    tier: Optional[str] = None,
    gics: Optional[str] = None,
) -> List[Dict[str, Any]]:
    out = []
    for row in ISIC_SECTIONS:
        if tier and row["operational_tier"] != tier:
            continue
        if gics and gics.lower() not in row["gics_sector"].lower():
            continue
        if q:
            needle = q.lower()
            hay = f"{row['isic_code']} {row['section_name']} {row['gics_sector']} {row['global_industries']} {' '.join(row['primary_frameworks'])}".lower()
            if needle not in hay:
                continue
        out.append(row)
    return out


def filter_manufacturing_divisions(q: Optional[str] = None, tier: Optional[str] = None) -> List[Dict[str, Any]]:
    out = []
    for d in MANUFACTURING_DIVISIONS_C:
        if tier and d["tier"] != tier:
            continue
        if q:
            needle = q.lower()
            hay = f"{d['division']} {d['group']} {d['name']} {d['profile']}".lower()
            if needle not in hay:
                continue
        out.append(d)
    return out
