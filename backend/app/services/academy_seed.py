"""Idempotent catalog seeder for Panthera Academy (10 interactive courses)."""
import json

from sqlalchemy.orm import Session

from app.models.academy import TrainingCourse

ACADEMY_COURSES = [
    {
        "course_code": "CRS-ZT-CSMA-01",
        "title": "Zero Trust & Cybersecurity Mesh Architecture (CSMA)",
        "category": "Conceitos Atuais",
        "track": "Architecture",
        "target_roles_csv": "*",
        "difficulty": "Essencial",
        "duration_minutes": 30,
        "related_tab": "csma",
        "summary": "Entenda como substituir o perímetro tradicional por verificação contínua (Zero Trust) e interoperabilidade entre ferramentas (CSMA, CAEP/SSF, OCSF v1.2 e OPA/Rego).",
        "lessons": [
            {
                "number": 1,
                "title": "Princípios de Confiança Zero (Never Trust, Always Verify)",
                "duration_min": 8,
                "content": "No modelo Zero Trust, estar dentro da rede corporativa não concede confiança automática. Todo acesso é avaliado continuamente combinando identidade forte (Passkeys FIDO2), saúde do dispositivo (Trust Score), contexto de sessão e menor privilégio (JIT/ephemeral credentials).",
                "takeaways": [
                    "Substituir VPNs amplas por acesso em nível de aplicação (ZTNA).",
                    "Reavaliar sessões continuamente com CAEP (Continuous Access Evaluation Protocol).",
                    "Aplicar menor privilégio para humanos, serviços e agentes de IA."
                ],
                "practice_tab": "arch",
                "practice_label": "Testar avaliador Zero Trust"
            },
            {
                "number": 2,
                "title": "As 4 Camadas da CSMA no Panthera onca",
                "duration_min": 12,
                "content": "Em vez de ferramentas operando em silos, a CSMA organiza a segurança em 4 camadas integradas: (1) Identity Fabric distribuída com CAEP/SSF, (2) Telemetria e Inteligência federada no padrão OCSF v1.2, (3) Gestão central de políticas via Policy-as-Code (Rego/OPA) e (4) Dashboards consolidados com SOAR.",
                "takeaways": [
                    "OCSF v1.2 padroniza logs de CrowdStrike, Wazuh, Cloudflare, Entra ID e OpenCTI.",
                    "CAEP revoga tokens em menos de 500ms quando o risco aumenta.",
                    "OPA/Rego compila uma política única para múltiplos provedores cloud e edge."
                ],
                "practice_tab": "csma",
                "practice_label": "Explorar as 4 Camadas CSMA"
            },
            {
                "number": 3,
                "title": "Topologia Viva & Conectores sem Lock-in",
                "duration_min": 10,
                "content": "A plataforma integra 29+ ferramentas Open-Source e Enterprise por meio de conectores com probes de latência, sincronização bidirecional e validação estrita de URL (HTTP/HTTPS).",
                "takeaways": [
                    "Evite lock-in combinando ferramentas consagradas em um plano único.",
                    "Monitore latência, status e volume OCSF de cada conector regularmente."
                ],
                "practice_tab": "mesh",
                "practice_label": "Inspecionar Malha CSMA"
            },
        ],
        "quiz": [
            {
                "question": "Qual protocolo é utilizado na Camada 1 da CSMA para revogar sessões ativas rapidamente quando o risco do usuário aumenta?",
                "options": ["FTP", "CAEP / Shared Signals Framework (SSF)", "SNMPv1", "Telnet"],
                "correct_index": 1,
                "explanation": "CAEP/SSF propaga sinais contínuos de risco permitindo revogar sessões OIDC/ZTNA em sub-segundo."
            },
            {
                "question": "Qual schema canônico o Panthera onca usa para normalizar telemetria de múltiplos fornecedores?",
                "options": ["CSV livre", "OCSF v1.2", "BMP", "SMTP"],
                "correct_index": 1,
                "explanation": "O Open Cybersecurity Schema Framework (OCSF v1.2) padroniza eventos de EDR, SIEM, nuvem e identidade."
            },
        ],
    },
    {
        "course_code": "CRS-SASE-02",
        "title": "SASE, SSE & Segurança para Equipes Distribuídas",
        "category": "Conceitos Atuais",
        "track": "Cloud & DevSecOps",
        "target_roles_csv": "security_architect,blue_team_soc,admin",
        "difficulty": "Intermediário",
        "duration_minutes": 25,
        "related_tab": "sase",
        "summary": "Convergência de rede e segurança na nuvem: SD-WAN, FWaaS, SWG, CASB e ZTNA com inspeção TLS 1.3 e controle de Shadow IT.",
        "lessons": [
            {
                "number": 1,
                "title": "Por que SASE & SSE substituem o data center central?",
                "duration_min": 10,
                "content": "Com trabalho remoto e SaaS, fazer hair-pinning de tráfego pelo firewall central degrada latência e visibilidade. O SASE aproxima SD-WAN e serviços SSE (FWaaS, SWG, CASB, ZTNA) do usuário via PoPs em nuvem.",
                "takeaways": [
                    "FWaaS aplica microsegmentação L7 no tráfego de saída.",
                    "SWG inspeciona tráfego TLS 1.3 e bloqueia phishing/malware.",
                    "CASB descobre e governa Shadow IT e aplicativos SaaS."
                ],
                "practice_tab": "sase",
                "practice_label": "Abrir políticas SASE & SSE"
            },
            {
                "number": 2,
                "title": "Governança de Shadow IT e ZTNA sem VPN legada",
                "duration_min": 15,
                "content": "O agente AGT-SASE-01 monitora picos de apps Shadow IT reportados pelo CASB, valida se políticas estão em modo Enforced e bloqueia dispositivos não conformes automaticamente.",
                "takeaways": [
                    "Revise regularmente apps SaaS de IA generativa não homologados.",
                    "Mantenha políticas críticas em modo Enforced, nunca apenas Monitor por longos períodos."
                ],
                "practice_tab": "agents",
                "practice_label": "Conferir agente AGT-SASE-01"
            },
        ],
        "quiz": [
            {
                "question": "Qual componente de SSE é responsável por descobrir Shadow IT e controlar acesso a aplicativos SaaS?",
                "options": ["DNS reverso", "CASB (Cloud Access Security Broker)", "RAID-5", "IMAP"],
                "correct_index": 1,
                "explanation": "O CASB oferece visibilidade e controle sobre uso de aplicações SaaS e Shadow IT."
            },
            {
                "question": "Qual componente SASE substitui VPNs tradicionais garantindo acesso apenas à aplicação autorizada?",
                "options": ["ZTNA", "PPTP", "ICMP", "BGP"],
                "correct_index": 0,
                "explanation": "ZTNA (Zero Trust Network Access) entrega acesso granular por aplicação baseado em identidade e postura."
            },
        ],
    },
    {
        "course_code": "CRS-DEVSECOPS-03",
        "title": "DevSecOps, Shift-Left & Supply Chain (SARIF / SBOM)",
        "category": "Conceitos Atuais",
        "track": "Cloud & DevSecOps",
        "target_roles_csv": "red_team_offensive,security_architect,it_ops_peer,admin",
        "difficulty": "Intermediário",
        "duration_minutes": 30,
        "related_tab": "ingest",
        "summary": "Automatize segurança antes da produção: SAST, SCA/SBOM CycloneDX, Container Scanning, IaC, Secrets Detection e ingestão SARIF 2.1.0.",
        "lessons": [
            {
                "number": 1,
                "title": "Shift-Left na prática: corrigir antes de produção",
                "duration_min": 10,
                "content": "Corrigir uma falha em produção custa dezenas de vezes mais do que no PR. Pipelines modernos integram SAST (Semgrep/CodeQL), SCA/SBOM (Syft/Snyk), Container (Trivy), IaC (Checkov) e Secrets (Gitleaks).",
                "takeaways": [
                    "Gates CI/CD devem bloquear merges com vulnerabilidades críticas confirmadas.",
                    "SBOM CycloneDX viabiliza resposta rápida a novos zero-days em dependências."
                ],
                "practice_tab": "sase",
                "practice_label": "Ver Gates DevSecOps"
            },
            {
                "number": 2,
                "title": "Ingestão de SARIF 2.1.0 e CycloneDX no Panthera onca",
                "duration_min": 20,
                "content": "O hub /api/v1/ingest/telemetry faz parse nativo de relatórios OASIS SARIF 2.1.0 e SBOMs CycloneDX JSON, calculando automaticamente o status do Gate (Passed, Warning ou Blocked) e enviando CVEs críticas direto para o CTEM.",
                "takeaways": [
                    "Use os templates SARIF e SBOM na aba Ingestão para testar imediatamente.",
                    "O agente AGT-DSO-01 abre tickets Jira automaticamente para gates bloqueados."
                ],
                "practice_tab": "ingest",
                "practice_label": "Testar ingestão SARIF / SBOM"
            },
        ],
        "quiz": [
            {
                "question": "No parser SARIF 2.1.0 do Panthera onca, o que acontece quando há achados com severidade crítica?",
                "options": ["O Gate fica como Blocked", "O arquivo é descartado", "O pipeline é aprovado silenciosamente", "Nenhuma ação é registrada"],
                "correct_index": 0,
                "explanation": "Qualquer achado crítico marca automaticamente gate_status como Blocked e pode gerar ticket para Engenharia."
            },
            {
                "question": "Qual formato padrão de SBOM é ingerido diretamente com extração de CVEs embutidas?",
                "options": ["CycloneDX JSON", "DOCX", "WAV", "INI"],
                "correct_index": 0,
                "explanation": "CycloneDX JSON descreve componentes de software e vulnerabilidades conhecidas."
            },
        ],
    },
    {
        "course_code": "CRS-CTEM-XDR-04",
        "title": "CTEM, XDR & ITDR: Gestão Proativa e Resposta",
        "category": "Conceitos Atuais",
        "track": "Operations",
        "target_roles_csv": "blue_team_soc,red_team_offensive,admin",
        "difficulty": "Avançado",
        "duration_minutes": 35,
        "related_tab": "red",
        "summary": "Domine o ciclo CTEM (5 etapas), priorização real com CISA KEV + EPSS, correlação XDR multi-domínio e defesa de identidades (ITDR).",
        "lessons": [
            {
                "number": 1,
                "title": "O Ciclo CTEM de 5 Etapas + Priorização KEV/EPSS",
                "duration_min": 12,
                "content": "CVSS isolado gera fadiga de alertas. O CTEM organiza a redução de risco em 5 estágios contínuos: Scoping → Discovery → Prioritization → Validation → Mobilization, combinando CVSS com probabilidade real de exploração (EPSS) e presença no catálogo CISA KEV.",
                "takeaways": [
                    "CVEs no CISA KEV ou EPSS >= 0.85 recebem SLA emergencial de 2 dias.",
                    "Valide defesas com emulação MITRE ATT&CK v16.1 antes de assumir cobertura."
                ],
                "practice_tab": "red",
                "practice_label": "Abrir ciclo CTEM"
            },
            {
                "number": 2,
                "title": "Correlação XDR Multi-Domínio",
                "duration_min": 12,
                "content": "O XDR correlaciona eventos de Endpoint, Rede, Servidor, Nuvem e Identidade. Quando o mesmo ator ou ativo gera sinais em >= 2 fontes/domínios (ou severidade crítica), a plataforma escala automaticamente um incidente correlacionado.",
                "takeaways": [
                    "Correlação reduz falsos positivos e acelera o MTTR.",
                    "Combine ingestão OCSF com playbooks SOAR sub-5s."
                ],
                "practice_tab": "blue",
                "practice_label": "Ver fila XDR & SOAR"
            },
            {
                "number": 3,
                "title": "ITDR: Protegendo Identidades Humanas, APIs, Bots e IA",
                "duration_min": 11,
                "content": "Roubo de credenciais e tokens é o principal vetor de ataque. O ITDR monitora Impossible Travel, Kerberoasting, replay de API Keys e sequestro de sessão de agentes de IA, acionando Step-Up MFA ou revogação CAEP.",
                "takeaways": [
                    "Inventarie Non-Human Identities (NHIs) com o mesmo rigor de contas humanas.",
                    "Use o agente AGT-ITDR-01 para triar privilégios excessivos (CIEM)."
                ],
                "practice_tab": "csma",
                "practice_label": "Inspecionar alertas ITDR"
            },
        ],
        "quiz": [
            {
                "question": "Qual é o SLA emergencial atribuído pelo CisaEpssService quando uma CVE está no CISA KEV ou tem EPSS >= 0.85?",
                "options": ["90 dias", "30 dias", "2 dias", "180 dias"],
                "correct_index": 2,
                "explanation": "Vulnerabilidades ativamente exploradas exigem remediação emergencial com SLA de 2 dias."
            },
            {
                "question": "Qual tipo de identidade também precisa ser protegida pelo ITDR além de usuários humanos?",
                "options": ["Apenas impressoras", "API Keys, Service Accounts, Bots e Agentes de IA", "Nenhuma", "Apenas contas convidadas"],
                "correct_index": 1,
                "explanation": "Identidades não humanas (NHIs) frequentemente detêm alto privilégio e são alvo direto de atacantes."
            },
        ],
    },
    {
        "course_code": "CRS-AI-PQC-05",
        "title": "Segurança de IA Generativa & Criptografia Pós-Quântica (PQC)",
        "category": "Conceitos Atuais",
        "track": "AI & PQC",
        "target_roles_csv": "security_architect,red_team_offensive,blue_team_soc,admin",
        "difficulty": "Avançado",
        "duration_minutes": 30,
        "related_tab": "arch",
        "summary": "Defenda LLMs e agentes autônomos contra Prompt Injection, RAG Poisoning e SSRF, e planeje a transição PQC para NIST FIPS 203, 204 e 205.",
        "lessons": [
            {
                "number": 1,
                "title": "Ameaças a Agentes de IA & Guardrails em Camadas",
                "duration_min": 15,
                "content": "Agentes conectados a ferramentas enfrentam Prompt Injection direto/indireto, RAG Poisoning com caracteres zero-width Unicode, vazamento de system prompt, SQLi e SSRF para metadados de nuvem (169.254.169.254). Os guardrails da plataforma usam normalização NFKC, limites de orçamento de ações e sandboxing.",
                "takeaways": [
                    "Todo prompt no Copilot IA passa pelos guardrails antes da execução.",
                    "Mantenha max_action_budget restrito e execução em sandbox."
                ],
                "practice_tab": "arch",
                "practice_label": "Testar AI Guardrails"
            },
            {
                "number": 2,
                "title": "Harvest-Now-Decrypt-Later & Padrões NIST PQC",
                "duration_min": 15,
                "content": "Adversários podem capturar tráfego cifrado com RSA/ECDSA hoje para decifrar com computadores quânticos no futuro. A migração recomendada adota criptografia híbrida (ex.: X25519MLKEM768) alinhada aos padrões NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) e FIPS 205 (SLH-DSA).",
                "takeaways": [
                    "Priorize ativos com longo ciclo de vida confidencial (PKI Raiz, DB Master Keys, TLS externo).",
                    "Acompanhe a agilidade criptográfica na aba Arquitetura."
                ],
                "practice_tab": "arch",
                "practice_label": "Ver inventário PQC"
            },
        ],
        "quiz": [
            {
                "question": "Qual padrão NIST corresponde ao encapsulamento de chaves pós-quântico (ML-KEM / Kyber)?",
                "options": ["FIPS 203", "RFC 822", "ISO 9001", "HTTP/1.1"],
                "correct_index": 0,
                "explanation": "NIST FIPS 203 padroniza ML-KEM (Kyber), enquanto FIPS 204 cobre ML-DSA e FIPS 205 cobre SLH-DSA."
            },
            {
                "question": "Por que os guardrails de IA da plataforma aplicam normalização NFKC e detecção de zero-width chars?",
                "options": ["Para diminuir o tamanho do CSS", "Para bloquear ofuscação Unicode e RAG Poisoning", "Para acelerar DNS", "Para formatar moedas"],
                "correct_index": 1,
                "explanation": "Atacantes ocultam instruções maliciosas com caracteres invisíveis e homóglifos para burlar filtros simples."
            },
        ],
    },
    {
        "course_code": "CRS-GOV-LGPD-06",
        "title": "Governança (NIST 2.0, ISO, DORA), LGPD & Resiliência",
        "category": "Conceitos Atuais",
        "track": "Governance",
        "target_roles_csv": "ciso_grc,grc_auditor,it_ops_peer,viewer,admin",
        "difficulty": "Essencial",
        "duration_minutes": 25,
        "related_tab": "grc",
        "summary": "Conecte controles técnicos às exigências legais da LGPD (Art. 46, 48 e 18), NIST CSF 2.0, ISO 27001, DORA, cultura anti-phishing e backups imutáveis.",
        "lessons": [
            {
                "number": 1,
                "title": "Alinhando NIST CSF 2.0, ISO 27001, DORA e LGPD",
                "duration_min": 12,
                "content": "A LGPD exige medidas técnicas e administrativas (Art. 46), comunicação de incidentes relevantes à ANPD e titulares (Art. 48) e atendimento aos direitos dos titulares com RIPD (Art. 18/38). Mapear esses requisitos aos controles NIST/ISO evita retrabalho em auditorias.",
                "takeaways": [
                    "Exporte relatórios GRC em CSV (protegido contra CSV Injection) ou resumo CISO em Markdown.",
                    "Vincule riscos do Risk Register a controles específicos."
                ],
                "practice_tab": "grc",
                "practice_label": "Abrir GRC & LGPD"
            },
            {
                "number": 2,
                "title": "Cultura Anti-Engenharia Social & Backups Imutáveis",
                "duration_min": 13,
                "content": "Defesa técnica não basta sem o fator humano preparado. Simulações de phishing e deepfake/vishing reduzem a taxa de clique e elevam o reporte rápido. Contra ransomware, backups imutáveis (WORM/Object-Lock), air-gap e testes periódicos de RTO/RPO são essenciais.",
                "takeaways": [
                    "Teste a restauração real de backups — backup não testado é apenas hipótese.",
                    "Use o template LGPD na aba ITSM & Pares para acionar DPO/Jurídico."
                ],
                "practice_tab": "resilience",
                "practice_label": "Ver Resiliência & DR"
            },
        ],
        "quiz": [
            {
                "question": "Qual artigo da LGPD trata da comunicação de incidentes de segurança à ANPD e aos titulares?",
                "options": ["Art. 1º", "Art. 48", "Art. 99", "Art. 2º"],
                "correct_index": 1,
                "explanation": "O Art. 48 da LGPD determina a comunicação de incidentes que possam acarretar risco ou dano relevante."
            },
            {
                "question": "Qual característica torna um backup resistente à criptografia ou exclusão por ransomware?",
                "options": ["Deixar senha padrão", "Imutabilidade (WORM/Object-Lock) com air-gap e teste de restauração", "Armazenar no mesmo servidor de produção", "Desativar logs"],
                "correct_index": 1,
                "explanation": "Backups imutáveis/air-gapped com testes comprovados de RTO/RPO garantem recuperação confiável."
            },
        ],
    },
    # --- ROLE-BASED PLATFORM PLAYBOOKS ---
    {
        "course_code": "CRS-ROLE-CISO-07",
        "title": "Guia por Papel: CISO, GRC & Auditor Independente",
        "category": "Uso por Papel",
        "track": "Role Playbook",
        "target_roles_csv": "ciso_grc,grc_auditor,admin",
        "difficulty": "Essencial",
        "duration_minutes": 20,
        "related_tab": "cockpit",
        "summary": "Aprenda a operar a Lente Executiva, Matriz dos 9 Critérios, Risk Register, Segregação de Funções (SoD), verificação SHA-256 e briefings para a Diretoria.",
        "lessons": [
            {
                "number": 1,
                "title": "Rotina do CISO / GRC na Plataforma",
                "duration_min": 10,
                "content": "No Cockpit Geral, use a lente 'CISO / Executivo' para acompanhar postura unificada, conformidade LGPD/NIST/ISO/DORA e matriz dos 9 critérios. Exporte o relatório executivo (.md/.json) e dispare comunicados para Executive/Board ou Legal/DPO em ITSM & Pares.",
                "takeaways": [
                    "Acompanhe o agente AGT-GRC-01 em modo co_pilot ou autonomous.",
                    "Mantenha evidências de controles atualizadas em GRC & Riscos."
                ],
                "practice_tab": "cockpit",
                "practice_label": "Abrir Cockpit Geral"
            },
            {
                "number": 2,
                "title": "Rotina do Auditor Independente (SoD & Cadeia SHA-256)",
                "duration_min": 10,
                "content": "O papel grc_auditor é estritamente somente leitura — garantindo independência conforme as regras SOD-02/03/04. Na aba Auditoria, clique em 'Verificar Integridade (SHA-256)' para validar matematicamente que nenhum registro foi adulterado.",
                "takeaways": [
                    "Conflitos SoD aparecem imediatamente na aba Usuários & SoD.",
                    "O agente AGT-RES-01 valida integridade SHA-256, SoD e backups automaticamente."
                ],
                "practice_tab": "audit",
                "practice_label": "Verificar Auditoria SHA-256"
            },
        ],
        "quiz": [
            {
                "question": "Por que o papel grc_auditor é bloqueado de alterar incidentes, controles ou agentes?",
                "options": ["Para cumprir a Segregação de Funções (SoD) e manter independência de auditoria", "Por limitação do navegador", "Por falta de espaço em disco", "Apenas por estética"],
                "correct_index": 0,
                "explanation": "A Segregação de Funções impede que o auditor modifique os controles técnicos que ele mesmo audita."
            },
        ],
    },
    {
        "course_code": "CRS-ROLE-BLUE-08",
        "title": "Guia por Papel: Blue Team / SOC & Resposta a Incidentes",
        "category": "Uso por Papel",
        "track": "Role Playbook",
        "target_roles_csv": "blue_team_soc,admin",
        "difficulty": "Intermediário",
        "duration_minutes": 20,
        "related_tab": "blue",
        "summary": "Fluxo completo de triagem XDR, execução de playbooks SOAR (PB-01 a PB-04), bloqueio de IoCs, resposta ITDR/CAEP e escalonamento no ServiceNow.",
        "lessons": [
            {
                "number": 1,
                "title": "Triagem, Playbooks SOAR e Bloqueio de IoCs",
                "duration_min": 10,
                "content": "Na aba Blue Team, filtre incidentes por severidade, selecione o playbook adequado (ex.: PB-01 Isolamento de Host, PB-02 Revogação de Credencial, PB-03 Blocklist WAF) e bloqueie IoCs suspeitos na borda com um clique.",
                "takeaways": [
                    "Use a lente 'Blue Team / SOC' no Cockpit para acompanhar MTTR e auto-contenção.",
                    "O agente AGT-BLUE-01 executa contenção automática em incidentes críticos."
                ],
                "practice_tab": "blue",
                "practice_label": "Ir para Blue Team"
            },
            {
                "number": 2,
                "title": "Operando ITDR, CAEP e Escalonamento ITSM",
                "duration_min": 10,
                "content": "Na aba 4 Camadas CSMA, acompanhe identidades humanas e NHIs, revogue sessões CAEP em segundos e restaure somente após re-atestação FIDO2. Escale ações para TI via tickets ServiceNow em ITSM & Pares.",
                "takeaways": [
                    "Use o Copilot IA digitando 'Mostre os incidentes ativos' ou 'executar AGT-ITDR-01'."
                ],
                "practice_tab": "itsm",
                "practice_label": "Abrir ITSM & Pares"
            },
        ],
        "quiz": [
            {
                "question": "Qual playbook SOAR é indicado para revogação de credenciais e re-vinculação de Passkey?",
                "options": ["PB-02", "PB-99", "FTP-01", "HTTP-404"],
                "correct_index": 0,
                "explanation": "O playbook PB-02 realiza revogação de tokens em Keycloak/Entra e solicita re-atestação de hardware."
            },
        ],
    },
    {
        "course_code": "CRS-ROLE-RED-09",
        "title": "Guia por Papel: Red Team, CTEM & Arquitetura de Segurança",
        "category": "Uso por Papel",
        "track": "Role Playbook",
        "target_roles_csv": "red_team_offensive,security_architect,admin",
        "difficulty": "Intermediário",
        "duration_minutes": 20,
        "related_tab": "red",
        "summary": "Como executar validações MITRE ATT&CK v16.1, STRIDE, reteste de pentest, políticas OPA/Rego, Zero Trust, SASE, AI Guardrails e transição PQC.",
        "lessons": [
            {
                "number": 1,
                "title": "Operando Red Team, CTEM & Reteste",
                "duration_min": 10,
                "content": "Na aba Red Team & CTEM, execute scanners integrados (Nmap, ZAP, Nuclei, OpenVAS, Zeek, Caldera), acompanhe a cobertura MITRE v20, cadastre modelos STRIDE e mova ativos entre as 5 etapas do ciclo CTEM.",
                "takeaways": [
                    "O agente AGT-RED-01 abre tickets no Jira SM para CVEs CISA KEV pendentes.",
                    "Por SoD, o Red Team não fecha contenções do SOC nem edita scores de GRC."
                ],
                "practice_tab": "red",
                "practice_label": "Abrir Red Team & CTEM"
            },
            {
                "number": 2,
                "title": "Arquitetura Segura: OPA, AI Guardrails & PQC",
                "duration_min": 10,
                "content": "Arquitetos gerenciam políticas Zero Trust, SASE/SSE, compilam regras Rego/OPA na aba 4 Camadas CSMA, testam bloqueios no AI Guardrails e avançam ativos criptográficos para 'Hybrid PQC Tested' ou 'Fully Migrated'.",
                "takeaways": [
                    "O agente AGT-ARCH-01 auto-recupera guardrails desativados em agentes de IA."
                ],
                "practice_tab": "arch",
                "practice_label": "Abrir Arquitetura (AI/PQC)"
            },
        ],
        "quiz": [
            {
                "question": "Qual ferramenta da plataforma compila regras declarativas em Rego para Entra, Teleport, AWS e Cloudflare?",
                "options": ["Compilador Policy-as-Code (OPA/Rego) na aba 4 Camadas CSMA", "Editor de CSV", "Favicon loader", "Rate limiter"],
                "correct_index": 0,
                "explanation": "O compilador OPA/Rego traduz políticas centrais para controles nativos em múltiplos provedores."
            },
        ],
    },
    {
        "course_code": "CRS-ROLE-PEER-10",
        "title": "Guia por Papel: Pares de TI, DevOps & Áreas de Negócio",
        "category": "Uso por Papel",
        "track": "Role Playbook",
        "target_roles_csv": "it_ops_peer,viewer,*",
        "difficulty": "Essencial",
        "duration_minutes": 15,
        "related_tab": "itsm",
        "summary": "Como colaborar com Segurança usando a lente 'Pares de TI & Negócio', atualizar tickets ITSM, consultar postura e interagir com o Copilot IA.",
        "lessons": [
            {
                "number": 1,
                "title": "Acompanhando Tickets ITSM e Remediações",
                "duration_min": 8,
                "content": "Na aba ITSM & Pares, equipes de TI e Engenharia visualizam tickets abertos por Segurança ou pelos agentes autônomos, atualizando o status (Open → In Progress → Pending Peer → Resolved) com sincronização bidirecional.",
                "takeaways": [
                    "Use a lente 'Pares de TI & Negócio' para ver apenas o que exige sua ação.",
                    "Ajuste idioma (PT-BR / EN-US / ES-ES) e fuso horário no cabeçalho."
                ],
                "practice_tab": "itsm",
                "practice_label": "Ver tickets ITSM"
            },
            {
                "number": 2,
                "title": "Usando o Panthera Copilot IA com Segurança",
                "duration_min": 7,
                "content": "O botão flutuante Copilot IA responde dúvidas em tempo real sobre postura, tickets e prazos. Lembre-se: nunca cole senhas ou chaves de API reais no chat — os guardrails bloqueiam tentativas de exfiltração e registram em auditoria.",
                "takeaways": [
                    "Clique nos chips de sugestão rápida para obter resumos instantâneos."
                ],
                "practice_tab": "cockpit",
                "practice_label": "Voltar ao Cockpit"
            },
        ],
        "quiz": [
            {
                "question": "O que um par de TI/Negócio (it_ops_peer) pode fazer diretamente no Panthera onca?",
                "options": ["Consultar postura resumida e atualizar tickets ITSM atribuídos", "Excluir logs de auditoria", "Criar contas Admin", "Alterar regras do Firewall WAF"],
                "correct_index": 0,
                "explanation": "O papel it_ops_peer respeita menor privilégio: leitura de postura e atualização de tickets ITSM."
            },
        ],
    },
]


def seed_academy_courses(db: Session) -> None:
    added = False
    for c in ACADEMY_COURSES:
        if db.query(TrainingCourse).filter(TrainingCourse.course_code == c["course_code"]).first():
            continue
        db.add(TrainingCourse(
            course_code=c["course_code"],
            title=c["title"],
            category=c["category"],
            track=c["track"],
            target_roles_csv=c["target_roles_csv"],
            difficulty=c["difficulty"],
            duration_minutes=c["duration_minutes"],
            summary=c["summary"],
            related_tab=c["related_tab"],
            lessons_json=json.dumps(c["lessons"], ensure_ascii=False),
            quiz_json=json.dumps(c["quiz"], ensure_ascii=False),
            pass_score_pct=70.0,
        ))
        added = True
    if added:
        db.commit()
