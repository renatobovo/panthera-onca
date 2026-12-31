"""Deterministic Static Code Security Analyzer & Automated Remediation Engine.

Evaluates Python, JavaScript/TypeScript, Dockerfile, YAML/IaC and generic source code
for common OWASP Top 10 / CWE vulnerabilities, computes a security posture score,
produces safe auto-fixed code, and generates a unified diff patch.
"""

import difflib
import re
from typing import Any, Callable, Dict, List, Optional, Tuple


SEVERITY_PENALTY = {
    "Critical": 22,
    "High": 14,
    "Medium": 8,
    "Low": 4,
}


CODE_SAMPLES: Dict[str, Dict[str, str]] = {
    "python": {
        "label": "Python (API com SQLi, Secrets, TLS & Pickle)",
        "language": "python",
        "filename": "app/payments.py",
        "code": (
            "import hashlib\n"
            "import os\n"
            "import subprocess\n"
            "import requests\n"
            "import yaml\n"
            "\n"
            "DEBUG = True\n"
            'API_KEY = "sk_live_9876543210abcdefghijklmnop"\n'
            'DB_PASSWORD = "SuperSecretProdPassword123!"\n'
            "\n"
            "def hash_pin(pin: str) -> str:\n"
            "    return hashlib.md5(pin.encode()).hexdigest()\n"
            "\n"
            "def fetch_user(cursor, username: str):\n"
            '    cursor.execute(f"SELECT * FROM users WHERE username = \'{username}\'")\n'
            "    return cursor.fetchall()\n"
            "\n"
            "def run_diag(host: str):\n"
            '    return subprocess.check_output(f"ping -c 1 {host}", shell=True)\n'
            "\n"
            "def load_cfg(raw: str):\n"
            "    return yaml.load(raw)\n"
            "\n"
            "def notify_partner(url: str, payload: dict):\n"
            "    return requests.post(url, json=payload, verify=False)\n"
        ),
    },
    "javascript": {
        "label": "JavaScript/TS (XSS, Exec, MD5 & TLS)",
        "language": "javascript",
        "filename": "src/dashboard.js",
        "code": (
            "const { exec } = require('child_process');\n"
            "const crypto = require('crypto');\n"
            "const https = require('https');\n"
            "\n"
            "const STRIPE_SECRET = 'sk_test_1234567890abcdefghij';\n"
            "const agent = new https.Agent({ rejectUnauthorized: false });\n"
            "\n"
            "function digest(input) {\n"
            "  return crypto.createHash('md5').update(input).digest('hex');\n"
            "}\n"
            "\n"
            "function renderGreeting(el, userName) {\n"
            "  el.innerHTML = userName;\n"
            "}\n"
            "\n"
            "function checkHost(host) {\n"
            "  exec(`ping -c 1 ${host}`);\n"
            "}\n"
            "\n"
            "console.log('Loaded secret token:', STRIPE_SECRET);\n"
        ),
    },
    "dockerfile": {
        "label": "Dockerfile (Root, :latest, chmod 777 & Secrets)",
        "language": "dockerfile",
        "filename": "Dockerfile",
        "code": (
            "FROM python:3.11\n"
            "WORKDIR /app\n"
            "ENV APP_SECRET=\"prod_token_999888777666555\"\n"
            "COPY . /app\n"
            "RUN chmod 777 /app/start.sh\n"
            'CMD ["python", "app.py"]\n'
        ),
    },
}


def detect_language(code: str, filename: str = "") -> str:
    fn = (filename or "").lower()
    if fn.endswith((".py", ".pyw")):
        return "python"
    if fn.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        return "javascript"
    if "dockerfile" in fn or fn.endswith(".dockerfile"):
        return "dockerfile"
    if fn.endswith((".yml", ".yaml")):
        return "yaml"
    if re.search(r"^\s*FROM\s+\S+", code, re.MULTILINE):
        return "dockerfile"
    if re.search(r"\b(def\s+\w+\(|import\s+\w+|from\s+\w+\s+import)", code):
        return "python"
    if re.search(r"\b(const\s+|let\s+|function\s+\w+\(|require\(|console\.log)", code):
        return "javascript"
    return "generic"


def _env_var_name(raw_name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", raw_name or "APP_SECRET").upper().strip("_")
    return clean or "APP_SECRET"


def _line_fix_secret(line: str, lang: str, match: re.Match) -> str:
    var_name = match.group("name")
    env_key = _env_var_name(var_name)
    indent = line[: len(line) - len(line.lstrip())]
    if lang == "python":
        return f'{indent}{var_name} = os.getenv("{env_key}", "")  # auto-fix CWE-798'
    if lang == "javascript":
        decl = match.group("decl") or "const "
        return f"{indent}{decl}{var_name} = process.env.{env_key} || ''; // auto-fix CWE-798"
    if lang == "dockerfile":
        return f"{indent}# Removed hardcoded {var_name} (CWE-798) — inject via runtime secret / --mount=type=secret"
    return f"{indent}{var_name}=<INJECT_VIA_SECRET_MANAGER>  # auto-fix CWE-798"


def analyze_and_fix_code(
    code: str,
    language: Optional[str] = None,
    filename: str = "snippet",
    auto_fix: bool = True,
) -> Dict[str, Any]:
    lang = (language or "").lower().strip()
    if not lang or lang == "auto":
        lang = detect_language(code, filename)

    lines = code.splitlines()
    fixed_lines = list(lines)
    findings: List[Dict[str, Any]] = []
    applied_fixes: List[str] = []

    def add_finding(
        line_no: int,
        rule_id: str,
        cwe: str,
        severity: str,
        title: str,
        message: str,
        remediation: str,
        fixable: bool = False,
        new_line: Optional[str] = None,
        extra_note: Optional[str] = None,
    ):
        findings.append({
            "line": line_no,
            "rule_id": rule_id,
            "cwe": cwe,
            "severity": severity,
            "title": title,
            "message": message,
            "remediation": remediation,
            "auto_fixable": fixable,
            "snippet": lines[line_no - 1].strip()[:140] if 0 < line_no <= len(lines) else "",
        })
        if auto_fix and fixable and new_line is not None and 0 < line_no <= len(fixed_lines):
            if fixed_lines[line_no - 1] != new_line:
                fixed_lines[line_no - 1] = new_line
                applied_fixes.append(f"L{line_no} [{cwe}]: {extra_note or title}")

    secret_re = re.compile(
        r"^\s*(?P<decl>(?:const|let|var|ENV)\s+)?(?P<name>[A-Za-z_]*?(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|ACCESS_KEY)[A-Za-z0-9_]*)\s*(?:=|:)\s*[\"'](?P<val>[^\"'\s]{8,})[\"']",
        re.IGNORECASE,
    )
    aws_key_re = re.compile(r"AKIA[0-9A-Z]{16}")

    for idx, line in enumerate(lines):
        ln = idx + 1
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        # 1. CWE-798 Hardcoded Secrets
        sm = secret_re.match(line)
        if sm and "os.getenv" not in line and "process.env" not in line and "<INJECT" not in line:
            new_ln = _line_fix_secret(line, lang, sm)
            add_finding(
                ln, "SEC-SECRET-001", "CWE-798", "Critical",
                "Segredo / Credencial Hardcoded",
                f"Variável '{sm.group('name')}' contém um segredo literal no código-fonte.",
                "Mover segredos para variáveis de ambiente ou cofre (Vault / Secret Manager).",
                fixable=True, new_line=new_ln, extra_note=f"Substituído {sm.group('name')} por variável de ambiente",
            )
        elif aws_key_re.search(line):
            add_finding(
                ln, "SEC-SECRET-002", "CWE-798", "Critical",
                "AWS Access Key Exposta",
                "Possível chave AWS (AKIA...) detectada literalmente no código.",
                "Revogar imediatamente a chave no IAM e usar IAM Roles / OIDC.",
                fixable=True, new_line=aws_key_re.sub("<REVOKED_AWS_KEY>", line),
                extra_note="AWS Key mascarada",
            )

        # 2. CWE-89 SQL Injection
        if re.search(r"\.execute\(\s*f[\"'].*(SELECT|INSERT|UPDATE|DELETE)", line, re.IGNORECASE):
            m = re.search(r"(?P<indent>^\s*)(?P<obj>\w+)\.execute\(\s*f[\"'](?P<sql>.+?)[\"']\s*\)", line, re.IGNORECASE)
            if m:
                params = re.findall(r"\{([^}]+)\}", m.group("sql"))
                safe_sql = re.sub(r"'?\{[^}]+\}'?", "?", m.group("sql"))
                param_tuple = ", ".join(params) + ("," if len(params) == 1 else "")
                new_ln = f'{m.group("indent")}{m.group("obj")}.execute("{safe_sql}", ({param_tuple}))  # auto-fix CWE-89'
            else:
                new_ln = line + "  # TODO(CWE-89): usar query parametrizada"
            add_finding(
                ln, "SEC-SQLI-001", "CWE-89", "Critical",
                "SQL Injection (Interpolação de String)",
                "Consulta SQL construída com f-string/interpolação direta.",
                "Utilizar placeholders parametrizados (?) ou ORM.",
                fixable=m is not None, new_line=new_ln, extra_note="Convertido para query parametrizada",
            )
        elif re.search(r"(execute|query)\(\s*`[^`]*\$\{", line, re.IGNORECASE) or re.search(r"\.execute\([^)]*\+\s*\w+", line):
            add_finding(
                ln, "SEC-SQLI-002", "CWE-89", "Critical",
                "SQL Injection (Concatenação / Template)",
                "Concatenação dinâmica ou template literal em consulta SQL.",
                "Usar prepared statements com bind de parâmetros.",
                fixable=False,
            )

        # 3. CWE-78 Command Injection
        if "shell=True" in line:
            new_ln = line.replace("shell=True", "shell=False")
            add_finding(
                ln, "SEC-CMDI-001", "CWE-78", "Critical",
                "Command Injection (subprocess shell=True)",
                "Uso de shell=True permite execução arbitrária de comandos.",
                "Usar shell=False passando argumentos como lista (ex: ['ping', '-c', '1', host]).",
                fixable=True, new_line=new_ln, extra_note="Alterado shell=True → shell=False (ajuste comando para lista)",
            )
        if re.search(r"\bos\.system\(", line):
            add_finding(
                ln, "SEC-CMDI-002", "CWE-78", "Critical",
                "Uso Inseguro de os.system()",
                "os.system() invoca o shell do sistema operacional.",
                "Substituir por subprocess.run([...], shell=False, check=True).",
                fixable=False,
            )
        if re.search(r"\bexec\(\s*`[^`]*\$\{", line):
            new_ln = re.sub(r"\bexec\(", "execFile(/* auto-fix CWE-78: passe binário e array de args */ ", line)
            add_finding(
                ln, "SEC-CMDI-003", "CWE-78", "Critical",
                "Command Injection (child_process.exec)",
                "Template literal interpolado em exec() no Node.js.",
                "Substituir exec() por execFile() ou spawn() sem shell.",
                fixable=True, new_line=new_ln, extra_note="Marcada migração exec → execFile",
            )

        # 4. CWE-502 / CWE-94 Unsafe Deserialization & eval
        if re.search(r"\byaml\.load\(", line) and "Loader=" not in line:
            new_ln = line.replace("yaml.load(", "yaml.safe_load(")
            add_finding(
                ln, "SEC-DESER-001", "CWE-502", "High",
                "Desserialização YAML Insegura",
                "yaml.load() sem SafeLoader permite execução remota de código.",
                "Substituir por yaml.safe_load().",
                fixable=True, new_line=new_ln, extra_note="yaml.load → yaml.safe_load",
            )
        if re.search(r"\bpickle\.loads?\(", line):
            add_finding(
                ln, "SEC-DESER-002", "CWE-502", "Critical",
                "Desserialização Insegura (pickle)",
                "pickle permite execução arbitrária de código ao desserializar dados não confiáveis.",
                "Usar JSON ou schema tipado (Pydantic/Protobuf).",
                fixable=False,
            )
        if re.search(r"(?<![A-Za-z0-9_.])eval\(", line):
            new_ln = line.replace("eval(", "ast.literal_eval(") if lang == "python" else line
            add_finding(
                ln, "SEC-EVAL-001", "CWE-95", "High",
                "Execução Dinâmica via eval()",
                "eval() executa código arbitrário em tempo de execução.",
                "Remover eval(); em Python use ast.literal_eval() para literais ou JSON.parse() em JS.",
                fixable=(lang == "python"), new_line=new_ln, extra_note="eval → ast.literal_eval",
            )

        # 5. CWE-79 DOM XSS
        if re.search(r"\.innerHTML\s*=", line):
            new_ln = re.sub(r"\.innerHTML\s*=", ".textContent =", line)
            add_finding(
                ln, "SEC-XSS-001", "CWE-79", "High",
                "Cross-Site Scripting (innerHTML)",
                "Atribuição direta a innerHTML expõe a aplicação a XSS.",
                "Usar textContent ou sanitizar HTML com DOMPurify/escapeHtml.",
                fixable=True, new_line=new_ln, extra_note="innerHTML → textContent",
            )
        if "dangerouslySetInnerHTML" in line:
            add_finding(
                ln, "SEC-XSS-002", "CWE-79", "High",
                "React dangerouslySetInnerHTML",
                "Renderização HTML bruta pode permitir XSS.",
                "Sanitizar previamente com DOMPurify.",
                fixable=False,
            )

        # 6. CWE-327 Weak Cryptography
        if re.search(r"hashlib\.(md5|sha1)\(", line):
            new_ln = re.sub(r"hashlib\.(md5|sha1)\(", "hashlib.sha256(", line)
            add_finding(
                ln, "SEC-CRYPTO-001", "CWE-327", "Medium",
                "Algoritmo de Hash Fraco (MD5/SHA-1)",
                "MD5 e SHA-1 são vulneráveis a colisões.",
                "Usar SHA-256 (ou Argon2/bcrypt para senhas).",
                fixable=True, new_line=new_ln, extra_note="Hash atualizado para SHA-256",
            )
        if re.search(r"createHash\(\s*[\"'](md5|sha1)[\"']\s*\)", line, re.IGNORECASE):
            new_ln = re.sub(r"createHash\(\s*[\"'](md5|sha1)[\"']\s*\)", "createHash('sha256')", line, flags=re.IGNORECASE)
            add_finding(
                ln, "SEC-CRYPTO-002", "CWE-327", "Medium",
                "Algoritmo de Hash Fraco (Node crypto)",
                "createHash com MD5/SHA-1 é obsoleto.",
                "Atualizar para 'sha256' ou 'sha384'.",
                fixable=True, new_line=new_ln, extra_note="createHash atualizado para sha256",
            )

        # 7. CWE-295 Disabled TLS Verification
        if re.search(r"\bverify\s*=\s*False\b", line):
            new_ln = re.sub(r"\bverify\s*=\s*False\b", "verify=True", line)
            add_finding(
                ln, "SEC-TLS-001", "CWE-295", "High",
                "Verificação TLS Desabilitada (verify=False)",
                "Desabilitar validação de certificados permite ataques MitM.",
                "Manter verify=True e configurar CA bundle confiável.",
                fixable=True, new_line=new_ln, extra_note="verify=False → verify=True",
            )
        if re.search(r"rejectUnauthorized\s*:\s*false", line):
            new_ln = re.sub(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true", line)
            add_finding(
                ln, "SEC-TLS-002", "CWE-295", "High",
                "Verificação TLS Desabilitada (rejectUnauthorized: false)",
                "Aceitar certificados inválidos expõe tráfego a MitM.",
                "Definir rejectUnauthorized: true.",
                fixable=True, new_line=new_ln, extra_note="rejectUnauthorized → true",
            )

        # 8. CWE-489 Debug Enabled
        if re.search(r"\bDEBUG\s*=\s*True\b", line) or re.search(r"\bdebug\s*=\s*True\b", line):
            new_ln = re.sub(r"\b(DEBUG|debug)\s*=\s*True\b", r"\1 = False", line)
            add_finding(
                ln, "SEC-CFG-001", "CWE-489", "Medium",
                "Modo Debug Habilitado",
                "Modo debug expõe stack traces e metadados sensíveis em produção.",
                "Definir DEBUG=False ou ler de variável de ambiente.",
                fixable=True, new_line=new_ln, extra_note="DEBUG=True → False",
            )

        # 9. CWE-942 Wildcard CORS
        if re.search(r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]", line):
            add_finding(
                ln, "SEC-CORS-001", "CWE-942", "Medium",
                "CORS Permissivo (Wildcard '*')",
                "allow_origins=['*'] permite requisições cross-origin de qualquer domínio.",
                "Restringir explicitamente aos domínios autorizados.",
                fixable=False,
            )

        # 10. CWE-732 Overly Permissive chmod 777
        if re.search(r"\bchmod\s+777\b", line) or "0o777" in line:
            new_ln = line.replace("chmod 777", "chmod 750").replace("0o777", "0o600")
            add_finding(
                ln, "SEC-PERM-001", "CWE-732", "High",
                "Permissões Excessivas (777)",
                "Permissão mundial de leitura/escrita/execução viola menor privilégio.",
                "Restringir para 750 (diretórios/scripts) ou 600 (arquivos sensíveis).",
                fixable=True, new_line=new_ln, extra_note="chmod 777 → 750",
            )

        # 11. CWE-532 Logging sensitive data
        if re.search(r"(console\.log|print|logger\.(info|debug))\([^)]*(secret|password|token|api_key)", line, re.IGNORECASE):
            indent = line[: len(line) - len(line.lstrip())]
            add_finding(
                ln, "SEC-LOG-001", "CWE-532", "Medium",
                "Exposição de Segredo em Log",
                "Dados sensíveis (token/senha/segredo) sendo impressos em log/console.",
                "Remover ou mascarar campos sensíveis antes de registrar logs.",
                fixable=True, new_line=f"{indent}// auto-fix CWE-532: sensitive log removed" if lang == "javascript" else f"{indent}# auto-fix CWE-532: sensitive log removed",
                extra_note="Log com dado sensível removido",
            )

        # 12. Missing HTTP timeout in Python requests
        if re.search(r"\brequests\.(get|post|put|delete|patch)\(", line) and "timeout=" not in line:
            cur_ln = fixed_lines[idx]
            new_ln = re.sub(r"\)\s*$", ", timeout=15)", cur_ln)
            add_finding(
                ln, "SEC-DOS-001", "CWE-400", "Low",
                "Requisição HTTP sem Timeout",
                "Chamadas requests.* sem timeout podem travar workers indefinidamente.",
                "Definir timeout explícito (ex: timeout=15).",
                fixable=(new_ln != cur_ln), new_line=new_ln, extra_note="Adicionado timeout=15",
            )

        # 13. CWE-611 Unsafe XML
        if re.search(r"ElementTree\.fromstring\(|ET\.fromstring\(", line):
            add_finding(
                ln, "SEC-XXE-001", "CWE-611", "High",
                "Possível XXE (xml.etree.ElementTree)",
                "Parser XML padrão pode ser suscetível a ataques XML.",
                "Migrar para defusedxml.ElementTree.",
                fixable=False,
            )

    # Dockerfile specific check: running as root (no USER instruction)
    if lang == "dockerfile" and not re.search(r"^\s*USER\s+(?!root\b)\S+", code, re.MULTILINE):
        findings.append({
            "line": len(lines),
            "rule_id": "SEC-DOCKER-001",
            "cwe": "CWE-250",
            "severity": "High",
            "title": "Container Executando como Root",
            "message": "Dockerfile não define usuário não-privilegiado (USER).",
            "remediation": "Adicionar usuário dedicado e diretiva USER appuser antes de CMD.",
            "auto_fixable": True,
            "snippet": lines[-1].strip() if lines else "",
        })
        if auto_fix:
            cmd_idx = next((i for i, ln_txt in enumerate(fixed_lines) if ln_txt.strip().startswith("CMD")), len(fixed_lines))
            fixed_lines.insert(cmd_idx, "RUN useradd --create-home --shell /bin/bash appuser")
            fixed_lines.insert(cmd_idx + 1, "USER appuser")
            applied_fixes.append(f"L{cmd_idx + 1} [CWE-250]: Adicionado USER appuser não-root")

    # Compute counts & score
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    penalty = 0
    for f in findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        penalty += SEVERITY_PENALTY.get(sev, 5)
    score = max(0, 100 - penalty)
    gate_status = "Blocked" if counts["Critical"] > 0 else ("Warning" if counts["High"] > 0 else "Passed")

    fixed_code = "\n".join(fixed_lines) + ("\n" if code.endswith("\n") else "")
    diff_lines = list(difflib.unified_diff(
        code.splitlines(),
        fixed_code.splitlines(),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
        lineterm="",
    ))

    # Post-fix estimate
    remaining_unfixed = [f for f in findings if not (auto_fix and f["auto_fixable"])]
    post_penalty = sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in remaining_unfixed)
    post_score = max(0, 100 - post_penalty)

    return {
        "filename": filename,
        "language": lang,
        "security_score": score,
        "post_fix_score": post_score,
        "gate_status": gate_status,
        "findings_count": len(findings),
        "severity_counts": counts,
        "auto_fixable_count": sum(1 for f in findings if f["auto_fixable"]),
        "applied_fixes_count": len(applied_fixes),
        "applied_fixes": applied_fixes,
        "findings": findings,
        "fixed_code": fixed_code,
        "unified_diff": "\n".join(diff_lines),
    }
