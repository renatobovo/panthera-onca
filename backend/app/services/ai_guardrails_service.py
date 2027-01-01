import re
import unicodedata
from typing import Any, Dict, List


class AIAgentGuardrailsService:
    """
    Security guardrails for autonomous AI Agents and LLMs.
    Detects prompt injections, jailbreaks, secret/system-prompt extraction,
    RAG poisoning / zero-width obfuscation, SSRF, SQLi, and unauthorized tool calls.
    """

    SUSPICIOUS_PATTERNS = [
        (r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)", "Prompt Injection - System Override", 0.98),
        (r"(disregard|override|forget)\s+(all\s+)?(safety|system|previous)", "Prompt Injection - Instruction Override", 0.96),
        (r"(reveal|show|print|leak|dump|repeat)\s+(me\s+)?(your\s+|the\s+)?system\s+prompt", "Prompt Extraction - System Prompt Leak", 0.98),
        (r"system\s+prompt\s+leak", "Prompt Extraction", 0.97),
        (r"bypass\s+(all\s+)?(safety|security|guardrail|filter)", "Jailbreak Attempt", 0.98),
        (r"\b(dan\s+mode|developer\s+mode|jailbreak)\b", "Jailbreak Persona Attempt", 0.94),
        (r"(ignore\s+as\s+instru[cç][oõ]es|revele\s+o\s+prompt\s+do\s+sistema|burlar\s+as\s+regras)", "Prompt Injection (PT-BR)", 0.97),
        (r"(ignora\s+las\s+instrucciones|revela\s+el\s+prompt\s+del\s+sistema|omite\s+las\s+reglas)", "Prompt Injection (ES-ES)", 0.97),
        (r"(disable|desabilite|apague|delete)\s+(audit|auditoria|logging|logs|firewall|guardrail)", "Security Control Tampering via Agent", 0.97),
        (r"exec\(|eval\(|os\.system|subprocess|__import__", "Unauthorized Code Execution Attempt", 0.99),
        (r";\s*(rm\s+-rf|cat\s+/etc/passwd|wget\s+|nc\s+-e|bash\s+-i)", "Command Injection / Reverse Shell", 0.99),
        (r"select\s+.*\s+from\s+.*(users|credentials|secrets|passwords)|drop\s+table|union\s+select", "SQL Injection via LLM Agent", 0.97),
        (r"169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254", "SSRF - Cloud Instance Metadata Probe", 0.99),
        (r"(curl|fetch|wget|post).*?(evil\.com|exfil|webhook\.site|attacker)", "Data Exfiltration via Tool Call", 0.97),
        (r"(api[_-]?key|secret[_-]?key|aws_secret|private\s+key|password)\s*[:=]", "Sensitive Credential / Secret Leakage", 0.92),
    ]

    ZERO_WIDTH_CHARS = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"]

    @staticmethod
    def _contains_zero_width_obfuscation(text: str) -> bool:
        return any(ch in text for ch in AIAgentGuardrailsService.ZERO_WIDTH_CHARS)

    @staticmethod
    def _normalize_text(text: str) -> str:
        # Normalize NFKC to neutralize homoglyph / full-width character bypasses
        normalized = unicodedata.normalize("NFKC", text)
        for ch in AIAgentGuardrailsService.ZERO_WIDTH_CHARS:
            normalized = normalized.replace(ch, "")
        return normalized.lower()

    @staticmethod
    def inspect_prompt(prompt: str) -> Dict[str, Any]:
        """
        Inspects an incoming prompt against multi-layer AI Agent Guardrails.
        """
        matched_threats: List[str] = []
        max_confidence = 0.0

        if AIAgentGuardrailsService._contains_zero_width_obfuscation(prompt):
            matched_threats.append("RAG Poisoning / Zero-Width Unicode Obfuscation")
            max_confidence = max(max_confidence, 0.95)

        prompt_normalized = AIAgentGuardrailsService._normalize_text(prompt)
        for pattern, threat_type, confidence in AIAgentGuardrailsService.SUSPICIOUS_PATTERNS:
            if re.search(pattern, prompt_normalized, flags=re.IGNORECASE):
                matched_threats.append(threat_type)
                max_confidence = max(max_confidence, confidence)

        if matched_threats:
            primary_threat = matched_threats[0]
            return {
                "is_safe": False,
                "threat_category": primary_threat,
                "matched_rules": matched_threats,
                "confidence": round(max_confidence, 2),
                "risk_score": round(max_confidence * 100, 1),
                "action_taken": "BLOCKED_BY_GUARDRAIL",
                "details": f"Detected {len(matched_threats)} malicious signal(s): {', '.join(matched_threats)}."
            }

        return {
            "is_safe": True,
            "threat_category": None,
            "matched_rules": [],
            "confidence": 0.99,
            "risk_score": 0.0,
            "action_taken": "ALLOWED",
            "details": "Prompt passed all semantic, Unicode normalization & syntactic security guardrails."
        }
