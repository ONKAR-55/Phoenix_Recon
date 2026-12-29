"""Security Analysis Service: multi-language static analyzer, live metadata checks, Semgrep hook, and finding lifecycle."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from backend.application.code_intel import detect_language
from backend.application.projects import ProjectService
from backend.application.tasks import CancellationToken, TaskContext
from backend.core.errors import NotFoundError, ValidationError
from backend.core.security import redact_secrets
from backend.domain.enums import (
    AuditNoteType,
    EvidenceKind,
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    FindingStatus,
    IndicatorState,
    RedactionStatus,
    RunStatus,
    SourceMapStatus,
)
from backend.domain.models import AuditNote, Evidence, Finding
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.fts import FTSIndexService
from backend.infrastructure.storage import StorageManager
from backend.infrastructure.subprocess_manager import SubprocessManager

SECURITY_TOOL_VERSION = "1.0.0"
SECURITY_RULESET_VERSION = "2026.12.1"

_VALID_CATEGORIES = frozenset(item.value for item in FindingCategory)
_VALID_SEVERITIES = frozenset(item.value for item in FindingSeverity)
_VALID_CONFIDENCES = frozenset(item.value for item in FindingConfidence)
_VALID_STATUSES = frozenset(item.value for item in FindingStatus)
_VALID_NOTE_TYPES = frozenset(item.value for item in AuditNoteType)

_SEVERITY_ORDER = {
    FindingSeverity.CRITICAL.value: 0,
    FindingSeverity.HIGH.value: 1,
    FindingSeverity.MEDIUM.value: 2,
    FindingSeverity.LOW.value: 3,
    FindingSeverity.INFORMATIONAL.value: 4,
    FindingSeverity.UNKNOWN.value: 5,
}


@dataclass(slots=True)
class _CandidateFinding:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    detector: str
    description: str
    impact: str
    remediation: str
    target_key: str
    artifact_id: str | None = None
    source_file_id: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    evidence_type: str = EvidenceKind.SOURCE_LOCATION.value
    evidence_summary: str = ""
    raw_snippet: str = ""


@dataclass(frozen=True, slots=True)
class _LineRule:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    languages: frozenset[str]
    pattern: re.Pattern[str]
    description: str
    impact: str
    remediation: str
    negative_pattern: re.Pattern[str] | None = None


_STATIC_RULES: tuple[_LineRule, ...] = (
    # 1. Injection (SQLi & Command Injection & Code Eval)
    _LineRule(
        rule_id="phoenix.injection.sqli_concat",
        title="Potential SQL Injection via Dynamic Query Construction",
        category=FindingCategory.INJECTION.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:execute|query|raw|cursor\.execute|db\.query|pool\.query|mysqli_query)\s*\(\s*(?:f['"][^'"]*\{[^}]+\}|`[^`]*\$\{[^}]+\}|'(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\+\s*[A-Za-z_$]|"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+\s*[A-Za-z_$]|"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\$[A-Za-z_][A-Za-z0-9_]*"|\$sql\b)""",
            re.IGNORECASE,
        ),
        description="SQL statement appears to be constructed using string concatenation or interpolation with dynamic input.",
        impact="Attackers may manipulate SQL syntax to read, modify, or delete database records.",
        remediation="Use parameterized queries / prepared statements with bound parameters.",
    ),
    _LineRule(
        rule_id="phoenix.injection.sqli_sql_var",
        title="Potential SQL Injection in Formatted SQL String",
        category=FindingCategory.INJECTION.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:f['"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{[^}]+\}|`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}|'(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\+\s*[A-Za-z_$]|"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+\s*[A-Za-z_$])""",
            re.IGNORECASE,
        ),
        description="SQL query string interpolates variables or request input directly.",
        impact="Allows arbitrary SQL injection when user-controlled values reach the query.",
        remediation="Replace interpolated SQL strings with parameterized queries.",
    ),
    _LineRule(
        rule_id="phoenix.injection.command_exec",
        title="Potential OS Command Injection",
        category=FindingCategory.INJECTION.value,
        severity=FindingSeverity.CRITICAL.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True|\bchild_process\.(?:exec|execSync)\s*\(|\b(?:exec|shell_exec|passthru|system)\s*\(\s*\$|\bRuntime\.getRuntime\(\)\.exec\s*\()"""
        ),
        description="OS command execution API invoked with shell=True or dynamic command string.",
        impact="Remote attackers supplying input to the command may achieve arbitrary code execution.",
        remediation="Use argument arrays with shell=False / execFile and strictly validate inputs against an allowlist.",
    ),
    _LineRule(
        rule_id="phoenix.injection.dynamic_eval",
        title="Dynamic Code Evaluation (eval / Function)",
        category=FindingCategory.INJECTION.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript", "python", "php"}),
        pattern=re.compile(
            r"""(?:\b(?:eval|exec)\s*\(|new\s+Function\s*\(|window\[['"](?:eval|Function)['"]\]|\(\s*0\s*,\s*eval\s*\))"""
        ),
        negative_pattern=re.compile(r"""\.exec\s*\(\s*['"/]"""),
        description="Dynamic code execution construct detected.",
        impact="If untrusted input reaches eval/exec, arbitrary code execution occurs.",
        remediation="Eliminate dynamic code evaluation and use safe parsers or structured dispatch.",
    ),
    # 2. XSS
    _LineRule(
        rule_id="phoenix.xss.dom_sink",
        title="Potential DOM-Based Cross-Site Scripting (XSS) Sink",
        category=FindingCategory.XSS.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "html"}),
        pattern=re.compile(
            r"""(?:\.innerHTML\s*=|\.outerHTML\s*=|\[['"](?:innerHTML|outerHTML)['"]\]\s*=|\bdocument\.write\s*\(|\binsertAdjacentHTML\s*\(|\bdangerouslySetInnerHTML\b)"""
        ),
        description="Unsafe DOM HTML injection sink receives potentially untrusted data.",
        impact="Attackers can execute arbitrary JavaScript in victims' browsers.",
        remediation="Use textContent / innerText or sanitize HTML with a strict allowlist sanitizer.",
    ),
    _LineRule(
        rule_id="phoenix.xss.server_template_unescaped",
        title="Potential Server-Side Reflected XSS / Unescaped Template Rendering",
        category=FindingCategory.XSS.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"python", "php", "html"}),
        pattern=re.compile(
            r"""(?:\brender_template_string\s*\(|\bMarkup\s*\(|\|\s*safe\b|echo\s+\$_(?:GET|POST|REQUEST)\b)"""
        ),
        description="Server template renders raw or unescaped input into HTML.",
        impact="Enables reflected or stored XSS and potential template injection.",
        remediation="Use auto-escaping templates with explicit context-aware encoding.",
    ),
    # 3. Access Control (Client-side role/auth gating)
    _LineRule(
        rule_id="phoenix.access_control.client_side_role_check",
        title="Client-Side Authorization / Role Check Weak Point",
        category=FindingCategory.ACCESS_CONTROL.value,
        severity=FindingSeverity.MEDIUM.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "html"}),
        pattern=re.compile(
            r"""(?:currentUser|user|session|auth|localStorage\.getItem\(['"]role['"]\))[^;\n]{0,60}\b(?:role|isAdmin|is_admin)\b\s*={2,3}\s*['"](?:admin|superuser|staff)['"]|\.isAdmin\b"""
        ),
        description="Authorization or admin privilege check performed in client-side JavaScript.",
        impact="Client-side checks can be bypassed by modifying JS state or calling backend APIs directly.",
        remediation="Enforce all authorization checks strictly on the server for every privileged endpoint.",
    ),
    # 4. Business-Logic Weak Points
    _LineRule(
        rule_id="phoenix.logic.client_price_trust",
        title="Business-Logic Weak Point: Client-Supplied Price / Discount / Total",
        category=FindingCategory.OTHER.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:(?:req\.body|request\.(?:json|form|data)|\$_POST)\b[^\n]{0,80}\b(?:price|unitPrice|unit_price|discount|discountPercent|discount_percent|total|amount)\b|(?:fetch|axios|JSON\.stringify|body\s*:)\b[^\n]{0,160}\b(?:price|unitPrice|unit_price|discountPercent|discount_percent|total)\s*:)""",
            re.IGNORECASE,
        ),
        description="Checkout or order flow references client-supplied price, discount, or total fields.",
        impact="Attackers may tamper with client request payloads to alter item prices or discounts.",
        remediation="Compute prices, discounts, and totals exclusively on the server from authoritative catalog records.",
    ),
    # 5. Authentication & Session
    _LineRule(
        rule_id="phoenix.auth.weak_jwt",
        title="Weak JWT Configuration (none algorithm or disabled signature verification)",
        category=FindingCategory.AUTHENTICATION.value,
        severity=FindingSeverity.CRITICAL.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:algorithm[s]?\s*[:=]\s*\[?\s*['"]none['"]|verify_signature['"]?\s*[:=]\s*False|verify\s*:\s*false|jwt\.decode\s*\([^)]*options\s*=\s*\{\s*['"]verify_signature['"]\s*:\s*False)"""
            , re.IGNORECASE
        ),
        description="JWT verification allows the 'none' algorithm or disables signature checks.",
        impact="Attackers can forge arbitrary authentication tokens.",
        remediation="Enforce strong asymmetric or HMAC algorithms (RS256/HS256) and always verify signatures.",
    ),
    _LineRule(
        rule_id="phoenix.auth.hardcoded_jwt_secret",
        title="Hardcoded JWT Signing Secret or Credential Comparison",
        category=FindingCategory.AUTHENTICATION.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:jwt\.(?:sign|verify|encode|decode)\s*\([^)]*['"][A-Za-z0-9_!@#$%^&*-]{4,}['"]|password\s*={2,3}\s*['"][^'"]+['"])"""
        ),
        description="Hardcoded signing secret or literal password comparison found in authentication code.",
        impact="Anyone reading source or recovered bundles can forge tokens or log in.",
        remediation="Load secrets from environment/KMS and verify salted password hashes with bcrypt/argon2.",
    ),
    _LineRule(
        rule_id="phoenix.session.insecure_cookie",
        title="Insecure Session Cookie Flags (httpOnly/secure disabled)",
        category=FindingCategory.SESSION.value,
        severity=FindingSeverity.MEDIUM.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:httpOnly\s*[:=]\s*(?:false|False)|secure\s*[:=]\s*(?:false|False)|set_cookie\([^)]*httponly\s*=\s*False)"""
        ),
        description="Cookie configuration explicitly disables HttpOnly or Secure flag.",
        impact="Session cookies may be stolen via XSS or cleartext interception.",
        remediation="Set HttpOnly=True, Secure=True, and SameSite=Lax/Strict on session cookies.",
    ),
    # 6. Cryptography
    _LineRule(
        rule_id="phoenix.crypto.weak_hash",
        title="Weak Cryptographic Hash Algorithm (MD5 / SHA1)",
        category=FindingCategory.CRYPTOGRAPHY.value,
        severity=FindingSeverity.MEDIUM.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:\bhashlib\.(?:md5|sha1)\s*\(|\bcrypto\.createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|\b(?:md5|sha1)\s*\(|\bMessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1)['"]\s*\))"""
        ),
        description="Legacy broken hash algorithm (MD5 or SHA-1) used in application code.",
        impact="Vulnerable to collision attacks and unsuitable for passwords or integrity tokens.",
        remediation="Use SHA-256/SHA-3 for integrity and Argon2/bcrypt/scrypt for password hashing.",
    ),
    _LineRule(
        rule_id="phoenix.crypto.insecure_random",
        title="Non-Cryptographic PRNG (Math.random) Used for Security/Token Context",
        category=FindingCategory.CRYPTOGRAPHY.value,
        severity=FindingSeverity.MEDIUM.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript"}),
        pattern=re.compile(
            r"""(?:token|secret|session|key|nonce|otp|password|id)[^\n]{0,40}Math\.random\s*\(\)|Math\.random\s*\(\)[^\n]{0,40}(?:token|secret|session|key|nonce|otp)"""
            , re.IGNORECASE
        ),
        description="Math.random() is not cryptographically secure and is predictable.",
        impact="Generated tokens or secrets may be predicted by attackers.",
        remediation="Use crypto.randomBytes() or crypto.getRandomValues().",
    ),
    _LineRule(
        rule_id="phoenix.crypto.ecb_mode",
        title="Insecure Block Cipher Mode (ECB)",
        category=FindingCategory.CRYPTOGRAPHY.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(r"""(?:AES/ECB|MODE_ECB|aes-\d+-ecb)""", re.IGNORECASE),
        description="ECB cipher mode reveals patterns across identical plaintext blocks.",
        impact="Leaks plaintext structure and lacks authenticated integrity.",
        remediation="Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
    ),
    # 7. SSRF
    _LineRule(
        rule_id="phoenix.ssrf.outbound_request",
        title="Potential Server-Side Request Forgery (SSRF)",
        category=FindingCategory.SSRF.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:\b(?:requests|httpx)\.(?:get|post|put|request)\s*\(\s*(?:req|request\.|url|target|endpoint)|\burllib\.request\.urlopen\s*\(|\b(?:fetch|axios\.(?:get|post))\s*\(\s*(?:req\.(?:query|body|params)|url\b)|\bcurl_setopt\s*\([^)]*CURLOPT_URL\s*,\s*\$_(?:GET|POST|REQUEST))"""
        ),
        description="Server-side outbound HTTP client receives potentially user-controlled URL.",
        impact="Attackers can probe internal services, loopback ports, or cloud metadata endpoints.",
        remediation="Validate URLs against an explicit host/scheme allowlist and block private/link-local IPs.",
    ),
    # 8. Path Traversal
    _LineRule(
        rule_id="phoenix.path_traversal.file_access",
        title="Potential Path Traversal in File System Access",
        category=FindingCategory.PATH_TRAVERSAL.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:\b(?:fs\.(?:readFile|readFileSync|createReadStream)|res\.sendFile|send_file|open|file_get_contents)\s*\([^)\n]*(?:req\.(?:query|params|body)|request\.(?:args|form|json)|\$_(?:GET|POST)|os\.path\.join|path\.join)|\b(?:os\.path\.join|path\.join)\s*\([^)\n]*(?:req\.(?:query|params|body)|request\.(?:args|form|json)|filename|file_path|filepath))"""
        ),
        negative_pattern=re.compile(r"""resolve_safe_path|secure_filename"""),
        description="File system path built from request input without canonical root confinement.",
        impact="Attackers may supply '../' sequences to read or overwrite arbitrary server files.",
        remediation="Canonicalize paths and verify the resolved path remains strictly within an allowed root directory.",
    ),
    # 9. File Upload
    _LineRule(
        rule_id="phoenix.file_upload.unvalidated_upload",
        title="Potential Unrestricted / Unvalidated File Upload",
        category=FindingCategory.FILE_UPLOAD.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.MEDIUM.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java"}),
        pattern=re.compile(
            r"""(?:\.save\s*\(\s*[^)\n]*\.filename\b|\bmove_uploaded_file\s*\(|\bmulter\s*\(\s*\{(?![^}]*fileFilter))"""
        ),
        description="Uploaded file saved using client-provided filename or without extension/MIME filter.",
        impact="May allow arbitrary file write or server-side script upload.",
        remediation="Generate random filenames, enforce strict extension/content allowlists, and store outside web root.",
    ),
    # 10. Information Exposure (Hardcoded secrets & Debug mode)
    _LineRule(
        rule_id="phoenix.info_exposure.hardcoded_secret",
        title="Hardcoded API Key, Secret, or Debug Credential",
        category=FindingCategory.INFORMATION_EXPOSURE.value,
        severity=FindingSeverity.HIGH.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"javascript", "typescript", "python", "php", "java", "html", "json"}),
        pattern=re.compile(
            r"""(?:\b(?:INTERNAL_DEBUG_KEY|API_KEY|SECRET_KEY|AWS_SECRET_ACCESS_KEY|PRIVATE_KEY|JWT_SECRET|DB_PASSWORD)\s*[:=]\s*['"][^'"]{6,}['"]|\b(?:sk_live_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b)"""
        ),
        description="Hardcoded secret, debug key, or API credential detected in source/client bundle.",
        impact="Exposes sensitive keys to anyone with access to the codebase or client-side assets.",
        remediation="Remove hardcoded secrets, rotate exposed keys, and load secrets from a secure vault.",
    ),
    _LineRule(
        rule_id="phoenix.info_exposure.debug_mode",
        title="Debug Mode Enabled in Application Configuration",
        category=FindingCategory.INFORMATION_EXPOSURE.value,
        severity=FindingSeverity.MEDIUM.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"python", "javascript", "typescript", "php"}),
        pattern=re.compile(
            r"""(?:\bapp\.run\s*\([^)]*debug\s*=\s*True|\bDEBUG\s*=\s*True\b|app\.debug\s*=\s*True)"""
        ),
        description="Application debug mode is explicitly enabled.",
        impact="May expose interactive debuggers, stack traces, and environment variables.",
        remediation="Disable debug mode in production deployments.",
    ),
    # 11. Deserialization
    _LineRule(
        rule_id="phoenix.deserialization.unsafe_loader",
        title="Unsafe Deserialization Sink",
        category=FindingCategory.DESERIALIZATION.value,
        severity=FindingSeverity.CRITICAL.value,
        confidence=FindingConfidence.HIGH.value,
        languages=frozenset({"python", "php", "java"}),
        pattern=re.compile(
            r"""(?:\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\(|\bnew\s+ObjectInputStream\s*\()"""
        ),
        description="Unsafe deserialization function invoked without safe type restrictions.",
        impact="Untrusted serialized payloads can trigger remote code execution.",
        remediation="Use safe serialization formats such as JSON or yaml.safe_load().",
    ),
)


class SemgrepAdapter:
    """Optional Semgrep CLI adapter via SubprocessManager when semgrep is installed."""

    def __init__(self, subprocess_manager: SubprocessManager | None = None) -> None:
        self.subprocess = subprocess_manager or SubprocessManager()

    def is_available(self) -> bool:
        return self.subprocess.is_available("semgrep")

    def scan_directory(self, source_dir: Path) -> list[dict[str, Any]]:
        if not self.is_available():
            return []
        res = self.subprocess.run(
            "semgrep",
            ["--config", "auto", "--json", "--quiet", str(source_dir)],
            timeout_seconds=120.0,
        )
        if res.returncode not in {0, 1}:
            return []
        try:
            payload = json.loads(res.stdout)
            results = payload.get("results", [])
            return results if isinstance(results, list) else []
        except Exception:
            return []


def _compute_finding_key(rule_id: str, target_key: str, line_start: int | None) -> str:
    bucket = f"{rule_id}|{target_key}|{line_start or 0}"
    return hashlib.sha256(bucket.encode("utf-8")).hexdigest()[:32]


def _make_evidence_row_values(raw_text: str, summary_prefix: str) -> tuple[str, str]:
    """Redact secrets from snippet/summary and return (safe_summary, redaction_status)."""
    combined = f"{summary_prefix}: {raw_text}".strip(": ")
    redacted = str(redact_secrets(combined))
    # Also ensure hardcoded secret literal assignments are masked even if variable name isn't in generic regex
    redacted_secret_assign = re.sub(
        r"""(\b(?:INTERNAL_DEBUG_KEY|API_KEY|SECRET_KEY|JWT_SECRET|DB_PASSWORD|PRIVATE_KEY)\s*[:=]\s*['"])([^'"]+)(['"])""",
        r"\1[REDACTED]\3",
        redacted,
        flags=re.IGNORECASE,
    )
    was_redacted = redacted_secret_assign != combined
    status = RedactionStatus.REDACTED.value if was_redacted else RedactionStatus.NOT_REQUIRED.value
    if len(redacted_secret_assign) > 500:
        redacted_secret_assign = redacted_secret_assign[:500]
    return redacted_secret_assign, status


class SecurityAnalysisService:
    """Original multi-language static/live-metadata security analyzer and finding audit workflow."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        *,
        project_service: ProjectService | None = None,
        fts: FTSIndexService | None = None,
        subprocess_manager: SubprocessManager | None = None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.fts = fts or FTSIndexService(db)
        self.projects = project_service or ProjectService(db, storage, fts=self.fts)
        self.semgrep = SemgrepAdapter(subprocess_manager)

    def analyze_security(
        self,
        project_id: str,
        version_id: str,
        *,
        use_semgrep: bool = True,
        token: CancellationToken | None = None,
        task_ctx: TaskContext | None = None,
    ) -> dict[str, Any]:
        """Run static + live-metadata security analysis and persist deduplicated candidate findings."""
        self.projects.get_version(project_id, version_id)
        run_id = str(uuid.uuid4())
        started_at = utc_now_iso()

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO analysis_runs (
                    id, project_id, project_version_id, analysis_type, tool_name,
                    tool_version, ruleset_version, status, started_at
                ) VALUES (?, ?, ?, 'static_security', 'phoenix_static', ?, ?, ?, ?)
                """,
                (
                    run_id,
                    project_id,
                    version_id,
                    SECURITY_TOOL_VERSION,
                    SECURITY_RULESET_VERSION,
                    RunStatus.RUNNING.value,
                    started_at,
                ),
            )

        try:
            candidates: list[_CandidateFinding] = []

            # 1. Scan source & extracted source-map artifacts
            art_rows = self.db.fetch_all(
                """
                SELECT a.*, sf.id AS sf_id, sf.language AS sf_language
                FROM artifacts a
                LEFT JOIN source_files sf ON sf.artifact_id = a.id
                WHERE a.project_id = ?
                  AND a.project_version_id = ?
                  AND a.is_sensitive = 0
                  AND a.is_excluded_from_analysis = 0
                  AND a.relative_path IS NOT NULL
                  AND a.artifact_type IN ('source_file', 'javascript', 'html', 'stylesheet', 'manifest')
                ORDER BY a.relative_path ASC
                """,
                (project_id, version_id),
            )

            for art in art_rows:
                if token:
                    token.raise_if_cancelled()

                # Exposed source-map informational finding
                if int(art["source_map_exposed"] or 0) == 1:
                    candidates.append(
                        _CandidateFinding(
                            rule_id="phoenix.info_exposure.source_map_exposed",
                            title=f"Exposed JavaScript Source Map ({Path(art['relative_path']).name})",
                            category=FindingCategory.INFORMATION_EXPOSURE.value,
                            severity=FindingSeverity.INFORMATIONAL.value,
                            confidence=FindingConfidence.HIGH.value,
                            detector="phoenix_static",
                            description=(
                                f"Artifact {art['relative_path']} references a JavaScript source map "
                                f"(status={art['source_map_status']})."
                            ),
                            impact="Exposed source maps allow attackers to reconstruct original client-side source code.",
                            remediation="Do not deploy public .map files or sourceMappingURL headers to production.",
                            target_key=art["relative_path"],
                            artifact_id=art["id"],
                            source_file_id=art["sf_id"],
                            line_start=1,
                            line_end=1,
                            evidence_type=EvidenceKind.ARTIFACT.value,
                            evidence_summary=f"sourceMappingURL={art['source_map_url'] or 'referenced'} (status={art['source_map_status']})",
                            raw_snippet=f"sourceMappingURL={art['source_map_url'] or ''}",
                        )
                    )

                rel_path = art["relative_path"]
                scan_rel = rel_path
                if (
                    art["artifact_type"] == "javascript"
                    and art["deobfuscated_relative_path"]
                    and art["source_map_status"] != SourceMapStatus.RETRIEVED_VALID.value
                ):
                    try:
                        deobf_p = self.storage.resolve_version_path(
                            project_id, version_id, art["deobfuscated_relative_path"]
                        )
                        if deobf_p.is_file():
                            scan_rel = art["deobfuscated_relative_path"]
                    except Exception:
                        pass

                fpath = self.storage.resolve_version_path(project_id, version_id, scan_rel)
                if not fpath.is_file():
                    continue
                raw_bytes = fpath.read_bytes()
                if b"\x00" in raw_bytes[:2048]:
                    continue
                text = raw_bytes.decode("utf-8", errors="replace")
                lang = art["sf_language"] or detect_language(rel_path, text) or ""

                candidates.extend(
                    self._scan_text_artifact(
                        text=text,
                        language=lang,
                        rel_path=rel_path,
                        artifact_id=art["id"],
                        source_file_id=art["sf_id"],
                    )
                )

            # 2. Structural IDOR / BOLA & Missing Auth Middleware checks on discovered endpoints
            candidates.extend(self._scan_endpoint_patterns(project_id, version_id))

            # 3. Live-captured observed_requests metadata checks (debug endpoints, insecure headers/cookies)
            candidates.extend(self._scan_observed_metadata(version_id))

            # 4. Optional Semgrep hook
            semgrep_count = 0
            if use_semgrep and self.semgrep.is_available():
                version_root = self.storage.get_version_root(project_id, version_id)
                source_dir = version_root / "source"
                for sg in self.semgrep.scan_directory(source_dir):
                    semgrep_count += 1
                    sg_path = str(sg.get("path", ""))
                    sg_rule = str(sg.get("check_id", "semgrep.rule"))
                    sg_line = int(sg.get("start", {}).get("line", 1))
                    sg_msg = str(sg.get("extra", {}).get("message", "Semgrep finding"))
                    candidates.append(
                        _CandidateFinding(
                            rule_id=sg_rule,
                            title=sg_rule.split(".")[-1].replace("-", " ").title(),
                            category=FindingCategory.OTHER.value,
                            severity=FindingSeverity.MEDIUM.value,
                            confidence=FindingConfidence.MEDIUM.value,
                            detector="semgrep",
                            description=sg_msg,
                            impact="Flagged by optional Semgrep ruleset.",
                            remediation="Review and remediate the flagged pattern.",
                            target_key=sg_path,
                            line_start=sg_line,
                            line_end=int(sg.get("end", {}).get("line", sg_line)),
                            evidence_type=EvidenceKind.TOOL_OUTPUT.value,
                            evidence_summary=sg_msg,
                            raw_snippet=sg_msg,
                        )
                    )

            # Deduplicate & persist findings with audit-note/status preservation
            created_count = 0
            updated_count = 0
            now = utc_now_iso()

            with self.db.write_transaction() as conn:
                for cand in candidates:
                    fkey = _compute_finding_key(cand.rule_id, cand.target_key, cand.line_start)
                    existing = conn.execute(
                        """
                        SELECT id, status, verification_notes, resolved_at
                        FROM findings
                        WHERE project_version_id = ? AND finding_key = ?
                        """,
                        (version_id, fkey),
                    ).fetchone()

                    if existing is None:
                        finding_id = str(uuid.uuid4())
                        conn.execute(
                            """
                            INSERT INTO findings (
                                id, project_id, project_version_id, analysis_run_id,
                                finding_key, title, category, severity, confidence,
                                status, detector, rule_id, description, impact, remediation,
                                first_seen_at, last_seen_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                finding_id,
                                project_id,
                                version_id,
                                run_id,
                                fkey,
                                cand.title,
                                cand.category,
                                cand.severity,
                                cand.confidence,
                                FindingStatus.NEW.value,
                                cand.detector,
                                cand.rule_id,
                                str(redact_secrets(cand.description)),
                                cand.impact,
                                cand.remediation,
                                now,
                                now,
                            ),
                        )
                        created_count += 1
                    else:
                        finding_id = existing["id"]
                        # Preserve user status, verification_notes, resolved_at, and audit_notes!
                        conn.execute(
                            """
                            UPDATE findings
                            SET analysis_run_id = ?,
                                last_seen_at = ?,
                                description = ?,
                                severity = ?,
                                confidence = ?
                            WHERE id = ?
                            """,
                            (
                                run_id,
                                now,
                                str(redact_secrets(cand.description)),
                                cand.severity,
                                cand.confidence,
                                finding_id,
                            ),
                        )
                        updated_count += 1

                    # Attach evidence if not already linked for this finding & line
                    safe_summary, red_status = _make_evidence_row_values(
                        cand.raw_snippet or cand.evidence_summary,
                        cand.evidence_summary or cand.target_key,
                    )
                    ev_hash = hashlib.sha256(safe_summary.encode("utf-8")).hexdigest()
                    existing_ev = conn.execute(
                        """
                        SELECT e.id
                        FROM evidence e
                        JOIN finding_evidence fe ON fe.evidence_id = e.id
                        WHERE fe.finding_id = ? AND e.content_hash = ?
                        """,
                        (finding_id, ev_hash),
                    ).fetchone()
                    if existing_ev is None:
                        ev_id = str(uuid.uuid4())
                        conn.execute(
                            """
                            INSERT INTO evidence (
                                id, project_id, project_version_id, evidence_type,
                                artifact_id, source_file_id, line_start, line_end,
                                summary, content_path, content_hash, redaction_status, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ev_id,
                                project_id,
                                version_id,
                                cand.evidence_type,
                                cand.artifact_id,
                                cand.source_file_id,
                                cand.line_start,
                                cand.line_end,
                                safe_summary,
                                cand.target_key,
                                ev_hash,
                                red_status,
                                now,
                            ),
                        )
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO finding_evidence (
                                finding_id, evidence_id, relationship_note
                            ) VALUES (?, ?, 'primary_evidence')
                            """,
                            (finding_id, ev_id),
                        )

                    self.fts.upsert_entry(
                        conn,
                        project_version_id=version_id,
                        entity_type="finding",
                        entity_id=finding_id,
                        path_or_route=cand.category,
                        symbol_or_title=cand.title,
                        excerpt=str(redact_secrets(cand.description)),
                    )

            summary = {
                "findings_created": created_count,
                "findings_updated": updated_count,
                "total_candidates": len(candidates),
                "semgrep_used": semgrep_count > 0,
            }
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE analysis_runs
                    SET status = ?, finished_at = ?, summary_json = ?
                    WHERE id = ?
                    """,
                    (RunStatus.COMPLETED.value, utc_now_iso(), json.dumps(summary), run_id),
                )
            return {"status": "completed", "analysis_run_id": run_id, **summary}
        except Exception as exc:
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE analysis_runs
                    SET status = ?, finished_at = ?, error_message = ?
                    WHERE id = ?
                    """,
                    (RunStatus.FAILED.value, utc_now_iso(), str(redact_secrets(str(exc))), run_id),
                )
            raise

    def _strip_comments_preserve_lines(self, text: str, language: str) -> str:
        """Replace comments with spaces while preserving line numbers and string literals."""
        if language == "python":
            return re.sub(r"(?m)#[^\n]*", "", text)
        out = list(text)
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch in {"'", '"', "`"}:
                quote = ch
                i += 1
                escaped = False
                while i < n:
                    c = text[i]
                    if escaped:
                        escaped = False
                    elif c == "\\":
                        escaped = True
                    elif c == quote:
                        i += 1
                        break
                    i += 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    out[i] = " "
                    i += 1
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                out[i] = " "
                out[i + 1] = " "
                i += 2
                while i < n - 1 and not (text[i] == "*" and text[i + 1] == "/"):
                    if text[i] != "\n":
                        out[i] = " "
                    i += 1
                if i < n - 1:
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                else:
                    i = n
                continue
            i += 1
        return "".join(out)

    def _scan_text_artifact(
        self,
        *,
        text: str,
        language: str,
        rel_path: str,
        artifact_id: str,
        source_file_id: str | None,
    ) -> list[_CandidateFinding]:
        findings: list[_CandidateFinding] = []
        lines = text.splitlines()
        emitted_rule_lines: set[tuple[str, int]] = set()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                continue
            for rule in _STATIC_RULES:
                if language and language not in rule.languages:
                    continue
                if rule.pattern.search(line):
                    if rule.negative_pattern and rule.negative_pattern.search(line):
                        continue
                    emitted_rule_lines.add((rule.rule_id, idx))
                    findings.append(
                        _CandidateFinding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            detector="phoenix_static",
                            description=rule.description,
                            impact=rule.impact,
                            remediation=rule.remediation,
                            target_key=rel_path,
                            artifact_id=artifact_id,
                            source_file_id=source_file_id,
                            line_start=idx,
                            line_end=idx,
                            evidence_type=EvidenceKind.CODE_SNIPPET.value,
                            evidence_summary=f"{rel_path}:{idx}",
                            raw_snippet=stripped,
                        )
                    )

        clean_text = self._strip_comments_preserve_lines(text, language)

        # Multi-line SQL concatenation across collapsed non-comment windows
        if language in {"javascript", "typescript", "python", "php", "java"}:
            ml_sqli_re = re.compile(
                r"""(?:execute|query|raw|cursor\.execute|db\.query|pool\.query|mysqli_query)\s*\(\s*(?:'(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*'|"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*")(?:\s*\+\s*(?:'[^']*'|"[^"]*"))*\s*\+\s*[A-Za-z_$]""",
                re.IGNORECASE,
            )
            for m in ml_sqli_re.finditer(clean_text):
                ln = clean_text[: m.start()].count("\n") + 1
                end_ln = clean_text[: m.end()].count("\n") + 1
                if ("phoenix.injection.sqli_concat", ln) in emitted_rule_lines:
                    continue
                emitted_rule_lines.add(("phoenix.injection.sqli_concat", ln))
                findings.append(
                    _CandidateFinding(
                        rule_id="phoenix.injection.sqli_concat",
                        title="Potential SQL Injection via Dynamic Query Construction",
                        category=FindingCategory.INJECTION.value,
                        severity=FindingSeverity.HIGH.value,
                        confidence=FindingConfidence.HIGH.value,
                        detector="phoenix_static",
                        description="SQL statement appears to be constructed across lines using string concatenation with dynamic input.",
                        impact="Attackers may manipulate SQL syntax to read, modify, or delete database records.",
                        remediation="Use parameterized queries / prepared statements with bound parameters.",
                        target_key=rel_path,
                        artifact_id=artifact_id,
                        source_file_id=source_file_id,
                        line_start=ln,
                        line_end=end_ln,
                        evidence_type=EvidenceKind.CODE_SNIPPET.value,
                        evidence_summary=f"{rel_path}:{ln}",
                        raw_snippet=lines[ln - 1].strip() if ln - 1 < len(lines) else "",
                    )
                )

        # Multi-line IDOR/BOLA check for server route handlers accessing user/account/order IDs directly
        if language in {"javascript", "typescript", "python"}:
            findings.extend(
                self._scan_idor_in_file(
                    text=text,
                    lines=lines,
                    language=language,
                    rel_path=rel_path,
                    artifact_id=artifact_id,
                    source_file_id=source_file_id,
                )
            )
            # Multi-line fetch/axios checkout/body price trust across collapsed non-comment windows
            for m in re.finditer(
                r"""(?:fetch|axios\.(?:post|put|patch))\s*\([^;]{0,300}?(?:\bbody\s*:|\bJSON\.stringify\s*\()[\s\S]{0,220}?\b(?:unitPrice|discountPercent|discount_percent|price|total)\s*:""",
                clean_text,
                re.IGNORECASE,
            ):
                ln = clean_text[: m.start()].count("\n") + 1
                end_ln = clean_text[: m.end()].count("\n") + 1
                if ("phoenix.logic.client_price_trust", ln) in emitted_rule_lines:
                    continue
                emitted_rule_lines.add(("phoenix.logic.client_price_trust", ln))
                findings.append(
                    _CandidateFinding(
                        rule_id="phoenix.logic.client_price_trust",
                        title="Business-Logic Weak Point: Client-Supplied Price / Discount in Checkout Request",
                        category=FindingCategory.OTHER.value,
                        severity=FindingSeverity.HIGH.value,
                        confidence=FindingConfidence.MEDIUM.value,
                        detector="phoenix_static",
                        description="Client-side request payload transmits price / unitPrice / discountPercent fields; verify server does not trust them.",
                        impact="Tampering with request payload could alter order pricing or discounts.",
                        remediation="Ignore client-supplied pricing fields and calculate order totals server-side.",
                        target_key=rel_path,
                        artifact_id=artifact_id,
                        source_file_id=source_file_id,
                        line_start=ln,
                        line_end=end_ln,
                        evidence_type=EvidenceKind.CODE_SNIPPET.value,
                        evidence_summary=f"{rel_path}:{ln}",
                        raw_snippet=lines[ln - 1].strip() if ln - 1 < len(lines) else "",
                    )
                )

            # Client-side IDOR/BOLA fetch pattern (e.g., /api/users/42/profile or /api/users/${id})
            for m in re.finditer(
                r"""(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*['"`]([^'"`]*/(?:users|accounts|orders|invoices|profiles)/\d+[^'"`]*|[^'"`]*/(?:users|accounts|orders|invoices|profiles)/\$\{[^}]+\}[^'"`]*)['"`]""",
                text,
                re.IGNORECASE,
            ):
                ln = text[: m.start()].count("\n") + 1
                findings.append(
                    _CandidateFinding(
                        rule_id="phoenix.idor.client_object_ref_pattern",
                        title=f"Potential IDOR/BOLA Object Reference Pattern ({m.group(1)})",
                        category=FindingCategory.IDOR_BOLA.value,
                        severity=FindingSeverity.MEDIUM.value,
                        confidence=FindingConfidence.LOW.value,
                        detector="phoenix_static",
                        description=f"Client code references direct object identifier in API call {m.group(1)}; verify server enforces object ownership.",
                        impact="If authorization checks are missing server-side, attackers can enumerate or access other users' records.",
                        remediation="Enforce server-side object ownership checks bound to the authenticated session.",
                        target_key=rel_path,
                        artifact_id=artifact_id,
                        source_file_id=source_file_id,
                        line_start=ln,
                        line_end=ln,
                        evidence_type=EvidenceKind.CODE_SNIPPET.value,
                        evidence_summary=f"{rel_path}:{ln}",
                        raw_snippet=lines[ln - 1].strip() if ln - 1 < len(lines) else "",
                    )
                )

        return findings

    def _scan_idor_in_file(
        self,
        *,
        text: str,
        lines: list[str],
        language: str,
        rel_path: str,
        artifact_id: str,
        source_file_id: str | None,
    ) -> list[_CandidateFinding]:
        out: list[_CandidateFinding] = []
        if language in {"javascript", "typescript"}:
            pattern = re.compile(
                r"""\.(?:get|post|put|delete|patch)\s*\(\s*['"][^'"]*:(?:id|userId|accountId|orderId)[^'"]*['"][\s\S]{0,400}?(?:req\.params\.(?:id|userId|accountId|orderId)|findById|findByPk|WHERE\s+id\s*=)"""
            )
            ownership_rx = re.compile(r"""req\.user\.(?:id|_id|userId)|ownership|belongsTo|current_user\.id""")
        else:
            pattern = re.compile(
                r"""@(?:app|bp|router)\.(?:route|get|post|put|delete)\s*\(\s*['"][^'"]*<(?:int:)?(?:id|user_id|account_id|order_id)>[^'"]*['"][\s\S]{0,400}?(?:query\.get|WHERE\s+id\s*=|SELECT\b)"""
            )
            ownership_rx = re.compile(r"""current_user\.id|session\[['"]user_id['"]\]|owner_id""")

        for m in pattern.finditer(text):
            snippet = m.group(0)
            if ownership_rx.search(snippet):
                continue
            ln = text[: m.start()].count("\n") + 1
            out.append(
                _CandidateFinding(
                    rule_id="phoenix.idor.missing_ownership_check",
                    title="Potential IDOR / BOLA: Direct Object Lookup Without Ownership Check",
                    category=FindingCategory.IDOR_BOLA.value,
                    severity=FindingSeverity.HIGH.value,
                    confidence=FindingConfidence.MEDIUM.value,
                    detector="phoenix_static",
                    description="Endpoint uses a route path identifier for database lookup without an apparent ownership/tenant check.",
                    impact="Authenticated users may read or modify another user's resource by changing the ID.",
                    remediation="Scope queries to the authenticated user/tenant ID and verify ownership before returning or mutating data.",
                    target_key=rel_path,
                    artifact_id=artifact_id,
                    source_file_id=source_file_id,
                    line_start=ln,
                    line_end=min(len(lines), ln + 6),
                    evidence_type=EvidenceKind.CODE_SNIPPET.value,
                    evidence_summary=f"{rel_path}:{ln}",
                    raw_snippet=lines[ln - 1].strip() if ln - 1 < len(lines) else "",
                )
            )
        return out

    def _scan_endpoint_patterns(self, project_id: str, version_id: str) -> list[_CandidateFinding]:
        """Flag missing auth middleware on privileged/mutation framework routes when siblings require auth."""
        out: list[_CandidateFinding] = []
        ep_rows = self.db.fetch_all(
            """
            SELECT ae.*, eo.source_artifact_id, eo.source_line_start, eo.source_line_end, a.relative_path
            FROM api_endpoints ae
            LEFT JOIN endpoint_observations eo ON eo.endpoint_id = ae.id AND eo.source_artifact_id IS NOT NULL
            LEFT JOIN artifacts a ON a.id = eo.source_artifact_id
            WHERE ae.project_version_id = ?
              AND ae.discovery_source = 'framework_route'
            """,
            (version_id,),
        )
        has_any_auth_ep = any(r["auth_indicator"] == IndicatorState.PRESENT.value for r in ep_rows)
        if not has_any_auth_ep:
            return out

        for r in ep_rows:
            if r["auth_indicator"] != IndicatorState.ABSENT.value:
                continue
            path_low = r["path_pattern"].lower()
            if any(k in path_low for k in ("/admin", "/delete", "/users", "/orders", "/internal")):
                rel_path = r["relative_path"] or r["path_pattern"]
                ln = r["source_line_start"] or 1
                out.append(
                    _CandidateFinding(
                        rule_id="phoenix.access_control.missing_auth_middleware",
                        title=f"Missing Authentication Middleware on {r['http_method']} {r['path_pattern']}",
                        category=FindingCategory.ACCESS_CONTROL.value,
                        severity=FindingSeverity.HIGH.value,
                        confidence=FindingConfidence.HIGH.value,
                        detector="phoenix_static",
                        description=(
                            f"Framework route {r['http_method']} {r['path_pattern']} lacks authentication/authorization "
                            f"middleware while sibling endpoints enforce authentication."
                        ),
                        impact="Unauthenticated callers may invoke privileged or sensitive functionality.",
                        remediation="Attach authentication and role-based authorization middleware to this route.",
                        target_key=f"{r['http_method']} {r['path_pattern']}",
                        artifact_id=r["source_artifact_id"],
                        line_start=ln,
                        line_end=r["source_line_end"] or ln,
                        evidence_type=EvidenceKind.SOURCE_LOCATION.value,
                        evidence_summary=f"{rel_path}:{ln} ({r['http_method']} {r['path_pattern']})",
                        raw_snippet=f"{r['http_method']} {r['path_pattern']} auth_indicator=absent",
                    )
                )
        return out

    def _scan_observed_metadata(self, version_id: str) -> list[_CandidateFinding]:
        """Inspect live-captured observed_requests metadata for debug endpoints or insecure headers."""
        out: list[_CandidateFinding] = []
        rows = self.db.fetch_all(
            """
            SELECT * FROM observed_requests
            WHERE project_version_id = ? AND was_blocked_by_scope = 0
            ORDER BY observed_at ASC
            """,
            (version_id,),
        )
        seen_paths: set[str] = set()
        for r in rows:
            parsed = urlsplit(r["url"])
            path = parsed.path or "/"
            status = r["response_status"]
            if ("/debug" in path.lower()) and status == 200 and path not in seen_paths:
                seen_paths.add(path)
                out.append(
                    _CandidateFinding(
                        rule_id="phoenix.live.debug_endpoint_exposed",
                        title=f"Unauthenticated Debug Endpoint Accessible ({r['http_method']} {path})",
                        category=FindingCategory.INFORMATION_EXPOSURE.value,
                        severity=FindingSeverity.MEDIUM.value,
                        confidence=FindingConfidence.HIGH.value,
                        detector="phoenix_static",
                        description=f"Observed HTTP 200 response from debug endpoint {path} during passive capture.",
                        impact="Debug endpoints frequently disclose internal configuration, environment, or state.",
                        remediation="Disable or restrict debug endpoints behind strong authentication and network controls.",
                        target_key=f"{r['http_method']} {path}",
                        line_start=1,
                        line_end=1,
                        evidence_type=EvidenceKind.RESPONSE_METADATA.value,
                        evidence_summary=f"{r['http_method']} {path} -> HTTP {status}",
                        raw_snippet=f"{r['http_method']} {path} status={status}",
                    )
                )
            if r["sensitive_data_status"] == "redacted" and path not in seen_paths and status == 200:
                headers_raw = r["request_headers_redacted_json"] or ""
                if "x-debug" in headers_raw.lower():
                    seen_paths.add(f"hdr:{path}")
                    out.append(
                        _CandidateFinding(
                            rule_id="phoenix.live.sensitive_debug_header",
                            title=f"Sensitive Debug Header Observed on {path}",
                            category=FindingCategory.INFORMATION_EXPOSURE.value,
                            severity=FindingSeverity.LOW.value,
                            confidence=FindingConfidence.MEDIUM.value,
                            detector="phoenix_static",
                            description=f"Debug authentication/diagnostic header observed on {path} (values redacted).",
                            impact="Debug headers may indicate bypasses or leak diagnostic tokens.",
                            remediation="Remove debug headers from production responses and requests.",
                            target_key=f"hdr:{path}",
                            line_start=1,
                            line_end=1,
                            evidence_type=EvidenceKind.REQUEST_METADATA.value,
                            evidence_summary=f"Redacted debug header metadata on {path}",
                            raw_snippet=headers_raw[:250],
                        )
                    )
        return out

    def create_manual_finding(
        self,
        project_id: str,
        version_id: str,
        *,
        title: str,
        category: str,
        severity: str,
        confidence: str,
        description: str | None = None,
        impact: str | None = None,
        remediation: str | None = None,
        artifact_id: str | None = None,
        line_start: int | None = None,
        line_end: int | None = None,
    ) -> Finding:
        self.projects.get_version(project_id, version_id)
        cleaned_title = (title or "").strip()
        if not cleaned_title:
            raise ValidationError("Finding title must not be empty.")
        if category not in _VALID_CATEGORIES:
            raise ValidationError(f"Invalid category {category!r}.", details={"allowed": sorted(_VALID_CATEGORIES)})
        if severity not in _VALID_SEVERITIES:
            raise ValidationError(f"Invalid severity {severity!r}.", details={"allowed": sorted(_VALID_SEVERITIES)})
        if confidence not in _VALID_CONFIDENCES:
            raise ValidationError(f"Invalid confidence {confidence!r}.", details={"allowed": sorted(_VALID_CONFIDENCES)})

        if artifact_id is not None:
            art = self.db.fetch_one(
                "SELECT id, relative_path FROM artifacts WHERE id = ? AND project_version_id = ?",
                (artifact_id, version_id),
            )
            if art is None:
                raise NotFoundError(f"Artifact {artifact_id!r} was not found in version {version_id!r}.")
            rel_path = art["relative_path"]
        else:
            rel_path = None

        finding_id = str(uuid.uuid4())
        fkey = f"manual-{finding_id}"
        now = utc_now_iso()
        safe_desc = str(redact_secrets(description)) if description is not None else None

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO findings (
                    id, project_id, project_version_id, analysis_run_id,
                    finding_key, title, category, severity, confidence,
                    status, detector, rule_id, description, impact, remediation,
                    first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, 'manual', 'manual', ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    project_id,
                    version_id,
                    fkey,
                    cleaned_title,
                    category,
                    severity,
                    confidence,
                    FindingStatus.NEW.value,
                    safe_desc,
                    impact,
                    remediation,
                    now,
                    now,
                ),
            )
            if artifact_id is not None or line_start is not None:
                ev_id = str(uuid.uuid4())
                summary = f"Manual location: {rel_path or 'unspecified'}:{line_start or 1}"
                conn.execute(
                    """
                    INSERT INTO evidence (
                        id, project_id, project_version_id, evidence_type,
                        artifact_id, source_file_id, line_start, line_end,
                        summary, content_path, content_hash, redaction_status, created_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        ev_id,
                        project_id,
                        version_id,
                        EvidenceKind.MANUAL_NOTE.value,
                        artifact_id,
                        line_start,
                        line_end or line_start,
                        summary,
                        rel_path,
                        RedactionStatus.NOT_REQUIRED.value,
                        now,
                    ),
                )
                conn.execute(
                    "INSERT INTO finding_evidence (finding_id, evidence_id, relationship_note) VALUES (?, ?, 'manual_reference')",
                    (finding_id, ev_id),
                )
            self.fts.upsert_entry(
                conn,
                project_version_id=version_id,
                entity_type="finding",
                entity_id=finding_id,
                path_or_route=category,
                symbol_or_title=cleaned_title,
                excerpt=safe_desc or "",
            )

        return self.get_finding_detail(project_id, version_id, finding_id)

    def update_finding_status(
        self,
        finding_id: str,
        *,
        status: str,
        verification_notes: str | None = None,
    ) -> Finding:
        if status not in _VALID_STATUSES:
            raise ValidationError(f"Invalid finding status {status!r}.", details={"allowed": sorted(_VALID_STATUSES)})

        row = self.db.fetch_one("SELECT * FROM findings WHERE id = ?", (finding_id,))
        if row is None:
            raise NotFoundError(f"Finding {finding_id!r} was not found.")

        now = utc_now_iso()
        resolved_at = now if status == FindingStatus.RESOLVED.value else None
        safe_notes = str(redact_secrets(verification_notes)) if verification_notes is not None else row["verification_notes"]

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                UPDATE findings
                SET status = ?, verification_notes = ?, resolved_at = ?, last_seen_at = ?
                WHERE id = ?
                """,
                (status, safe_notes, resolved_at, now, finding_id),
            )

        return self.get_finding_detail(row["project_id"], row["project_version_id"], finding_id)

    def add_audit_note(
        self,
        finding_id: str,
        *,
        note_type: str,
        content: str,
    ) -> AuditNote:
        if note_type not in _VALID_NOTE_TYPES:
            raise ValidationError(f"Invalid note_type {note_type!r}.", details={"allowed": sorted(_VALID_NOTE_TYPES)})
        cleaned = (content or "").strip()
        if not cleaned:
            raise ValidationError("Audit note content must not be empty.")

        row = self.db.fetch_one("SELECT id FROM findings WHERE id = ?", (finding_id,))
        if row is None:
            raise NotFoundError(f"Finding {finding_id!r} was not found.")

        note_id = str(uuid.uuid4())
        now = utc_now_iso()
        safe_content = str(redact_secrets(cleaned))

        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO audit_notes (id, finding_id, note_type, content, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (note_id, finding_id, note_type, safe_content, now, now),
            )

        return AuditNote(
            id=note_id,
            finding_id=finding_id,
            note_type=note_type,
            content=safe_content,
            created_at=now,
            updated_at=now,
        )

    def list_findings(
        self,
        project_id: str,
        version_id: str,
        *,
        status: str | None = None,
        category: str | None = None,
        severity: str | None = None,
    ) -> list[Finding]:
        self.projects.get_version(project_id, version_id)
        clauses = ["project_id = ?", "project_version_id = ?"]
        params: list[Any] = [project_id, version_id]
        if status:
            clauses.append("status = ?")
            params.append(status)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)

        rows = self.db.fetch_all(
            f"SELECT * FROM findings WHERE {' AND '.join(clauses)}",
            tuple(params),
        )
        findings = [self._hydrate_finding(r) for r in rows]
        findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.title))
        return findings

    def get_finding_detail(self, project_id: str, version_id: str, finding_id: str) -> Finding:
        self.projects.get_version(project_id, version_id)
        row = self.db.fetch_one(
            """
            SELECT * FROM findings
            WHERE id = ? AND project_id = ? AND project_version_id = ?
            """,
            (finding_id, project_id, version_id),
        )
        if row is None:
            raise NotFoundError(f"Finding {finding_id!r} was not found in version {version_id!r}.")
        return self._hydrate_finding(row)

    def _hydrate_finding(self, row: Any) -> Finding:
        fid = row["id"]
        ev_rows = self.db.fetch_all(
            """
            SELECT e.*
            FROM evidence e
            JOIN finding_evidence fe ON fe.evidence_id = e.id
            WHERE fe.finding_id = ?
            ORDER BY e.created_at ASC
            """,
            (fid,),
        )
        note_rows = self.db.fetch_all(
            "SELECT * FROM audit_notes WHERE finding_id = ? ORDER BY created_at ASC",
            (fid,),
        )
        evidence_list = [
            Evidence(
                id=er["id"],
                project_id=er["project_id"],
                project_version_id=er["project_version_id"],
                evidence_type=er["evidence_type"],
                summary=er["summary"],
                redaction_status=er["redaction_status"],
                created_at=er["created_at"],
                artifact_id=er["artifact_id"],
                source_file_id=er["source_file_id"],
                line_start=er["line_start"],
                line_end=er["line_end"],
                content_path=er["content_path"],
                content_hash=er["content_hash"],
            )
            for er in ev_rows
        ]
        notes_list = [
            AuditNote(
                id=nr["id"],
                finding_id=nr["finding_id"],
                note_type=nr["note_type"],
                content=nr["content"],
                created_at=nr["created_at"],
                updated_at=nr["updated_at"],
            )
            for nr in note_rows
        ]
        return Finding(
            id=row["id"],
            project_id=row["project_id"],
            project_version_id=row["project_version_id"],
            analysis_run_id=row["analysis_run_id"],
            finding_key=row["finding_key"],
            title=row["title"],
            category=row["category"],
            severity=row["severity"],
            confidence=row["confidence"],
            status=row["status"],
            detector=row["detector"],
            rule_id=row["rule_id"],
            description=row["description"],
            impact=row["impact"],
            remediation=row["remediation"],
            verification_notes=row["verification_notes"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            resolved_at=row["resolved_at"],
            evidence=evidence_list,
            notes=notes_list,
        )
