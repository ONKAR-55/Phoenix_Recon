"""Dependency Analysis Service: manifest/lockfile parsing, local advisory KB, optional OSV API & osv-scanner hook."""

from __future__ import annotations

import json
import os
import re
import tomllib
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from backend.application.projects import ProjectService
from backend.application.tasks import CancellationToken, TaskContext
from backend.core.security import redact_secrets
from backend.domain.enums import (
    AdvisoryFreshness,
    Directness,
    InventoryStatus,
    RunStatus,
)
from backend.domain.models import Dependency, DependencyAdvisory
from backend.infrastructure.db import DatabaseManager, utc_now_iso
from backend.infrastructure.storage import StorageManager
from backend.infrastructure.subprocess_manager import SubprocessManager

DEPENDENCY_TOOL_VERSION = "1.0.0"
ADVISORY_KB_VERSION = "2026.12.1"
_FRESHNESS_TTL = timedelta(hours=24)

_MANIFEST_BASENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "requirements.txt",
        "pyproject.toml",
        "pom.xml",
        "composer.json",
        "composer.lock",
    }
)


@dataclass(frozen=True, slots=True)
class _AdvisoryRule:
    ecosystem: str
    package_name: str
    advisory_id: str
    fixed_version: str
    affected_range: str
    severity: str
    summary: str
    reference_url: str


_LOCAL_ADVISORIES: tuple[_AdvisoryRule, ...] = (
    # npm
    _AdvisoryRule(
        ecosystem="npm",
        package_name="lodash",
        advisory_id="GHSA-35jh-r3h4-6jhm",
        fixed_version="4.17.21",
        affected_range="<4.17.21",
        severity="high",
        summary="Command injection and prototype pollution vulnerabilities in lodash prior to 4.17.21.",
        reference_url="https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm",
    ),
    _AdvisoryRule(
        ecosystem="npm",
        package_name="jsonwebtoken",
        advisory_id="GHSA-27h2-hvpr-p74q",
        fixed_version="9.0.0",
        affected_range="<9.0.0",
        severity="high",
        summary="Improper signature validation / insecure key handling in jsonwebtoken < 9.0.0.",
        reference_url="https://osv.dev/vulnerability/GHSA-27h2-hvpr-p74q",
    ),
    _AdvisoryRule(
        ecosystem="npm",
        package_name="express",
        advisory_id="GHSA-rv95-896h-c2vc",
        fixed_version="4.19.2",
        affected_range="<4.19.2",
        severity="medium",
        summary="Open redirect vulnerability in Express response.redirect/location prior to 4.19.2.",
        reference_url="https://osv.dev/vulnerability/GHSA-rv95-896h-c2vc",
    ),
    _AdvisoryRule(
        ecosystem="npm",
        package_name="minimist",
        advisory_id="GHSA-xvch-5gv4-984h",
        fixed_version="1.2.6",
        affected_range="<1.2.6",
        severity="critical",
        summary="Prototype pollution in minimist prior to 1.2.6.",
        reference_url="https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h",
    ),
    _AdvisoryRule(
        ecosystem="npm",
        package_name="axios",
        advisory_id="GHSA-wf5p-g6vw-rhxx",
        fixed_version="1.6.0",
        affected_range="<1.6.0",
        severity="medium",
        summary="CSRF / XSRF-TOKEN leakage across hosts in axios < 1.6.0.",
        reference_url="https://osv.dev/vulnerability/GHSA-wf5p-g6vw-rhxx",
    ),
    # pypi
    _AdvisoryRule(
        ecosystem="pypi",
        package_name="flask",
        advisory_id="GHSA-m2qf-hxjv-5gpq",
        fixed_version="2.3.2",
        affected_range="<2.3.2",
        severity="high",
        summary="Possible disclosure of permanent session cookie due to missing Vary: Cookie header in Flask < 2.3.2.",
        reference_url="https://osv.dev/vulnerability/GHSA-m2qf-hxjv-5gpq",
    ),
    _AdvisoryRule(
        ecosystem="pypi",
        package_name="werkzeug",
        advisory_id="GHSA-2g68-c3qc-8985",
        fixed_version="3.0.3",
        affected_range="<3.0.3",
        severity="high",
        summary="Path traversal / remote execution via debugger in Werkzeug < 3.0.3.",
        reference_url="https://osv.dev/vulnerability/GHSA-2g68-c3qc-8985",
    ),
    _AdvisoryRule(
        ecosystem="pypi",
        package_name="requests",
        advisory_id="GHSA-9wx4-h78v-vm56",
        fixed_version="2.32.0",
        affected_range="<2.32.0",
        severity="medium",
        summary="Requests subsequent redirects may leak Proxy-Authorization or verify flags prior to 2.32.0.",
        reference_url="https://osv.dev/vulnerability/GHSA-9wx4-h78v-vm56",
    ),
    _AdvisoryRule(
        ecosystem="pypi",
        package_name="pyyaml",
        advisory_id="GHSA-8q59-q68h-6hv4",
        fixed_version="5.4",
        affected_range="<5.4",
        severity="critical",
        summary="Arbitrary code execution in PyYAML full_load / load prior to 5.4.",
        reference_url="https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4",
    ),
    _AdvisoryRule(
        ecosystem="pypi",
        package_name="django",
        advisory_id="GHSA-f3fp-gc8g-vw66",
        fixed_version="4.2.11",
        affected_range="<4.2.11",
        severity="high",
        summary="Regular expression denial of service and SQL injection risks in Django < 4.2.11.",
        reference_url="https://osv.dev/vulnerability/GHSA-f3fp-gc8g-vw66",
    ),
    _AdvisoryRule(
        ecosystem="pypi",
        package_name="jinja2",
        advisory_id="GHSA-h75v-3vvj-5mfj",
        fixed_version="3.1.4",
        affected_range="<3.1.4",
        severity="medium",
        summary="HTML attribute injection via xmlattr filter in Jinja2 < 3.1.4.",
        reference_url="https://osv.dev/vulnerability/GHSA-h75v-3vvj-5mfj",
    ),
    _AdvisoryRule(
        ecosystem="pypi",
        package_name="urllib3",
        advisory_id="GHSA-34jh-p97f-mpxf",
        fixed_version="2.2.2",
        affected_range="<2.2.2",
        severity="medium",
        summary="Proxy-Authorization header not stripped on cross-origin redirects in urllib3 < 2.2.2.",
        reference_url="https://osv.dev/vulnerability/GHSA-34jh-p97f-mpxf",
    ),
    # maven
    _AdvisoryRule(
        ecosystem="maven",
        package_name="org.apache.logging.log4j:log4j-core",
        advisory_id="GHSA-jfh8-c2jp-5v3q",
        fixed_version="2.17.1",
        affected_range="<2.17.1",
        severity="critical",
        summary="Remote code execution (Log4Shell) in Apache Log4j2 prior to 2.17.1.",
        reference_url="https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q",
    ),
    _AdvisoryRule(
        ecosystem="maven",
        package_name="com.fasterxml.jackson.core:jackson-databind",
        advisory_id="GHSA-jjjh-jjxp-wpff",
        fixed_version="2.15.0",
        affected_range="<2.15.0",
        severity="high",
        summary="Deserialization / DoS vulnerabilities in jackson-databind prior to 2.15.0.",
        reference_url="https://osv.dev/vulnerability/GHSA-jjjh-jjxp-wpff",
    ),
    # composer
    _AdvisoryRule(
        ecosystem="composer",
        package_name="guzzlehttp/guzzle",
        advisory_id="GHSA-cwmx-hcrq-mhc3",
        fixed_version="7.8.0",
        affected_range="<7.8.0",
        severity="medium",
        summary="Improper header stripping on cross-domain redirects in guzzlehttp/guzzle < 7.8.0.",
        reference_url="https://osv.dev/vulnerability/GHSA-cwmx-hcrq-mhc3",
    ),
    _AdvisoryRule(
        ecosystem="composer",
        package_name="symfony/http-kernel",
        advisory_id="GHSA-8h7g-m3f2-286w",
        fixed_version="6.4.0",
        affected_range="<6.4.0",
        severity="high",
        summary="Access control / cache poisoning issue in symfony/http-kernel < 6.4.0.",
        reference_url="https://osv.dev/vulnerability/GHSA-8h7g-m3f2-286w",
    ),
)


@dataclass(slots=True)
class _ParsedDependency:
    ecosystem: str
    package_name: str
    version: str | None
    requested_version: str | None
    directness: str
    manifest_artifact_id: str
    package_manager: str
    is_dev_dependency: int
    license_expression: str | None
    inventory_status: str


class OsvScannerAdapter:
    """Optional osv-scanner CLI adapter via SubprocessManager when installed on PATH."""

    def __init__(self, subprocess_manager: SubprocessManager | None = None) -> None:
        self.subprocess = subprocess_manager or SubprocessManager()

    def is_available(self) -> bool:
        return self.subprocess.is_available("osv-scanner")

    def scan_directory(self, source_dir: Path) -> list[dict[str, Any]]:
        if not self.is_available():
            return []
        res = self.subprocess.run(
            "osv-scanner",
            ["--format", "json", "-r", str(source_dir)],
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


def _extract_concrete_version(raw_spec: str | None) -> tuple[str | None, str]:
    """Extract comparable version string and inventory_status from a version specifier."""
    if not raw_spec:
        return None, InventoryStatus.UNRESOLVED.value
    cleaned = raw_spec.strip()
    if not cleaned or cleaned in {"*", "latest", "workspace:*"}:
        return None, InventoryStatus.UNRESOLVED.value
    if cleaned.startswith(("git+", "http://", "https://", "file:", "link:")):
        return None, InventoryStatus.UNRESOLVED.value

    m = re.search(r"(\d+(?:\.\d+){1,3}(?:[-.][A-Za-z0-9]+)?)", cleaned)
    if not m:
        return None, InventoryStatus.UNRESOLVED.value
    ver = m.group(1)
    is_exact = bool(re.match(r"^[v=]?\s*\d+(?:\.\d+){1,3}$", cleaned) or cleaned.startswith("=="))
    status = InventoryStatus.RESOLVED.value if is_exact else InventoryStatus.PARTIAL.value
    return ver, status


def _version_tuple(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", ver.split("-", 1)[0].split("+", 1)[0])
    return tuple(int(n) for n in nums[:4]) if nums else (0,)


def _is_version_less_than(candidate: str, fixed_version: str) -> bool:
    c_tup = _version_tuple(candidate)
    f_tup = _version_tuple(fixed_version)
    max_len = max(len(c_tup), len(f_tup))
    c_pad = c_tup + (0,) * (max_len - len(c_tup))
    f_pad = f_tup + (0,) * (max_len - len(f_tup))
    return c_pad < f_pad


class DependencyAnalysisService:
    """Parses package manifests/lockfiles and checks local + optional OSV advisories."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: StorageManager,
        *,
        project_service: ProjectService | None = None,
        subprocess_manager: SubprocessManager | None = None,
        online_advisories: bool | None = None,
    ) -> None:
        self.db = db
        self.storage = storage
        self.projects = project_service or ProjectService(db, storage)
        self.osv_scanner = OsvScannerAdapter(subprocess_manager)
        if online_advisories is None:
            self.online_advisories = os.environ.get("PHOENIX_ONLINE_ADVISORIES", "0").strip() == "1"
        else:
            self.online_advisories = bool(online_advisories)

    def _freshness_file(self, project_id: str, version_id: str) -> Path:
        return self.storage.resolve_version_path(
            project_id, version_id, "derived/parsed/dependency_freshness.json"
        )

    def analyze_dependencies(
        self,
        project_id: str,
        version_id: str,
        *,
        online_advisories: bool | None = None,
        token: CancellationToken | None = None,
        task_ctx: TaskContext | None = None,
    ) -> dict[str, Any]:
        """Parse manifests/lockfiles and populate dependencies + dependency_advisories."""
        self.projects.get_version(project_id, version_id)
        use_online = self.online_advisories if online_advisories is None else bool(online_advisories)

        run_id = str(uuid.uuid4())
        started_at = utc_now_iso()
        with self.db.write_transaction() as conn:
            conn.execute(
                """
                INSERT INTO analysis_runs (
                    id, project_id, project_version_id, analysis_type, tool_name,
                    tool_version, ruleset_version, status, started_at
                ) VALUES (?, ?, ?, 'dependency', 'phoenix_deps', ?, ?, ?, ?)
                """,
                (
                    run_id,
                    project_id,
                    version_id,
                    DEPENDENCY_TOOL_VERSION,
                    ADVISORY_KB_VERSION,
                    RunStatus.RUNNING.value,
                    started_at,
                ),
            )

        try:
            art_rows = self.db.fetch_all(
                """
                SELECT * FROM artifacts
                WHERE project_id = ?
                  AND project_version_id = ?
                  AND is_excluded_from_analysis = 0
                  AND relative_path IS NOT NULL
                ORDER BY relative_path ASC
                """,
                (project_id, version_id),
            )

            parsed_deps: list[_ParsedDependency] = []
            manifests_scanned = 0
            for art in art_rows:
                if token:
                    token.raise_if_cancelled()
                rel_path = art["relative_path"]
                fname = Path(rel_path).name.lower()
                if fname not in _MANIFEST_BASENAMES:
                    continue
                fpath = self.storage.resolve_version_path(project_id, version_id, rel_path)
                if not fpath.is_file():
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
                manifests_scanned += 1
                parsed_deps.extend(self._parse_manifest(fname, text, art["id"]))

            # Deduplicate dependencies prioritizing lockfile exact versions over package.json/composer.json
            dedup: dict[tuple[str, str, str], _ParsedDependency] = {}
            by_eco_pkg: dict[tuple[str, str], _ParsedDependency] = {}
            for dep in parsed_deps:
                key_ep = (dep.ecosystem, dep.package_name.lower())
                existing_ep = by_eco_pkg.get(key_ep)
                if existing_ep is not None:
                    # Prefer resolved lockfile entry over partial manifest range
                    if (
                        existing_ep.inventory_status != InventoryStatus.RESOLVED.value
                        and dep.inventory_status == InventoryStatus.RESOLVED.value
                    ):
                        by_eco_pkg[key_ep] = dep
                else:
                    by_eco_pkg[key_ep] = dep

            final_deps = list(by_eco_pkg.values())
            for dep in final_deps:
                dedup[(dep.ecosystem, dep.package_name, dep.version or "")] = dep

            now = utc_now_iso()
            advisories_matched = 0
            online_succeeded = False
            online_attempted = False
            online_vulns_by_pkg: dict[tuple[str, str], list[dict[str, Any]]] = {}

            if use_online and final_deps:
                online_attempted = True
                online_vulns_by_pkg, online_succeeded = self._query_osv_api(final_deps)

            # Optional osv-scanner CLI hook
            if self.osv_scanner.is_available():
                version_root = self.storage.get_version_root(project_id, version_id)
                scanner_results = self.osv_scanner.scan_directory(version_root / "source")
                if scanner_results:
                    online_succeeded = True
                    for res in scanner_results:
                        for pkg_entry in res.get("packages", []):
                            pkg_info = pkg_entry.get("package", {})
                            pname = str(pkg_info.get("name", "")).lower()
                            peco = str(pkg_info.get("ecosystem", "")).lower()
                            for vuln in pkg_entry.get("vulnerabilities", []):
                                online_vulns_by_pkg.setdefault((peco, pname), []).append(vuln)

            freshness = (
                AdvisoryFreshness.FRESH.value
                if online_succeeded
                else (AdvisoryFreshness.STALE.value if online_attempted else AdvisoryFreshness.OFFLINE.value)
            )

            with self.db.write_transaction() as conn:
                conn.execute("DELETE FROM dependencies WHERE project_version_id = ?", (version_id,))
                for dep in dedup.values():
                    dep_id = str(uuid.uuid4())
                    conn.execute(
                        """
                        INSERT INTO dependencies (
                            id, project_version_id, ecosystem, package_name, version,
                            requested_version, directness, manifest_artifact_id,
                            package_manager, is_dev_dependency, license_expression, inventory_status
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            dep_id,
                            version_id,
                            dep.ecosystem,
                            dep.package_name,
                            dep.version,
                            dep.requested_version,
                            dep.directness,
                            dep.manifest_artifact_id,
                            dep.package_manager,
                            dep.is_dev_dependency,
                            dep.license_expression,
                            dep.inventory_status,
                        ),
                    )

                    # Match built-in local advisory KB
                    pkg_norm = dep.package_name.lower()
                    if dep.version:
                        for rule in _LOCAL_ADVISORIES:
                            if rule.ecosystem == dep.ecosystem and rule.package_name.lower() == pkg_norm:
                                if _is_version_less_than(dep.version, rule.fixed_version):
                                    conn.execute(
                                        """
                                        INSERT OR IGNORE INTO dependency_advisories (
                                            id, dependency_id, source, advisory_id, summary,
                                            severity, affected_range, fixed_version,
                                            published_at, modified_at, data_fetched_at, reference_url
                                        ) VALUES (?, ?, 'phoenix_local_kb', ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                                        """,
                                        (
                                            str(uuid.uuid4()),
                                            dep_id,
                                            rule.advisory_id,
                                            rule.summary,
                                            rule.severity,
                                            rule.affected_range,
                                            rule.fixed_version,
                                            now,
                                            rule.reference_url,
                                        ),
                                    )
                                    advisories_matched += 1

                    # Match live OSV / osv-scanner advisories if returned
                    for osv_vuln in online_vulns_by_pkg.get((dep.ecosystem, pkg_norm), []):
                        adv_id = str(osv_vuln.get("id", "OSV-UNKNOWN"))
                        summary = str(osv_vuln.get("summary") or osv_vuln.get("details") or adv_id)[:500]
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO dependency_advisories (
                                id, dependency_id, source, advisory_id, summary,
                                severity, affected_range, fixed_version,
                                published_at, modified_at, data_fetched_at, reference_url
                            ) VALUES (?, ?, 'osv', ?, ?, 'high', NULL, NULL, ?, ?, ?, ?)
                            """,
                            (
                                str(uuid.uuid4()),
                                dep_id,
                                adv_id,
                                summary,
                                osv_vuln.get("published"),
                                osv_vuln.get("modified"),
                                now,
                                f"https://osv.dev/vulnerability/{adv_id}",
                            ),
                        )
                        advisories_matched += 1

            fresh_meta = {
                "freshness": freshness,
                "online_attempted": online_attempted,
                "online_succeeded": online_succeeded,
                "last_checked_at": now,
                "kb_version": ADVISORY_KB_VERSION,
            }
            f_path = self._freshness_file(project_id, version_id)
            f_path.parent.mkdir(parents=True, exist_ok=True)
            f_path.write_text(json.dumps(fresh_meta, indent=2), encoding="utf-8")

            summary_out = {
                "manifests_scanned": manifests_scanned,
                "dependencies_found": len(dedup),
                "advisories_matched": advisories_matched,
                "freshness": freshness,
            }
            with self.db.write_transaction() as conn:
                conn.execute(
                    """
                    UPDATE analysis_runs
                    SET status = ?, finished_at = ?, summary_json = ?
                    WHERE id = ?
                    """,
                    (RunStatus.COMPLETED.value, utc_now_iso(), json.dumps(summary_out), run_id),
                )
            return {"status": "completed", "analysis_run_id": run_id, **summary_out}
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

    def _query_osv_api(
        self, deps: list[_ParsedDependency]
    ) -> tuple[dict[tuple[str, str], list[dict[str, Any]]], bool]:
        eco_map = {
            "npm": "npm",
            "pypi": "PyPI",
            "maven": "Maven",
            "composer": "Packagist",
        }
        queries: list[dict[str, Any]] = []
        index_keys: list[tuple[str, str]] = []
        for d in deps:
            if not d.version or d.ecosystem not in eco_map:
                continue
            queries.append(
                {
                    "package": {"name": d.package_name, "ecosystem": eco_map[d.ecosystem]},
                    "version": d.version,
                }
            )
            index_keys.append((d.ecosystem, d.package_name.lower()))

        if not queries:
            return {}, False

        try:
            with httpx.Client(timeout=httpx.Timeout(5.0)) as client:
                resp = client.post(
                    "https://api.osv.dev/v1/querybatch",
                    json={"queries": queries},
                )
                if resp.status_code != 200:
                    return {}, False
                data = resp.json()
        except Exception:
            return {}, False

        out: dict[tuple[str, str], list[dict[str, Any]]] = {}
        results = data.get("results", [])
        for idx, res in enumerate(results):
            if idx >= len(index_keys):
                break
            vulns = res.get("vulns") or []
            if vulns:
                out.setdefault(index_keys[idx], []).extend(vulns)
        return out, True

    def _parse_manifest(
        self, filename: str, text: str, artifact_id: str
    ) -> list[_ParsedDependency]:
        if filename == "package.json":
            return self._parse_package_json(text, artifact_id)
        if filename == "package-lock.json":
            return self._parse_package_lock_json(text, artifact_id)
        if filename == "requirements.txt":
            return self._parse_requirements_txt(text, artifact_id)
        if filename == "pyproject.toml":
            return self._parse_pyproject_toml(text, artifact_id)
        if filename == "pom.xml":
            return self._parse_pom_xml(text, artifact_id)
        if filename == "composer.json":
            return self._parse_composer_json(text, artifact_id)
        if filename == "composer.lock":
            return self._parse_composer_lock(text, artifact_id)
        return []

    def _parse_package_json(self, text: str, artifact_id: str) -> list[_ParsedDependency]:
        out: list[_ParsedDependency] = []
        try:
            data = json.loads(text)
        except Exception:
            return out
        if not isinstance(data, dict):
            return out
        for section, is_dev in (("dependencies", 0), ("devDependencies", 1)):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, spec in deps.items():
                spec_str = str(spec) if spec is not None else None
                ver, status = _extract_concrete_version(spec_str)
                out.append(
                    _ParsedDependency(
                        ecosystem="npm",
                        package_name=str(pkg),
                        version=ver,
                        requested_version=spec_str,
                        directness=Directness.DIRECT.value,
                        manifest_artifact_id=artifact_id,
                        package_manager="npm",
                        is_dev_dependency=is_dev,
                        license_expression=None,
                        inventory_status=status,
                    )
                )
        return out

    def _parse_package_lock_json(self, text: str, artifact_id: str) -> list[_ParsedDependency]:
        out: list[_ParsedDependency] = []
        try:
            data = json.loads(text)
        except Exception:
            return out
        if not isinstance(data, dict):
            return out

        packages = data.get("packages")
        if isinstance(packages, dict) and packages:
            root_deps = set((packages.get("") or {}).get("dependencies", {}).keys())
            root_dev = set((packages.get("") or {}).get("devDependencies", {}).keys())
            for pkg_path, meta in packages.items():
                if not pkg_path or not isinstance(meta, dict):
                    continue
                if "node_modules/" in pkg_path:
                    pkg_name = pkg_path.split("node_modules/")[-1]
                else:
                    pkg_name = pkg_path
                ver = str(meta.get("version")) if meta.get("version") else None
                is_direct = pkg_name in root_deps or pkg_name in root_dev
                is_dev = 1 if (meta.get("dev") or pkg_name in root_dev) else 0
                out.append(
                    _ParsedDependency(
                        ecosystem="npm",
                        package_name=pkg_name,
                        version=ver,
                        requested_version=ver,
                        directness=Directness.DIRECT.value if is_direct else Directness.TRANSITIVE.value,
                        manifest_artifact_id=artifact_id,
                        package_manager="npm",
                        is_dev_dependency=is_dev,
                        license_expression=str(meta.get("license")) if meta.get("license") else None,
                        inventory_status=InventoryStatus.RESOLVED.value if ver else InventoryStatus.UNRESOLVED.value,
                    )
                )
            return out

        legacy_deps = data.get("dependencies")
        if isinstance(legacy_deps, dict):
            for pkg_name, meta in legacy_deps.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version")) if meta.get("version") else None
                out.append(
                    _ParsedDependency(
                        ecosystem="npm",
                        package_name=str(pkg_name),
                        version=ver,
                        requested_version=ver,
                        directness=Directness.DIRECT.value,
                        manifest_artifact_id=artifact_id,
                        package_manager="npm",
                        is_dev_dependency=1 if meta.get("dev") else 0,
                        license_expression=None,
                        inventory_status=InventoryStatus.RESOLVED.value if ver else InventoryStatus.UNRESOLVED.value,
                    )
                )
        return out

    def _parse_requirements_txt(self, text: str, artifact_id: str) -> list[_ParsedDependency]:
        out: list[_ParsedDependency] = []
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "--", "git+", "http://", "https://")):
                continue
            line = line.split(";", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(.*)$", line)
            if not m:
                continue
            pkg = m.group(1)
            spec = m.group(2).strip() or None
            ver, status = _extract_concrete_version(spec)
            out.append(
                _ParsedDependency(
                    ecosystem="pypi",
                    package_name=pkg,
                    version=ver,
                    requested_version=spec,
                    directness=Directness.DIRECT.value,
                    manifest_artifact_id=artifact_id,
                    package_manager="pip",
                    is_dev_dependency=0,
                    license_expression=None,
                    inventory_status=status,
                )
            )
        return out

    def _parse_pyproject_toml(self, text: str, artifact_id: str) -> list[_ParsedDependency]:
        out: list[_ParsedDependency] = []
        try:
            data = tomllib.loads(text)
        except Exception:
            return out

        proj = data.get("project") or {}
        if isinstance(proj, dict):
            for entry in proj.get("dependencies") or []:
                if isinstance(entry, str):
                    out.extend(self._parse_requirements_txt(entry, artifact_id))
            opt = proj.get("optional-dependencies") or {}
            if isinstance(opt, dict):
                for _group, entries in opt.items():
                    if isinstance(entries, list):
                        for entry in entries:
                            if isinstance(entry, str):
                                parsed = self._parse_requirements_txt(entry, artifact_id)
                                for p in parsed:
                                    p.is_dev_dependency = 1
                                out.extend(parsed)

        poetry = (data.get("tool") or {}).get("poetry") or {}
        if isinstance(poetry, dict):
            for section, is_dev in (("dependencies", 0), ("dev-dependencies", 1)):
                deps = poetry.get(section)
                if isinstance(deps, dict):
                    for pkg, val in deps.items():
                        if str(pkg).lower() == "python":
                            continue
                        spec = val.get("version") if isinstance(val, dict) else str(val)
                        ver, status = _extract_concrete_version(spec)
                        out.append(
                            _ParsedDependency(
                                ecosystem="pypi",
                                package_name=str(pkg),
                                version=ver,
                                requested_version=str(spec) if spec else None,
                                directness=Directness.DIRECT.value,
                                manifest_artifact_id=artifact_id,
                                package_manager="poetry",
                                is_dev_dependency=is_dev,
                                license_expression=None,
                                inventory_status=status,
                            )
                        )
        return out

    def _parse_pom_xml(self, text: str, artifact_id: str) -> list[_ParsedDependency]:
        out: list[_ParsedDependency] = []
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return out

        # Strip XML namespaces for uniform tag matching
        for dep_el in root.iter():
            if dep_el.tag.split("}")[-1] != "dependency":
                continue
            fields: dict[str, str] = {}
            for child in dep_el:
                tag = child.tag.split("}")[-1]
                if child.text:
                    fields[tag] = child.text.strip()
            gid = fields.get("groupId")
            aid = fields.get("artifactId")
            if not gid or not aid:
                continue
            raw_ver = fields.get("version")
            ver, status = _extract_concrete_version(raw_ver)
            is_dev = 1 if fields.get("scope", "").lower() == "test" else 0
            out.append(
                _ParsedDependency(
                    ecosystem="maven",
                    package_name=f"{gid}:{aid}",
                    version=ver,
                    requested_version=raw_ver,
                    directness=Directness.DIRECT.value,
                    manifest_artifact_id=artifact_id,
                    package_manager="maven",
                    is_dev_dependency=is_dev,
                    license_expression=None,
                    inventory_status=status,
                )
            )
        return out

    def _parse_composer_json(self, text: str, artifact_id: str) -> list[_ParsedDependency]:
        out: list[_ParsedDependency] = []
        try:
            data = json.loads(text)
        except Exception:
            return out
        if not isinstance(data, dict):
            return out
        for section, is_dev in (("require", 0), ("require-dev", 1)):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, spec in deps.items():
                pkg_str = str(pkg)
                if pkg_str == "php" or pkg_str.startswith("ext-"):
                    continue
                spec_str = str(spec) if spec is not None else None
                ver, status = _extract_concrete_version(spec_str)
                out.append(
                    _ParsedDependency(
                        ecosystem="composer",
                        package_name=pkg_str,
                        version=ver,
                        requested_version=spec_str,
                        directness=Directness.DIRECT.value,
                        manifest_artifact_id=artifact_id,
                        package_manager="composer",
                        is_dev_dependency=is_dev,
                        license_expression=None,
                        inventory_status=status,
                    )
                )
        return out

    def _parse_composer_lock(self, text: str, artifact_id: str) -> list[_ParsedDependency]:
        out: list[_ParsedDependency] = []
        try:
            data = json.loads(text)
        except Exception:
            return out
        if not isinstance(data, dict):
            return out
        for section, is_dev in (("packages", 0), ("packages-dev", 1)):
            pkgs = data.get(section)
            if not isinstance(pkgs, list):
                continue
            for meta in pkgs:
                if not isinstance(meta, dict) or not meta.get("name"):
                    continue
                raw_ver = str(meta.get("version", "")).lstrip("v")
                ver, status = _extract_concrete_version(raw_ver)
                lics = meta.get("license")
                lic_str = ", ".join(str(x) for x in lics) if isinstance(lics, list) else None
                out.append(
                    _ParsedDependency(
                        ecosystem="composer",
                        package_name=str(meta["name"]),
                        version=ver,
                        requested_version=raw_ver or None,
                        directness=Directness.TRANSITIVE.value,
                        manifest_artifact_id=artifact_id,
                        package_manager="composer",
                        is_dev_dependency=is_dev,
                        license_expression=lic_str,
                        inventory_status=status,
                    )
                )
        return out

    def list_dependencies(self, project_id: str, version_id: str) -> dict[str, Any]:
        """Return dependencies, advisories, and freshness ('fresh' | 'stale' | 'offline')."""
        self.projects.get_version(project_id, version_id)
        dep_rows = self.db.fetch_all(
            """
            SELECT * FROM dependencies
            WHERE project_version_id = ?
            ORDER BY ecosystem ASC, package_name ASC
            """,
            (version_id,),
        )
        adv_rows = self.db.fetch_all(
            """
            SELECT da.*
            FROM dependency_advisories da
            JOIN dependencies d ON d.id = da.dependency_id
            WHERE d.project_version_id = ?
            ORDER BY da.severity ASC, da.advisory_id ASC
            """,
            (version_id,),
        )

        freshness = self._compute_freshness(project_id, version_id, adv_rows)
        return {
            "dependencies": [
                Dependency(
                    id=r["id"],
                    project_version_id=r["project_version_id"],
                    ecosystem=r["ecosystem"],
                    package_name=r["package_name"],
                    directness=r["directness"],
                    inventory_status=r["inventory_status"],
                    version=r["version"],
                    requested_version=r["requested_version"],
                    manifest_artifact_id=r["manifest_artifact_id"],
                    package_manager=r["package_manager"],
                    is_dev_dependency=int(r["is_dev_dependency"]),
                    license_expression=r["license_expression"],
                ).to_dict()
                for r in dep_rows
            ],
            "advisories": [
                DependencyAdvisory(
                    id=r["id"],
                    dependency_id=r["dependency_id"],
                    source=r["source"],
                    advisory_id=r["advisory_id"],
                    data_fetched_at=r["data_fetched_at"],
                    summary=r["summary"],
                    severity=r["severity"],
                    affected_range=r["affected_range"],
                    fixed_version=r["fixed_version"],
                    published_at=r["published_at"],
                    modified_at=r["modified_at"],
                    reference_url=r["reference_url"],
                ).to_dict()
                for r in adv_rows
            ],
            "freshness": freshness,
        }

    def _compute_freshness(
        self, project_id: str, version_id: str, adv_rows: list[Any]
    ) -> str:
        f_path = self._freshness_file(project_id, version_id)
        if f_path.is_file():
            try:
                meta = json.loads(f_path.read_text(encoding="utf-8"))
                recorded = meta.get("freshness")
                last_checked_raw = meta.get("last_checked_at")
                if recorded == AdvisoryFreshness.FRESH.value and last_checked_raw:
                    dt = datetime.fromisoformat(last_checked_raw.replace("Z", "+00:00"))
                    if datetime.now(timezone.utc) - dt > _FRESHNESS_TTL:
                        return AdvisoryFreshness.STALE.value
                    return AdvisoryFreshness.FRESH.value
                if recorded in {
                    AdvisoryFreshness.STALE.value,
                    AdvisoryFreshness.OFFLINE.value,
                }:
                    return str(recorded)
            except Exception:
                pass

        # Fallback based on advisory rows if metadata file missing
        online_rows = [r for r in adv_rows if r["source"] == "osv"]
        if online_rows:
            try:
                dt = datetime.fromisoformat(
                    online_rows[0]["data_fetched_at"].replace("Z", "+00:00")
                )
                if datetime.now(timezone.utc) - dt > _FRESHNESS_TTL:
                    return AdvisoryFreshness.STALE.value
                return AdvisoryFreshness.FRESH.value
            except Exception:
                return AdvisoryFreshness.STALE.value
        return AdvisoryFreshness.OFFLINE.value
