import base64
import concurrent.futures
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

TABLE_NAME = os.environ.get("DYNAMODB_TABLE_NAME") or os.environ.get("TABLE_NAME") or "git-cred"
BEDROCK_MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "anthropic.claude-3-haiku-20240307-v1:0")
GEMINI_API_KEY = os.environ.get(
    "GEMINI_API_KEY",
    "",
).strip()
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()

# --- Auth / Admin configuration (all overridable via Lambda environment variables) ---
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
GITHUB_CLIENT_ID = os.environ.get("GITHUB_CLIENT_ID", "").strip()
GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
SESSION_SIGNING_SECRET = os.environ.get("SESSION_SIGNING_SECRET", "").strip()
ADMIN_ALLOWLIST_EMAILS = [
    e.strip().lower()
    for e in os.environ.get("ADMIN_ALLOWLIST_EMAILS", "").split(",")
    if e.strip()
]
DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost",
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:8080",
    "http://127.0.0.1",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:8080",
    "http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com",
    "https://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com",
    "https://git-cred-ui-anshup.s3.ap-south-1.amazonaws.com",
]
_env_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
ALLOWED_ORIGINS = _env_origins or list(DEFAULT_ALLOWED_ORIGINS)
_env_redirects = [u.strip() for u in os.environ.get("ALLOWED_REDIRECT_URIS", "").split(",") if u.strip()]
ALLOWED_REDIRECT_URIS = _env_redirects or [
    "http://localhost",
    "http://localhost/",
    "http://localhost:3000/",
    "http://localhost:5173/",
    "http://localhost:8080/",
    "http://127.0.0.1:3000/",
    "http://127.0.0.1:5173/",
    "http://127.0.0.1:8080/",
    "http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com/",
    "http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com/index.html",
    "https://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com/",
    "https://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com/index.html",
]
ALLOW_PUBLIC_INSPECT = os.environ.get("ALLOW_PUBLIC_INSPECT", "false").strip().lower() == "true"
SESSION_TTL_SECONDS = 24 * 60 * 60
OAUTH_STATE_TTL_SECONDS = 5 * 60

dynamodb = boto3.resource("dynamodb", region_name="ap-south-1")
table = dynamodb.Table(TABLE_NAME)
dynamo_client = dynamodb.meta.client
bedrock = boto3.client(
    "bedrock-runtime",
    region_name="ap-south-1",
    config=Config(connect_timeout=4, read_timeout=10, retries={"max_attempts": 1}),
)

LOCK_OR_GENERATED_PATTERNS = (
    r"(^|/)package-lock\.json$",
    r"(^|/)yarn\.lock$",
    r"(^|/)pnpm-lock\.yaml$",
    r"(^|/)poetry\.lock$",
    r"(^|/)Pipfile\.lock$",
    r"(^|/)Cargo\.lock$",
    r"(^|/)go\.sum$",
    r"(^|/)composer\.lock$",
    r"(^|/)Gemfile\.lock$",
    r"\.min\.(js|css)$",
    r"(^|/)(dist|build|vendor|node_modules)/",
    r"\.snap$",
    r"\.map$",
)

EXT_LANGUAGE_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "React (JSX)",
    ".ts": "TypeScript",
    ".tsx": "React (TSX)",
    ".java": "Java",
    ".kt": "Kotlin",
    ".go": "Go",
    ".rs": "Rust",
    ".cpp": "C++",
    ".cc": "C++",
    ".cxx": "C++",
    ".c": "C",
    ".h": "C/C++ Header",
    ".cs": "C#",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
    ".sol": "Solidity",
    ".sql": "SQL",
    ".html": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sh": "Shell",
    ".bash": "Shell",
    ".ps1": "PowerShell",
    ".tf": "Terraform",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".md": "Markdown",
    ".dockerfile": "Docker",
}

SECURITY_RULES = [
    (
        "HIGH",
        "Hardcoded Secret / API Key Pattern",
        re.compile(
            r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|"
            r"(api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd)\s*[:=]\s*['\"][A-Za-z0-9_\-\/+=]{12,}['\"])",
            re.I,
        ),
    ),
    (
        "HIGH",
        "Dynamic Code Execution (eval/exec)",
        re.compile(r"\b(eval|exec)\s*\("),
    ),
    (
        "HIGH",
        "Shell Injection Risk (shell=True)",
        re.compile(r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True"),
    ),
    (
        "MEDIUM",
        "DOM XSS Sink (innerHTML / dangerouslySetInnerHTML)",
        re.compile(r"(\.innerHTML\s*=|dangerouslySetInnerHTML)"),
    ),
    (
        "MEDIUM",
        "TLS Certificate Verification Disabled",
        re.compile(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"),
    ),
    (
        "MEDIUM",
        "Potential SQL String Interpolation",
        re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\s+.{0,80}(\%s|\{\s*[a-zA-Z0-9_]+\s*\}|\+\s*[a-zA-Z_])", re.I),
    ),
    (
        "LOW",
        "Unsafe YAML Loader",
        re.compile(r"yaml\.load\s*\((?![^)]*SafeLoader)"),
    ),
]


class DecimalEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, Decimal):
            return int(obj) if obj % 1 == 0 else float(obj)
        return super().default(obj)


def to_dynamodb(val):
    """Recursively convert floats to Decimal so DynamoDB never raises TypeError."""
    if isinstance(val, bool):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return Decimal("0")
        return Decimal(str(round(val, 4)))
    if isinstance(val, dict):
        return {str(k): to_dynamodb(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [to_dynamodb(v) for v in val]
    return val


def _event_path(event):
    if not event:
        return "/"
    path = (
        event.get("rawPath")
        or (event.get("requestContext") or {}).get("http", {}).get("path")
        or event.get("path")
        or "/"
    )
    return re.sub(r"/+$", "", str(path)) or "/"


def _headers_lower(event):
    headers = (event or {}).get("headers") or {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _get_header(event, name):
    return _headers_lower(event).get(str(name).lower())


def response(status_code, payload, event=None, no_store=False):
    """Single source of truth for CORS headers (Function URL console CORS must stay OFF)."""
    headers = {
        "Content-Type": "application/json",
        "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type,Authorization",
        "Access-Control-Max-Age": "600",
        "Vary": "Origin",
    }
    if event is not None:
        origin = _get_header(event, "origin")
        if origin and origin in ALLOWED_ORIGINS:
            headers["Access-Control-Allow-Origin"] = origin
        path = _event_path(event)
        if path.startswith("/auth/") or path.startswith("/admin/"):
            no_store = True
    if no_store:
        headers["Cache-Control"] = "no-store"
    return {
        "statusCode": status_code,
        "headers": headers,
        "body": json.dumps(payload, cls=DecimalEncoder),
    }


def github_request(path, accept="application/vnd.github+json", timeout=10):
    url = f"https://api.github.com{path}"
    headers = {
        "Accept": accept,
        "User-Agent": "git-cred-verifier/2.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return raw if "diff" in accept else json.loads(raw)
    except urllib.error.HTTPError as he:
        remaining = he.headers.get("X-RateLimit-Remaining")
        if he.code == 403 and remaining == "0":
            raise RuntimeError(
                "GitHub API unauthenticated rate limit reached (60 req/hr). Add a GITHUB_TOKEN environment variable in Lambda."
            )
        raise


def parse_pr_url(pr_url):
    match = re.search(r"github\.com/([^/\s]+)/([^/\s]+)/pull/(\d+)", pr_url.strip())
    if not match:
        raise ValueError("Invalid GitHub Pull Request URL. Expected format: https://github.com/owner/repo/pull/123")
    return match.group(1), match.group(2), int(match.group(3))


def is_lock_or_generated(filename):
    return any(re.search(pat, filename, re.I) for pat in LOCK_OR_GENERATED_PATTERNS)


def classify_file(filename):
    lower = filename.lower()
    base = os.path.basename(lower)
    if is_lock_or_generated(filename):
        return "generated_lock"
    if (
        re.search(r"(^|/)(test|tests|__tests__|spec|specs|e2e)/", lower)
        or re.search(r"(\.test\.|\.spec\.|_test\.|^test_)", base)
    ):
        return "test"
    if lower.endswith((".md", ".rst", ".txt", ".adoc")) or "docs/" in lower or base.startswith("readme"):
        return "docs"
    if (
        lower.endswith((".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".tf", ".hcl", ".env.example"))
        or base in ("dockerfile", "makefile", "procfile", ".gitignore", ".dockerignore")
        or ".github/" in lower
    ):
        return "config_infra"
    return "production"


def detect_language(filename):
    base = os.path.basename(filename).lower()
    if base == "dockerfile" or base.startswith("dockerfile."):
        return "Docker"
    if base == "makefile":
        return "Makefile"
    _, ext = os.path.splitext(base)
    return EXT_LANGUAGE_MAP.get(ext, "Other")


def analyze_files_metadata(pr_files):
    category_counts = {"production": 0, "test": 0, "config_infra": 0, "docs": 0, "generated_lock": 0}
    category_lines = {"production": 0, "test": 0, "config_infra": 0, "docs": 0, "generated_lock": 0}
    lang_lines = {}
    file_summaries = []
    file_diffs = []

    for f in pr_files:
        fname = f.get("filename", "")
        status = f.get("status", "modified")
        adds = int(f.get("additions", 0))
        dels = int(f.get("deletions", 0))
        changes = adds + dels
        cat = classify_file(fname)
        lang = detect_language(fname)

        category_counts[cat] += 1
        category_lines[cat] += changes
        if cat != "generated_lock":
            lang_lines[lang] = lang_lines.get(lang, 0) + changes

        file_summaries.append({
            "filename": fname,
            "status": status,
            "category": cat,
            "language": lang,
            "additions": adds,
            "deletions": dels,
            "ignored_noise": cat == "generated_lock",
        })

        patch = f.get("patch") or ""
        if patch and cat != "generated_lock" and len(file_diffs) < 14:
            file_diffs.append({
                "filename": fname,
                "status": status,
                "category": cat,
                "language": lang,
                "additions": adds,
                "deletions": dels,
                "patch": patch[:2800],
                "truncated": len(patch) > 2800,
            })

    total_lang_lines = sum(lang_lines.values()) or 1
    languages = [
        {
            "language": lang,
            "lines": lines,
            "pct": round((lines / total_lang_lines) * 100, 1),
        }
        for lang, lines in sorted(lang_lines.items(), key=lambda x: x[1], reverse=True)
    ][:6]

    prod_lines = category_lines["production"]
    test_lines = category_lines["test"]
    test_ratio_pct = round((test_lines / (prod_lines + test_lines)) * 100, 1) if (prod_lines + test_lines) > 0 else 0.0

    return {
        "category_counts": category_counts,
        "category_lines": category_lines,
        "languages": languages,
        "test_ratio_pct": test_ratio_pct,
        "effective_lines_changed": sum(v for k, v in category_lines.items() if k != "generated_lock"),
        "noise_lines_excluded": category_lines["generated_lock"],
        "file_summaries": file_summaries[:50],
        "file_diffs": file_diffs,
    }


def scan_security_and_hygiene(pr_files):
    findings = []
    seen = set()
    error_handling_files = set()
    test_assertion_files = set()
    todo_count = 0

    for f in pr_files:
        fname = f.get("filename", "")
        cat = classify_file(fname)
        patch = f.get("patch") or ""
        if not patch or cat == "generated_lock":
            continue

        current_line = 0
        for raw_line in patch.splitlines():
            hunk_match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw_line)
            if hunk_match:
                current_line = int(hunk_match.group(1))
                continue
            if raw_line.startswith("+++") or raw_line.startswith("---"):
                continue
            if raw_line.startswith("+"):
                added = raw_line[1:]
                if re.search(r"\b(try\s*:|except\b|catch\s*\(|raise\s+|throw\s+new\b|if\s+err\s*!=\s*nil)", added):
                    error_handling_files.add(fname)
                if cat == "test" and re.search(r"\b(assert|expect\(|toEqual|toBe|pytest|unittest|describe\(|it\()", added):
                    test_assertion_files.add(fname)
                if re.search(r"\b(TODO|FIXME|HACK|XXX)\b", added):
                    todo_count += 1

                for severity, label, pattern in SECURITY_RULES:
                    if cat == "test" and severity != "HIGH":
                        continue
                    if pattern.search(added):
                        key = (fname, label)
                        if key not in seen:
                            seen.add(key)
                            findings.append({
                                "severity": severity,
                                "rule": label,
                                "file": fname,
                                "line": current_line,
                                "snippet": added.strip()[:120],
                            })
                current_line += 1
            elif not raw_line.startswith("-"):
                current_line += 1

    return {
        "findings": findings[:12],
        "error_handling_files": sorted(error_handling_files)[:10],
        "test_assertion_files": sorted(test_assertion_files)[:10],
        "todo_count": todo_count,
    }


def extract_contributors(owner, repo, pr_number, pr_author, commits, pr_files):
    non_merge_commits = [c for c in commits if len(c.get("parents") or []) <= 1]
    merge_commit_count = len(commits) - len(non_merge_commits)
    target_commits = non_merge_commits if non_merge_commits else commits

    verified_commits = 0
    conventional_commits = 0
    unique_authors = set()
    commit_log = []

    for c in target_commits:
        author_obj = c.get("author") or {}
        commit_info = c.get("commit") or {}
        user = author_obj.get("login") or (commit_info.get("author") or {}).get("name") or pr_author
        msg_first = (commit_info.get("message") or "").splitlines()[0][:110]
        is_verified = bool((commit_info.get("verification") or {}).get("verified", False))

        unique_authors.add(user)
        if is_verified:
            verified_commits += 1
        if re.match(r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([^)]+\))?!?:", msg_first, re.I):
            conventional_commits += 1

        commit_log.append({
            "sha": (c.get("sha") or "")[:8],
            "author": user,
            "message": msg_first,
            "verified": is_verified,
            "date": (commit_info.get("author") or {}).get("date", ""),
        })

    contrib_map = {}

    # Fast exact path for single-author PRs (saves 10+ GitHub API calls and guarantees 100% file accuracy)
    if len(unique_authors) == 1:
        sole_user = next(iter(unique_authors))
        eff_adds = eff_dels = raw_adds = raw_dels = test_lines = 0
        touched_files = []
        for f in pr_files:
            fname = f.get("filename", "")
            a = int(f.get("additions", 0))
            d = int(f.get("deletions", 0))
            cat = classify_file(fname)
            raw_adds += a
            raw_dels += d
            if cat != "generated_lock":
                eff_adds += a
                eff_dels += d
                if fname not in touched_files:
                    touched_files.append(fname)
            if cat == "test":
                test_lines += a + d

        contrib_map[sole_user] = {
            "username": sole_user,
            "commits": len(target_commits),
            "verified_commits": verified_commits,
            "additions": eff_adds,
            "deletions": eff_dels,
            "raw_additions": raw_adds,
            "raw_deletions": raw_dels,
            "test_lines": test_lines,
            "files": touched_files[:10],
        }
    else:
        # Multi-contributor PR: fetch up to 15 non-merge commits in parallel for true per-author diff ownership
        sampled = target_commits[:15]

        def fetch_commit_detail(commit_obj):
            sha = commit_obj.get("sha", "")
            detail = github_request(f"/repos/{owner}/{repo}/commits/{sha}", timeout=8)
            return commit_obj, detail

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(fetch_commit_detail, c) for c in sampled]
            for fut in concurrent.futures.as_completed(futures):
                try:
                    c, detail = fut.result()
                except Exception:
                    continue
                author_obj = c.get("author") or {}
                commit_info = c.get("commit") or {}
                user = author_obj.get("login") or (commit_info.get("author") or {}).get("name") or pr_author
                is_verified = bool((commit_info.get("verification") or {}).get("verified", False))

                entry = contrib_map.setdefault(
                    user,
                    {
                        "username": user,
                        "commits": 0,
                        "verified_commits": 0,
                        "additions": 0,
                        "deletions": 0,
                        "raw_additions": 0,
                        "raw_deletions": 0,
                        "test_lines": 0,
                        "files": [],
                    },
                )
                entry["commits"] += 1
                if is_verified:
                    entry["verified_commits"] += 1

                for f in detail.get("files") or []:
                    fname = f.get("filename", "")
                    a = int(f.get("additions", 0))
                    d = int(f.get("deletions", 0))
                    cat = classify_file(fname)
                    entry["raw_additions"] += a
                    entry["raw_deletions"] += d
                    if cat != "generated_lock":
                        entry["additions"] += a
                        entry["deletions"] += d
                        if fname and fname not in entry["files"]:
                            entry["files"].append(fname)
                    if cat == "test":
                        entry["test_lines"] += a + d

    total_effective = sum(v["additions"] + v["deletions"] for v in contrib_map.values())
    total_raw = sum(v["raw_additions"] + v["raw_deletions"] for v in contrib_map.values()) or 1

    contributors = []
    for data in contrib_map.values():
        eff = data["additions"] + data["deletions"]
        raw = data["raw_additions"] + data["raw_deletions"]
        share = (eff / total_effective) * 100 if total_effective > 0 else (raw / total_raw) * 100
        data["share_pct"] = round(share, 1)
        data["files"] = data["files"][:10]
        contributors.append(data)

    contributors.sort(key=lambda x: (x["additions"] + x["deletions"], x["commits"]), reverse=True)

    hygiene = {
        "total_commits": len(commits),
        "non_merge_commits": len(target_commits),
        "merge_commits_excluded": merge_commit_count,
        "verified_commits": verified_commits,
        "conventional_commits": conventional_commits,
        "conventional_pct": round((conventional_commits / len(target_commits)) * 100, 1) if target_commits else 0.0,
    }
    return contributors, hygiene, commit_log[:12]


def extract_review_and_ci_signals(owner, repo, pr_number, head_sha):
    reviews_summary = {"total_reviews": 0, "approvals": 0, "changes_requested": 0, "reviewers": []}
    ci_summary = {"total_checks": 0, "passed": 0, "failed": 0, "pending": 0, "status": "unavailable"}

    def get_reviews():
        return github_request(f"/repos/{owner}/{repo}/pulls/{pr_number}/reviews?per_page=50", timeout=8)

    def get_checks():
        if not head_sha:
            return None
        return github_request(f"/repos/{owner}/{repo}/commits/{head_sha}/check-runs?per_page=30", timeout=8)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_rev = pool.submit(get_reviews)
        f_ci = pool.submit(get_checks)

        try:
            rev_list = f_rev.result() or []
            reviewers = set()
            for r in rev_list:
                state = (r.get("state") or "").upper()
                user = (r.get("user") or {}).get("login")
                if user:
                    reviewers.add(user)
                if state == "APPROVED":
                    reviews_summary["approvals"] += 1
                elif state == "CHANGES_REQUESTED":
                    reviews_summary["changes_requested"] += 1
            reviews_summary["total_reviews"] = len(rev_list)
            reviews_summary["reviewers"] = sorted(reviewers)[:8]
        except Exception:
            pass

        try:
            ci_data = f_ci.result() or {}
            runs = ci_data.get("check_runs") or []
            passed = failed = pending = 0
            for run in runs:
                concl = (run.get("conclusion") or "").lower()
                st = (run.get("status") or "").lower()
                if st != "completed":
                    pending += 1
                elif concl in ("success", "neutral", "skipped"):
                    passed += 1
                else:
                    failed += 1
            ci_summary["total_checks"] = len(runs)
            ci_summary["passed"] = passed
            ci_summary["failed"] = failed
            ci_summary["pending"] = pending
            if len(runs) == 0:
                ci_summary["status"] = "none"
            elif failed > 0:
                ci_summary["status"] = "failing"
            elif pending > 0:
                ci_summary["status"] = "pending"
            else:
                ci_summary["status"] = "passing"
        except Exception:
            pass

    return reviews_summary, ci_summary


def build_ai_diff_context(file_meta, max_chars=15500):
    priority = {"production": 0, "test": 1, "config_infra": 2, "docs": 3}
    ordered = sorted(file_meta["file_diffs"], key=lambda d: (priority.get(d["category"], 9), -(d["additions"] + d["deletions"])))
    chunks = []
    used = 0
    for d in ordered:
        header = f"\n=== FILE: {d['filename']} ({d['status']}, {d['category']}, {d['language']}, +{d['additions']}/-{d['deletions']}) ===\n"
        budget = max_chars - used - len(header)
        if budget < 200:
            break
        snippet = d["patch"][:budget]
        chunks.append(header + snippet)
        used += len(header) + len(snippet)
    return "".join(chunks)


def clamp_score(val, default=70):
    try:
        return max(0, min(100, int(round(float(val)))))
    except Exception:
        return default


def normalize_analysis(parsed, engine_name, fallback_ref):
    rubric_raw = parsed.get("rubric") or {}
    fb_rubric = fallback_ref["rubric"]
    rubric = {}
    for key in ("architecture", "code_quality", "testing", "security"):
        item = rubric_raw.get(key) or {}
        rubric[key] = {
            "score": clamp_score(item.get("score"), fb_rubric[key]["score"]),
            "rationale": str(item.get("rationale") or fb_rubric[key]["rationale"]).strip(),
        }

    skills = []
    for s in (parsed.get("verified_skills") or [])[:6]:
        if isinstance(s, dict):
            skills.append({
                "skill": str(s.get("skill", "")).strip(),
                "level": str(s.get("level", "Proficient")).strip(),
                "files": [str(x) for x in (s.get("files") or [])[:4]],
                "evidence": str(s.get("evidence", "")).strip(),
            })
        elif isinstance(s, str) and s.strip():
            skills.append({"skill": s.strip(), "level": "Proficient", "files": [], "evidence": "Demonstrated directly in PR diff."})

    evidence = []
    for ev in (parsed.get("reviewable_evidence") or [])[:5]:
        if isinstance(ev, dict):
            evidence.append({
                "file": str(ev.get("file", "PR Diff")).strip(),
                "observation": str(ev.get("observation", "")).strip(),
                "impact": str(ev.get("impact", "")).strip(),
            })
        elif isinstance(ev, str) and ev.strip():
            evidence.append({"file": "PR Diff", "observation": ev.strip(), "impact": "Verifiable in diff audit."})

    questions = []
    for q in (parsed.get("verification_questions") or [])[:3]:
        if isinstance(q, dict):
            questions.append({
                "question": str(q.get("question", "")).strip(),
                "expected_signal": str(q.get("expected_signal", "")).strip(),
            })

    overall = round(sum(rubric[k]["score"] for k in rubric) / 4)

    return {
        "overall_score": clamp_score(parsed.get("overall_score"), overall),
        "summary": str(parsed.get("summary") or fallback_ref["summary"]).strip(),
        "rubric": rubric,
        "verified_skills": skills or fallback_ref["verified_skills"],
        "reviewable_evidence": evidence or fallback_ref["reviewable_evidence"],
        "security_notes": [str(x).strip() for x in (parsed.get("security_notes") or fallback_ref["security_notes"]) if str(x).strip()][:4],
        "verification_questions": questions or fallback_ref["verification_questions"],
        "engine": engine_name,
    }


def deterministic_analysis(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci):
    counts = file_meta["category_counts"]
    langs = [l["language"] for l in file_meta["languages"]]
    findings = sec_scan["findings"]
    high_sec = [f for f in findings if f["severity"] == "HIGH"]

    arch_score = 72 + (8 if counts["production"] > 0 else 0) + (6 if counts["config_infra"] > 0 else 0) + (6 if pr_data.get("merged") else 0)
    quality_score = 70 + (8 if sec_scan["error_handling_files"] else 0) + (8 if hygiene["conventional_pct"] >= 50 else 0) + (6 if reviews["approvals"] > 0 else 0) - (4 if sec_scan["todo_count"] > 2 else 0)
    test_score = 52 + (24 if counts["test"] > 0 else 0) + (12 if sec_scan["test_assertion_files"] else 0) + (10 if ci["status"] == "passing" else 0)
    sec_score = 92 - (28 * len(high_sec)) - (8 * (len(findings) - len(high_sec)))

    arch_score = clamp_score(arch_score)
    quality_score = clamp_score(quality_score)
    test_score = clamp_score(test_score)
    sec_score = clamp_score(sec_score)

    rubric = {
        "architecture": {
            "score": arch_score,
            "rationale": f"Spans {counts['production']} production, {counts['test']} test, and {counts['config_infra']} config/infra file(s) with {file_meta['effective_lines_changed']} noise-adjusted lines changed.",
        },
        "code_quality": {
            "score": quality_score,
            "rationale": f"{hygiene['conventional_pct']}% conventional commit formatting; error handling observed in {len(sec_scan['error_handling_files'])} file(s); {reviews['approvals']} peer approval(s).",
        },
        "testing": {
            "score": test_score,
            "rationale": f"Test code represents {file_meta['test_ratio_pct']}% of effective code changes ({counts['test']} test file(s)); CI check status is '{ci['status']}'.",
        },
        "security": {
            "score": sec_score,
            "rationale": (
                f"Static diff scanner flagged {len(findings)} potential pattern(s) requiring manual inspection."
                if findings
                else "Zero high/medium security anti-patterns or hardcoded credentials detected across added lines."
            ),
        },
    }

    skills = []
    for lang_entry in file_meta["languages"][:3]:
        lang_name = lang_entry["language"]
        lang_files = [f["filename"] for f in file_meta["file_summaries"] if f["language"] == lang_name][:3]
        skills.append({
            "skill": f"{lang_name} Engineering",
            "level": "Advanced" if lang_entry["lines"] >= 150 else "Proficient",
            "files": lang_files,
            "evidence": f"Authored {lang_entry['lines']} modified lines ({lang_entry['pct']}% of effective diff) across {len(lang_files)} file(s).",
        })
    if counts["test"] > 0:
        skills.append({
            "skill": "Automated Testing & Verification",
            "level": "Proficient",
            "files": sec_scan["test_assertion_files"][:3] or [f["filename"] for f in file_meta["file_summaries"] if f["category"] == "test"][:3],
            "evidence": f"Updated {counts['test']} test file(s) accounting for {file_meta['test_ratio_pct']}% of code changes.",
        })
    if sec_scan["error_handling_files"]:
        skills.append({
            "skill": "Defensive Error Handling",
            "level": "Proficient",
            "files": sec_scan["error_handling_files"][:3],
            "evidence": "Implemented explicit exception/error handling paths in added code.",
        })

    top_files = [f["filename"] for f in file_meta["file_summaries"] if not f["ignored_noise"]][:3]
    evidence = [
        {
            "file": top_files[0] if top_files else "PR Diff",
            "observation": f"Modified {len(file_meta['file_summaries'])} file(s) ({file_meta['effective_lines_changed']} effective lines, {file_meta['noise_lines_excluded']} lockfile/generated lines excluded).",
            "impact": "Separates genuine engineering work from dependency/generated file churn.",
        },
        {
            "file": "Commit History",
            "observation": f"{len(contributors)} contributor(s) across {hygiene['non_merge_commits']} non-merge commit(s) ({hygiene['verified_commits']} cryptographically signed).",
            "impact": "Establishes individual commit-level authorship rather than team-level credit.",
        },
    ]
    if reviews["total_reviews"] > 0 or ci["total_checks"] > 0:
        evidence.append({
            "file": "Peer Review & CI",
            "observation": f"{reviews['approvals']} approval(s) from {len(reviews['reviewers'])} reviewer(s); CI checks: {ci['passed']}/{ci['total_checks']} passed.",
            "impact": "Confirms external engineering review and automated build verification.",
        })

    sec_notes = (
        [f"[{f['severity']}] {f['rule']} in {f['file']} (line ~{f['line']})" for f in findings[:4]]
        if findings
        else ["Static scan passed: no hardcoded credentials, eval/exec sinks, or insecure TLS flags detected in added lines."]
    )

    questions = [
        {
            "question": f"Walk through the design trade-offs made in {top_files[0] if top_files else 'this Pull Request'}—what edge cases did you handle?",
            "expected_signal": "Author should explain specific data flow, failure modes, and why alternative implementations were rejected.",
        },
        {
            "question": "How did you verify this change did not introduce regressions in existing behavior?",
            "expected_signal": "Author should reference concrete test cases, local validation steps, or CI checks tied to the modified files.",
        },
    ]

    overall = round((arch_score + quality_score + test_score + sec_score) / 4)
    return {
        "overall_score": overall,
        "summary": (
            f"Pull Request '{pr_data.get('title')}' modifies {len(file_meta['file_summaries'])} file(s) primarily in "
            f"{', '.join(langs[:3]) or 'source code'} with {file_meta['effective_lines_changed']} effective lines changed "
            f"across {len(contributors)} contributor(s)."
        ),
        "rubric": rubric,
        "verified_skills": skills,
        "reviewable_evidence": evidence,
        "security_notes": sec_notes,
        "verification_questions": questions,
        "engine": "Deterministic Static Analyzer",
    }


def parse_json_text(text):
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.I)
    match = re.search(r"\{.*\}", cleaned, re.S)
    return json.loads(match.group(0) if match else cleaned)


def call_gemini_endpoint(url, payload_bytes, headers):
    req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=14) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        candidates = data.get("candidates") or []
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought")).strip()
        return parse_json_text(text)


def analyze_with_ai(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci, fallback_ref):
    diff_context = build_ai_diff_context(file_meta)
    prompt = f"""You are a senior staff engineer conducting a rigorous, evidence-based Proof-of-Skill audit on a GitHub Pull Request.
Base EVERY claim strictly on the supplied diff and telemetry. Do not invent files, functions, or tests that do not appear in the input.

Return ONLY valid JSON matching this exact schema:
{{
  "overall_score": <integer 0-100>,
  "summary": "<2-3 sentence technical summary naming the exact subsystems/files changed and engineering purpose>",
  "rubric": {{
    "architecture": {{"score": <0-100>, "rationale": "<1-2 sentences citing specific files/patterns>"}},
    "code_quality": {{"score": <0-100>, "rationale": "<1-2 sentences on readability, error handling, modularity>"}},
    "testing": {{"score": <0-100>, "rationale": "<1-2 sentences referencing actual test files/CI status or lack thereof>"}},
    "security": {{"score": <0-100>, "rationale": "<1-2 sentences referencing static findings or input/auth hygiene>"}}
  }},
  "verified_skills": [
    {{"skill": "<concrete technical skill>", "level": "Foundational|Proficient|Advanced", "files": ["<exact filename>"], "evidence": "<1 specific sentence citing code/symbol from diff>"}}
  ],
  "reviewable_evidence": [
    {{"file": "<exact filename>", "observation": "<concrete code change or engineering decision visible in the diff>", "impact": "<why this proves real engineering competence>"}}
  ],
  "security_notes": ["<1 to 3 concrete security/hygiene observations referencing exact files or static scan results>"],
  "verification_questions": [
    {{"question": "<specific technical question an interviewer can ask the author about a concrete function/change in this diff>", "expected_signal": "<what a genuine author who wrote this code would explain>"}}
  ]
}}

Provide 4-6 verified_skills, 4-5 reviewable_evidence items, and 3 verification_questions.

PR Metadata:
- Repo: {pr_data.get('base', {}).get('repo', {}).get('full_name')}
- Title: {pr_data.get('title')}
- Body: {(pr_data.get('body') or '')[:800]}
- State: {'MERGED' if pr_data.get('merged') else pr_data.get('state')}
- Languages: {json.dumps(file_meta['languages'])}
- File Categories: {json.dumps(file_meta['category_counts'])}
- Test Ratio: {file_meta['test_ratio_pct']}%
- Contributors: {json.dumps(contributors)}
- Commit Hygiene: {json.dumps(hygiene)}
- Peer Reviews: {json.dumps(reviews)}
- CI Checks: {json.dumps(ci)}
- Static Security Findings: {json.dumps(sec_scan['findings'])}

Filtered Code Diffs:
{diff_context}
"""

    # Tier 1: Amazon Bedrock (Converse API works cleanly across Claude/Nova/Llama)
    try:
        resp = bedrock.converse(
            modelId=BEDROCK_MODEL_ID,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 2000, "temperature": 0.15},
        )
        content_blocks = resp.get("output", {}).get("message", {}).get("content") or []
        text = "".join(b.get("text", "") for b in content_blocks).strip()
        parsed = parse_json_text(text)
        return normalize_analysis(parsed, f"Amazon Bedrock ({BEDROCK_MODEL_ID})", fallback_ref)
    except Exception as bedrock_err:
        print(f"[git-cred] Bedrock failed, falling back to Gemini: {bedrock_err}")

    # Tier 2: Google Gemini Fallback
    if GEMINI_API_KEY:
        try:
            payload = json.dumps({
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": 0.15,
                    "maxOutputTokens": 4096,
                    "responseMimeType": "application/json",
                },
            }).encode("utf-8")

            studio_url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
            try:
                parsed = call_gemini_endpoint(
                    studio_url,
                    payload,
                    {"Content-Type": "application/json", "x-goog-api-key": GEMINI_API_KEY},
                )
                return normalize_analysis(parsed, f"Google Gemini ({GEMINI_MODEL})", fallback_ref)
            except urllib.error.HTTPError as he:
                if he.code not in (401, 403):
                    raise

            vertex_url = (
                f"https://aiplatform.googleapis.com/v1beta1/publishers/google/models/"
                f"{GEMINI_MODEL}:generateContent?key={urllib.parse.quote(GEMINI_API_KEY)}"
            )
            parsed = call_gemini_endpoint(vertex_url, payload, {"Content-Type": "application/json"})
            return normalize_analysis(parsed, f"Google Gemini ({GEMINI_MODEL})", fallback_ref)
        except Exception as gemini_err:
            print(f"[git-cred] Gemini failed, falling back to Static Analyzer: {gemini_err}")

    # Tier 3: Deterministic Static Analyzer
    return fallback_ref


# =============================================================================
# Auth, Role-Lock, Admin & Audit Layer
# =============================================================================

class ApiError(Exception):
    def __init__(self, status, code, message, extra=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra or {}

    def to_payload(self):
        payload = {"error": self.message, "code": self.code}
        payload.update(self.extra)
        return payload


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def now_ms():
    return int(time.time() * 1000)


def request_meta(event):
    rc = (event.get("requestContext") or {}).get("http") or {}
    identity = (event.get("requestContext") or {}).get("identity") or {}
    ip = rc.get("sourceIp") or identity.get("sourceIp") or ""
    ua = rc.get("userAgent") or _get_header(event, "user-agent") or ""
    return {"ip": str(ip)[:64], "user_agent": str(ua)[:240]}


def parse_body(event):
    raw = (event or {}).get("body")
    if raw is None or raw == "":
        return {}
    if event.get("isBase64Encoded"):
        try:
            raw = base64.b64decode(raw).decode("utf-8")
        except Exception:
            raise ApiError(400, "INVALID_JSON", "Invalid request body encoding.")
    try:
        data = json.loads(raw)
    except Exception:
        raise ApiError(400, "INVALID_JSON", "Invalid JSON request body.")
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ApiError(400, "INVALID_JSON", "Request body must be a JSON object.")
    return data


def query_params(event):
    return (event or {}).get("queryStringParameters") or {}


def _b64url_encode(raw_bytes):
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")


def _b64url_decode(text):
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def make_jwt(user, active_portal):
    if not SESSION_SIGNING_SECRET:
        raise ApiError(500, "CONFIG_ERROR", "SESSION_SIGNING_SECRET is not configured.")
    iat = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user["user_id"],
        "role": user.get("role", "student"),
        "tv": int(user.get("token_version", 1) or 1),
        "active_portal": active_portal,
        "iat": iat,
        "exp": iat + SESSION_TTL_SECONDS,
    }
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h}.{p}".encode("ascii")
    sig = hmac.new(SESSION_SIGNING_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url_encode(sig)}"


def decode_jwt(token):
    if not SESSION_SIGNING_SECRET:
        raise ApiError(500, "CONFIG_ERROR", "SESSION_SIGNING_SECRET is not configured.")
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("malformed")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected = hmac.new(SESSION_SIGNING_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
        try:
            supplied = _b64url_decode(parts[2])
        except Exception:
            raise ApiError(401, "INVALID_TOKEN", "Invalid session token.")
        if not hmac.compare_digest(supplied, expected):
            raise ApiError(401, "INVALID_TOKEN", "Invalid session token.")
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if int(payload.get("exp", 0)) <= int(time.time()):
            raise ApiError(401, "TOKEN_EXPIRED", "Your session has expired. Please sign in again.")
        return payload
    except ApiError:
        raise
    except Exception:
        raise ApiError(401, "INVALID_TOKEN", "Invalid session token.")


def get_item_by_key(key):
    return table.get_item(Key={"auth-id": key}).get("Item")


def get_user(user_id):
    if not user_id:
        return None
    return get_item_by_key(f"USER#{user_id}")


def save_user(user):
    table.put_item(Item=user)


def batch_get_items(keys):
    if not keys:
        return []
    found = []
    client = dynamo_client
    for i in range(0, len(keys), 100):
        chunk = keys[i:i + 100]
        resp = client.batch_get_item(RequestItems={TABLE_NAME: {"Keys": chunk}})
        found.extend((resp.get("Responses") or {}).get(TABLE_NAME) or [])
    return found


def normalize_email(email):
    return (email or "").strip().lower()


def email_lock_id(email_norm):
    return "IDENTITY#EMAIL#" + hashlib.sha256(email_norm.encode("utf-8")).hexdigest()


def google_lock_id(google_sub):
    return "IDENTITY#GOOGLE#" + str(google_sub)


def github_lock_id(github_id):
    return "IDENTITY#GH#" + str(github_id)


def provider_lock_id(provider, provider_id):
    if provider == "google":
        return google_lock_id(provider_id)
    return github_lock_id(provider_id)


def validate_role_mode(role_intent, mode):
    role_intent = (role_intent or "").strip().lower()
    mode = (mode or "").strip().lower()
    if role_intent not in ("student", "recruiter", "admin"):
        raise ApiError(400, "INVALID_ROLE", "role_intent must be student, recruiter, or admin.")
    if mode not in ("login", "signup"):
        raise ApiError(400, "INVALID_MODE", "mode must be login or signup.")
    if role_intent == "admin" and mode == "signup":
        raise ApiError(400, "ADMIN_SIGNUP_BLOCKED", "Administrator accounts cannot self-register.")
    return role_intent, mode


def public_user(user):
    if not user:
        return {}
    return {
        "user_id": user.get("user_id") or str(user.get("auth-id", "")).replace("USER#", ""),
        "role": user.get("role", ""),
        "email": user.get("email_normalized", ""),
        "display_name": user.get("display_name", ""),
        "avatar_url": user.get("avatar_url", ""),
        "company": user.get("company", ""),
        "providers": list(user.get("providers") or []),
        "github_login": user.get("github_login", ""),
        "credential_ids": list(user.get("credential_ids") or []),
        "bookmarks": list(user.get("bookmarks") or []),
        "login_count": int(user.get("login_count", 0) or 0),
        "last_portal": user.get("last_portal", ""),
        "last_login_at": user.get("last_login_at", ""),
        "created_at": user.get("created_at", ""),
    }


def require_auth(event, roles=None):
    header = _get_header(event, "authorization") or ""
    if not header.lower().startswith("bearer "):
        raise ApiError(401, "AUTH_REQUIRED", "Authentication is required.")
    token = header[7:].strip()
    payload = decode_jwt(token)
    user_id = payload.get("sub")
    user = get_user(user_id)
    if not user:
        raise ApiError(401, "SESSION_REVOKED", "Your session was revoked or your identity was removed by an administrator.")
    if int(user.get("token_version", 1) or 1) != int(payload.get("tv", -1)):
        raise ApiError(401, "SESSION_REVOKED", "Your session was revoked or your identity was removed by an administrator.")
    if roles and user.get("role") not in roles:
        raise ApiError(403, "FORBIDDEN", "You do not have permission to perform this action.")
    return user, payload


def transact_put_new(items):
    transact_items = []
    for it in items:
        transact_items.append({
            "Put": {
                "TableName": TABLE_NAME,
                "Item": it,
                "ConditionExpression": "attribute_not_exists(#id)",
                "ExpressionAttributeNames": {"#id": "auth-id"},
            }
        })
    try:
        dynamo_client.transact_write_items(TransactItems=transact_items)
    except ClientError as ce:
        code = ((ce.response or {}).get("Error") or {}).get("Code", "")
        if code in ("TransactionCanceledException", "ConditionalCheckFailedException", "TransactionConflictException"):
            raise ApiError(409, "ACCOUNT_CONFLICT", "An account with this identity was modified concurrently. Please try signing in again.")
        raise


def transact_delete_keys(keys, conditional_keys=None):
    conditional_keys = set(conditional_keys or [])
    transact_items = []
    for key in keys:
        entry = {"Delete": {"TableName": TABLE_NAME, "Key": {"auth-id": key}}}
        if key in conditional_keys:
            entry["Delete"]["ConditionExpression"] = "attribute_exists(#id)"
            entry["Delete"]["ExpressionAttributeNames"] = {"#id": "auth-id"}
        transact_items.append(entry)
    dynamo_client.transact_write_items(TransactItems=transact_items)


def write_log(event_type, status, meta, actor_user_id="", actor_email="", actor_role="", portal="", target_id="", detail=""):
    ts_ms = now_ms()
    created_at = now_iso()
    log_key = f"LOG#{ts_ms}_{uuid.uuid4().hex[:8]}"
    detail_str = detail if isinstance(detail, str) else json.dumps(detail)
    detail_str = detail_str[:400]
    entry = {
        "auth-id": log_key,
        "log_id": log_key,
        "event_type": event_type,
        "status": status,
        "actor_user_id": actor_user_id or "",
        "actor_email": actor_email or "",
        "actor_role": actor_role or "",
        "portal": portal or "",
        "target_id": target_id or "",
        "detail": detail_str,
        "ip": (meta or {}).get("ip", ""),
        "user_agent": (meta or {}).get("user_agent", "")[:160],
        "created_at": created_at,
        "ts_ms": ts_ms,
    }
    table.put_item(Item=entry)
    summary = {
        "log_id": log_key,
        "timestamp": created_at,
        "ts_ms": ts_ms,
        "event_type": event_type,
        "status": status,
        "actor_user_id": entry["actor_user_id"],
        "actor_email": entry["actor_email"],
        "actor_role": entry["actor_role"],
        "portal": entry["portal"],
        "target_id": entry["target_id"],
        "detail": detail_str[:180],
        "ip": entry["ip"],
        "user_agent": entry["user_agent"][:100],
    }
    index_key = {"auth-id": "LOG_INDEX#RECENT"}
    idx_item = table.get_item(Key=index_key).get("Item") or {"auth-id": "LOG_INDEX#RECENT", "entries": []}
    entries = list(idx_item.get("entries") or [])
    entries.insert(0, summary)
    idx_item["entries"] = entries[:200]
    table.put_item(Item=idx_item)


def _http_json(url, method="GET", headers=None, data=None, timeout=12):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {}


def http_get_json(url, headers=None, timeout=12):
    return _http_json(url, "GET", headers=headers, timeout=timeout)


def http_post_form_json(url, form, headers=None, timeout=12):
    hdrs = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    hdrs.update(headers or {})
    return _http_json(url, "POST", headers=hdrs, data=urllib.parse.urlencode(form).encode("utf-8"), timeout=timeout)


def verify_google_id_token(id_token):
    if not id_token:
        raise ApiError(400, "MISSING_GOOGLE_CREDENTIAL", "Google credential is required.")
    if not GOOGLE_CLIENT_ID:
        raise ApiError(500, "CONFIG_ERROR", "GOOGLE_CLIENT_ID is not configured.")
    # NOTE: This endpoint validates the Google ID token via Google's tokeninfo API.
    # Hardened production upgrade: verify the RS256 signature locally with cached
    # Google JWK/PEM certs (or the google-auth library) instead of a network round-trip.
    try:
        data = http_get_json(
            "https://oauth2.googleapis.com/tokeninfo?id_token=" + urllib.parse.quote(id_token, safe="")
        )
    except Exception as exc:
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", f"Google token verification failed: {exc}")
    if not isinstance(data, dict):
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", "Google token verification failed.")
    if data.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", "Google token issuer is invalid.")
    if data.get("aud") != GOOGLE_CLIENT_ID:
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", "Google token audience mismatch.")
    try:
        exp = int(data.get("exp", 0))
    except Exception:
        exp = 0
    if exp <= int(time.time()):
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", "Google token has expired.")
    ev = data.get("email_verified")
    if not (ev is True or str(ev).strip().lower() == "true"):
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", "Google account email is not verified.")
    if not data.get("sub"):
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", "Google token is missing a subject identifier.")
    if not data.get("email"):
        raise ApiError(401, "GOOGLE_TOKEN_INVALID", "Google token is missing an email address.")
    return data


def _attach_provider(user, provider, provider_id, email_norm, email_verified, profile, company=""):
    providers = list(user.get("providers") or [])
    if provider not in providers:
        providers.append(provider)
    user["providers"] = providers
    if provider == "google":
        user["google_sub"] = str(provider_id)
    else:
        user["github_id"] = str(provider_id)
        user["github_login"] = (profile or {}).get("github_login") or user.get("github_login") or ""
    if email_verified and email_norm:
        user["email_normalized"] = email_norm
        user["email_verified"] = True
    if (profile or {}).get("display_name"):
        user["display_name"] = profile["display_name"]
    if (profile or {}).get("avatar_url"):
        user["avatar_url"] = profile["avatar_url"]
    if company or (profile or {}).get("company"):
        if not user.get("company") or company:
            user["company"] = str(company or profile.get("company") or "").strip()[:120]
    return user


def resolve_or_create_account(provider, provider_id, verified_email, email_verified, profile, role_intent, mode, req_meta, company=""):
    role_intent, mode = validate_role_mode(role_intent, mode)
    if provider not in ("google", "github"):
        raise ApiError(400, "INVALID_PROVIDER", "Unsupported identity provider.")
    provider_id = str(provider_id)
    email_norm = normalize_email(verified_email)
    if not email_norm:
        raise ApiError(400, "EMAIL_REQUIRED", "A verified email address is required.")

    provider_lock = provider_lock_id(provider, provider_id)
    email_lock = email_lock_id(email_norm) if email_verified else None
    lookup_keys = [{"auth-id": provider_lock}]
    if email_lock:
        lookup_keys.append({"auth-id": email_lock})
    found = batch_get_items(lookup_keys)
    found_by_key = {it.get("auth-id"): it for it in found if it}
    user_ids = {it.get("user_id") for it in found if it and it.get("user_id")}
    if len(user_ids) > 1:
        write_log("ACCOUNT_CONFLICT", "error", req_meta, actor_email=email_norm, portal=role_intent,
                  detail="Email and provider locks resolve to different users")
        raise ApiError(409, "ACCOUNT_CONFLICT", "This email and login provider are linked to different accounts. Contact an administrator.")

    existing_user = None
    if user_ids:
        existing_user = get_user(next(iter(user_ids)))
        if existing_user is None:
            raise ApiError(409, "ACCOUNT_CONFLICT", "Identity records are inconsistent. Contact an administrator.")

    if existing_user:
        existing_role = existing_user.get("role")
        if existing_role == "admin":
            pass  # Admins may sign in through admin, student, or recruiter portals.
        elif existing_role != role_intent:
            write_log(
                "ROLE_MISMATCH_BLOCKED", "blocked", req_meta,
                actor_user_id=existing_user.get("user_id", ""),
                actor_email=email_norm,
                actor_role=existing_role or "",
                portal=role_intent,
                target_id=existing_user.get("user_id", ""),
                detail=f"registered={existing_role}; attempted={role_intent}; provider={provider}",
            )
            raise ApiError(
                403,
                "ROLE_MISMATCH",
                f"This account is registered as a {str(existing_role).capitalize()} profile and cannot sign in to the {role_intent.capitalize()} portal.",
                {"registered_role": existing_role, "attempted_role": role_intent},
            )

        new_locks = []
        if email_lock and email_lock not in found_by_key:
            new_locks.append({
                "auth-id": email_lock,
                "user_id": existing_user["user_id"],
                "role": existing_role,
                "provider": "email",
                "created_at": now_iso(),
            })
        if provider_lock not in found_by_key:
            new_locks.append({
                "auth-id": provider_lock,
                "user_id": existing_user["user_id"],
                "role": existing_role,
                "provider": provider,
                "created_at": now_iso(),
            })
        if new_locks:
            transact_put_new(new_locks)

        _attach_provider(existing_user, provider, provider_id, email_norm, email_verified, profile, company)
        existing_user["login_count"] = int(existing_user.get("login_count", 0) or 0) + 1
        existing_user["last_login_at"] = now_iso()
        existing_user["last_portal"] = role_intent
        save_user(existing_user)
        write_log(
            "LOGIN", "success", req_meta,
            actor_user_id=existing_user["user_id"],
            actor_email=email_norm,
            actor_role=existing_role,
            portal=role_intent,
            target_id=existing_user["user_id"],
            detail=f"provider={provider}; registered_role={existing_role}",
        )
        return {
            "token": make_jwt(existing_user, role_intent),
            "user": public_user(existing_user),
            "active_portal": role_intent,
            "role": existing_role,
        }

    # No existing account — resolve creation policy.
    if role_intent == "admin":
        if email_norm not in ADMIN_ALLOWLIST_EMAILS:
            write_log(
                "ADMIN_LOGIN_DENIED", "blocked", req_meta,
                actor_email=email_norm,
                portal="admin",
                detail=f"Non-allowlisted administrator attempt via {provider}",
            )
            raise ApiError(403, "ADMIN_UNAUTHORIZED", "This account is not authorized for administrator access.")
    else:
        if mode == "login":
            write_log(
                "ACCOUNT_NOT_FOUND", "error", req_meta,
                actor_email=email_norm,
                portal=role_intent,
                detail=f"No account for provider={provider}; mode=login",
            )
            raise ApiError(
                404,
                "ACCOUNT_NOT_FOUND",
                f"No {role_intent.capitalize()} account exists for this identity. Create an account first.",
                {"attempted_role": role_intent},
            )

    user_id = "u_" + uuid.uuid4().hex[:16]
    ts = now_iso()
    user = {
        "auth-id": f"USER#{user_id}",
        "user_id": user_id,
        "role": role_intent,
        "email_normalized": email_norm,
        "email_verified": bool(email_verified),
        "display_name": (profile or {}).get("display_name") or email_norm.split("@")[0],
        "avatar_url": (profile or {}).get("avatar_url") or "",
        "company": str(company or (profile or {}).get("company") or "").strip()[:120],
        "providers": [provider],
        "credential_ids": [],
        "bookmarks": [],
        "token_version": 1,
        "login_count": 1,
        "last_portal": role_intent,
        "last_login_at": ts,
        "created_at": ts,
    }
    if provider == "google":
        user["google_sub"] = provider_id
    else:
        user["github_id"] = provider_id
        user["github_login"] = (profile or {}).get("github_login") or ""

    items_to_write = [user]
    if email_lock and email_verified:
        items_to_write.append({
            "auth-id": email_lock,
            "user_id": user_id,
            "role": role_intent,
            "provider": "email",
            "created_at": ts,
        })
    items_to_write.append({
        "auth-id": provider_lock,
        "user_id": user_id,
        "role": role_intent,
        "provider": provider,
        "created_at": ts,
    })
    transact_put_new(items_to_write)

    if role_intent == "admin":
        write_log(
            "ADMIN_BOOTSTRAP", "success", req_meta,
            actor_user_id=user_id,
            actor_email=email_norm,
            actor_role="admin",
            portal="admin",
            target_id=user_id,
            detail=f"Allowlisted administrator bootstrapped via {provider}",
        )
    else:
        write_log(
            "SIGN_UP", "success", req_meta,
            actor_user_id=user_id,
            actor_email=email_norm,
            actor_role=role_intent,
            portal=role_intent,
            target_id=user_id,
            detail=f"provider={provider}; role={role_intent}",
        )
    write_log(
        "LOGIN", "success", req_meta,
        actor_user_id=user_id,
        actor_email=email_norm,
        actor_role=role_intent,
        portal=role_intent,
        target_id=user_id,
        detail=f"provider={provider}; registered_role={role_intent}",
    )
    return {
        "token": make_jwt(user, role_intent),
        "user": public_user(user),
        "active_portal": role_intent,
        "role": role_intent,
    }


# --- Route handlers ---------------------------------------------------------

def handle_google_auth(event, meta):
    body = parse_body(event)
    role_intent, mode = validate_role_mode(body.get("role_intent") or body.get("role"), body.get("mode") or "login")
    credential = (body.get("credential") or body.get("id_token") or "").strip()
    data = verify_google_id_token(credential)
    company = str(body.get("company") or "").strip()[:120]
    profile = {
        "display_name": (data.get("name") or "").strip() or (data.get("email") or "").split("@")[0],
        "avatar_url": data.get("picture") or "",
        "company": company,
    }
    return resolve_or_create_account(
        "google", data["sub"], data.get("email"), True, profile, role_intent, mode, meta, company=company
    )


def handle_github_start(event, meta):
    body = parse_body(event)
    role_intent, mode = validate_role_mode(body.get("role_intent") or body.get("role"), body.get("mode") or "login")
    if not GITHUB_CLIENT_ID:
        raise ApiError(500, "CONFIG_ERROR", "GITHUB_CLIENT_ID is not configured.")
    redirect_uri = (body.get("redirect_uri") or "").strip()
    if not redirect_uri or redirect_uri not in ALLOWED_REDIRECT_URIS:
        raise ApiError(400, "INVALID_REDIRECT_URI", "redirect_uri is not in the allowed redirect URI list.")
    code_challenge = (body.get("code_challenge") or "").strip()
    if not code_challenge:
        raise ApiError(400, "MISSING_CODE_CHALLENGE", "PKCE code_challenge is required.")
    state = secrets.token_urlsafe(32)
    now = int(time.time())
    state_item = {
        "auth-id": "OAUTH_STATE#" + hashlib.sha256(state.encode("utf-8")).hexdigest(),
        "role_intent": role_intent,
        "mode": mode,
        "code_challenge": code_challenge,
        "redirect_uri": redirect_uri,
        "company": str(body.get("company") or "").strip()[:120],
        "expires_at": now + OAUTH_STATE_TTL_SECONDS,
        "created_at": now,
    }
    table.put_item(Item=state_item)
    params = {
        "client_id": GITHUB_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": "read:user user:email",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "allow_signup": "true",
    }
    authorize_url = "https://github.com/login/oauth/authorize?" + urllib.parse.urlencode(params)
    return {"authorize_url": authorize_url, "state": state}


def handle_github_callback(event, meta):
    body = parse_body(event)
    code = (body.get("code") or "").strip()
    state = (body.get("state") or "").strip()
    code_verifier = (body.get("code_verifier") or "").strip()
    if not code or not state:
        raise ApiError(400, "OAUTH_PARAMETERS_MISSING", "OAuth code and state are required.")
    if not GITHUB_CLIENT_ID or not GITHUB_CLIENT_SECRET:
        raise ApiError(500, "CONFIG_ERROR", "GitHub OAuth credentials are not configured.")

    state_key = "OAUTH_STATE#" + hashlib.sha256(state.encode("utf-8")).hexdigest()
    state_item = get_item_by_key(state_key)
    if not state_item:
        raise ApiError(400, "OAUTH_STATE_INVALID", "This GitHub sign-in link has expired or was already used. Please start again.")
    # Atomically consume the state so replay attempts fail even under concurrency.
    try:
        table.delete_item(
            Key={"auth-id": state_key},
            ConditionExpression="attribute_exists(#id)",
            ExpressionAttributeNames={"#id": "auth-id"},
        )
    except ClientError as ce:
        code_err = ((ce.response or {}).get("Error") or {}).get("Code", "")
        if code_err in ("ConditionalCheckFailedException", "TransactionConflictException"):
            raise ApiError(400, "OAUTH_STATE_INVALID", "This GitHub sign-in link has expired or was already used. Please start again.")
        raise

    if int(state_item.get("expires_at", 0)) < int(time.time()):
        raise ApiError(400, "OAUTH_STATE_EXPIRED", "This GitHub sign-in request has expired. Please start again.")

    expected_challenge = (state_item.get("code_challenge") or "").strip()
    if not code_verifier:
        raise ApiError(400, "PKCE_MISMATCH", "PKCE code_verifier is missing.")
    computed_challenge = _b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
    if not hmac.compare_digest(computed_challenge, expected_challenge):
        raise ApiError(400, "PKCE_MISMATCH", "PKCE verification failed.")

    redirect_uri = (state_item.get("redirect_uri") or "").strip()
    if redirect_uri not in ALLOWED_REDIRECT_URIS:
        raise ApiError(400, "INVALID_REDIRECT_URI", "redirect_uri is not in the allowed redirect URI list.")

    try:
        token_data = http_post_form_json(
            "https://github.com/login/oauth/access_token",
            {
                "client_id": GITHUB_CLIENT_ID,
                "client_secret": GITHUB_CLIENT_SECRET,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
            headers={"User-Agent": "git-cred/2.0"},
        )
    except Exception as exc:
        raise ApiError(502, "GITHUB_OAUTH_FAILED", f"GitHub token exchange failed: {exc}")
    access_token = (token_data or {}).get("access_token")
    if not access_token:
        err = (token_data or {}).get("error_description") or (token_data or {}).get("error") or "unknown error"
        raise ApiError(502, "GITHUB_OAUTH_FAILED", f"GitHub token exchange failed: {err}")

    gh_headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {access_token}",
        "X-GitHub-Api-Version": "2026-03-10",
        "User-Agent": "git-cred/2.0",
    }
    try:
        gh_user = http_get_json("https://api.github.com/user", headers=gh_headers)
        emails = http_get_json("https://api.github.com/user/emails", headers=gh_headers)
    except Exception as exc:
        raise ApiError(502, "GITHUB_PROFILE_FAILED", f"GitHub profile lookup failed: {exc}")
    primary = None
    for entry in emails or []:
        if isinstance(entry, dict) and entry.get("primary") and entry.get("verified"):
            primary = entry
            break
    if not primary or not primary.get("email"):
        raise ApiError(400, "EMAIL_NOT_VERIFIED", "Your GitHub account does not have a primary verified email address.")
    if not gh_user or gh_user.get("id") is None:
        raise ApiError(502, "GITHUB_PROFILE_FAILED", "GitHub profile did not return a numeric user id.")

    role_intent = state_item.get("role_intent") or ""
    mode = state_item.get("mode") or "login"
    company = state_item.get("company") or ""
    profile = {
        "display_name": (gh_user.get("name") or "").strip() or gh_user.get("login") or "",
        "avatar_url": gh_user.get("avatar_url") or "",
        "github_login": gh_user.get("login") or "",
        "company": company or (gh_user.get("company") or ""),
    }
    return resolve_or_create_account(
        "github", str(gh_user["id"]), primary["email"], True, profile, role_intent, mode, meta, company=company
    )


def handle_me(event, meta):
    user, payload = require_auth(event)
    active_portal = payload.get("active_portal") or user.get("last_portal") or user.get("role")
    return {"user": public_user(user), "role": user.get("role"), "active_portal": active_portal}


def handle_logout(event, meta):
    user, payload = require_auth(event)
    body = parse_body(event)
    all_sessions = bool(body.get("all_sessions"))
    if all_sessions:
        user["token_version"] = int(user.get("token_version", 1) or 1) + 1
        save_user(user)
    write_log(
        "LOGOUT", "success", meta,
        actor_user_id=user["user_id"],
        actor_email=user.get("email_normalized", ""),
        actor_role=user.get("role", ""),
        portal=payload.get("active_portal") or user.get("last_portal") or "",
        target_id=user["user_id"],
        detail=f"all_sessions={'true' if all_sessions else 'false'}",
    )
    return {"ok": True, "token_version": int(user.get("token_version", 1) or 1)}


def handle_switch_portal(event, meta):
    user, payload = require_auth(event, roles=("admin",))
    body = parse_body(event)
    portal = (body.get("portal") or "").strip().lower()
    if portal not in ("admin", "student", "recruiter"):
        raise ApiError(400, "INVALID_PORTAL", "portal must be admin, student, or recruiter.")
    user["last_portal"] = portal
    save_user(user)
    write_log(
        "PORTAL_SWITCH", "success", meta,
        actor_user_id=user["user_id"],
        actor_email=user.get("email_normalized", ""),
        actor_role=user.get("role", "admin"),
        portal=portal,
        target_id=user["user_id"],
        detail=f"Switched active portal to {portal}",
    )
    return {
        "token": make_jwt(user, portal),
        "user": public_user(user),
        "active_portal": portal,
        "role": user.get("role"),
    }


def handle_inspect(credential_id, event, meta):
    credential_id = (credential_id or "").strip()
    if not credential_id:
        raise ApiError(400, "MISSING_ID", "Credential ID is required.")
    user = None
    payload = None
    if _get_header(event, "authorization"):
        user, payload = require_auth(event)
    elif not ALLOW_PUBLIC_INSPECT:
        raise ApiError(401, "AUTH_REQUIRED", "Sign in to inspect credentials.")
    try:
        item = table.get_item(Key={"auth-id": credential_id}).get("Item")
    except Exception as exc:
        raise ApiError(500, "DB_ERROR", f"Database lookup failed: {exc}")
    if not item:
        raise ApiError(404, "CREDENTIAL_NOT_FOUND", f"No credential found for ID '{credential_id}'.")
    if user:
        write_log(
            "CREDENTIAL_INSPECTED", "success", meta,
            actor_user_id=user["user_id"],
            actor_email=user.get("email_normalized", ""),
            actor_role=user.get("role", ""),
            portal=payload.get("active_portal") or user.get("last_portal") or user.get("role", ""),
            target_id=credential_id,
            detail=f"owner={'true' if item.get('owner_user_id') == user['user_id'] else 'false'}",
        )
    return {"credential": item}


def handle_student_credentials(event, meta):
    user, payload = require_auth(event, roles=("student", "admin"))
    ids = list(user.get("credential_ids") or [])
    creds = []
    if ids:
        found = batch_get_items([{"auth-id": cid} for cid in ids])
        by_id = {it.get("auth-id"): it for it in found if it}
        creds = [by_id[cid] for cid in ids if cid in by_id]
    creds.sort(key=lambda c: c.get("created_at", ""), reverse=True)
    return {"credentials": creds, "credential_ids": ids, "count": len(creds)}


def handle_bookmarks_get(event, meta):
    user, payload = require_auth(event, roles=("recruiter", "admin"))
    return {"bookmarks": list(user.get("bookmarks") or [])}


def handle_bookmarks_post(event, meta):
    user, payload = require_auth(event, roles=("recruiter", "admin"))
    body = parse_body(event)
    auth_id = (body.get("auth_id") or body.get("credential_id") or body.get("id") or "").strip()
    notes = body.get("notes") if body.get("notes") is not None else body.get("note", "")
    notes = str(notes or "").strip()[:300]
    if not auth_id:
        raise ApiError(400, "MISSING_ID", "auth_id is required.")
    item = table.get_item(Key={"auth-id": auth_id}).get("Item")
    if not item:
        raise ApiError(404, "CREDENTIAL_NOT_FOUND", f"No credential found for ID '{auth_id}'.")
    bookmarks = list(user.get("bookmarks") or [])
    ts = now_iso()
    updated = False
    for b in bookmarks:
        if isinstance(b, dict) and b.get("auth_id") == auth_id:
            b["notes"] = notes
            b["updated_at"] = ts
            updated = True
            break
    if not updated:
        bookmarks.insert(0, {"auth_id": auth_id, "notes": notes, "added_at": ts, "updated_at": ts})
    user["bookmarks"] = bookmarks
    save_user(user)
    write_log(
        "BOOKMARK_UPDATED", "success", meta,
        actor_user_id=user["user_id"],
        actor_email=user.get("email_normalized", ""),
        actor_role=user.get("role", ""),
        portal=payload.get("active_portal") or user.get("last_portal") or user.get("role", ""),
        target_id=auth_id,
        detail=f"action=save; notes={'true' if notes else 'false'}",
    )
    return {"bookmarks": bookmarks}


def handle_bookmarks_delete(event, meta):
    user, payload = require_auth(event, roles=("recruiter", "admin"))
    try:
        body = parse_body(event)
    except ApiError:
        body = {}
    qs = query_params(event)
    auth_id = (body.get("auth_id") or body.get("credential_id") or body.get("id") or qs.get("auth_id") or qs.get("id") or "").strip()
    if not auth_id:
        raise ApiError(400, "MISSING_ID", "auth_id is required.")
    bookmarks = [
        b for b in (user.get("bookmarks") or [])
        if not (isinstance(b, dict) and b.get("auth_id") == auth_id)
    ]
    user["bookmarks"] = bookmarks
    save_user(user)
    write_log(
        "BOOKMARK_UPDATED", "success", meta,
        actor_user_id=user["user_id"],
        actor_email=user.get("email_normalized", ""),
        actor_role=user.get("role", ""),
        portal=payload.get("active_portal") or user.get("last_portal") or user.get("role", ""),
        target_id=auth_id,
        detail="action=remove",
    )
    return {"bookmarks": bookmarks}


def _scan_users():
    items = []
    kwargs = {
        "FilterExpression": "begins_with(#id, :prefix)",
        "ExpressionAttributeNames": {"#id": "auth-id"},
        "ExpressionAttributeValues": {":prefix": "USER#"},
    }
    guard = 0
    while guard < 50:
        guard += 1
        resp = table.scan(**kwargs)
        items.extend(resp.get("Items") or [])
        last_key = resp.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def _recent_logs():
    item = get_item_by_key("LOG_INDEX#RECENT") or {}
    entries = list(item.get("entries") or [])
    return entries[:200]


def handle_admin_overview(event, meta):
    require_auth(event, roles=("admin",))
    users = _scan_users()
    role_split = {"student": 0, "recruiter": 0, "admin": 0}
    for u in users:
        role = u.get("role", "")
        if role in role_split:
            role_split[role] += 1
    cutoff = now_ms() - 24 * 60 * 60 * 1000
    logs = _recent_logs()
    logins_24h = 0
    blocked_24h = 0
    for entry in logs:
        try:
            ts = int(entry.get("ts_ms") or 0)
        except Exception:
            ts = 0
        if ts < cutoff:
            continue
        if entry.get("event_type") == "LOGIN" and entry.get("status") == "success":
            logins_24h += 1
        if entry.get("status") == "blocked":
            blocked_24h += 1
    return {
        "overview": {
            "total_users": len(users),
            "role_split": role_split,
            "logins_24h": logins_24h,
            "blocked_24h": blocked_24h,
        },
        "generated_at": now_iso(),
    }


def handle_admin_users(event, meta):
    require_auth(event, roles=("admin",))
    qs = query_params(event)
    role_filter = (qs.get("role") or "").strip().lower()
    q = (qs.get("q") or "").strip().lower()
    users = _scan_users()
    result = []
    for u in users:
        if role_filter and role_filter != "all" and (u.get("role") or "").lower() != role_filter:
            continue
        if q:
            haystack = " ".join([
                str(u.get("display_name") or ""),
                str(u.get("email_normalized") or ""),
                str(u.get("github_login") or ""),
                str(u.get("user_id") or ""),
            ]).lower()
            if q not in haystack:
                continue
        result.append(public_user(u))
    result.sort(key=lambda u: u.get("last_login_at") or u.get("created_at") or "", reverse=True)
    return {"users": result, "count": len(result)}


def handle_admin_logs(event, meta):
    require_auth(event, roles=("admin",))
    qs = query_params(event)
    event_type = (qs.get("event_type") or "").strip().upper()
    status_filter = (qs.get("status") or "").strip().lower()
    role_filter = (qs.get("role") or "").strip().lower()
    q = (qs.get("q") or "").strip().lower()
    logs = _recent_logs()
    out = []
    for entry in logs:
        if event_type and event_type != "ALL" and str(entry.get("event_type") or "").upper() != event_type:
            continue
        if status_filter and status_filter != "all" and str(entry.get("status") or "").lower() != status_filter:
            continue
        if role_filter and role_filter != "all" and str(entry.get("actor_role") or "").lower() != role_filter:
            continue
        if q:
            haystack = " ".join([
                str(entry.get("actor_email") or ""),
                str(entry.get("actor_user_id") or ""),
                str(entry.get("target_id") or ""),
                str(entry.get("detail") or ""),
            ]).lower()
            if q not in haystack:
                continue
        out.append(entry)
    return {"logs": out[:200], "count": len(out[:200])}


def handle_admin_revoke_sessions(user_id, event, meta):
    admin_user, payload = require_auth(event, roles=("admin",))
    target = get_user(user_id)
    if not target:
        raise ApiError(404, "USER_NOT_FOUND", "User not found.")
    target["token_version"] = int(target.get("token_version", 1) or 1) + 1
    save_user(target)
    write_log(
        "SESSION_REVOKED", "success", meta,
        actor_user_id=admin_user["user_id"],
        actor_email=admin_user.get("email_normalized", ""),
        actor_role="admin",
        portal="admin",
        target_id=user_id,
        detail=f"token_version={target['token_version']}",
    )
    return {"user_id": user_id, "token_version": target["token_version"], "revoked": True}


def handle_admin_unlink_provider(user_id, provider, event, meta):
    admin_user, payload = require_auth(event, roles=("admin",))
    provider = (provider or "").strip().lower()
    if provider == "gh":
        provider = "github"
    if provider not in ("google", "github"):
        raise ApiError(400, "INVALID_PROVIDER", "provider must be google or github.")
    target = get_user(user_id)
    if not target:
        raise ApiError(404, "USER_NOT_FOUND", "User not found.")
    providers = list(target.get("providers") or [])
    if provider not in providers:
        raise ApiError(400, "PROVIDER_NOT_LINKED", f"This user does not have a linked {provider} provider.")
    if len(providers) <= 1:
        raise ApiError(409, "LAST_PROVIDER", "Cannot unlink the only remaining login provider.")
    lock_key = None
    if provider == "google":
        if target.get("google_sub"):
            lock_key = google_lock_id(target["google_sub"])
        target.pop("google_sub", None)
    else:
        if target.get("github_id"):
            lock_key = github_lock_id(target["github_id"])
        target.pop("github_id", None)
        target.pop("github_login", None)
    if lock_key:
        table.delete_item(Key={"auth-id": lock_key})
    target["providers"] = [p for p in providers if p != provider]
    save_user(target)
    write_log(
        "PROVIDER_UNLINKED", "success", meta,
        actor_user_id=admin_user["user_id"],
        actor_email=admin_user.get("email_normalized", ""),
        actor_role="admin",
        portal="admin",
        target_id=user_id,
        detail=f"provider={provider}",
    )
    return {"user": public_user(target), "unlinked": provider}


def handle_admin_remove_identity(user_id, event, meta):
    admin_user, payload = require_auth(event, roles=("admin",))
    if user_id == admin_user["user_id"]:
        raise ApiError(403, "CANNOT_REMOVE_SELF", "Administrators cannot remove their own identity.")
    target = get_user(user_id)
    if not target:
        raise ApiError(404, "USER_NOT_FOUND", "User not found.")
    qs = query_params(event)
    try:
        body = parse_body(event)
    except ApiError:
        body = {}
    delete_credentials = str(
        qs.get("delete_credentials", body.get("delete_credentials", "false"))
    ).strip().lower() == "true"

    credential_ids = list(target.get("credential_ids") or [])
    deleted_credentials = 0
    if credential_ids:
        if delete_credentials:
            for cid in credential_ids:
                table.delete_item(Key={"auth-id": cid})
                deleted_credentials += 1
        else:
            for cid in credential_ids:
                table.update_item(
                    Key={"auth-id": cid},
                    UpdateExpression="SET owner_removed = :t",
                    ExpressionAttributeValues={":t": True},
                )

    keys_to_delete = [f"USER#{user_id}"]
    if target.get("email_normalized"):
        keys_to_delete.append(email_lock_id(target["email_normalized"]))
    if target.get("google_sub"):
        keys_to_delete.append(google_lock_id(target["google_sub"]))
    if target.get("github_id"):
        keys_to_delete.append(github_lock_id(target["github_id"]))
    transact_delete_keys(keys_to_delete, conditional_keys=[f"USER#{user_id}"])

    write_log(
        "IDENTITY_REMOVED", "success", meta,
        actor_user_id=admin_user["user_id"],
        actor_email=admin_user.get("email_normalized", ""),
        actor_role="admin",
        portal="admin",
        target_id=user_id,
        detail=f"deleted_credentials={deleted_credentials}; retained_credentials={len(credential_ids) - deleted_credentials}",
    )
    return {
        "removed": True,
        "user_id": user_id,
        "deleted_credentials": deleted_credentials,
        "retained_credentials": len(credential_ids) - deleted_credentials,
    }


def route_api(method, path, event):
    meta = request_meta(event)

    if path == "/auth/google":
        if method != "POST":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_google_auth(event, meta), event=event)

    if path == "/auth/github/start":
        if method != "POST":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_github_start(event, meta), event=event)

    if path == "/auth/github/callback":
        if method != "POST":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_github_callback(event, meta), event=event)

    if path == "/auth/me":
        if method != "GET":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_me(event, meta), event=event)

    if path == "/auth/logout":
        if method != "POST":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_logout(event, meta), event=event)

    if path == "/auth/switch-portal":
        if method != "POST":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_switch_portal(event, meta), event=event)

    if path == "/student/credentials":
        if method != "GET":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_student_credentials(event, meta), event=event)

    if path == "/recruiter/bookmarks":
        if method == "GET":
            return response(200, handle_bookmarks_get(event, meta), event=event)
        if method == "POST":
            return response(200, handle_bookmarks_post(event, meta), event=event)
        if method == "DELETE":
            return response(200, handle_bookmarks_delete(event, meta), event=event)
        raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")

    if path == "/admin/overview":
        if method != "GET":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_admin_overview(event, meta), event=event)

    if path == "/admin/users":
        if method != "GET":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_admin_users(event, meta), event=event)

    if path == "/admin/logs":
        if method != "GET":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_admin_logs(event, meta), event=event)

    match = re.match(r"^/admin/users/([^/]+)/revoke-sessions$", path)
    if match:
        if method != "POST":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_admin_revoke_sessions(urllib.parse.unquote(match.group(1)), event, meta), event=event)

    match = re.match(r"^/admin/users/([^/]+)/identities/([^/]+)$", path)
    if match:
        if method != "DELETE":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(
            200,
            handle_admin_unlink_provider(
                urllib.parse.unquote(match.group(1)),
                urllib.parse.unquote(match.group(2)),
                event,
                meta,
            ),
            event=event,
        )

    match = re.match(r"^/admin/users/([^/]+)$", path)
    if match:
        if method != "DELETE":
            raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")
        return response(200, handle_admin_remove_identity(urllib.parse.unquote(match.group(1)), event, meta), event=event)

    raise ApiError(404, "NOT_FOUND", "Route not found.")


def lambda_handler(event, context):
    method = (
        event.get("requestContext", {}).get("http", {}).get("method")
        or event.get("httpMethod")
        or "GET"
    ).upper()
    path = _event_path(event)

    if method == "OPTIONS":
        origin = _get_header(event, "origin")
        if origin and origin not in ALLOWED_ORIGINS:
            return response(403, {"error": "Origin not allowed."}, event=event)
        return response(200, {"ok": True}, event=event)

    try:
        if path.startswith(("/auth/", "/admin/", "/student/", "/recruiter/")):
            return route_api(method, path, event)

        meta = request_meta(event)
        qparams = query_params(event)

        if method == "GET":
            auth_id = (qparams.get("id") or "").strip()
            if not auth_id:
                return response(200, {
                    "status": "git-cred API v2 live",
                    "table": TABLE_NAME,
                    "engines": ["Amazon Bedrock", f"Google Gemini ({GEMINI_MODEL})", "Static Analyzer"],
                }, event=event)
            return response(200, handle_inspect(auth_id, event, meta), event=event)

        if method == "POST":
            body = parse_body(event)
            action = (body.get("action") or "analyze").strip().lower()

            # Action: Live Cryptographic Re-Verification against GitHub
            if action == "verify":
                if _get_header(event, "authorization"):
                    require_auth(event)
                elif not ALLOW_PUBLIC_INSPECT:
                    raise ApiError(401, "AUTH_REQUIRED", "Sign in to inspect credentials.")
                auth_id = (body.get("auth_id") or "").strip()
                if not auth_id:
                    return response(400, {"error": "auth_id is required for live verification."}, event=event)
                try:
                    res = table.get_item(Key={"auth-id": auth_id})
                    item = res.get("Item")
                    if not item:
                        return response(404, {"error": f"Credential '{auth_id}' not found."}, event=event)

                    owner, repo, pr_number = parse_pr_url(item["pr_url"])
                    live_pr = github_request(f"/repos/{owner}/{repo}/pulls/{pr_number}")
                    live_diff = github_request(
                        f"/repos/{owner}/{repo}/pulls/{pr_number}",
                        accept="application/vnd.github.v3.diff",
                    )
                    live_hash = hashlib.sha256(live_diff.encode("utf-8")).hexdigest()
                    stored_hash = item.get("diff_sha256", "")
                    matched = live_hash == stored_hash
                    return response(200, {
                        "verification": {
                            "auth_id": auth_id,
                            "intact": matched,
                            "stored_sha256": stored_hash,
                            "live_sha256": live_hash,
                            "live_pr_state": "MERGED" if live_pr.get("merged") else (live_pr.get("state") or "").upper(),
                            "checked_at": datetime.now(timezone.utc).isoformat(),
                        }
                    }, event=event)
                except ApiError:
                    raise
                except Exception as e:
                    return response(500, {"error": f"Live verification failed: {str(e)}"}, event=event)

            # Action: Mentor / Faculty / Lead Cryptographic Sign-Off
            if action == "signoff":
                user, payload = require_auth(event, roles=("student", "recruiter", "admin"))
                auth_id = (body.get("auth_id") or "").strip()
                mentor_name = (body.get("mentor_name") or "").strip()
                mentor_role = (body.get("mentor_role") or "Technical Mentor").strip()
                notes = (body.get("notes") or "").strip()[:300]
                if not auth_id or not mentor_name:
                    return response(400, {"error": "auth_id and mentor_name are required."}, event=event)

                try:
                    existing = table.get_item(Key={"auth-id": auth_id}).get("Item")
                    if not existing:
                        return response(404, {"error": f"Credential '{auth_id}' not found."}, event=event)

                    signed_at = datetime.now(timezone.utc).isoformat()
                    attestation_payload = f"{auth_id}:{existing.get('diff_sha256', '')}:{mentor_name}:{mentor_role}:{signed_at}"
                    attestation_hash = hashlib.sha256(attestation_payload.encode("utf-8")).hexdigest()[:24]

                    signoff_obj = {
                        "verified": True,
                        "mentor_name": mentor_name,
                        "mentor_role": mentor_role,
                        "notes": notes,
                        "signed_at": signed_at,
                        "attestation_hash": attestation_hash,
                    }
                    updated = table.update_item(
                        Key={"auth-id": auth_id},
                        UpdateExpression="SET mentor_signoff = :s, mentor_signoffs = list_append(if_not_exists(mentor_signoffs, :empty), :entry)",
                        ExpressionAttributeValues=to_dynamodb({
                            ":s": signoff_obj,
                            ":empty": [],
                            ":entry": [signoff_obj],
                        }),
                        ReturnValues="ALL_NEW",
                    )
                    return response(200, {"credential": updated["Attributes"]}, event=event)
                except ApiError:
                    raise
                except Exception as e:
                    return response(500, {"error": f"Sign-off failed: {str(e)}"}, event=event)

            # Action: Full Pull Request Proof Generation
            user, payload = require_auth(event, roles=("student", "admin"))
            pr_url = (body.get("pr_url") or "").strip()
            if not pr_url:
                return response(400, {"error": "Please provide a public GitHub Pull Request URL."}, event=event)

            try:
                owner, repo, pr_number = parse_pr_url(pr_url)

                # Fetch core PR endpoints concurrently
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    f_pr = pool.submit(github_request, f"/repos/{owner}/{repo}/pulls/{pr_number}")
                    f_diff = pool.submit(
                        github_request,
                        f"/repos/{owner}/{repo}/pulls/{pr_number}",
                        "application/vnd.github.v3.diff",
                    )
                    f_files = pool.submit(github_request, f"/repos/{owner}/{repo}/pulls/{pr_number}/files?per_page=100")
                    f_commits = pool.submit(github_request, f"/repos/{owner}/{repo}/pulls/{pr_number}/commits?per_page=100")

                    pr_data = f_pr.result()
                    diff_text = f_diff.result()
                    pr_files = f_files.result()
                    commits = f_commits.result()

                pr_author = (pr_data.get("user") or {}).get("login", "unknown")
                head_sha = (pr_data.get("head") or {}).get("sha", "")
                base_branch = (pr_data.get("base") or {}).get("ref", "")
                head_branch = (pr_data.get("head") or {}).get("ref", "")

                # Run file analysis, security scan, contributor extraction, and reviews/CI in parallel
                file_meta = analyze_files_metadata(pr_files)
                sec_scan = scan_security_and_hygiene(pr_files)

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f_contrib = pool.submit(extract_contributors, owner, repo, pr_number, pr_author, commits, pr_files)
                    f_signals = pool.submit(extract_review_and_ci_signals, owner, repo, pr_number, head_sha)
                    contributors, hygiene, commit_log = f_contrib.result()
                    reviews, ci = f_signals.result()

                fallback_ref = deterministic_analysis(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci)
                analysis = analyze_with_ai(pr_data, file_meta, sec_scan, contributors, hygiene, reviews, ci, fallback_ref)

                diff_hash = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
                auth_id = f"GC-{uuid.uuid4().hex[:8].upper()}"
                created_at = datetime.now(timezone.utc).isoformat()
                seal_input = f"{auth_id}|{owner}/{repo}#{pr_number}|{head_sha}|{diff_hash}|{created_at}"
                record_seal = hashlib.sha256(seal_input.encode("utf-8")).hexdigest()

                record = {
                    "auth-id": auth_id,
                    "schema_version": "2.0",
                    "pr_url": f"https://github.com/{owner}/{repo}/pull/{pr_number}",
                    "repo": f"{owner}/{repo}",
                    "pr_number": pr_number,
                    "pr_title": pr_data.get("title", ""),
                    "pr_author": pr_author,
                    "pr_state": pr_data.get("state", ""),
                    "merged": bool(pr_data.get("merged", False)),
                    "merged_at": pr_data.get("merged_at") or "",
                    "base_branch": base_branch,
                    "head_branch": head_branch,
                    "head_sha": head_sha,
                    "additions": int(pr_data.get("additions", 0)),
                    "deletions": int(pr_data.get("deletions", 0)),
                    "changed_files": int(pr_data.get("changed_files", 0)),
                    "diff_sha256": diff_hash,
                    "record_seal": record_seal,
                    "file_metrics": {
                        "category_counts": file_meta["category_counts"],
                        "category_lines": file_meta["category_lines"],
                        "languages": file_meta["languages"],
                        "test_ratio_pct": file_meta["test_ratio_pct"],
                        "effective_lines_changed": file_meta["effective_lines_changed"],
                        "noise_lines_excluded": file_meta["noise_lines_excluded"],
                    },
                    "file_diffs": file_meta["file_diffs"],
                    "security_scan": sec_scan,
                    "contributors": contributors,
                    "commit_hygiene": hygiene,
                    "commit_log": commit_log,
                    "peer_reviews": reviews,
                    "ci_checks": ci,
                    "analysis": analysis,
                    "mentor_signoff": {"verified": False},
                    "mentor_signoffs": [],
                    "owner_user_id": user["user_id"],
                    "actor_role": user.get("role", "student"),
                    "created_at": created_at,
                }

                table.put_item(Item=to_dynamodb(record))
                cred_ids = list(user.get("credential_ids") or [])
                if auth_id not in cred_ids:
                    cred_ids.append(auth_id)
                    user["credential_ids"] = cred_ids
                    save_user(user)
                write_log(
                    "PROOF_GENERATED", "success", meta,
                    actor_user_id=user["user_id"],
                    actor_email=user.get("email_normalized", ""),
                    actor_role=user.get("role", ""),
                    portal=payload.get("active_portal") or user.get("last_portal") or user.get("role", ""),
                    target_id=auth_id,
                    detail=f"{owner}/{repo}#{pr_number}",
                )
                return response(200, {"credential": record}, event=event)

            except ApiError:
                raise
            except ValueError as ve:
                return response(400, {"error": str(ve)}, event=event)
            except urllib.error.HTTPError as he:
                return response(
                    he.code,
                    {"error": f"GitHub API error ({he.code}): Verify the PR URL exists and the repository is public."},
                    event=event,
                )
            except Exception as e:
                return response(500, {"error": f"Analysis failed: {str(e)}"}, event=event)

        return response(405, {"error": "Method not allowed."}, event=event)

    except ApiError as ae:
        return response(ae.status, ae.to_payload(), event=event)
    except Exception as exc:
        print(f"[git-cred] Unhandled error: {exc}")
        return response(500, {"error": "Internal server error.", "code": "INTERNAL_ERROR"}, event=event)