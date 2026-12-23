"""Unit tests for git-cred role-lock auth, OAuth flows and admin controls.

Runs with the Python standard library only (no boto3/AWS required): boto3 and
botocore are stubbed out before the Lambda module is imported, and DynamoDB is
replaced with an in-memory fake that implements the subset of operations used
by backend/lambda_function.py (single partition key `auth-id`).
"""

import base64
import copy
import hashlib
import json
import os
import sys
import time
import types
import unittest
from unittest import mock


# ---------------------------------------------------------------------------
# Stub boto3 / botocore so tests run locally without AWS packages installed.
# ---------------------------------------------------------------------------

class ClientError(Exception):
    def __init__(self, error_response, operation_name="Op"):
        self.response = error_response
        self.operation_name = operation_name
        super().__init__(str(error_response))


botocore_mod = types.ModuleType("botocore")
botocore_config_mod = types.ModuleType("botocore.config")
botocore_exceptions_mod = types.ModuleType("botocore.exceptions")


class _Config:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class _DummyTable:
    def __getattr__(self, name):
        raise RuntimeError("DynamoDB table is not mocked in this test")


class _DummyResource:
    def Table(self, name):
        return _DummyTable()

    @property
    def meta(self):
        return types.SimpleNamespace(client=None)


class _DummyBedrock:
    def converse(self, **kwargs):
        raise RuntimeError("Bedrock unavailable in tests")


botocore_config_mod.Config = _Config
botocore_exceptions_mod.ClientError = ClientError
botocore_mod.config = botocore_config_mod
botocore_mod.exceptions = botocore_exceptions_mod
sys.modules["botocore"] = botocore_mod
sys.modules["botocore.config"] = botocore_config_mod
sys.modules["botocore.exceptions"] = botocore_exceptions_mod

boto3_mod = types.ModuleType("boto3")
boto3_mod.resource = lambda *a, **k: _DummyResource()
boto3_mod.client = lambda *a, **k: _DummyBedrock()
sys.modules["boto3"] = boto3_mod

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import lambda_function as lf  # noqa: E402


# ---------------------------------------------------------------------------
# Fake in-memory DynamoDB (single key `auth-id`)
# ---------------------------------------------------------------------------

def _split_top_level(expr):
    parts, depth, cur = [], 0, ""
    for ch in expr:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


class FakeTable:
    def __init__(self, name="git-cred"):
        self.name = name
        self.items = {}

    def get_item(self, Key):
        key = Key["auth-id"]
        if key in self.items:
            return {"Item": copy.deepcopy(self.items[key])}
        return {}

    def put_item(self, Item, ConditionExpression=None, ExpressionAttributeNames=None, **_kwargs):
        key = Item["auth-id"]
        if ConditionExpression and "attribute_not_exists" in ConditionExpression and key in self.items:
            raise ClientError(
                {"Error": {"Code": "ConditionalCheckFailedException", "Message": "attribute exists"}},
                "PutItem",
            )
        self.items[key] = copy.deepcopy(Item)
        return {}

    def delete_item(self, Key, ConditionExpression=None, ExpressionAttributeNames=None, **_kwargs):
        key = Key["auth-id"]
        if ConditionExpression and "attribute_exists" in ConditionExpression and key not in self.items:
            raise ClientError(
                {"Error": {"Code": "ConditionalCheckFailedException", "Message": "attribute missing"}},
                "DeleteItem",
            )
        self.items.pop(key, None)
        return {}

    def update_item(self, Key, UpdateExpression, ExpressionAttributeValues=None, ReturnValues=None, **_kwargs):
        key = Key["auth-id"]
        item = copy.deepcopy(self.items.get(key, {"auth-id": key}))
        values = ExpressionAttributeValues or {}
        expr = UpdateExpression.strip()
        if expr.upper().startswith("SET "):
            expr = expr[4:]
        for clause in _split_top_level(expr):
            field, raw_val = clause.split("=", 1)
            field = field.strip()
            raw_val = raw_val.strip()
            if raw_val.startswith(":"):
                item[field] = copy.deepcopy(values.get(raw_val))
            elif raw_val.startswith("list_append("):
                inner = raw_val[len("list_append("):-1]
                args = _split_top_level(inner)
                first, second = args[0].strip(), args[1].strip()
                existing = item.get(field, [])
                if first.startswith("if_not_exists("):
                    inner_args = _split_top_level(first[len("if_not_exists("):-1])
                    fallback = values.get(inner_args[1].strip())
                    existing = item.get(field, fallback)
                addition = values.get(second)
                item[field] = list(existing or []) + list(addition or [])
            elif "if_not_exists(" in raw_val and "+" in raw_val:
                left, right = raw_val.split("+", 1)
                inner = left[len("if_not_exists("):].strip().rstrip(")")
                # inner: field, :default
                args = _split_top_level(inner)
                fname = args[0].strip()
                default = values.get(args[1].strip(), 0)
                item[field] = int(item.get(fname, default) or 0) + int(values.get(right.strip(), 0) or 0)
            else:
                item[field] = raw_val
        self.items[key] = item
        if ReturnValues == "ALL_NEW":
            return {"Attributes": copy.deepcopy(item)}
        return {}

    def scan(self, **kwargs):
        prefix = None
        filter_expr = kwargs.get("FilterExpression") or ""
        if "begins_with" in filter_expr:
            ev = kwargs.get("ExpressionAttributeValues") or {}
            prefix = ev.get(":prefix")
        items = []
        for it in self.items.values():
            if prefix and not str(it.get("auth-id", "")).startswith(prefix):
                continue
            items.append(copy.deepcopy(it))
        return {"Items": items, "Count": len(items)}


class FakeDynamoClient:
    def __init__(self, fake_table):
        self.table = fake_table

    def batch_get_item(self, RequestItems):
        req = RequestItems[self.table.name]
        found = []
        for key in req.get("Keys", []):
            k = key["auth-id"]
            if k in self.table.items:
                found.append(copy.deepcopy(self.table.items[k]))
        return {"Responses": {self.table.name: found}, "UnprocessedKeys": {}}

    def transact_write_items(self, TransactItems):
        # Validate all conditions first so the transaction is atomic.
        for op in TransactItems:
            if "Put" in op:
                item = op["Put"]["Item"]
                key = item["auth-id"]
                cond = op["Put"].get("ConditionExpression") or ""
                if "attribute_not_exists" in cond and key in self.table.items:
                    raise ClientError(
                        {"Error": {"Code": "TransactionCanceledException", "Message": "Conditional check failed"}},
                        "TransactWriteItems",
                    )
            if "Delete" in op:
                key = op["Delete"]["Key"]["auth-id"]
                cond = op["Delete"].get("ConditionExpression") or ""
                if "attribute_exists" in cond and key not in self.table.items:
                    raise ClientError(
                        {"Error": {"Code": "TransactionCanceledException", "Message": "Conditional check failed"}},
                        "TransactWriteItems",
                    )
        for op in TransactItems:
            if "Put" in op:
                item = op["Put"]["Item"]
                self.table.items[item["auth-id"]] = copy.deepcopy(item)
            if "Delete" in op:
                self.table.items.pop(op["Delete"]["Key"]["auth-id"], None)
        return {}


# ---------------------------------------------------------------------------
# Test harness
# ---------------------------------------------------------------------------

class AuthTestBase(unittest.TestCase):
    def setUp(self):
        self.table = FakeTable("git-cred")
        self.client = FakeDynamoClient(self.table)
        patches = [
            mock.patch.object(lf, "table", self.table),
            mock.patch.object(lf, "dynamo_client", self.client),
            mock.patch.object(lf, "TABLE_NAME", "git-cred"),
            mock.patch.object(lf, "SESSION_SIGNING_SECRET", "unit-test-signing-secret"),
            mock.patch.object(lf, "GOOGLE_CLIENT_ID", "test-google-client-id"),
            mock.patch.object(lf, "GITHUB_CLIENT_ID", "test-github-client-id"),
            mock.patch.object(lf, "GITHUB_CLIENT_SECRET", "test-github-client-secret"),
            mock.patch.object(lf, "ADMIN_ALLOWLIST_EMAILS", ["admin@example.com"]),
            mock.patch.object(lf, "ALLOWED_ORIGINS", [
                "http://localhost:3000",
                "http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com",
            ]),
            mock.patch.object(lf, "ALLOWED_REDIRECT_URIS", ["http://localhost:3000/"]),
            mock.patch.object(lf, "ALLOW_PUBLIC_INSPECT", False),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    # -- HTTP helpers -------------------------------------------------------
    def call(self, method, path="/", body=None, token=None, headers=None, query=None):
        hdrs = dict(headers or {})
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        event = {
            "rawPath": path,
            "requestContext": {
                "http": {
                    "method": method,
                    "path": path,
                    "sourceIp": "203.0.113.7",
                    "userAgent": "unit-test-agent/1.0",
                }
            },
            "headers": hdrs,
            "queryStringParameters": query or {},
            "body": json.dumps(body) if body is not None else None,
        }
        resp = lf.lambda_handler(event, None)
        return resp["statusCode"], json.loads(resp["body"]), resp["headers"]

    def google_payload(self, email, sub, name="Test User"):
        return {
            "iss": "accounts.google.com",
            "aud": "test-google-client-id",
            "exp": int(time.time()) + 3600,
            "email": email,
            "email_verified": "true",
            "sub": sub,
            "name": name,
            "picture": "",
        }

    def google_auth(self, email, sub, role, mode, name="Test User", company=""):
        payload = self.google_payload(email, sub, name)
        with mock.patch.object(lf, "http_get_json", return_value=payload):
            return self.call("POST", "/auth/google", {
                "credential": "fake-google-id-token",
                "role_intent": role,
                "mode": mode,
                "company": company,
            })

    def _pkce(self):
        verifier = "a" * 64
        challenge = lf._b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
        return verifier, challenge

    def github_start(self, role, mode, company=""):
        verifier, challenge = self._pkce()
        status, data, _ = self.call("POST", "/auth/github/start", {
            "role_intent": role,
            "mode": mode,
            "redirect_uri": "http://localhost:3000/",
            "code_challenge": challenge,
            "company": company,
        })
        self.assertEqual(status, 200, data)
        return data["state"], verifier

    def github_callback(self, state, verifier, email, gh_id, login, code="gh-code"):
        def fake_post(url, form, headers=None, timeout=12):
            self.assertIn("github.com/login/oauth/access_token", url)
            self.assertEqual(form.get("code_verifier"), verifier)
            return {"access_token": "gho_test_access_token"}

        def fake_get(url, headers=None, timeout=12):
            if url.endswith("/user/emails"):
                return [{"email": email, "primary": True, "verified": True}]
            if url.endswith("/user"):
                return {"id": gh_id, "login": login, "name": "GitHub User", "avatar_url": ""}
            raise AssertionError(url)

        with mock.patch.object(lf, "http_post_form_json", side_effect=fake_post), \
                mock.patch.object(lf, "http_get_json", side_effect=fake_get):
            return self.call("POST", "/auth/github/callback", {
                "code": code,
                "state": state,
                "code_verifier": verifier,
            })

    def github_auth(self, email, gh_id, login, role, mode, company=""):
        state, verifier = self.github_start(role, mode, company=company)
        return self.github_callback(state, verifier, email, gh_id, login)

    def bootstrap_admin(self, email="admin@example.com", sub="admin-sub-1"):
        status, data, _ = self.google_auth(email, sub, "admin", "login", name="Admin")
        self.assertEqual(status, 200, data)
        return data

    def users(self):
        return [it for k, it in self.table.items.items() if k.startswith("USER#")]

    def logs(self, event_type=None):
        idx = self.table.items.get("LOG_INDEX#RECENT") or {}
        entries = idx.get("entries") or []
        if event_type:
            return [e for e in entries if e.get("event_type") == event_type]
        return entries


class RoleLockTests(AuthTestBase):
    def test_student_google_signup_and_login(self):
        status, data, _ = self.google_auth("student@gmail.com", "g-sub-1", "student", "signup", name="Sam Student")
        self.assertEqual(status, 200, data)
        self.assertEqual(data["user"]["role"], "student")
        self.assertEqual(data["active_portal"], "student")
        self.assertTrue(data["token"])
        self.assertEqual(len(self.users()), 1)
        self.assertEqual(self.logs("SIGN_UP")[0]["status"], "success")

        # /auth/me with the issued token
        me_status, me_data, _ = self.call("GET", "/auth/me", token=data["token"])
        self.assertEqual(me_status, 200, me_data)
        self.assertEqual(me_data["user"]["email"], "student@gmail.com")

        # Returning login via the same Google identity
        status2, data2, _ = self.google_auth("STUDENT@gmail.com", "g-sub-1", "student", "login")
        self.assertEqual(status2, 200, data2)
        self.assertEqual(data2["user"]["user_id"], data["user"]["user_id"])
        self.assertEqual(data2["user"]["login_count"], 2)
        self.assertEqual(len(self.users()), 1)
        self.assertEqual(len(self.logs("LOGIN")), 2)

    def test_student_to_recruiter_and_admin_returns_role_mismatch(self):
        self.google_auth("student@gmail.com", "g-sub-1", "student", "signup")

        s1, d1, _ = self.google_auth("student@gmail.com", "g-sub-1", "recruiter", "login")
        self.assertEqual(s1, 403, d1)
        self.assertEqual(d1["code"], "ROLE_MISMATCH")
        self.assertEqual(d1["registered_role"], "student")
        self.assertEqual(d1["attempted_role"], "recruiter")

        s2, d2, _ = self.google_auth("student@gmail.com", "g-sub-1", "admin", "login")
        self.assertEqual(s2, 403, d2)
        self.assertEqual(d2["code"], "ROLE_MISMATCH")
        self.assertEqual(d2["attempted_role"], "admin")

        blocked = self.logs("ROLE_MISMATCH_BLOCKED")
        self.assertEqual(len(blocked), 2)
        self.assertTrue(all(e["status"] == "blocked" for e in blocked))

        # Student record remains untouched.
        user = self.users()[0]
        self.assertEqual(user["role"], "student")
        self.assertEqual(user["login_count"], 1)

    def test_student_google_to_recruiter_github_same_email_returns_role_mismatch(self):
        self.google_auth("same@gmail.com", "g-sub-2", "student", "signup")

        status, data, _ = self.github_auth("same@gmail.com", 9001, "sameuser", "recruiter", "login")
        self.assertEqual(status, 403, data)
        self.assertEqual(data["code"], "ROLE_MISMATCH")
        self.assertEqual(data["registered_role"], "student")
        self.assertEqual(data["attempted_role"], "recruiter")

        users = self.users()
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["role"], "student")
        self.assertEqual(users[0]["providers"], ["google"])
        self.assertNotIn("github_id", users[0])
        # No GitHub identity lock was minted for the blocked attempt.
        gh_locks = [k for k in self.table.items if k.startswith("IDENTITY#GH#")]
        self.assertEqual(gh_locks, [])

    def test_recruiter_to_student_and_admin_returns_role_mismatch(self):
        status, data, _ = self.google_auth("recruiter@company.com", "g-sub-3", "recruiter", "signup", name="Rita Recruiter")
        self.assertEqual(status, 200, data)
        self.assertEqual(data["user"]["role"], "recruiter")

        s1, d1, _ = self.google_auth("recruiter@company.com", "g-sub-3", "student", "login")
        self.assertEqual(s1, 403, d1)
        self.assertEqual(d1["code"], "ROLE_MISMATCH")

        s2, d2, _ = self.google_auth("recruiter@company.com", "g-sub-3", "admin", "login")
        self.assertEqual(s2, 403, d2)
        self.assertEqual(d2["code"], "ROLE_MISMATCH")
        self.assertEqual(len(self.logs("ROLE_MISMATCH_BLOCKED")), 2)

    def test_non_allowlisted_admin_unauthorized(self):
        status, data, _ = self.google_auth("outsider@gmail.com", "g-sub-4", "admin", "login")
        self.assertEqual(status, 403, data)
        self.assertEqual(data["code"], "ADMIN_UNAUTHORIZED")
        self.assertEqual(self.users(), [])
        denied = self.logs("ADMIN_LOGIN_DENIED")
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["status"], "blocked")

        # Admin self-signup is blocked outright.
        status2, data2, _ = self.google_auth("admin@example.com", "g-sub-admin-x", "admin", "signup")
        self.assertEqual(status2, 400, data2)
        self.assertEqual(data2["code"], "ADMIN_SIGNUP_BLOCKED")

    def test_allowlisted_admin_bootstrap_all_portals_switch_and_authz(self):
        admin = self.bootstrap_admin()
        self.assertEqual(admin["user"]["role"], "admin")
        self.assertEqual(admin["active_portal"], "admin")
        self.assertEqual(len(self.logs("ADMIN_BOOTSTRAP")), 1)

        # Admin can log in through student, recruiter, and admin portals.
        for portal in ("student", "recruiter", "admin"):
            s, d, _ = self.google_auth("admin@example.com", "admin-sub-1", portal, "login")
            self.assertEqual(s, 200, d)
            self.assertEqual(d["role"], "admin")
            self.assertEqual(d["active_portal"], portal)
            self.assertEqual(d["user"]["role"], "admin")

        # /auth/switch-portal issues refreshed tokens.
        for portal in ("student", "recruiter", "admin"):
            s, d, _ = self.call("POST", "/auth/switch-portal", {"portal": portal}, token=admin["token"])
            # Note: the original admin token remains valid until token_version changes.
            self.assertEqual(s, 200, d)
            self.assertEqual(d["active_portal"], portal)
            self.assertEqual(len(self.logs("PORTAL_SWITCH")), ("student", "recruiter", "admin").index(portal) + 1)

        # Student portal authz: proof generation passes authz (400 because no PR URL, not 403).
        s, d, _ = self.call("POST", "/", {"action": "analyze"}, token=admin["token"])
        self.assertEqual(s, 400, d)
        self.assertNotEqual(d.get("code"), "FORBIDDEN")

        # Recruiter portal authz: bookmarks.
        self.table.items["GC-ADMINTEST"] = {
            "auth-id": "GC-ADMINTEST",
            "pr_title": "Sample PR",
            "diff_sha256": "abc",
            "created_at": "2026-01-01T00:00:00+00:00",
        }
        s, d, _ = self.call("GET", "/recruiter/bookmarks", token=admin["token"])
        self.assertEqual(s, 200, d)
        s, d, _ = self.call("POST", "/recruiter/bookmarks", {"auth_id": "GC-ADMINTEST", "notes": "great PR"}, token=admin["token"])
        self.assertEqual(s, 200, d)
        self.assertEqual(len(d["bookmarks"]), 1)
        self.assertEqual(len(self.logs("BOOKMARK_UPDATED")), 1)
        s, d, _ = self.call("DELETE", "/recruiter/bookmarks", {"auth_id": "GC-ADMINTEST"}, token=admin["token"])
        self.assertEqual(s, 200, d)
        self.assertEqual(d["bookmarks"], [])

        # Admin authz across /admin/*.
        for path in ("/admin/overview", "/admin/users", "/admin/logs"):
            s, d, _ = self.call("GET", path, token=admin["token"])
            self.assertEqual(s, 200, (path, d))
        s, overview, _ = self.call("GET", "/admin/overview", token=admin["token"])
        self.assertEqual(overview["overview"]["total_users"], 1)
        self.assertEqual(overview["overview"]["role_split"]["admin"], 1)
        self.assertGreaterEqual(overview["overview"]["logins_24h"], 1)

        # Role filter and search on /admin/users.
        s, d, _ = self.call("GET", "/admin/users", token=admin["token"], query={"role": "admin", "q": "admin@"})
        self.assertEqual(s, 200, d)
        self.assertEqual(d["count"], 1)
        s, d, _ = self.call("GET", "/admin/users", token=admin["token"], query={"role": "student"})
        self.assertEqual(d["count"], 0)

    def test_student_and_recruiter_forbidden_from_admin(self):
        _, student, _ = self.google_auth("student2@gmail.com", "g-sub-5", "student", "signup")
        _, recruiter, _ = self.google_auth("recruiter2@company.com", "g-sub-6", "recruiter", "signup")

        for token in (student["token"], recruiter["token"]):
            for method, path, body in (
                ("GET", "/admin/overview", None),
                ("GET", "/admin/users", None),
                ("GET", "/admin/logs", None),
                ("POST", "/admin/users/whatever/revoke-sessions", {}),
                ("DELETE", "/admin/users/whatever/identities/google", None),
                ("DELETE", "/admin/users/whatever", None),
            ):
                s, d, _ = self.call(method, path, body, token=token)
                self.assertEqual(s, 403, (method, path, d))
                self.assertEqual(d["code"], "FORBIDDEN")

        # Students/recruiters can't use switch-portal either.
        s, d, _ = self.call("POST", "/auth/switch-portal", {"portal": "student"}, token=student["token"])
        self.assertEqual(s, 403, d)

    def test_same_role_provider_linking_merges_onto_one_user(self):
        s, google_user, _ = self.google_auth("linkme@gmail.com", "g-sub-7", "student", "signup")
        self.assertEqual(s, 200, google_user)

        s, gh_user, _ = self.github_auth("linkme@gmail.com", 7007, "linkmegh", "student", "login")
        self.assertEqual(s, 200, gh_user)
        self.assertEqual(gh_user["user"]["user_id"], google_user["user"]["user_id"])
        self.assertEqual(sorted(gh_user["user"]["providers"]), ["github", "google"])
        self.assertEqual(gh_user["user"]["github_login"], "linkmegh")
        self.assertEqual(len(self.users()), 1)

        stored = self.users()[0]
        self.assertEqual(stored["google_sub"], "g-sub-7")
        self.assertEqual(stored["github_id"], "7007")
        self.assertIn("IDENTITY#GOOGLE#g-sub-7", self.table.items)
        self.assertIn("IDENTITY#GH#7007", self.table.items)

    def test_login_mode_on_nonexistent_account_returns_404_without_creating_user(self):
        status, data, _ = self.google_auth("ghost@gmail.com", "g-sub-ghost", "student", "login")
        self.assertEqual(status, 404, data)
        self.assertEqual(data["code"], "ACCOUNT_NOT_FOUND")
        self.assertEqual(self.users(), [])
        self.assertEqual(len(self.logs("ACCOUNT_NOT_FOUND")), 1)

        status2, data2, _ = self.github_auth("ghost2@gmail.com", 12345, "ghostgh", "recruiter", "login")
        self.assertEqual(status2, 404, data2)
        self.assertEqual(data2["code"], "ACCOUNT_NOT_FOUND")
        self.assertEqual(self.users(), [])


class OAuthStateTests(AuthTestBase):
    def test_expired_state_fails_safely(self):
        state, verifier = self.github_start("student", "signup")
        state_key = "OAUTH_STATE#" + hashlib.sha256(state.encode("utf-8")).hexdigest()
        self.table.items[state_key]["expires_at"] = int(time.time()) - 10

        status, data, _ = self.github_callback(state, verifier, "x@gmail.com", 111, "x")
        self.assertEqual(status, 400, data)
        self.assertEqual(data["code"], "OAUTH_STATE_EXPIRED")
        self.assertNotIn(state_key, self.table.items)

    def test_replayed_state_fails_safely(self):
        state, verifier = self.github_start("student", "signup")
        status, data, _ = self.github_callback(state, verifier, "replay@gmail.com", 222, "replay")
        self.assertEqual(status, 200, data)

        status2, data2, _ = self.github_callback(state, verifier, "replay@gmail.com", 222, "replay", code="gh-code-2")
        self.assertEqual(status2, 400, data2)
        self.assertEqual(data2["code"], "OAUTH_STATE_INVALID")
        self.assertEqual(len(self.users()), 1)

    def test_pkce_mismatch_fails_safely(self):
        state, verifier = self.github_start("student", "signup")
        status, data, _ = self.github_callback(state, "b" * 64, "pkce@gmail.com", 333, "pkce")
        self.assertEqual(status, 400, data)
        self.assertEqual(data["code"], "PKCE_MISMATCH")
        self.assertEqual(self.users(), [])
        # State was consumed even on failure.
        state_key = "OAUTH_STATE#" + hashlib.sha256(state.encode("utf-8")).hexdigest()
        self.assertNotIn(state_key, self.table.items)

    def test_redirect_uri_allowlist_enforced(self):
        verifier, challenge = self._pkce()
        status, data, _ = self.call("POST", "/auth/github/start", {
            "role_intent": "student",
            "mode": "signup",
            "redirect_uri": "https://evil.example/callback",
            "code_challenge": challenge,
        })
        self.assertEqual(status, 400, data)
        self.assertEqual(data["code"], "INVALID_REDIRECT_URI")


class AdminControlsTests(AuthTestBase):
    def test_unlink_single_provider_and_last_provider_block(self):
        admin = self.bootstrap_admin()
        s, student, _ = self.google_auth("unlink@gmail.com", "g-sub-unlink", "student", "signup")
        self.assertEqual(s, 200, student)
        uid = student["user"]["user_id"]

        # Only provider cannot be unlinked.
        s, d, _ = self.call("DELETE", f"/admin/users/{uid}/identities/google", token=admin["token"])
        self.assertEqual(s, 409, d)
        self.assertEqual(d["code"], "LAST_PROVIDER")

        # Link GitHub as a second provider.
        s, link_data, _ = self.github_auth("unlink@gmail.com", 4004, "unlinkgh", "student", "login")
        self.assertEqual(s, 200, link_data)

        # Unlink Google successfully.
        before_logs = len(self.logs("PROVIDER_UNLINKED"))
        s, d, _ = self.call("DELETE", f"/admin/users/{uid}/identities/google", token=admin["token"])
        self.assertEqual(s, 200, d)
        self.assertEqual(d["unlinked"], "google")
        self.assertEqual(d["user"]["providers"], ["github"])
        self.assertEqual(len(self.logs("PROVIDER_UNLINKED")), before_logs + 1)

        stored = self.table.items[f"USER#{uid}"]
        self.assertNotIn("google_sub", stored)
        self.assertNotIn("IDENTITY#GOOGLE#g-sub-unlink", self.table.items)

        # Now GitHub is the last remaining provider and cannot be unlinked.
        s, d, _ = self.call("DELETE", f"/admin/users/{uid}/identities/github", token=admin["token"])
        self.assertEqual(s, 409, d)
        self.assertEqual(d["code"], "LAST_PROVIDER")

    def test_remove_identity_deletes_records_revokes_jwt_and_blocks_self(self):
        admin = self.bootstrap_admin()
        s, student, _ = self.google_auth("remove@gmail.com", "g-sub-remove", "student", "signup")
        self.assertEqual(s, 200, student)
        uid = student["user"]["user_id"]
        student_token = student["token"]

        # Link GitHub too so we verify all locks are removed.
        self.github_auth("remove@gmail.com", 5005, "removegh", "student", "login")

        # Attach a minted credential to the user and table.
        self.table.items["GC-REMOVE01"] = {
            "auth-id": "GC-REMOVE01",
            "pr_title": "Minted PR",
            "owner_user_id": uid,
            "created_at": "2026-01-01T00:00:00+00:00",
        }
        user_item = self.table.items[f"USER#{uid}"]
        user_item["credential_ids"] = ["GC-REMOVE01"]

        # Self-removal is blocked.
        s, d, _ = self.call("DELETE", f"/admin/users/{admin['user']['user_id']}", token=admin["token"])
        self.assertEqual(s, 403, d)
        self.assertEqual(d["code"], "CANNOT_REMOVE_SELF")

        # Remove identity, keeping credentials by default (flagged owner_removed).
        s, d, _ = self.call("DELETE", f"/admin/users/{uid}", token=admin["token"])
        self.assertEqual(s, 200, d)
        self.assertTrue(d["removed"])
        self.assertEqual(d["retained_credentials"], 1)
        self.assertNotIn(f"USER#{uid}", self.table.items)
        self.assertNotIn("IDENTITY#EMAIL#" + hashlib.sha256("remove@gmail.com".encode()).hexdigest(), self.table.items)
        self.assertNotIn("IDENTITY#GOOGLE#g-sub-remove", self.table.items)
        self.assertNotIn("IDENTITY#GH#5005", self.table.items)
        self.assertTrue(self.table.items["GC-REMOVE01"]["owner_removed"])
        removed_logs = self.logs("IDENTITY_REMOVED")
        self.assertEqual(len(removed_logs), 1)
        self.assertEqual(removed_logs[0]["target_id"], uid)

        # Existing JWT fails immediately with SESSION_REVOKED.
        s, d, _ = self.call("GET", "/auth/me", token=student_token)
        self.assertEqual(s, 401, d)
        self.assertEqual(d["code"], "SESSION_REVOKED")

    def test_remove_identity_with_delete_credentials_flag(self):
        admin = self.bootstrap_admin()
        s, student, _ = self.google_auth("wipe@gmail.com", "g-sub-wipe", "student", "signup")
        uid = student["user"]["user_id"]
        self.table.items["GC-WIPE0001"] = {
            "auth-id": "GC-WIPE0001",
            "pr_title": "Wipe me",
            "owner_user_id": uid,
            "created_at": "2026-01-01T00:00:00+00:00",
        }
        self.table.items[f"USER#{uid}"]["credential_ids"] = ["GC-WIPE0001"]

        s, d, _ = self.call(
            "DELETE", f"/admin/users/{uid}", token=admin["token"],
            query={"delete_credentials": "true"},
        )
        self.assertEqual(s, 200, d)
        self.assertEqual(d["deleted_credentials"], 1)
        self.assertNotIn("GC-WIPE0001", self.table.items)
        self.assertNotIn(f"USER#{uid}", self.table.items)

    def test_revoke_sessions_invalidates_existing_jwt(self):
        admin = self.bootstrap_admin()
        s, recruiter, _ = self.google_auth("revoke@company.com", "g-sub-revoke", "recruiter", "signup")
        uid = recruiter["user"]["user_id"]

        s, d, _ = self.call("POST", f"/admin/users/{uid}/revoke-sessions", {}, token=admin["token"])
        self.assertEqual(s, 200, d)
        self.assertEqual(d["token_version"], 2)
        self.assertEqual(len(self.logs("SESSION_REVOKED")), 1)

        s, d, _ = self.call("GET", "/auth/me", token=recruiter["token"])
        self.assertEqual(s, 401, d)
        self.assertEqual(d["code"], "SESSION_REVOKED")

    def test_logs_filters_and_logout(self):
        admin = self.bootstrap_admin()
        s, student, _ = self.google_auth("logfilter@gmail.com", "g-sub-log", "student", "signup")
        self.assertEqual(s, 200, student)
        s, d, _ = self.call("POST", "/auth/logout", {"all_sessions": False}, token=student["token"])
        self.assertEqual(s, 200, d)
        self.assertEqual(len(self.logs("LOGOUT")), 1)

        s, d, _ = self.call("GET", "/admin/logs", token=admin["token"], query={"event_type": "SIGN_UP"})
        self.assertEqual(s, 200, d)
        self.assertEqual(d["count"], 1)
        self.assertEqual(d["logs"][0]["actor_email"], "logfilter@gmail.com")
        s, d, _ = self.call("GET", "/admin/logs", token=admin["token"], query={"status": "blocked"})
        self.assertEqual(s, 200, d)
        self.assertEqual(d["count"], 0)


class CorsAndHeadersTests(AuthTestBase):
    def test_preflight_allows_configured_origins_and_methods(self):
        for origin in (
            "http://localhost:3000",
            "http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com",
        ):
            status, data, headers = self.call("OPTIONS", "/auth/google", headers={"Origin": origin})
            self.assertEqual(status, 200, data)
            self.assertEqual(headers.get("Access-Control-Allow-Origin"), origin)
            self.assertNotEqual(headers.get("Access-Control-Allow-Origin"), "*")
            self.assertEqual(headers.get("Access-Control-Allow-Methods"), "GET,POST,DELETE,OPTIONS")
            self.assertIn("Content-Type", headers.get("Access-Control-Allow-Headers", ""))
            self.assertIn("Authorization", headers.get("Access-Control-Allow-Headers", ""))

    def test_preflight_rejects_unknown_origin(self):
        status, data, headers = self.call("OPTIONS", "/auth/google", headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403, data)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_default_origins_include_localhost_and_s3(self):
        defaults = lf.DEFAULT_ALLOWED_ORIGINS
        self.assertTrue(any(o.startswith("http://localhost") for o in defaults))
        self.assertIn("http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com", defaults)

    def test_no_store_on_auth_and_admin_routes(self):
        status, _, headers = self.call("GET", "/auth/me", headers={"Origin": "http://localhost:3000"})
        self.assertEqual(status, 401)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://localhost:3000")

        admin = self.bootstrap_admin()
        status, _, headers = self.call("GET", "/admin/overview", token=admin["token"])
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Cache-Control"), "no-store")


if __name__ == "__main__":
    unittest.main(verbosity=2)
