```markdown
# git-cred — Cryptographic Proof of Engineering Skill

**git-cred** transforms public GitHub Pull Requests into tamper-evident, auditable Proof-of-Skill credentials. Instead of relying on self-reported resumes or team-level repository links, **git-cred** extracts individual commit-level authorship, filters out lockfile and generated-code churn, runs static security and hygiene checks, generates file-anchored technical audits, and seals every credential in Amazon DynamoDB with SHA-256 diff fingerprints.

---

## Live Deployment (`ap-south-1`)

* **Web Application (Amazon S3):** `http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com`
* **Serverless API (AWS Lambda Function URL):** `https://uhnuaxa2doqfcn62b4aookph2y0sgriq.lambda-url.ap-south-1.on.aws/`
* **Source Repository:** `https://github.com/pulakmohanty6/git-cred`

---

## Architecture

```text
┌───────────────────────────┐       HTTPS (JSON)       ┌──────────────────────────────────────────────┐
│   Frontend SPA (S3)       │ ───────────────────────► │   AWS Lambda: git-cred-api (Python 3.13)     │
│   git-cred-ui-anshup      │ ◄─────────────────────── │   • Concurrent GitHub REST & Diff Ingestion  │
└───────────────────────────┘                          │   • Noise-Filtered Commit Attribution        │
                                                       │   • Line-Level Static Security Scanner       │
                                                       │   • SHA-256 Fingerprinting & Record Sealing  │
                                                       └──────────┬─────────────────────────┬─────────┘
                                                                  │                         │
                                                                  ▼                         ▼
                                                  ┌───────────────────────────┐   ┌───────────────────┐
                                                  │   3-Tier AI Audit Chain   │   │  Amazon DynamoDB  │
                                                  │  1. Amazon Bedrock        │   │  Table: git-cred  │
                                                  │     (Claude 3 Haiku)      │   │  PK: auth-id      │
                                                  │  2. Google Gemini 2.5     │   └───────────────────┘
                                                  │  3. Deterministic Static  │
                                                  └───────────────────────────┘

```

### AWS Stack

* **Compute:** AWS Lambda (`git-cred-api`, Python 3.13, zero external dependencies—built purely on Python standard library and `boto3`).
* **Database:** Amazon DynamoDB (`git-cred`, On-Demand capacity, partition key `auth-id`).
* **AI Evaluation:** Amazon Bedrock (`anthropic.claude-3-haiku-20240307-v1:0` via the Converse API) with automatic fallback to Google Gemini (`gemini-2.5-flash`) and a built-in deterministic static analyzer for 100% uptime.
* **Frontend Hosting:** Amazon S3 (`git-cred-ui-anshup`, static website hosting, single-file zero-build SPA).

---

## Core Capabilities

1. **Noise-Filtered Commit Attribution:** Excludes merge commits and lockfiles/generated artifacts (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `*.min.js`, `dist/`, `build/`) when computing individual ownership percentages, test-line contributions, and GPG/SSH signature counts.
2. **Cryptographic Fingerprinting & Live Tamper Check:** Computes a `diff_sha256` hash over the raw unified PR diff and seals the record (`auth-id|repo#pr|head_sha|diff_sha256|created_at`). Recruiters can click **Re-Verify vs GitHub** at any time to verify the live GitHub PR diff has not been altered since credential issuance.
3. **Line-Level Static Security & Hygiene Scan:** Inspects added lines across non-generated files for hardcoded API keys/secrets, dynamic code execution (`eval`/`exec`), shell injection (`subprocess(..., shell=True)`), DOM XSS sinks (`innerHTML`), disabled TLS verification, and unsafe YAML loaders, while tracking structured exception handling and test assertions.
4. **4-Dimension Engineering Rubric:** Evaluates **Architecture & Scope**, **Code Quality & Hygiene**, **Testing & Verification**, and **Security & Edge Cases** (0–100) with file-specific rationales and a file-anchored skills matrix.
5. **Interviewer Authorship Verification Prompts:** Generates targeted technical questions and expected author signals derived directly from the diff so an interviewer or mentor can verify genuine authorship in under two minutes.
6. **Mentor / Faculty Cryptographic Sign-Offs:** Allows technical leads or faculty advisors to inspect the diff and append a signed attestation (`attestation_hash`) bound to the PR's SHA-256 fingerprint.

---

## Repository Structure

```text
git-cred/
├── backend/
│   ├── lambda_function.py          # AWS Lambda handler: PR ingestion, security scanner, 3-tier AI chain, OAuth/role-lock auth, admin APIs
│   └── tests/
│       └── test_auth_role_lock.py  # stdlib unittest suite (fake in-memory DynamoDB, mocked HTTP)
├── frontend/
│   ├── index.html                  # Static SPA shell (zero build step, S3/CloudFront ready)
│   ├── styles.css                  # Liquid-silver glassmorphism design system
│   └── app.js                      # Auth (Google GIS + GitHub PKCE), role portals, admin console
├── infra/
│   └── s3-bucket-policy.json       # Public read bucket policy for S3 static website hosting
├── .gitignore
└── README.md

```

---

## Roles, Identity Locking & Portals

`git-cred` now supports three role-locked portals backed by single-key DynamoDB records in the existing `git-cred` table (partition key `auth-id`, no sort key or GSI). Existing `GC-...` credential items are untouched.

* **Student Portal** (`role: "student"`): mint proofs from public GitHub PRs, list minted `GC-...` credentials, inspect credentials.
* **Recruiter Portal** (`role: "recruiter"`): inspect saved `GC-...` IDs and persist shortlisted bookmarks. Proof-minting is hidden and enforced server-side.
* **Admin Console** (`role: "admin"`): KPI strip, user/identity management, activity logs, session revocation, provider unlinking, identity removal, and quick switching into the Student / Recruiter portals.

**Role lock rules:**
* A non-admin account's `role` is immutable. Attempting to sign in through a different portal returns `403 ROLE_MISMATCH` and logs `ROLE_MISMATCH_BLOCKED`.
* Admin accounts can sign in through the Admin, Student, or Recruiter portal and switch portals via `POST /auth/switch-portal`.
* Admin bootstrap/access is restricted to emails in `ADMIN_ALLOWLIST_EMAILS`. Non-allowlisted admin attempts return `403 ADMIN_UNAUTHORIZED` and log `ADMIN_LOGIN_DENIED`.
* `login` mode on a nonexistent account returns `404 ACCOUNT_NOT_FOUND` (no silent auto-registration). First-time signup must use `mode: "signup"`.
* JWTs are HS256 signed, stored in `sessionStorage`, and revoked immediately when `token_version` is bumped or the identity is removed (`401 SESSION_REVOKED`).

---

## API Reference

| Method | Endpoint / Action | Authorization | Payload / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/` | Public | — | Health check returning active table and AI engine chain |
| `GET` | `/?id=GC-XXXXXXXX` | Authenticated unless `ALLOW_PUBLIC_INSPECT=true` | Query param `id` | Retrieves a sealed Proof-of-Skill record from DynamoDB and logs `CREDENTIAL_INSPECTED` |
| `POST` | `/` `action: "analyze"` | `student` or `admin` | `{"action":"analyze","pr_url":"..."}` | Audits a public GitHub PR, scores it, stores the credential, stamps `owner_user_id`, appends to `credential_ids`, logs `PROOF_GENERATED` |
| `POST` | `/` `action: "verify"` | Authenticated unless `ALLOW_PUBLIC_INSPECT=true` | `{"action":"verify","auth_id":"GC-..."}` | Re-fetches the live GitHub PR diff and compares its SHA-256 hash |
| `POST` | `/` `action: "signoff"` | Any authenticated role | `{"action":"signoff","auth_id":"GC-...","mentor_name":"...","mentor_role":"...","notes":"..."}` | Appends a cryptographically sealed mentor attestation |
| `POST` | `/auth/google` | Public | `{"credential":"<Google ID token>","role_intent":"student\|recruiter\|admin","mode":"login\|signup","company":"..."}` | Verifies Google ID token server-side via `tokeninfo`, then runs role resolution |
| `POST` | `/auth/github/start` | Public | `{"role_intent":"...","mode":"...","redirect_uri":"...","code_challenge":"<S256>","company":"..."}` | Creates a 5-minute OAuth state record and returns `{authorize_url, state}` |
| `POST` | `/auth/github/callback` | Public | `{"code":"...","state":"...","code_verifier":"..."}` | Atomically consumes state, verifies PKCE, exchanges code, picks primary verified GitHub email, runs role resolution |
| `GET` | `/auth/me` | Authenticated | — | Returns current user profile, role and active portal |
| `POST` | `/auth/logout` | Authenticated | `{"all_sessions": false}` | Logs `LOGOUT`; optionally bumps `token_version` to revoke all sessions |
| `POST` | `/auth/switch-portal` | `admin` only | `{"portal":"admin\|student\|recruiter"}` | Updates `last_portal`, logs `PORTAL_SWITCH`, returns refreshed JWT |
| `GET` | `/student/credentials` | `student` or `admin` | — | Lists credentials minted by this student account |
| `GET` | `/recruiter/bookmarks` | `recruiter` or `admin` | — | Lists saved bookmarks for this recruiter |
| `POST` | `/recruiter/bookmarks` | `recruiter` or `admin` | `{"auth_id":"GC-...","notes":"..."}` | Adds/updates a bookmark and logs `BOOKMARK_UPDATED` |
| `DELETE` | `/recruiter/bookmarks` | `recruiter` or `admin` | `{"auth_id":"GC-..."}` | Removes a bookmark and logs `BOOKMARK_UPDATED` |
| `GET` | `/admin/overview` | `admin` only | — | KPI strip: total users, role split, logins (24h), blocked attempts (24h) |
| `GET` | `/admin/users` | `admin` only | `?role=&q=` | Scans `USER#` records, filters and returns safe user projections |
| `GET` | `/admin/logs` | `admin` only | `?event_type=&status=&role=&q=` | Reads `LOG_INDEX#RECENT` (latest 200 log summaries) and filters in memory |
| `POST` | `/admin/users/{user_id}/revoke-sessions` | `admin` only | — | Bumps `token_version`, logs `SESSION_REVOKED` |
| `DELETE` | `/admin/users/{user_id}/identities/{provider}` | `admin` only | `provider` = `google` \| `github` | Removes one provider lock; blocks `LAST_PROVIDER` with `409` |
| `DELETE` | `/admin/users/{user_id}` | `admin` only | `?delete_credentials=true` | Deletes `USER#` and all `IDENTITY#` locks, blocks `CANNOT_REMOVE_SELF`, optionally deletes minted credentials, else flags `owner_removed: true`, logs `IDENTITY_REMOVED` |

### DynamoDB Key Namespaces (same table, partition key `auth-id` only)

| Key | Purpose |
| --- | --- |
| `USER#<user_id>` | User profile, immutable role, providers, bookmarks, credential IDs, `token_version`, login counters |
| `IDENTITY#EMAIL#<sha256(email_normalized)>` | Email ownership lock |
| `IDENTITY#GOOGLE#<google_sub>` | Google identity lock |
| `IDENTITY#GH#<github_numeric_id>` | GitHub identity lock |
| `OAUTH_STATE#<sha256(state)>` | 5-minute GitHub OAuth state record (deleted atomically on callback) |
| `LOG#<ts_ms>_<rand>` | Full audit log entry |
| `LOG_INDEX#RECENT` | Compact manifest of the latest 200 log summaries for single-`GetItem` admin reads |

---

## Deployment & Configuration

### 1. DynamoDB

Create (or reuse) a table named **`git-cred`** in `ap-south-1` with partition key **`auth-id`** (`String`). No sort key or GSI is required.

### 2. Google Cloud OAuth 2.0 Web Client (Google Identity Services)

1. In **Google Cloud Console → APIs & Services → Credentials**, create an **OAuth client ID** of type **Web application**.
2. Add **Authorized JavaScript origins** for every frontend origin you serve:
   * `http://localhost:3000` (and any other local port you use)
   * `http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com`
   * your CloudFront HTTPS domain (e.g. `https://dxxxxxx.cloudfront.net`)
3. Add **Authorized redirect URIs** if you use popup/redirect variants (GIS One Tap button uses the JS origin, not a redirect URI).
4. Copy the **Client ID** into:
   * Lambda env var `GOOGLE_CLIENT_ID`
   * `frontend/app.js` constant `GOOGLE_CLIENT_ID`
5. Google sign-in is loaded from `https://accounts.google.com/gsi/client` (modern GIS library; not deprecated `gapi.auth2`). The ID token (`credential`) is posted to `POST /auth/google` for server-side verification.

### 3. GitHub OAuth App (PKCE + callback URL)

1. In **GitHub → Settings → Developer settings → OAuth Apps → New OAuth App**:
   * **Homepage URL:** your frontend origin (S3 or CloudFront URL)
   * **Authorization callback URL:** `OAUTH_REDIRECT_URI` (same origin + path as the SPA, e.g. `https://dxxxxxx.cloudfront.net/` or `http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com/`)
2. Copy the **Client ID** and generate a **Client secret**.
3. Configure `frontend/app.js` constant `OAUTH_REDIRECT_URI` to match the same callback URL exactly, and add it to `ALLOWED_REDIRECT_URIS` on the Lambda.
4. GitHub sign-in uses the Authorization Code flow with **PKCE (`S256`)** and a server-verified `state` value. The backend requests scopes `read:user user:email`, exchanges the code with `code_verifier`, and selects only the **primary + verified** email from `/user/emails`. GitHub's `access_token` is never sent to the browser.

### 4. AWS Lambda (`git-cred-api`)

1. Use a **Python 3.13** function (`git-cred-api`) with a **Function URL** enabled (`Auth type: NONE`).
2. **Leave Function URL Console CORS OFF.** CORS is handled exclusively inside `backend/lambda_function.py` so headers are never duplicated. The Lambda returns `Access-Control-Allow-Methods: GET,POST,DELETE,OPTIONS` and `Access-Control-Allow-Headers: Content-Type,Authorization` for origins listed in `ALLOWED_ORIGINS`.
3. Deploy `backend/lambda_function.py` at the function root as `lambda_function.py` (only Python 3.13 standard library + pre-installed `boto3`; no extra packages).
4. Set Timeout to **1 minute**.
5. **IAM permissions** — attach an execution role policy granting the following on the `git-cred` table ARN (`arn:aws:dynamodb:ap-south-1:<account-id>:table/git-cred`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:BatchGetItem",
        "dynamodb:TransactWriteItems",
        "dynamodb:Scan"
      ],
      "Resource": "arn:aws:dynamodb:ap-south-1:<account-id>:table/git-cred"
    }
  ]
}
```

Plus `bedrock:InvokeModel` / `bedrock:Converse` for the AI chain (e.g. `AmazonBedrockFullAccess`).

6. **Environment Variables:**

| Variable | Required | Example / Notes |
| --- | --- | --- |
| `DYNAMODB_TABLE_NAME` | No (defaults to `git-cred`) | `git-cred` |
| `TABLE_NAME` | Legacy fallback | `git-cred` (kept for backward compatibility) |
| `BEDROCK_MODEL_ID` | No | `anthropic.claude-3-haiku-20240307-v1:0` |
| `GEMINI_API_KEY` | Optional | Gemini fallback key |
| `GEMINI_MODEL` | No | `gemini-2.5-flash` |
| `GITHUB_TOKEN` | Optional | GitHub PAT to raise API rate limits from 60 to 5,000 req/hr |
| `GOOGLE_CLIENT_ID` | Yes (for Google auth) | Your Google OAuth Web Client ID |
| `GITHUB_CLIENT_ID` | Yes (for GitHub auth) | Your GitHub OAuth App Client ID |
| `GITHUB_CLIENT_SECRET` | Yes (for GitHub auth) | Your GitHub OAuth App Client Secret |
| `SESSION_SIGNING_SECRET` | Yes | Long random string used to sign HS256 session JWTs |
| `ADMIN_ALLOWLIST_EMAILS` | Yes | Comma-separated admin emails, e.g. `you@example.com,admin@example.com` (case-insensitive) |
| `ALLOWED_ORIGINS` | No (has safe defaults) | Comma-separated origins. Defaults include `http://localhost`, `http://localhost:3000`, `http://localhost:5173`, `http://localhost:8080`, `http://127.0.0.1:*`, and the S3 website URL (`http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com`, HTTPS variants). Lock to your CloudFront domain when ready, e.g. `https://dxxxxxx.cloudfront.net` |
| `ALLOWED_REDIRECT_URIS` | No (has safe defaults) | Comma-separated exact `redirect_uri` values. Defaults include localhost ports and the S3 website URL (with `/` and `/index.html`). Add your CloudFront URL exactly. |
| `ALLOW_PUBLIC_INSPECT` | No (default `false`) | Set to `true` only if you want unauthenticated `GET /?id=GC-...` inspection. Default requires a signed-in session. |

**CORS behavior:** `OPTIONS` preflight is answered by the Lambda. Requests from origins in `ALLOWED_ORIGINS` receive `Access-Control-Allow-Origin: <exact origin>` (never `*`). Unknown origins receive `403` on preflight with no CORS allow header. `/auth/*` and `/admin/*` responses include `Cache-Control: no-store`.

### 5. Amazon S3 (`git-cred-ui-anshup`) / CloudFront

1. Create bucket **`git-cred-ui-anshup`**, disable *Block all public access*, and apply `infra/s3-bucket-policy.json`.
2. Enable **Static website hosting** with `index.html` as both the Index and Error document (or use a CloudFront distribution with HTTPS and an origin access control in front of the bucket).
3. Upload `frontend/index.html`, `frontend/styles.css`, and `frontend/app.js` to the bucket root. No build step is required.
4. In `frontend/app.js`, set `API_BASE_URL`, `GOOGLE_CLIENT_ID`, and `OAUTH_REDIRECT_URI` (must match `ALLOWED_REDIRECT_URIS`).
5. For HTTPS (recommended for production), put CloudFront in front of the bucket, add the CloudFront domain to `ALLOWED_ORIGINS` and `ALLOWED_REDIRECT_URIS`, update `OAUTH_REDIRECT_URI` in `app.js`, and add the URL as a Google authorized JS origin and GitHub callback URL.

### 6. Running Backend Tests

The tests use only the Python standard library (boto3/botocore are stubbed, DynamoDB is an in-memory fake, HTTP is mocked):

```bash
python -m unittest backend.tests.test_auth_role_lock -v
```

Expected: **22 tests passing**.

---

## Quick Demo Walkthrough

1. Open `http://git-cred-ui-anshup.s3-website.ap-south-1.amazonaws.com` (or your CloudFront URL).
2. On the landing page, either click **CONTINUE AS STUDENT** / **CONTINUE AS RECRUITER**, or click **Sign in as Admin**.
3. Sign in with **Google** or **GitHub** for the locked role. First-time users must use the **Sign Up** tab; returning users use **Sign In**.
4. As a Student, paste `https://github.com/aws/aws-cdk/pull/36538` (or any public PR) and click **Analyze & Issue Proof**.
5. Inspect the **Engineering Rubric**, **Verified Technical Skills**, **Commit-Level Contributor Attribution**, **Interviewer Verification Prompts**, and **Interactive Diff Audit Inspector**.
6. Click **Re-Verify vs GitHub** to confirm the live SHA-256 diff match, add a **Mentor Sign-Off**, and copy the share link.
7. As a Recruiter, inspect a `GC-...` ID and **Save Bookmark** to persist a shortlist entry.
8. As an allowlisted Admin, use the Admin console to review KPI cards, users/identities, activity logs, revoke sessions, unlink providers, and remove identities. Use the portal switcher to jump into the Student or Recruiter portal.

---

## Contributors

* **Anshup** ([@AnshuPx17](https://www.google.com/search?q=https://github.com/AnshuPx17))
* **Pulak Mohanty** ([@pulakmohanty6](https://www.google.com/search?q=https://github.com/pulakmohanty6))
* **Aaruni Sahay** ([@aarunisahay20](https://www.google.com/search?q=https://github.com/aarunisahay20))
