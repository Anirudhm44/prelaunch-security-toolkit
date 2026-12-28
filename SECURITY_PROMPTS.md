# SECURITY_PROMPTS.md — All 36 copy-paste prompts

Companion plain-text prompt file referenced on PDF p. 2 (printed p. 1).
Paste the Project Context block above every prompt, in a fresh AI conversation with full codebase access.
Never paste real secret values into a chat; refer to keys by variable name.

---

## PROJECT CONTEXT (paste above every prompt)

```text
PROJECT CONTEXT (paste above any prompt in this toolkit)
- What the app does: [e.g. Plantly - people track and order houseplants]
- Who uses it: [public consumers / my team / businesses]
- Built with: [Lovable / Bolt / v0 / Cursor / Claude Code / Replit / other]
- Stack: [e.g. Next.js 15 + Supabase + Stripe + OpenAI]
- Hosting: [Vercel / Netlify / Render / Railway / Fly / VPS / other]
- Auth: [Supabase Auth / Clerk / Auth.js / Firebase / custom]
- User roles: [e.g. user, admin]
- Sensitive data: [emails, addresses, payments, health, messages, files...]
- Status: [not launched yet / live with ___ users]
- Anything I'm worried about: [optional]
```

---

## 00 · Map my app

```text
Act as a senior application security engineer. Inspect the entire codebase first; do NOT modify any application code in this step.

Create SECURITY_MAP.md with:
1. Stack: languages, frameworks and versions, package manager, hosting/deployment target.
2. Data: every database and how it is reached (server-only or directly from the browser via Supabase/Firebase SDKs), every table/collection and its data sensitivity.
3. Auth: provider or method, where the session lives, where checks occur, and the user roles that exist.
4. Entry points: a table of EVERY page, API route, server action, edge/serverless function, webhook and cron job with path · method · purpose · requires login? · roles allowed · inputs accepted.
5. Third-party services: each service, its purpose, which key it uses, and whether the key is used client-side or server-side.
6. Environment variables: names ONLY (never values), where each is used, and public vs secret.
7. Risky features: file uploads, payments, emails/SMS, AI/LLM calls, URL fetching, admin tools, imports/exports.
8. Questions: anything you could not determine from the code that I need to answer.

Then rank your TOP 5 security concerns in plain English, each mapped to a check number from this toolkit. No fixes yet.
```

## CHECK 01 · Set up proper authentication (CRITICAL, 20-40 MIN)

PDF pp. 7–8 · Area: IDENTITY & ACCESS

```text
Act as a senior application security engineer. Review authentication end to end and make it launch-ready.

AUDIT
1. Identify the auth method (Supabase Auth, Clerk, Auth.js/NextAuth, Firebase Auth, custom JWT, server sessions). If hand-rolled, say so and advise whether to migrate to a proven provider.
2. Enumerate EVERY server entry point: API routes, server actions, route handlers, edge/serverless functions, GraphQL resolvers, RPC/database functions, webhooks and cron routes. For each, state whether login is required and whether the check happens ON THE SERVER inside the handler (not solely in UI, a client route guard, or middleware).
3. Verify sessions are looked up server-side or JWTs are verified with a library (signature, expiry, issuer, audience). Flag decoded-but-unverified tokens, acceptance of alg "none", and hard-coded or weak signing secrets.
4. Confirm the user ID for every read/write comes from the verified session/token, never from the body, query string, URL, or client-controlled header.
5. Check sign-up/login: generic errors ("Invalid email or password") that do not disclose account existence, email verification before sensitive actions, session invalidation on logout and password change, and a sensible session lifetime.
6. For OAuth/magic links: verify the state parameter, exact callback/redirect allowlists, and that ?next= / ?redirect= / ?returnTo= only allow relative paths on this site (no open redirects).

FIX
- Create one reusable server helper (requireUser() / getCurrentUser()) invoked at the top of every protected handler; return 401 when there is no valid session.
- Remove security decisions that rely only on client-side code.
- With Supabase on the server, use a method that re-validates with the auth server (getUser / getClaims), not one that trusts the cookie as-is.

VERIFY
Copy an authenticated request as cURL, remove the cookie/Authorization header, and confirm every protected endpoint returns 401. With two test users, replay A's request with B's ID and confirm 403/404. Log out and confirm the old session is rejected on the server, and that sign-up/login errors never disclose whether an email exists.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 02 · Hide API keys (CRITICAL, 15-30 MIN)

PDF pp. 9–10 · Area: SECRETS & KEYS

```text
Act as a senior application security engineer. Find every API key, token or credential that could reach a browser or mobile bundle and move all secrets to the server.

AUDIT
1. Search the whole codebase including config files for hard-coded credentials: patterns such as sk_, sk-, pk_, AKIA, ghp_, xox, Bearer, api_key, apiKey, secret, token, password, service_role, private_key and long random-looking strings.
2. List every third-party service and classify each key as PUBLISHABLE (Stripe pk_, Supabase anon/publishable with RLS enabled, Firebase web config, domain-restricted Google Maps browser key) or SECRET (Stripe sk_/rk_, OpenAI/Anthropic/other AI keys, Supabase service_role/secret, database URLs, email/SMS keys, webhook secrets, JWT secrets, cloud credentials). State whether each is used client-side or server-side.
3. Flag any secret stored under a browser-exposed prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, PUBLIC_, NUXT_PUBLIC_).
4. Build for production and search the output for secret patterns to see what actually ships.

FIX
- Move every secret into server-only environment variables.
- Replace client-side calls needing a secret with a server route/action/edge function that requires a signed-in user where appropriate, validates input, is rate-limited, and performs only the specific operation the UI needs. Do NOT create a generic proxy forwarding arbitrary URLs or bodies (an open relay).
- For publishable keys, specify exact dashboard restrictions (allowed domains/referrers, allowed APIs, read-only scopes).

IMPORTANT
Deleting a key from code does not un-leak it. List every secret that has EVER appeared in client code or a public repo for rotation (Check 25).

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 03 · Secure my database (CRITICAL, 30-60 MIN)

PDF pp. 11–12 · Area: DATA & INPUTS

```text
Act as a senior application security engineer specialising in database security. Ensure every user can read and change only authorised data and that the database itself is locked down.

AUDIT
1. List every table/collection and storage bucket with intended read/create/update/delete access per role (owner, team, admin, public).
2. Determine whether the database is reached only from server code or directly from the browser (Supabase client, Firebase SDK, etc.).
3. If the browser connects directly:
   - Supabase/Postgres: enable Row Level Security on every table in exposed schemas. Write separate SELECT, INSERT, UPDATE and DELETE policies based on auth.uid(); INSERT and UPDATE policies require WITH CHECK so users cannot create rows owned by someone else or change owner_id/user_id. Use views with security_invoker = true; audit SECURITY DEFINER functions; never base policies on user_metadata (user-editable).
   - Firebase: rewrite rules per path so access depends on request.auth.uid and validates fields being written; remove test-mode and "if true" rules.
   - Storage buckets: private by default with policies restricting users to their own files.
4. If access is server-side: check every query fetching, updating or deleting by ID also verifies ownership/permission (IDOR). List endpoints where a client-supplied ID is not scoped to the current user.
5. Confirm service_role/admin keys and the database connection string appear only in server code.
6. Check DB user privileges (not superuser), no public internet exposure (IP allowlist, never 0.0.0.0/0), TLS connections, and automated backups.
7. Ensure API responses never return sensitive columns (password hashes, tokens, other users' emails, internal flags); select only fields the UI needs.

FIX
Write the missing policies/rules and ownership checks. Show every policy in full SQL/rules syntax with a one-line plain-English explanation.

VERIFY
Produce a two-test-user script proving A cannot read, update or delete B's rows or files, and that a signed-out visitor using only the public key gets nothing private.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 04 · Enforce HTTPS (HIGH, 10-20 MIN)

PDF pp. 13–14 · Area: NETWORK & BROWSER

```text
Act as a senior application security engineer. Make the app HTTPS-only everywhere with no plain-HTTP paths.

AUDIT
1. Identify where TLS is handled (platform-managed, Cloudflare, nginx/Caddy on a VPS, load balancer).
2. Confirm every HTTP request (apex, www, all subdomains, all paths) is permanently redirected (301/308) to HTTPS.
3. Search the codebase for hard-coded "http://" URLs in API calls, images, scripts, fonts, iframes, webhooks, OAuth callbacks, email links, redirects and env values (localhost in dev config is fine).
4. Verify outgoing server connections use TLS (for example sslmode=require for Postgres).
5. Check cookies have the Secure flag.
6. Behind a proxy, confirm the original protocol is read correctly (e.g. app.set('trust proxy', 1) in Express) to avoid redirect loops.

FIX
- Add/confirm HTTP->HTTPS redirect at host or proxy level.
- Add Strict-Transport-Security: max-age=63072000; includeSubDomains (includeSubDomains only when every subdomain serves HTTPS). Do NOT add "preload" without explicit confirmation.
- Replace insecure URLs with https:// or relative URLs.
- Enforce TLS on database and service connections.

VERIFY
Provide curl commands demonstrating the redirect and HSTS header, plus steps to check the console for mixed-content warnings.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 05 · Hash passwords (CRITICAL, 15-30 MIN)

PDF pp. 15–16 · Area: IDENTITY & ACCESS

```text
Act as a senior application security engineer. Ensure passwords are handled and stored correctly everywhere.

AUDIT
1. Find every password-handling path: sign-up, login, change/reset password, admin user creation, invites, seed scripts, imports and tests.
2. If an auth provider handles passwords, confirm this app does not ALSO store, log or forward them (own users table, analytics, logs, emails, error tracking).
3. If this app stores passwords, check the algorithm. Plaintext, reversible encryption, MD5, SHA-1, SHA-256 or any unsalted/fast hash is a Critical finding.
4. Confirm comparison uses the library's constant-time verify function, not == on hashes.
5. Check request loggers, error handlers and error trackers (e.g. Sentry) so request bodies containing passwords are never recorded.
6. Ensure no API response or client state includes a password or password hash, and passwords are never kept in localStorage or cookies.

FIX
- Use Argon2id (OWASP minimum: 19 MiB memory, 2 iterations, parallelism 1) via a maintained library, or bcrypt cost 12 (minimum 10). Note bcrypt only uses the first 72 bytes, so enforce a max length accordingly.
- Migrate weak hashes safely: on each successful login, verify against the legacy hash and immediately re-hash with the new algorithm. Advise on forcing resets for users who never log in again.
- NIST-style password policy: minimum 8 characters (12+ recommended), allow at least 64, allow all characters including spaces, no forced uppercase+symbol rules. Optionally block breached passwords via the Have IBeenPwned range API (k-anonymity).
- Redact password fields from all logs and error reports; never email a password to a user.

VERIFY
Show the shape of a stored hash and provide a test proving a correct password logs in, a wrong one fails, and the plaintext appears in no log output.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 06 · Validate my forms server-side (HIGH, 20-45 MIN)

PDF pp. 17–18 · Area: DATA & INPUTS

```text
Act as a senior application security engineer. Add strict server-side validation to every input accepted by this app.

AUDIT
1. Tabulate every endpoint, server action, form handler, webhook and background job accepting external input (body, query, URL params, headers, cookies, uploaded file metadata) with the fields each accepts.
2. Note whether each is validated on the server today and how.
3. Look specifically for mass assignment: places where req.body or a spread (**data, {...req.body}) flows straight into a database create/update. Flag server-controlled fields (id, user_id/owner_id, role, is_admin, price, amount, status, credits, balance, plan, is_verified, email_verified, created_at).

FIX
- Use ONE validation library suited to the stack (Zod for TypeScript, Pydantic for Python) and validate at the very start of every handler before business logic or DB calls.
- For each field define type, required/optional, numeric min/max, max length for EVERY string, enums where possible, formats (email, URL, UUID, date), and integer minor units (cents) for money.
- Reject unknown fields (strict mode) and copy only allowed fields into database writes. Server-controlled fields must never come from client input.
- Normalise inputs (trim whitespace, lowercase emails) before saving.
- Return a consistent 400 with field-level messages and never a stack trace.
- Set a maximum request body size. Share schemas with the front end where possible; the server check is authoritative.

VERIFY
Write tests sending a negative quantity, a 100,000-character string, a wrong type, a missing required field, and an extra "role":"admin" field. Each must be rejected or ignored, and nothing invalid may reach the database.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 07 · Protect against XSS (HIGH, 20-40 MIN)

PDF pp. 19–20 · Area: DATA & INPUTS

```text
Act as a senior application security engineer. Find and fix every place where user-controlled content could be executed as code in a browser.

AUDIT
1. List every dangerous output sink with file:line and data source: React dangerouslySetInnerHTML, Vue v-html, Svelte {@html}, Angular [innerHTML]/bypassSecurityTrust*, DOM innerHTML/outerHTML/insertAdjacentHTML/document.write/jQuery .html()/.append(), server templates |safe/mark_safe/autoescape off/Markup()/<%- %>/{{{ }}}/raw(), and eval/new Function/string setTimeout/setInterval.
2. Check user-controlled URLs in href, src, action and window.location; only http:, https: and mailto: are allowed; block javascript: and data:.
3. Check user data inserted inside <script> tags, inline event handlers, style attributes or JSON embedded in HTML.
4. Check Markdown/rich-text rendering (raw HTML allowed?), rich-text editors, SVG uploads, HTML emails and PDFs generated with user content.
5. Treat AI/LLM output as untrusted user input; sanitise before rendering as HTML or Markdown.

FIX
- Prefer framework-escaped rendering ({value} in JSX, {{ }} in templates).
- Where HTML is genuinely needed, sanitise with DOMPurify (browser) or a maintained server-side sanitiser using a strict tag/attribute allowlist.
- Validate URL schemes before rendering links.
- Ensure session cookies are HttpOnly (Check 15) and prepare a Content-Security-Policy (Check 14) as a second line of defence.

VERIFY
Write tests submitting <img src=x onerror=alert(1)>, "><svg onload=alert(1)> and javascript:alert(1) through each affected input and assert they render as harmless text.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 08 · Log and monitor suspicious activity (MEDIUM, 20-40 MIN)

PDF pp. 21–22 · Area: MONITORING & RESPONSE

```text
Act as a senior application security engineer. Add security logging and basic alerting without logging sensitive data.

AUDIT
1. Describe current logging: what is logged, where it goes (console, Vercel/Netlify logs, Sentry, Datadog, Axiom, Better Stack), retention, and who can read it.
2. Check whether any log line or error report contains passwords, tokens, session IDs, API keys, reset links, full card numbers or full request bodies with personal data.

FIX
1. Add structured JSON security logging through one helper, e.g. logSecurityEvent(event, details). Cover: login success/failure, logout, sign-up, password change, password reset requested/completed, email change, MFA changes, permission denied (401/403), admin actions and role changes, rate-limit hits (429), payment and webhook events (including signature failures), file uploads, API key creation, and unexpected 5xx.
2. Include UTC timestamp, event name, user ID (if known), IP address, user agent, request ID and outcome in every event. Surface the request ID in error responses so user reports can be matched to log lines.
3. Redact passwords, tokens, cookies, Authorization headers, API keys, full card data and full request bodies everywhere, including error trackers. Strip newlines from user-supplied values to prevent log injection.
4. Configure alerts (or give exact provider steps) for: >10 failed logins for one account or IP in 5 minutes, spikes in 401/403/429/5xx, any new admin or role change, and webhook signature failures.
5. Recommend a retention period and restrict log access to the owner/team.

DELIVER
A one-page SECURITY_RUNBOOK.md: where logs live, how to search one user's activity, what each alert means, and the first three actions when one fires.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 09 · Lock down my admin routes (CRITICAL, 20-40 MIN)

PDF pp. 23–24 · Area: IDENTITY & ACCESS

```text
Act as a senior application security engineer. Ensure only real admins can reach admin functionality, enforced on the server.

AUDIT
1. List every admin, staff, internal or privileged route: pages (/admin, /dashboard/admin), APIs, server actions, GraphQL mutations, database functions, cron/job endpoints and seed/test/debug/migration routes (/api/seed, /api/test, /api/reset-db).
2. For each, state whether the role is verified ON THE SERVER inside the handler for both the page and every data endpoint it calls.
3. Identify the role source. Acceptable: a roles column/table in the database, Supabase app_metadata, Clerk publicMetadata, Firebase custom claims. NOT acceptable: Supabase user_metadata, localStorage, client-set cookies, request parameters, or hard-coded email checks in front-end code.
4. Check whether admin emails or admin endpoint names are exposed in the client bundle.

FIX
- Create one server helper (requireAdmin()) that loads the verified user and checks the role from a trusted source, returning 403 otherwise; call it at the top of every admin handler, not only in middleware or layouts.
- Deny by default: new admin routes must be protected unless explicitly public.
- Protect cron/webhook/internal endpoints with a long random secret in a header compared in constant time, or the platform's cron authentication.
- Remove seed/test/debug endpoints from production or block them by environment.
- Log every admin action (who, what, when, target) using Check 08's logger.
- Explain how to require MFA for admin accounts with my auth provider.

VERIFY
Provide tests proving signed-out -> 401, normal user -> 403 on every admin page and endpoint, admin -> allowed, and that a user cannot self-promote via profile or metadata edits.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 10 · Use parameterized queries (CRITICAL, 15-30 MIN)

PDF pp. 25–26 · Area: DATA & INPUTS

```text
Act as a senior application security engineer. Eliminate SQL, NoSQL, filter-string and command injection.

AUDIT
1. List every database query and flag any whose text is built with string concatenation, template literals, f-strings, .format() or %.
2. Flag unsafe ORM escapes with untrusted input: Prisma $queryRawUnsafe/$executeRawUnsafe/Prisma.raw (the tagged-template $queryRaw`...${value}` form IS parameterized), Sequelize literal()/raw queries, Knex raw() with interpolation, TypeORM query() with strings, SQLAlchemy text() built with f-strings, Django raw()/extra(), Drizzle sql.raw().
3. Flag dynamic identifiers that cannot be parameterized (ORDER BY column, sort direction, table/column names, LIMIT built from input).
4. For NoSQL, flag places where request JSON goes straight into a query, enabling operator injection such as {"$ne": null} or {"$gt": ""}.
5. For Supabase/PostgREST, flag filter strings built from user input (.or(`name.eq.${input}`)) and .rpc() functions building dynamic SQL with EXECUTE.
6. For shell commands, flag exec, spawn with shell: true, os.system, subprocess with shell=True, or shells including user input.

FIX
- Convert flagged queries to parameterized/bound parameters or safe query builders.
- Map dynamic identifiers through a hard-coded allowlist (e.g. sort=price -> "price"); never insert raw values.
- Validate NoSQL input types (strings must be strings) before queries.
- Use argument arrays without a shell, or remove the shell command entirely.
- Confirm the DB user has only required privileges.

VERIFY
Write tests sending ' OR '1'='1, '; DROP TABLE users; -- and {"$ne": null} to every affected input; each must return a normal empty/400 response, never extra data or database errors.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 11 · Check my environment variables (CRITICAL, 15-25 MIN)

PDF pp. 27–28 · Area: SECRETS & KEYS

```text
Act as a senior application security engineer. Audit and clean up environment variable and configuration handling.

AUDIT
1. Build a table of every variable read (process.env, import.meta.env, os.environ, Deno.env, config files) and every .env* file: NAME · where used (client/server/both) · public-safe or SECRET · notes. Show names only, never values.
2. Flag any SECRET with a public prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, PUBLIC_, NUXT_PUBLIC_) or read in client-side code.
3. Check .gitignore covers .env, .env.local, .env.*.local; check whether any .env file is tracked now or was in the past.
4. Flag insecure fallbacks such as process.env.JWT_SECRET || "secret" or silent production use of test values.
5. Check for secret exposure via /api/config, /api/health, error messages, client logs, server-rendered props, Docker images/build args and CI logs.
6. Verify dev and prod use separate values (Stripe test vs live keys, separate database).

FIX
- Rename/move secrets so none are public and secret-using code runs server-side.
- Provide .env.example with every variable name and a safe placeholder; update .gitignore.
- Add start-up validation (Zod, t3-env or pydantic-settings) so the app fails fast with a clear message if a required variable is missing, without printing its value.
- Remove insecure fallbacks. Signing secrets must be at least 32 random bytes; give the generation command.

REPORT
List every variable that may have been exposed (public prefix, committed file, logs) for rotation in Check 25.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 12 · Add rate limiting (HIGH, 20-40 MIN)

PDF pp. 29–30 · Area: NETWORK & BROWSER

```text
Act as a senior application security engineer. Add rate limiting against brute force, spam and cost abuse.

AUDIT
1. List endpoints needing limits grouped as: authentication (login, sign-up, password reset, OTP/MFA verification, magic links), expensive/paid (AI/LLM, email/SMS, file processing, search, exports), user-generated content (comments, contact forms), and the general API.
2. Check existing limits and whether they work on my host. In-memory counters do NOT work on serverless or multiple instances.

FIX
1. Propose a limits table starting from these defaults:
   - Login: 5 attempts per minute per IP+email, with increasing delays after repeated failures.
   - Sign-up: 5 per hour per IP.
   - Password reset / magic link: 3 per hour per email and 10 per hour per IP.
   - OTP/MFA code: 5 attempts per code, then invalidate the code.
   - AI/LLM endpoints: per-user per-minute limits PLUS a daily quota per user/plan.
   - Email/SMS sending: strict per-user and global caps.
   - General API: generous per-IP limit (e.g. 100 per minute).
2. Implement with a shared store suited to the host (Upstash Redis with @upstash/ratelimit, Redis, the database, Vercel WAF or Cloudflare rate limiting). Key by user ID when signed in, otherwise by IP.
3. Obtain the client IP correctly; do not trust a raw spoofable X-Forwarded-For; use the platform's verified header.
4. Return 429 with Retry-After and a friendly message that does not reveal whether an account exists.
5. Log rate-limit hits (Check 08).
6. For paid APIs, document how to set hard spending limits in each provider dashboard as a last line of defence.

VERIFY
Provide a script firing requests at each limited endpoint on localhost or staging and showing the switch to 429.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 13 · Restrict my CORS settings (MEDIUM, 10-20 MIN)

PDF pp. 31–32 · Area: NETWORK & BROWSER

```text
Act as a senior application security engineer. Lock down CORS configuration.

AUDIT
1. Find every CORS configuration point: cors() middleware, framework config (next.config.js headers, vercel.json, netlify.toml/_headers), individual routes setting Access-Control-* manually, Supabase Edge Functions, API gateways, and S3/R2/GCS/Firebase Storage CORS.
2. Report allowed origins, credentials flag, allowed methods and headers for each.
3. Flag Access-Control-Allow-Origin: *, origins reflected from the request without validation, "null" allowed, wildcard combined with credentials, and loose matching (endsWith("plantly.app") also matches evilplantly.app; unanchored regex).
4. Determine whether cross-origin calls are needed at all; if front end and API share an origin, CORS may be unnecessary.

FIX
- Replace wildcards and reflection with an exact-string allowlist from an environment variable (production domains; localhost only in development).
- Allow credentials only if truly needed and never with a wildcard.
- Restrict methods and headers to what the front end actually uses.
- Public, read-only, non-personalised endpoints may use * but must never use cookies.
- Explain in one paragraph why CORS is not authentication and confirm server-side auth remains enforced.

VERIFY
Give curl commands showing an allowed origin receives CORS headers and an unknown origin does not.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 14 · Add security headers (MEDIUM, 20-45 MIN)

PDF pp. 33–34 · Area: NETWORK & BROWSER

```text
Act as a senior application security engineer. Add a strong working set of HTTP security headers to every response.

AUDIT
1. Show which security headers are currently sent and where headers are configured (framework config, middleware, helmet, vercel.json, netlify _headers, nginx/Caddy).
2. List every legitimate third-party origin loaded or connected to (analytics, fonts, Stripe, Supabase, auth provider, image CDN, AI API, maps) for the CSP.

FIX
Add these headers for all routes in the single most appropriate place for the stack:
- Content-Security-Policy starting from: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests. Add only the specific third-party origins found above; avoid 'unsafe-inline' and 'unsafe-eval' for scripts (use nonces/hashes if inline scripts are needed); justify any unsafe value.
- Strict-Transport-Security: max-age=63072000; includeSubDomains
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY (or SAMEORIGIN if framing own pages is required)
- Referrer-Policy: strict-origin-when-cross-origin
- Permissions-Policy: camera=(), microphone=(), geolocation=() (enable only used features)
- Cross-Origin-Opener-Policy: same-origin (same-origin-allow-popups if OAuth or payment popups break)
- Remove X-Powered-By and server version headers.
- Cache-Control: no-store on authenticated pages and API responses with personal data.

ROLLOUT
Ship CSP first as Content-Security-Policy-Report-Only, list what would be blocked on login, checkout, OAuth, payments, uploads and embeds, adjust, then enforce. Specify which pages to click through.

VERIFY
Give the curl command to confirm every header and the expected securityheaders.com grade.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 15 · Secure my session cookies (HIGH, 15-25 MIN)

PDF pp. 35–36 · Area: IDENTITY & ACCESS

```text
Act as a senior application security engineer. Harden session storage and lifecycle.

AUDIT
1. Locate session state: server-side session store, cookies (which library sets them), JWTs, localStorage/sessionStorage or provider SDK. List every cookie and its current flags.
2. Check auth/session cookies for HttpOnly, Secure, SameSite (Lax or Strict), Path=/, no overly broad Domain, and sensible Max-Age/Expires.
3. Check lifecycle: session ID regenerated on login and privilege change (session fixation defence), destroyed server-side on logout, idle timeout and absolute maximum lifetime, all sessions revoked after password change or reset.
4. If tokens are in localStorage/sessionStorage, explain the risk and whether cookie-based sessions are supported.
5. For JWTs check lifetime (short-lived access tokens with refresh-token rotation), revocation, and that no sensitive data is in the readable payload.

FIX
- Set HttpOnly, Secure and SameSite=Lax on all auth cookies (Strict for highly sensitive apps if login flows still work). Use the __Host- prefix where supported.
- Regenerate sessions on login, destroy them on logout, add a 'log out of all devices' action invoked automatically after password change.
- Choose sensible lifetimes (e.g. 7-30 days with idle timeout for consumer apps; shorter for admin) and explain the choice.
- If an auth provider manages cookies, confirm its defaults are secure and that our code does not override them insecurely.
- Never put secrets or personal data in readable cookies; sign or encrypt any cookie that must hold data.

VERIFY
List final cookies with their flags and provide a test proving a logged-out cookie no longer works.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 16 · Add CSRF protection (HIGH, 15-30 MIN)

PDF pp. 37–38 · Area: NETWORK & BROWSER

```text
Act as a senior application security engineer. Protect against cross-site request forgery.

AUDIT
1. Determine auth transport. Cookies (including provider-managed session cookies) mean CSRF applies. If auth is ONLY a JS-added Authorization bearer token, risk is low; say so and confirm no cookie-based path exists.
2. List every state-changing endpoint (POST, PUT, PATCH, DELETE, server actions, form handlers) and every GET route that changes state.
3. Check existing protection: framework CSRF middleware (Django/Rails/Laravel built-in), Next.js Server Actions Origin/Host check (and whether allowedOrigins was loosened), SameSite settings, custom token/Origin checks.
4. Check whether JSON endpoints also accept form-encoded or text/plain bodies (sendable cross-site without CORS preflight).

FIX
- Move any state-changing GET to POST/DELETE.
- Use framework CSRF protection where available and ensure it is enabled. For Express/custom servers use a maintained synchronizer or signed double-submit token implementation (the old csurf package is deprecated).
- Add an Origin header check for every state-changing request as defence in depth: reject when Origin is present and not my own site.
- Require Content-Type: application/json on JSON endpoints.
- Keep auth cookies SameSite=Lax or Strict (Check 15).
- Exempt only webhooks, which must verify signatures instead (Check 19).
- For high-risk actions (change email, change password, delete account, payouts), also require the current password or recent re-login.

VERIFY
Write a test sending a state-changing request with a foreign Origin and no CSRF token and confirm rejection, while the real UI still works.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 17 · Make password-reset links expire (HIGH, 15-30 MIN)

PDF pp. 39–40 · Area: IDENTITY & ACCESS

```text
Act as a senior application security engineer. Secure the password-reset flow and every similar emailed link or code.

SCOPE
Password reset, magic-link login, email verification, email-change confirmation, team invites, and any other emailed/SMS link or code granting access.

AUDIT
For each flow report: token generation, storage, lifetime, single-use status, invalidation triggers, response for unknown emails, and link URL construction.

FIX (for Supabase/Clerk/Firebase, show the provider settings to check and only change code I own)
1. Generate tokens from a CSPRNG with at least 32 bytes (crypto.randomBytes(32) / secrets.token_urlsafe(32)). Never timestamps, user IDs, UUIDv1 or Math.random.
2. Store only a SHA-256 hash of each token, never the raw token.
3. Expiry: 15-30 minutes for password reset and magic links, up to 24 hours for email verification, up to 7 days for invites.
4. Single use: invalidate on use; invalidate all outstanding tokens for that user when a new one is requested or the password changes.
5. Return the same message and similar response time whether or not the email exists ("If an account exists, we've sent a link").
6. Rate limit requests per email and per IP (Check 12).
7. Build links from a configured APP_URL environment variable, NEVER from the request Host header (Host-header poisoning).
8. On the reset page set Referrer-Policy: no-referrer and load no third-party scripts that could see the token in the URL.
9. After a successful reset apply the password policy and hashing (Check 05), revoke all existing sessions, and email a "your password was changed" notice.
10. Allowlist redirect URLs used after the flow completes.

VERIFY
Tests proving a used token fails, an expired token fails, an older token fails after a newer one is issued, responses for real and fake emails are identical, and a forged Host header does not change the link domain.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 18 · Restrict file upload types and sizes (HIGH, 20-45 MIN)

PDF pp. 41–42 · Area: DATA & INPUTS

```text
Act as a senior application security engineer. Make every file upload safe.

AUDIT
1. Find every upload path: forms, avatars, attachments, CSV/Excel imports, drag-and-drop, presigned/direct-to-storage uploads (S3, R2, Supabase Storage, Firebase Storage, UploadThing, Cloudinary) and AI features accepting files.
2. Report for each: who can upload, where checks run (client only or server), storage location, naming, serving (domain, Content-Type, Content-Disposition), and public/private status.

FIX (all checks enforced server-side or in storage policies, never browser-only)
1. Type: allowlist per feature (e.g. avatars: jpeg, png, webp). Check extension AND real content via magic bytes; never trust the client Content-Type. Block HTML, SVG, XML, JS and executables unless genuinely required.
2. Size: maximum per file (e.g. 5 MB for images) enforced server-side and in presigned conditions (content-length-range) or bucket limits; plus max files per request and per-user storage quota.
3. Names/paths: generate random UUID names; never use the user's filename in a storage path (prevents ../ traversal). Keep the original only as escaped display text.
4. Storage: object storage or a folder outside the web root, private by default; serve private files via short-lived signed URLs after an authorisation check.
5. Serving: correct Content-Type, X-Content-Type-Options: nosniff, and Content-Disposition: attachment for anything not displayed as an image. Ideally serve user files from a separate domain.
6. Images: re-encode with sharp or Pillow (stripping hidden payloads and EXIF/GPS) and cap pixel dimensions against decompression bombs.
7. Archives/documents: cap uncompressed size and file count for zips; prefix CSV cells starting with =, +, - or @ to prevent spreadsheet formula injection.
8. If files are shared between users, scan for malware or specify a scanning service.

VERIFY
Tests uploading a renamed .html, a script-bearing .svg, an oversized file and a ../ filename; all must be rejected or neutralised.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 19 · Verify prices and payments (CRITICAL, 30-60 MIN)

PDF pp. 43–44 · Area: DATA & INPUTS

```text
Act as a senior application security engineer specialising in payments. Ensure nobody can pay less than they should or obtain goods without paying.

AUDIT
Trace the whole money flow: product/plan pages -> cart -> checkout -> provider (Stripe, Lemon Squeezy, Paddle, PayPal, Razorpay, RevenueCat) -> success page -> webhook -> fulfilment/entitlement -> refunds/cancellations. State what the client sends and what the server trusts at each step.

FIX
1. Prices: the client sends only product/plan IDs and quantities. The server looks up prices from the database or provider price IDs and computes totals, tax, shipping and discounts itself. Ignore any client price, amount, currency or total.
2. Quantities: integers with minimum 1 and a sensible maximum; reject everything else.
3. Money as integers in minor units (cents/paise), never floating point.
4. Coupons and credits: validate on the server (exists, not expired, usage limits, per-user limits, eligible products) and apply inside a database transaction so parallel requests cannot reuse them.
5. Fulfilment ONLY from verified webhooks (e.g. checkout.session.completed / payment_intent.succeeded / invoice.paid), never from the success redirect. The success page only displays status.
6. Webhooks: verify the signature using the RAW request body and endpoint secret (e.g. stripe.webhooks.constructEvent); reject failures. Store processed event IDs for idempotency, handle out-of-order events, and verify paid amount and currency match the order.
7. Subscriptions/entitlements: decide access on the server from webhook-driven status, never from a client flag or ?plan=pro. Handle cancellations, failed payments, refunds and disputes by removing access.
8. Balances, credits and stock: update atomically in transactions to prevent race-condition double spending.
9. Card data never touches my server; use hosted checkout or provider elements.
10. Test keys in development, live keys only in production; the webhook route is CSRF-exempt but signature-verified.

VERIFY
Tests for a tampered price, negative quantity, reused coupon, direct success URL, unsigned/forged webhook, and duplicate webhook delivery. Provide provider CLI/dashboard steps to send test webhooks (e.g. stripe listen / stripe trigger).

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 20 · Disable production debug mode (HIGH, 10-20 MIN)

PDF pp. 45–46 · Area: DEPLOYMENT & SUPPLY CHAIN

```text
Act as a senior application security engineer. Ensure production never exposes debug information or developer tooling.

AUDIT
1. Identify frameworks and their production debug settings (Django DEBUG=False + ALLOWED_HOSTS; Flask debug off; FastAPI debug=False with /docs, /redoc, /openapi.json disabled or protected for private APIs; Node/Express NODE_ENV=production with an error handler that never sends err.stack or internal err.message; Next.js/Vite/React production build; Laravel APP_DEBUG=false; Rails consider_all_requests_local=false; Spring Actuator restricted; GraphQL introspection/playground disabled unless intentionally public).
2. Check every error path: catch blocks returning error.message or raw DB errors, 404/500 pages, validation errors.
3. Check public source maps, directory listing, verbose headers (X-Powered-By, server versions), debug/test routes, status endpoints revealing versions/env/dependencies, and console.log calls printing sensitive data.

FIX
- Turn off debug mode in production through environment config so it cannot be forgotten.
- Add a global error handler: generic message plus request ID to users; full details only to server logs/error tracking (Check 08).
- Map database and third-party errors to generic messages.
- Do not serve source maps publicly (or upload them privately to the error tracker).
- Disable directory listing and remove debug-only routes and noisy production console logs.

VERIFY
Provide curl commands triggering a 404, a 500 and a validation error in production showing no stack traces, paths, queries or versions.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 21 · Update vulnerable dependencies (HIGH, 20-60 MIN)

PDF pp. 47–48 · Area: DEPLOYMENT & SUPPLY CHAIN

```text
Act as a senior application security engineer. Find and fix known-vulnerable dependencies and check for suspicious packages.

AUDIT
1. Run the appropriate audit tools (npm audit / pnpm audit / yarn npm audit, pip-audit, bundle audit, cargo audit, composer audit, or osv-scanner). If unable to run them, give exact commands for me to run and paste back.
2. Produce a table: package · installed version · fixed version · severity · direct or transitive · production or dev-only · what it is used for.
3. Confirm core frameworks and runtimes (Node.js, Python, Next.js, React, Django, etc.) are on supported patched versions.
4. Supply-chain sanity check for every DIRECT dependency: does it exist on the official registry, is it the well-known package (not typosquat), does it have a real repo and reasonable downloads, has ownership changed recently? Flag AI-invented or misnamed packages and unexpected postinstall scripts.
5. Confirm a lockfile is committed and CI installs from it (npm ci, pnpm install --frozen-lockfile, pip with hashes or a lock tool).

FIX
- Upgrade production Critical/High issues first using the smallest version bump containing the fix.
- For major upgrades read the changelog, list affecting breaking changes, and fix them.
- For vulnerable transitive dependencies upgrade the parent or use overrides/resolutions, explaining why.
- Do not blindly run "npm audit fix --force".
- Rebuild and run tests after each group of upgrades.
- Set up Dependabot or Renovate (grouped updates) and GitHub security alerts.

REPORT
What was upgraded, what remains (with reasons such as "no fix available" or "dev-only, not shipped"), and anything suspicious in the dependency list.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 22 · Remove unused packages (MEDIUM, 15-30 MIN)

PDF pp. 49–50 · Area: DEPLOYMENT & SUPPLY CHAIN

```text
Act as a senior application security engineer. Reduce attack surface by removing what the app does not use.

AUDIT
1. Find unused dependencies with the right tool (knip/depcheck for JS/TS, deptry for Python, or careful manual search). Double-check dynamic imports, config-file usage (build tools, PostCSS, Tailwind, Babel, ESLint, test setup), CLI usage in scripts, peer dependencies and type packages.
2. Find production dependencies needed only in development (types, linters, test tools, build tools).
3. Find dead deployed code: unused API routes, server actions, pages for removed features, old webhook endpoints, test/demo/seed routes, abandoned admin tools and unused public/ files.
4. Find unused env vars, third-party scripts (old analytics, chat widgets), OAuth apps and API keys tied to removed features.

FIX
- Remove unused dependencies and move dev-only ones to devDependencies (or equivalent).
- Delete dead routes, pages and files; if unsure, list them instead of deleting.
- Remove unused third-party scripts and env vars.
- Rebuild, run tests, and start the app to confirm everything works.

REPORT
Table: item · type (package/route/file/script/env var/key) · evidence it is unused · action taken. List keys or OAuth apps to revoke in their dashboards.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 23 · Check for exposed files (CRITICAL, 10-20 MIN)

PDF pp. 51–52 · Area: DEPLOYMENT & SUPPLY CHAIN

```text
Act as a senior application security engineer. Ensure no sensitive file can be downloaded from public URLs.

AUDIT
1. Inspect public/, static/, assets/, dist/, build/, out/, .next/static and anything else served directly. List files that should not be public: .env* and backups, .git, database files/dumps (.sql, .sqlite, .db), archives (.zip, .tar.gz), logs, IDE folders (.vscode, .idea), .DS_Store, internal config, private documents and test fixtures with real data.
2. Check host/server config for directory listing and rules serving dotfiles.
3. Check robots.txt and sitemap.xml do not advertise private paths (robots.txt is public and is NOT protection).
4. Check cloud storage buckets (S3, R2, GCS, Supabase Storage, Firebase Storage) for public access and listing.
5. Check .dockerignore / .vercelignore so secrets are not copied into images or deployments.

FIX
- Delete or move sensitive files out of public locations.
- Add deny rules so dotfiles and backup/dump extensions always return 404; disable directory listing.
- Make buckets private unless required public, and disable listing on public ones.
- If an exposed file contained secrets, add them to the rotation list for Check 25.

DELIVER
scripts/check-exposed.sh taking my domain as an argument and requesting:
/.env /.env.local /.env.production /.env.development /.env.backup /.env.bak /.env.old /.git/config /.git/HEAD /.gitignore /.DS_Store /.vscode/settings.json /.idea/workspace.xml /backup.zip /backup.tar.gz /db.sql /dump.sql /database.sql /database.sqlite /data.db /config.json /config.yml /docker-compose.yml /.npmrc /phpinfo.php /server-status /swagger.json /openapi.json /graphql
plus any .map files under static assets. Highlight any 200. Only run against my own domain.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 24 · Scan my Git history for leaked secrets (CRITICAL, 15-30 MIN)

PDF pp. 53–54 · Area: SECRETS & KEYS

```text
Act as a senior application security engineer. Find any secret ever committed to this repository and prevent recurrence.

AUDIT
1. Scan the FULL history, all branches and tags with gitleaks (gitleaks git -v, or gitleaks detect -v on older versions) or TruffleHog (trufflehog git file://. --only-verified). If unavailable, give exact commands for me to run and paste back.
2. Manual fallback: git log --all -p -S "<pattern>" and git log --all --full-history -- "**/.env*", searching for sk_live_, sk_test_, rk_live_, sk-, sk-ant-, AKIA, ghp_, github_pat_, xoxb-, xoxp-, AIza, -----BEGIN PRIVATE KEY-----, "service_role", postgres://...:...@, mongodb+srv://...:...@, api_key=, secret=, password= and long base64/hex strings in config files. Include every .env ever committed.
3. Report each finding as: secret type · file · commit hash · date · branch · still present in current code? Mask values to the first 4 characters only.
4. Check notebooks, test fixtures, CI config, Docker files, documentation and screenshots.

FIX
1. FIRST: put every discovered secret on the rotation list (Check 25). Rewriting history does NOT make a leaked key safe.
2. Remove secrets still present in current code and load them from environment variables.
3. Add prevention: pre-commit gitleaks hook (or pre-commit framework secrets hook), CI scan on each push, and instructions to enable GitHub secret scanning and push protection.
4. ONLY AFTER rotation, and only if I want it: explain git filter-repo history purging, its impact (rewritten hashes, force-push, collaborators must re-clone), and how to ask GitHub to clear cached views for a public repo.

NEVER print full secret values in your reply.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 25 · Revoke and replace compromised keys (CRITICAL, 20-60 MIN)

PDF pp. 55–56 · Area: SECRETS & KEYS

```text
Act as a senior application security engineer and incident responder. Safely rotate every credential that may have been exposed. I will do the dashboard steps; guide me and update code/config.

STEP 1: INVENTORY
List every credential: third-party API keys (AI, payments, email, SMS, maps), database passwords/connection strings, Supabase service_role/secret keys, JWT/session signing secrets, OAuth client secrets, webhook signing secrets, cloud access keys and service-account files, deploy/CI tokens, SMTP credentials. For each: where stored (host env vars per environment, CI, local .env, other services) and evidence of exposure (client bundle, Git history, public file, logs; use findings from Checks 02, 11, 23, 24).

STEP 2: PRIORITISE
Rank exposed keys by blast radius: payments and cloud/infrastructure first, then database and service_role, then AI and messaging (cost abuse), then the rest.

STEP 3: A RUNBOOK PER KEY, in this order
a) Where to create the new key (provider dashboard path), minimum permissions/scopes, restrictions (allowed IPs/domains) and spending limits where available.
b) Every place to update it (each host environment, CI secrets, local .env, other services or teammates).
c) Redeploy and confirm the app works with the new key.
d) Revoke/delete the old key.
e) Confirm the old key now fails with a safe read-only test request.
f) Check provider logs/usage for misuse during the exposure window and specify what to look for.
g) Side effects: rotating JWT/session secret logs everyone out; rotating a DB password requires updating every connecting service; rotating a webhook secret requires updating the provider endpoint config.

STEP 4: HARDEN
Read every credential from environment variables, remove fallback values, and create SECRETS.md (names, purpose, owner, where stored, last rotated; NEVER values). Never ask me to paste secret values and never print them.

HOW TO WORK
1. Audit first; show the findings before making large changes.
2. Fix Critical and High issues directly. Ask before any change users would notice (signing users out, disabling a feature, changing a flow).
3. Fix the root cause with the smallest safe change; do not remove features, weaken other protections, or leave 'TODO: secure later' comments.
4. If adding a package, name it, explain why, and confirm it is a genuine, maintained package (not a look-alike).
5. Never print real secret values; refer to credentials by variable name.
6. For settings outside the code (dashboards, hosting), give exact click-by-click instructions.

FINISH WITH
- Findings table: issue · file:line · severity · status (Fixed / Needs my action / Not applicable).
- List of files changed.
- How to verify the fix yourself in under 5 minutes.
```

## CHECK 26 · Run a thorough security review (REVIEW, 45-90 MIN)

PDF pp. 57–58 · Area: MONITORING & RESPONSE

```text
Act as a senior penetration tester and application security engineer performing a full pre-launch review. Think like an attacker. Do NOT change any code in this step; produce a review report first.

PHASE 1: MAP THE ATTACK SURFACE
Read the codebase (and SECURITY_MAP.md if present). Summarise stack, hosting, data stored and sensitivity, user roles, every entry point (pages, APIs, server actions, functions, webhooks, cron jobs, uploads, admin tools), third-party services, and trust boundaries (what the browser controls vs what the server decides).

PHASE 2: REVIEW EACH AREA
For each, list what you checked and found:
1. Auth: server-side checks on every endpoint, sessions, password reset, OAuth/redirects, MFA for admins.
2. Access control: IDOR on every ID-based endpoint, admin routes, multi-tenant/team isolation, role changes.
3. Secrets: client bundle, env vars, Git history, logs, exposed files.
4. Data: database rules/RLS, least privilege, sensitive fields in responses, backups.
5. Inputs: server validation, mass assignment, SQL/NoSQL/command injection, XSS (including AI output), open redirects, SSRF in URL-fetching features, email header injection.
6. Files: upload type/size/content, storage privacy, serving.
7. Payments: server-side pricing, webhook verification, idempotency, entitlements, coupons, race conditions.
8. Network: HTTPS/HSTS, CORS, security headers, cookies, CSRF, rate limiting (especially paid/AI endpoints).
9. Packages and deployment: vulnerable/suspicious dependencies, debug mode, error leakage, source maps, preview deployments.
10. Business logic: abuse of free trials, referrals, credits, invites, quotas, state transitions (can steps be skipped or repeated?), race conditions, product-specific flaws.
11. AI features (if any): prompt injection through user content/documents, model-triggered tools/actions, data leaking between users, cost abuse.

PHASE 3: REPORT
Write SECURITY_REVIEW.md with:
- Executive summary in plain English (5 lines max).
- Findings table sorted by severity: ID · title · severity (Critical/High/Medium/Low) · location (file:line or endpoint) · step-by-step attacker exploitation · recommended fix · effort (S/M/L).
- What you checked and found no problems with.
- Anything you could NOT verify from code (dashboard settings, hosting config) with exact steps for me to check.
Rate severity honestly and state confidence for each finding.

Then STOP and wait for my go-ahead. After approval, fix findings in severity order one at a time and update the table status.
```

## CHECK 27 · Test the protections and give me a report (VERIFY, 45-90 MIN)

PDF pp. 59–60 · Area: MONITORING & RESPONSE

```text
Act as a senior application security engineer and QA lead. Prove that this app's security protections work, fix anything that fails, and deliver a final report.

RULES
- Run tests only against localhost or staging, never destructive tests against production or real customer data.
- Use dedicated test accounts: at least signed-out visitor, user A, user B and admin.
- Write real repeatable automated tests in the project's existing test framework (e.g. Vitest/Jest + supertest, Playwright, pytest + httpx). If no test setup exists, create a minimal one and explain how to run it.

STEP 1: WRITE AND RUN 'TRY TO BREAK IT' TESTS for every applicable protection
01 Auth: every protected endpoint returns 401 signed out.
03 Data: A cannot read/update/delete B's resources (403/404); public key alone reads nothing private.
04 HTTPS: HTTP redirects to HTTPS; HSTS present (staging/production only).
05 Passwords: Argon2id/bcrypt/scrypt hashes; no password in logs or responses.
06 Validation: negative/oversized/wrong-type/extra-field inputs rejected; "role":"admin" ignored.
07 XSS: payloads render as text.
08 Logging: failed login produces a log event without secrets.
09 Admin: normal user gets 403 on every admin page and endpoint.
10 Injection: injection payloads return normal empty/400 responses.
11/02 Secrets: production build contains no secret patterns.
12 Rate limits: Nth+1 request returns 429.
13 CORS: unknown origin gets no Allow-Origin header.
14 Headers: all required security headers present.
15 Cookies: HttpOnly, Secure, SameSite; logged-out session rejected.
16 CSRF: state-changing request with foreign Origin/no token rejected.
17 Reset links: used, expired and superseded tokens fail; real and fake emails get identical responses.
18 Uploads: disguised HTML, script SVG, oversize file and ../ filename rejected.
19 Payments: tampered price, negative quantity, reused coupon, direct success URL, unsigned or duplicate webhook all fail safely.
20 Debug: error responses contain no stack traces, paths or queries.
23 Exposed files: sensitive paths return 404.
25 Keys: old keys rejected (I will run these manually if needed; give me the commands).

STEP 2: FIX AND RE-TEST
For every failing test explain the cause, apply the smallest correct fix, and re-run until it passes. Do not weaken or delete a test to make it pass.

STEP 3: REPORT
Write SECURITY_REPORT.md containing:
1. Summary: total checks, Passed, Fixed and re-tested, Still open, Not applicable.
2. Table of all 27 checks: # · check · status (Passed / Fixed & re-tested / Open - next step / N/A) · evidence (test name or command) · notes.
3. Findings and fixes: what was wrong, what changed (files), and the test that now proves it.
4. Open items with risk level and exact next step for each.
5. Manual actions only I can do (dashboard settings, key rotation, MFA, billing caps), as a checklist.
6. How to run the security tests and a recommendation to run them in CI on every push.
```

## BONUS B1 · Secure your AI features (HIGH)

PDF p. 61 · Area: AI & DATA

```text
Act as an AI application security engineer. Review every feature in this app that calls an LLM.
1. List each AI call: model, where the API key lives (must be server-only), what user content and which documents/data go into the prompt, and what the output is used for.
2. Prompt injection: assume any user text, file, email or web page fed to the model may contain hostile instructions. Make sure the model cannot reveal secrets (no keys or other users' data in prompts), cannot access data the current user isn't allowed to see, and cannot trigger tools/actions beyond that user's permissions. Destructive or costly actions need explicit user confirmation.
3. Treat model output as untrusted: sanitise before rendering as HTML/Markdown (Check 07), validate before using it in queries, URLs, code or commands.
4. Cost abuse: authentication required, per-user rate limits and daily quotas, maximum input and output tokens, and a provider-side monthly spending cap.
5. Privacy: don't send more personal data to the model than needed; log prompts carefully or not at all.
Fix the issues and list what you changed.
```

## BONUS B2 · Block SSRF in URL-fetching features (HIGH)

PDF p. 61 · Area: NETWORK & BROWSER

```text
Act as a senior application security engineer. Find every place the server fetches a URL that a user can influence (link previews, imports, image fetching, outgoing webhooks, PDF/screenshot generation, AI tools that browse).
For each: allow only http/https; resolve the hostname and block private, loopback, link-local and internal ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 including the cloud metadata IP 169.254.169.254, ::1, fc00::/7) for the initial request AND every redirect; use an allowlist of domains where possible; set short timeouts and a maximum response size; never return raw internal error details. Use a maintained SSRF-protection library if one fits the stack. Add tests with internal addresses.
```

## BONUS B3 · Backups you can actually restore (HIGH)

PDF p. 62 · Area: DEPLOYMENT & SUPPLY CHAIN

```text
Act as a senior reliability and security engineer. Review this app's backup and recovery setup.
1. What is backed up (database, file storage, configuration), how often, where backups are stored, and for how long? Is point-in-time recovery available on my database plan?
2. Are backups protected from the same credentials as production (so an attacker or a mistake can't delete both)?
3. Write a step-by-step RESTORE.md for restoring the database and files to a new environment, and tell me how to run a test restore without touching production.
4. Recommend the minimum setup for my stack and plan, with the exact dashboard steps.
```

## BONUS B4 · Lock down your own accounts (CRITICAL)

PDF p. 62 · Area: IDENTITY & ACCESS

```text
Act as a security advisor. Help me secure the accounts that control this app. Based on the codebase and config, list every service I depend on (code hosting, hosting/deploy, DNS and domain registrar, database, auth provider, payments, email, AI providers, analytics, error tracking, app stores).
For each, give me a checklist: turn on MFA (an authenticator app or passkey, not SMS where possible); review team members and remove anyone who no longer needs access; give least-privilege roles; review connected OAuth apps and integrations; review active API keys and deploy tokens; turn on login/security alerts; turn on domain lock at the registrar. Format it as a checklist I can tick off.
```

## BONUS B5 · Spending caps and abuse alarms (HIGH)

PDF p. 62 · Area: DEPLOYMENT & SUPPLY CHAIN

```text
Act as a cloud cost and abuse-prevention advisor. List every service this app uses that bills by usage (hosting, serverless, database, storage, bandwidth, AI/LLM APIs, email, SMS, maps, search). For each, tell me exactly how to set (1) a billing alert, (2) a hard spending cap or quota if the provider supports one, and (3) per-key usage limits. For SMS, restrict destination countries. Also add app-level per-user quotas on the most expensive features, and a simple daily usage summary in the logs.
```

## BONUS B6 · Privacy and data minimisation (MEDIUM)

PDF p. 63 · Area: DATA & INPUTS

```text
Act as a privacy-focused security engineer. Map every piece of personal data this app collects: where it's stored, who can see it, which third parties receive it (analytics, AI providers, email, error tracking), and how long it's kept.
Then: flag data we don't actually need; make sure personal data isn't sent to analytics or error tracking unnecessarily; implement (or plan) account deletion that removes or anonymises the user's data across the database, storage and third parties; implement a data export for users; and list what my privacy policy needs to mention based on what the app really does. Note which items need legal review.
```

## BONUS B7 · Protect your email domain (MEDIUM)

PDF p. 63 · Area: NETWORK & BROWSER

```text
Act as an email security advisor. Based on the email provider(s) this app uses (transactional and personal), tell me exactly which DNS records to add for my domain: SPF (one record listing all senders), DKIM (from each provider), and DMARC (start with p=none and a reporting address, then move to quarantine/reject once reports are clean). Also check that the app's emails never include sensitive data unnecessarily and that links in emails use my configured APP_URL. Give me the steps to verify everything with a free checker.
```

## INCIDENT RESPONSE · Emergency prompt

PDF p. 64

```text
Act as an incident responder. I think my app has been compromised. Here's what I've noticed: [describe what you saw, when, and anything unusual].
Help me, in this order:
1. Containment: the first three actions to take in the next 15 minutes, with exact steps.
2. Which credentials to rotate first, and how, without taking the app down unnecessarily.
3. Where to look in the code, logs and provider dashboards to understand what happened, and the exact queries/filters to use.
4. The most likely vulnerability given the codebase, and the fix plus a test.
5. A plain-English summary I could adapt to tell affected users.
Don't print secret values. Ask me before running anything destructive.
```
