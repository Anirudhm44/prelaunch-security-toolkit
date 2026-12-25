# Glossary

Plain-English definitions preserved from the supplied PDF (p. 67; 20 terms).

| Term | Definition |
|---|---|
| Authentication | Proving who a user is (login). |
| Authorization | Deciding what that user is allowed to do. |
| IDOR | Insecure Direct Object Reference: changing an ID to access someone else's data. |
| RLS | Row Level Security: database rules that limit which rows each user can see or change. |
| XSS | Cross-site scripting: attacker-controlled script running in your users' browsers. |
| CSRF | Cross-site request forgery: another site making a user's browser act on your app. |
| CORS | Browser rules for which other sites can read your API's responses. |
| SQL injection | User input changing the structure of a database query. |
| SSRF | Tricking your server into fetching internal or private URLs. |
| Hashing | One-way scrambling of passwords so they can be checked but not read. |
| Session / cookie | The token that keeps a user logged in. Whoever has it is the user. |
| JWT | A signed token carrying user info. It must be verified, and its contents are readable by anyone. |
| Rate limiting | Capping how many requests someone can make in a time window. |
| Webhook | A server-to-server notification (e.g. 'payment succeeded'). It must be signature-verified. |
| CSP | Content-Security-Policy: a header that limits which scripts and resources a page may load. |
| HSTS | A header telling browsers to always use HTTPS for your site. |
| Publishable vs secret key | Publishable keys are designed to be public. Secret keys must never leave the server. |
| Rotation | Replacing a credential with a new one, then revoking the old one. |
| Slopsquatting | Attackers publishing malware under package names that AI tools tend to hallucinate. |
| Prompt injection | Hidden instructions in user content that try to hijack an AI model. |

Machine-readable copy: `data/checks.json` → `glossary`.
