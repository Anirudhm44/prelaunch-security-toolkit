# Data Flow

```mermaid
flowchart TD
    A["Developer runs prelaunch-security audit"] --> B["Resolve target path & optional localhost/staging URL"]
    B --> C["Static: read source, build output, .gitignore, git history"]
    B --> D["Live: GET /, /api/health, sensitive paths; POST login on isolated test account"]
    C --> E["Finding objects: check_id, severity, status, evidence, manual_action, masked detail"]
    D --> E
    E --> F[(SQLite audit_runs + audit_findings)]
    F --> G["prelaunch-security report"]
    T["pytest + Plantly HTTP/SQLite"] --> E
    G --> H["SECURITY_REPORT.md<br/>summary, 27-row table, findings/fixes, open items, manual actions, test commands"]
```

**Data protection rules:** scanner findings mask secret values (first 4 characters only, matching PDF p. 53); no request body containing a password is logged; audit DB stores no secrets.
