# System Overview Diagram

```mermaid
flowchart LR
    Source["Source document (provenance)<br/>67 pages, 36 prompts"] --> Transform["Content transformation<br/>inventory · coverage matrix · PRD · requirements"]
    Transform --> Catalog["AI Application Security Assessment Toolkit<br/>data/checks.json · SECURITY_PROMPTS.md · CHECKLIST.md"]
    Catalog --> CLI["prelaunch-security CLI<br/>list · show · prompt · init · audit · report"]
    CLI --> Store[(SQLite<br/>state.db)]
    CLI --> Scanners["Static scanners<br/>secrets · code · deps · exposed"]
    CLI --> Probes["HTTP probes<br/>localhost/staging only"]
    Scanners --> Store
    Probes --> Plantly["Plantly reference app"]
    Plantly --> DB[(SQLite<br/>plantly.db)]
    Suite["pytest security suite<br/>Check 27 try-to-break-it"] --> Plantly
    Store --> Report["SECURITY_REPORT.md"]
    Suite --> Report
    CI["GitHub Actions CI<br/>compile · pytest · secret scan"] --> Suite
```
