# Deployment Architecture

```mermaid
flowchart TB
    subgraph Local["Local developer machine"]
        PY["Python 3.11+ venv (pytest only)"]
        CLI["prelaunch-security CLI"]
        PL["Plantly :8765"]
        VOL[("Docker named volumes<br/>toolkit_state / plantly_data")]
        PY --> CLI & PL
    end
    subgraph Container["Docker Compose"]
        TK["toolkit container<br/>read-only mount of target repo"]
        PLC["plantly container<br/>non-root user, healthcheck"]
        TK --> VOL
        PLC --> VOL
    end
    subgraph CI["GitHub Actions + Dependabot"]
        GHA["ci.yml: compile · pytest · secret scan · exposed check · docker build"]
        DEP["dependabot.yml: pip + github-actions"]
    end
    GHA --> PY
    DEP --> GHA
```
