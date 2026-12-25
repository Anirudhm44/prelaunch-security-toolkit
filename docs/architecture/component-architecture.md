# Component Architecture

```mermaid
flowchart TB
    subgraph CLI_LAYER["CLI layer"]
        main["__main__.py / cli.py (argparse)"]
        catalog["catalog.py"]
        templates["templates.py"]
        report["report.py"]
        store["store.py (sqlite3)"]
    end
    subgraph SCAN_LAYER["Verification layer"]
        secrets["scanners/secrets.py"]
        code["scanners/code.py"]
        deps["scanners/deps.py"]
        exposed["scanners/exposed.py"]
        http["scanners/http_probe.py"]
    end
    subgraph PLANTLY["Plantly reference application"]
        cfg["plantly/config.py"]
        sec["plantly/security.py"]
        db["plantly/db.py"]
        app["plantly/app.py"]
    end
    main --> catalog & templates & report & store
    main --> secrets & code & deps & exposed & http
    secrets & code & deps & exposed & http --> store
    report --> store
    app --> cfg & sec & db
    sec --> db
```
