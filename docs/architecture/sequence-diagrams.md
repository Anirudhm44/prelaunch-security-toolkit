# Sequence Diagrams

## Check 27 flow: automated attack test and report

```mermaid
sequenceDiagram
    participant Dev as Developer / CI
    participant CLI as prelaunch_security
    participant DB as SQLite state
    participant App as Plantly app
    participant Rep as SECURITY_REPORT.md

    Dev->>CLI: audit --path . --url http://127.0.0.1:8765
    CLI->>DB: insert audit_run
    CLI->>CLI: static scanners (secrets, sinks, deps, exposed, git)
    CLI->>App: probe headers, CORS, exposed paths, rate limit
    App-->>CLI: responses + security headers
    CLI->>DB: insert findings
    Dev->>App: pytest try-to-break-it suite
    App-->>Dev: 401/403/400/429/404 assertions
    Dev->>CLI: report
    CLI->>DB: read latest run + checklist state
    CLI->>Rep: write all-27 table with evidence & manual actions
```

## Payment webhook verification (Check 19)

```mermaid
sequenceDiagram
    participant Provider as Payment provider (simulated)
    participant App as POST /api/webhooks/payment
    participant Sec as verify_webhook_signature (raw body HMAC)
    participant DB as SQLite (webhook_events, orders, entitlements)

    Provider->>App: POST raw body + X-Signature + timestamp
    App->>Sec: verify(raw_body, signature, secret)
    alt invalid signature
        Sec-->>App: False
        App-->>Provider: 400 (logged webhook.signature_failed)
    else valid signature
        Sec-->>App: True
        App->>DB: INSERT OR IGNORE webhook_events(event_id)
        alt duplicate event_id
            DB-->>App: already processed
            App-->>Provider: 200 (idempotent, no double fulfilment)
        else new event
            App->>DB: transaction: verify amount/currency, update order status & entitlement
            App-->>Provider: 200
        end
    end
```
