# Database Relationships

Two independent SQLite databases: the toolkit state DB and the Plantly reference DB. See [DATABASE_DESIGN.md](../DATABASE_DESIGN.md) for full column definitions.

```mermaid
erDiagram
    checklist_state {
        TEXT check_id PK
        TEXT status
        TEXT note
        TEXT updated_at
    }
    audit_runs {
        INTEGER id PK
        TEXT target_path
        TEXT target_url
        TEXT started_at
        TEXT summary_json
    }
    audit_findings {
        INTEGER id PK
        INTEGER run_id FK
        TEXT check_id
        TEXT severity
        TEXT status
        TEXT evidence
        TEXT manual_action
    }
    audit_runs ||--o{ audit_findings : contains

    users {
        INTEGER id PK
        TEXT email UK
        TEXT password_hash
        TEXT role
        TEXT created_at
    }
    sessions {
        TEXT id PK
        INTEGER user_id FK
        TEXT csrf_token
        TEXT created_at
        TEXT expires_at
    }
    reset_tokens {
        TEXT token_hash PK
        INTEGER user_id FK
        TEXT purpose
        TEXT expires_at
        TEXT used_at
    }
    plants {
        INTEGER id PK
        INTEGER owner_id FK
        TEXT name
        TEXT species
    }
    products {
        INTEGER id PK
        TEXT sku UK
        INTEGER price_cents
    }
    coupons {
        TEXT code PK
        INTEGER discount_cents
        INTEGER max_uses
        INTEGER used_count
        TEXT expires_at
    }
    orders {
        INTEGER id PK
        INTEGER user_id FK
        INTEGER total_cents
        TEXT status
        TEXT coupon_code
    }
    webhook_events {
        TEXT event_id PK
        TEXT event_type
        TEXT processed_at
    }
    uploads {
        TEXT id PK
        INTEGER owner_id FK
        TEXT content_type
        BLOB data
    }
    security_events {
        INTEGER id PK
        TEXT timestamp
        TEXT event
        INTEGER user_id
        TEXT ip
        TEXT request_id
        TEXT outcome
        TEXT details_json
    }
    users ||--o{ sessions : has
    users ||--o{ reset_tokens : requests
    users ||--o{ plants : owns
    users ||--o{ orders : places
    users ||--o{ uploads : owns
```
