# LeakShield

LeakShield is a runtime secret and PII detection proxy for HTTP APIs.
It sits in front of backend services, inspects live HTTP responses, and prevents sensitive data from reaching clients by blocking, redacting, or warning on risky responses.

This project was built as a security-focused backend system, not a traditional CRUD app. It combines reactive proxying, response inspection, forensic logging, alert delivery, and observability in a single Dockerized stack.

---

## What It Does

LeakShield protects against accidental response leaks such as:

- API keys
- cloud credentials
- database connection strings
- tokens
- credit card numbers and other PII
- debug or stack-trace secrets

For every proxied response, LeakShield:

1. inspects the body with multiple detectors
2. computes a risk score
3. chooses an action:
   - `PASS`
   - `WARN`
   - `REDACT`
   - `BLOCK`
4. records incidents and audit logs
5. dispatches alerts through RabbitMQ-backed delivery flows

If the detection pipeline fails unexpectedly, the system fails secure and returns `503` instead of allowing the response through.

---

## Architecture

```text
Client
  -> LeakShield Proxy
      -> Detection Pipeline
          -> Pattern Engine
          -> Entropy Analyzer
          -> PII Scanner
      -> Risk Scorer
      -> PASS / WARN / REDACT / BLOCK
      -> Incident Recorder
          -> PostgreSQL
          -> Audit Log
          -> Alert Dispatcher
              -> RabbitMQ
              -> Webhook Consumer
      -> Prometheus Metrics
      -> Grafana Dashboards
```

Core code areas:

- Proxy and routing:
  - `src/main/java/com/leakshield/proxy`
- Detection:
  - `src/main/java/com/leakshield/detection`
- Incident and audit logging:
  - `src/main/java/com/leakshield/incident`
- Alerting:
  - `src/main/java/com/leakshield/alert`
- Admin and analyst APIs:
  - `src/main/java/com/leakshield/api`
- Rate limiting:
  - `src/main/java/com/leakshield/ratelimit`
- Demo and observability helpers:
  - `src/main/java/com/leakshield/demo`

---

## Detection Pipeline

LeakShield uses three parallel detection signals:

- Pattern Engine
  - regex-based detection for known secret formats
  - examples: AWS keys, tokens, database credentials

- Entropy Analyzer
  - catches suspicious high-entropy strings that may not match known regexes

- PII Scanner
  - detects personal or financial data such as credit card numbers

The combined result is scored and mapped to an action:

- `risk >= 80` -> `BLOCK`
- `risk >= 50` -> `REDACT`
- `risk >= 20` -> `WARN`
- otherwise -> `PASS`

---

## Tech Stack

- Java 21
- Spring Boot 3
- Spring WebFlux
- Spring Security + JWT resource server
- PostgreSQL
- Redis
- RabbitMQ
- Flyway
- Prometheus
- Grafana
- Docker Compose
- k6 for load testing

Why these technologies are here:

- WebFlux:
  - reactive proxy and concurrent request handling
- PostgreSQL:
  - incidents, alerts, endpoints, rules, immutable audit trail
- Redis:
  - sliding-window rate limiting, dedup state
- RabbitMQ:
  - async alert delivery, retry queues, DLQ
- Prometheus + Grafana:
  - metrics, latency graphs, throughput visibility

---

## Features

- Reactive HTTP response inspection via proxy routes
- Regex, entropy, and PII-based leak detection
- Risk-based response actions: pass, warn, redact, block
- Incident persistence with detailed forensic metadata
- Immutable audit logging
- RabbitMQ-backed alert pipeline with retry and dead-letter handling
- JWT-protected admin and analyst APIs
- Demo dashboard for visible end-to-end testing
- Prometheus and Grafana observability
- Benchmark mode for clean capacity testing without weakening production defaults

---

## Local Setup

### Prerequisites

- Docker Desktop
- Docker Compose

Optional:

- Anthropic API key for AI triage

### Environment

Create or update `.env` with values like:

```env
DB_USERNAME=leakshield
DB_PASSWORD=leakshield_dev_password_2026
REDIS_PASSWORD=leakshield_redis_password_2026
RABBIT_USER=leakshield
RABBIT_PASSWORD=leakshield_rabbit_password_2026
WEBHOOK_SECRET=leakshield_webhook_secret_2026_minimum_length
AI_TRIAGE_ENABLED=false
ANTHROPIC_API_KEY=
GRAFANA_PASSWORD=LeakShieldGrafana2026!
```

### Start the full stack

```powershell
docker compose up --build -d
```

This starts:

- `leakshield` on `http://localhost:8080`
- demo backend on `http://localhost:9090`
- RabbitMQ management on `http://localhost:15672`
- Prometheus on `http://localhost:9091`
- Grafana on `http://localhost:3000`

### Health check

```powershell
curl.exe http://localhost:8080/actuator/health
```

Expected result:

- `status: UP`

---

## Demo and UI

Open the dashboard:

- `http://localhost:8080/`

Useful endpoints:

- dashboard overview:
  - `http://localhost:8080/demo/overview`
- live incident and queue data:
  - `http://localhost:8080/demo/live`
- demo scenarios:
  - `http://localhost:8080/demo/scenarios`
- demo JWT token:
  - `http://localhost:8080/demo/auth/token`

The dashboard is meant to make the system visible:

- what the project does
- what kind of leaks it catches
- whether incidents are being created
- whether RabbitMQ delivery is happening

---

## Authentication

LeakShield protects proxy and admin/analyst routes with JWTs.

Get a demo token:

```powershell
curl.exe http://localhost:8080/demo/auth/token
```

The response includes:

- `accessToken`
- `authorizationHeader`
- expiration time

Use it like:

```powershell
curl.exe -H "Authorization: Bearer <token>" http://localhost:8080/api/incidents/stats
```

Roles:

- `ADMIN`
  - endpoint and rule management
- `ANALYST`
  - incident and audit visibility

---

## Example Flow

Register a backend endpoint:

```powershell
curl.exe -X POST http://localhost:8080/api/endpoints ^
  -H "Authorization: Bearer <token>" ^
  -H "Content-Type: application/json" ^
  -d "{\"name\":\"leaky-backend\",\"targetUrl\":\"http://leaky-backend:9090\",\"pathPrefix\":\"/leaky\",\"rateLimit\":100,\"redactionEnabled\":true}"
```

Proxy a clean response:

```powershell
curl.exe -H "Authorization: Bearer <token>" http://localhost:8080/proxy/demo-backend/api/health
```

Proxy a leaking response:

```powershell
curl.exe -H "Authorization: Bearer <token>" http://localhost:8080/proxy/demo-backend/debug/env
```

Expected behaviour:

- clean traffic returns `200`
- leaking traffic is blocked or redacted
- incidents and alerts are created

---

## API Overview

### Public

- `GET /`
- `GET /demo/**`
- `GET /.well-known/jwks.json`
- `GET /actuator/health`
- `GET /actuator/info`

### Admin

- `POST /api/endpoints/**`
- `PUT /api/endpoints/**`
- `DELETE /api/endpoints/**`
- `POST /api/rules/**`
- `PUT /api/rules/**`
- `DELETE /api/rules/**`

### Analyst or Admin

- `GET /api/endpoints/**`
- `GET /api/rules/**`
- `GET /api/incidents/**`
- `POST /api/incidents/{id}/acknowledge`
- `POST /api/incidents/{id}/triage`
- `GET /api/audit-log/**`

### Authenticated proxy traffic

- `GET /proxy/**`

---

## Alerting

Alert flow:

1. incident recorded
2. alert row created
3. alert payload published to RabbitMQ
4. consumer pulls from queue
5. demo webhook receiver accepts or retries

Queues:

- `webhook.immediate.queue`
- `webhook.retry.30s.queue`
- `webhook.retry.2m.queue`
- `webhook.retry.10m.queue`
- `webhook.retry.1h.queue`
- `webhook.dlq.queue`

RabbitMQ UI:

- `http://localhost:15672`

Default local credentials come from `.env`:

- user: `leakshield`
- password: value of `RABBIT_PASSWORD`

---

## Observability

### Prometheus

- URL:
  - `http://localhost:9091`

Prometheus scrapes LeakShield metrics from the internal management port.

### Grafana

- URL:
  - `http://localhost:3000`
- username:
  - `admin`
- password:
  - value of `GRAFANA_PASSWORD` in `.env`

Grafana dashboards visualize:

- request throughput
- latency
- alert delivery
- rate limiting
- incidents over time
- detection metrics

---

## Benchmarking

LeakShield now supports two different testing modes:

### 1. Production simulation

Use the standard stack:

```powershell
docker compose up --build -d
```

This keeps security controls enabled, including rate limiting.

Run:

```powershell
k6 run -e TOKEN=<token> load-test/k6.js
```

Use this to observe real protected behaviour.

### 2. Capacity benchmark

Use the benchmark profile:

```powershell
docker compose -f docker-compose.yml -f docker-compose.benchmark.yml up --build -d
```

This keeps the application logic intact but disables rate limiting only for benchmark mode, so raw proxy capacity can be measured without 429 noise.

Benchmark scripts:

- clean traffic:
  - `load-test/benchmark-clean.js`
- leak-heavy traffic:
  - `load-test/benchmark-leaks.js`
- mixed traffic:
  - `load-test/benchmark-mixed.js`

Example:

```powershell
$token = (Invoke-RestMethod -Uri "http://localhost:8080/demo/auth/token").accessToken

docker run --rm `
  --network leakshield_codex_leakshield-net `
  -v "${PWD}\load-test:/scripts" `
  -e TOKEN=$token `
  -e BASE=http://leakshield:8080 `
  -e HEALTH_BASE=http://leakshield:8081 `
  grafana/k6:latest run /scripts/benchmark-clean.js
```

### Measured benchmark results

Measured locally in benchmark mode:

#### Clean traffic benchmark

- throughput:
  - about `508 req/s`
- latency:
  - `p95 = 9.29ms`
  - `p99 = 15.16ms`
- error rate:
  - `0%`

#### Mixed traffic benchmark

- workload:
  - about `80% clean`
  - about `20% leak traffic`
- throughput:
  - about `419 req/s`
- latency:
  - `p95 = 7.82ms`
  - `p99 = 12.6ms`
- error rate:
  - `0%`

These numbers are useful as project benchmarks because they were measured in a benchmark profile that avoids rate-limit distortion while preserving the core detection and proxy behaviour.

---

## Security Notes

Production defaults should remain strict:

- JWT validation is enabled
- proxy traffic requires authentication
- incidents are audit-logged
- alerting is queued
- rate limits are enabled by default

Important:

- benchmark mode should be used only for capacity testing
- benchmark mode disables rate limiting by activating the `benchmark` Spring profile
- do not use benchmark mode as a production deployment profile

Observability hardening already applied:

- Prometheus and Grafana are bound to `127.0.0.1`
- Grafana password is mandatory
- management endpoints run on internal port `8081`

---

## Key Design Choices

- Reactive WebFlux proxy instead of blocking MVC
- Multiple detection strategies instead of regex only
- Fail-secure behaviour instead of fail-open
- Immutable audit logging
- RabbitMQ retry and DLQ flow for alert delivery
- Separate production simulation and benchmark modes

---

## Why This Project Is Strong

This project demonstrates:

- backend engineering
- reactive systems
- security engineering
- incident logging and auditability
- queue-based async processing
- observability and benchmarking
- Dockerized local infrastructure

It is a good portfolio project because it solves a real problem and includes system design, not just CRUD endpoints.
