/**
 * LeakShield production-simulation load test.
 *
 * This script keeps security protections enabled and mixes:
 *   - clean proxy traffic
 *   - leak traffic
 *   - PII traffic
 *   - admin API reads
 *
 * Use this to observe real production-like behaviour.
 * For raw capacity numbers, use the dedicated benchmark scripts.
 */

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const blockedRate = new Rate('leakshield_blocked');
const redactedRate = new Rate('leakshield_redacted');
const passedRate = new Rate('leakshield_passed');
const detectionTime = new Trend('leakshield_detection_overhead_ms', true);

export const options = {
  stages: [
    { duration: '30s', target: 20 },
    { duration: '60s', target: 20 },
    { duration: '30s', target: 50 },
    { duration: '30s', target: 0 },
  ],
  thresholds: {
    http_req_duration: ['p(95)<500', 'p(99)<1000'],
    leakshield_detection_overhead_ms: ['p(95)<300'],
  },
};

const BASE = __ENV.BASE || 'http://localhost:8080';
const HEALTH_BASE = __ENV.HEALTH_BASE || BASE;
const TOKEN = __ENV.TOKEN || '';
const AUTH = { Authorization: `Bearer ${TOKEN}` };

function proxyClean() {
  const res = http.get(`${BASE}/proxy/demo-backend/api/health`, { headers: AUTH });
  check(res, { 'clean: status 200': (r) => r.status === 200 });
  passedRate.add(res.status === 200);
}

function proxyAwsLeak() {
  const res = http.get(`${BASE}/proxy/demo-backend/debug/env`, { headers: AUTH });
  const blocked = res.status === 403;
  const redacted = res.status === 200 && res.body.includes('[REDACTED]');
  check(res, {
    'aws-leak: blocked or redacted': () => blocked || redacted,
  });
  blockedRate.add(blocked);
  redactedRate.add(redacted);
}

function proxyPii() {
  const res = http.get(`${BASE}/proxy/demo-backend/api/users/1`, { headers: AUTH });
  const handled = res.status === 403 || (res.status === 200 && res.body.includes('[REDACTED]'));
  check(res, { 'pii: blocked or redacted': () => handled });
}

function apiIncidentStats() {
  const res = http.get(`${BASE}/api/incidents/stats`, { headers: AUTH });
  check(res, { 'stats: 200 or rate-limited': (r) => r.status === 200 || r.status === 429 });
}

export default function () {
  const roll = Math.random();
  const start = Date.now();

  if (roll < 0.6) {
    proxyClean();
  } else if (roll < 0.8) {
    proxyAwsLeak();
  } else if (roll < 0.9) {
    proxyPii();
  } else {
    apiIncidentStats();
  }

  detectionTime.add(Date.now() - start);
  sleep(0.1);
}

export function setup() {
  if (!TOKEN) {
    throw new Error('TOKEN env var is required for production-simulation test');
  }
  const res = http.get(`${HEALTH_BASE}/actuator/health`);
  if (res.status !== 200) {
    throw new Error(`LeakShield is not healthy: ${res.status}`);
  }
}
