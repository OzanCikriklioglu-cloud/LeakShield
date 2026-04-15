import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '20s', target: 15 },
    { duration: '40s', target: 15 },
    { duration: '20s', target: 35 },
    { duration: '20s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<200', 'p(99)<400'],
  },
};

const BASE = __ENV.BASE || 'http://localhost:8080';
const HEALTH_BASE = __ENV.HEALTH_BASE || BASE;
const TOKEN = __ENV.TOKEN || '';
const AUTH = {
  Authorization: `Bearer ${TOKEN}`,
};
const HANDLED_RESPONSE = {
  headers: AUTH,
  responseCallback: http.expectedStatuses(200, 403),
};

function awsLeak() {
  const res = http.get(`${BASE}/proxy/demo-backend/debug/env`, HANDLED_RESPONSE);
  check(res, { 'aws leak benchmark: blocked': (r) => r.status === 403 || (r.status === 200 && r.body.includes('[REDACTED]')) });
}

function piiLeak() {
  const res = http.get(`${BASE}/proxy/demo-backend/api/users/1`, HANDLED_RESPONSE);
  check(res, { 'pii leak benchmark: handled': (r) => r.status === 403 || (r.status === 200 && r.body.includes('[REDACTED]')) });
}

export default function () {
  if (Math.random() < 0.67) {
    awsLeak();
  } else {
    piiLeak();
  }
  sleep(0.05);
}

export function setup() {
  if (!TOKEN) {
    throw new Error('TOKEN env var is required for benchmark-leaks');
  }
  const res = http.get(`${HEALTH_BASE}/actuator/health`);
  if (res.status !== 200) {
    throw new Error(`LeakShield is not healthy: ${res.status}`);
  }
}
