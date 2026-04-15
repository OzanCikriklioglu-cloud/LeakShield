import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '20s', target: 20 },
    { duration: '40s', target: 20 },
    { duration: '20s', target: 50 },
    { duration: '20s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<150', 'p(99)<300'],
  },
};

const BASE = __ENV.BASE || 'http://localhost:8080';
const HEALTH_BASE = __ENV.HEALTH_BASE || BASE;
const TOKEN = __ENV.TOKEN || '';
const AUTH = {
  Authorization: `Bearer ${TOKEN}`,
};
const CLEAN_RESPONSE = {
  headers: AUTH,
  responseCallback: http.expectedStatuses(200),
};
const HANDLED_LEAK_RESPONSE = {
  headers: AUTH,
  responseCallback: http.expectedStatuses(200, 403),
};

function clean() {
  const res = http.get(`${BASE}/proxy/demo-backend/api/health`, CLEAN_RESPONSE);
  check(res, { 'mixed clean: status 200': (r) => r.status === 200 });
}

function leak() {
  const res = http.get(`${BASE}/proxy/demo-backend/debug/env`, HANDLED_LEAK_RESPONSE);
  check(res, { 'mixed leak: blocked or redacted': (r) => r.status === 403 || (r.status === 200 && r.body.includes('[REDACTED]')) });
}

export default function () {
  if (Math.random() < 0.8) {
    clean();
  } else {
    leak();
  }
  sleep(0.05);
}

export function setup() {
  if (!TOKEN) {
    throw new Error('TOKEN env var is required for benchmark-mixed');
  }
  const res = http.get(`${HEALTH_BASE}/actuator/health`);
  if (res.status !== 200) {
    throw new Error(`LeakShield is not healthy: ${res.status}`);
  }
}
