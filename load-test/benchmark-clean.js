import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '20s', target: 25 },
    { duration: '40s', target: 25 },
    { duration: '20s', target: 60 },
    { duration: '20s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<100', 'p(99)<250'],
  },
};

const BASE = __ENV.BASE || 'http://localhost:8080';
const HEALTH_BASE = __ENV.HEALTH_BASE || BASE;
const TOKEN = __ENV.TOKEN || '';
const AUTH = { Authorization: `Bearer ${TOKEN}` };

export default function () {
  const res = http.get(`${BASE}/proxy/demo-backend/api/health`, { headers: AUTH });
  check(res, { 'clean benchmark: status 200': (r) => r.status === 200 });
  sleep(0.05);
}

export function setup() {
  if (!TOKEN) {
    throw new Error('TOKEN env var is required for benchmark-clean');
  }
  const res = http.get(`${HEALTH_BASE}/actuator/health`);
  if (res.status !== 200) {
    throw new Error(`LeakShield is not healthy: ${res.status}`);
  }
}
