// src/tests/credential.test.js
// ─────────────────────────────────────────────────────────────────────────────
// Integration Tests — Credential API
// Tests run against a local server in MOCK mode (no real Fabric/HSM/KMS needed)
// ─────────────────────────────────────────────────────────────────────────────

const request = require('supertest');
const jwt     = require('jsonwebtoken');

// Set test env before requiring app
process.env.NODE_ENV    = 'development';
process.env.JWT_SECRET  = 'test-secret-key-for-unit-tests-at-least-64-chars-padding';
process.env.HSM_ENABLED = 'false';

const app    = require('../index');
const config = require('../config');

// ─────────────────────────────────────────────────────────────────────────────
// Helper: generate a test JWT for a given role
// ─────────────────────────────────────────────────────────────────────────────
const makeToken = (role, userId = `test-${role.toLowerCase()}`) =>
  jwt.sign(
    { sub: userId, id: userId, role, email: `${userId}@test.com` },
    config.jwt.secret,
    { expiresIn: '1h', algorithm: 'HS256' }
  );

const PRINCIPAL_TOKEN  = makeToken('PRINCIPAL',  'principal-user-1');
const TEACHER_TOKEN    = makeToken('TEACHER',    'teacher-user-1');
const SUPERADMIN_TOKEN = makeToken('SUPERADMIN', 'superadmin-user-1');
const STUDENT_TOKEN    = makeToken('STUDENT',    'student-user-1');

const SAMPLE_CREDENTIAL_JSON = JSON.stringify({
  studentId:   'S001',
  studentName: 'Alice Sharma',
  degree:      'Bachelor of Technology',
  department:  'Computer Science',
  grade:       'First Class',
  year:        '2026',
});

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

describe('Health Check', () => {
  it('GET /api/health → 200', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('status');
    expect(res.body.services).toBeDefined();
  });
});

describe('Auth', () => {
  it('POST /api/auth/token → issues JWT for valid role', async () => {
    const res = await request(app)
      .post('/api/auth/token')
      .send({ role: 'PRINCIPAL', userId: 'p1', password: 'test123' });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.token).toBeDefined();
    expect(res.body.role).toBe('PRINCIPAL');
  });

  it('POST /api/auth/token → rejects invalid role', async () => {
    const res = await request(app)
      .post('/api/auth/token')
      .send({ role: 'HACKER', userId: 'h1', password: 'test' });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
  });

  it('Protected route → 401 without token', async () => {
    const res = await request(app).post('/api/credentials/upload').send({});
    expect(res.status).toBe(401);
  });

  it('Protected route → 403 for wrong role (STUDENT cannot upload)', async () => {
    const res = await request(app)
      .post('/api/credentials/upload')
      .set('Authorization', `Bearer ${STUDENT_TOKEN}`)
      .send({ issuerDid: 'did:web:test.edu', jsonContent: SAMPLE_CREDENTIAL_JSON });

    expect(res.status).toBe(403);
  });
});

describe('Upload Credential', () => {
  it('POST /api/credentials/upload → success for PRINCIPAL', async () => {
    const res = await request(app)
      .post('/api/credentials/upload')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({
        credentialId: 'TEST-001',
        issuerDid:    'did:web:university.example.com',
        jsonContent:  SAMPLE_CREDENTIAL_JSON,
        hsmKeyId:     'test-hsm-key',
        kmsKeyId:     'test-kms-key',
      });

    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body.data.credentialId).toBe('TEST-001');
    expect(res.body.data.merkleHash).toBeDefined();
  });

  it('POST /api/credentials/upload → generates credentialId if omitted', async () => {
    const res = await request(app)
      .post('/api/credentials/upload')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({
        issuerDid:   'did:web:university.example.com',
        jsonContent: SAMPLE_CREDENTIAL_JSON,
      });

    expect(res.status).toBe(201);
    expect(res.body.data.credentialId).toMatch(/^CRED-/);
  });

  it('POST /api/credentials/upload → 400 for missing issuerDid', async () => {
    const res = await request(app)
      .post('/api/credentials/upload')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ jsonContent: SAMPLE_CREDENTIAL_JSON });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
  });

  it('POST /api/credentials/upload → 400 for invalid DID', async () => {
    const res = await request(app)
      .post('/api/credentials/upload')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ issuerDid: 'not-a-did', jsonContent: SAMPLE_CREDENTIAL_JSON });

    expect(res.status).toBe(400);
  });

  it('POST /api/credentials/upload → 400 for malformed JSON', async () => {
    const res = await request(app)
      .post('/api/credentials/upload')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ issuerDid: 'did:web:test.edu', jsonContent: 'not valid json {{{' });

    expect(res.status).toBe(400);
  });
});

describe('Bulk Upload', () => {
  it('POST /api/credentials/bulk-upload → processes multiple documents', async () => {
    const items = [1, 2, 3].map(i => ({
      credentialId: `BULK-00${i}`,
      issuerDid:    'did:web:university.example.com',
      jsonContent:  JSON.stringify({ studentId: `S00${i}`, studentName: `Student ${i}`, degree: 'B.Tech', year: '2026' }),
    }));

    const res = await request(app)
      .post('/api/credentials/bulk-upload')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ items, hsmKeyId: 'k1', kmsKeyId: 'k2' });

    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body.data.processedCount).toBe(3);
  });

  it('POST /api/credentials/bulk-upload → 400 for empty array', async () => {
    const res = await request(app)
      .post('/api/credentials/bulk-upload')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ items: [] });

    expect(res.status).toBe(400);
  });
});

describe('Principal Approve', () => {
  it('POST /api/credentials/:id/approve → PRINCIPAL can approve', async () => {
    const res = await request(app)
      .post('/api/credentials/TEST-001/approve')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ forceKms: false });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.data.approved).toBe(true);
    expect(res.body.data.signingProvider).toBeDefined();
  });

  it('POST /api/credentials/:id/approve → 403 for TEACHER', async () => {
    const res = await request(app)
      .post('/api/credentials/TEST-001/approve')
      .set('Authorization', `Bearer ${TEACHER_TOKEN}`)
      .send({});

    expect(res.status).toBe(403);
  });
});

describe('Teacher Verify', () => {
  it('POST /api/credentials/:id/verify → TEACHER can verify by ID', async () => {
    const res = await request(app)
      .post('/api/credentials/TEST-001/verify')
      .set('Authorization', `Bearer ${TEACHER_TOKEN}`);

    expect(res.status).toBe(200);
    expect(res.body.data.verified).toBe(true);
  });

  it('POST /api/credentials/verify-by-json → TEACHER can verify by JSON', async () => {
    const res = await request(app)
      .post('/api/credentials/verify-by-json')
      .set('Authorization', `Bearer ${TEACHER_TOKEN}`)
      .send({ rawJson: SAMPLE_CREDENTIAL_JSON });

    expect(res.status).toBe(200);
    expect(res.body.data.verified).toBe(true);
  });

  it('POST /api/credentials/verify-by-json → 400 for missing rawJson', async () => {
    const res = await request(app)
      .post('/api/credentials/verify-by-json')
      .set('Authorization', `Bearer ${TEACHER_TOKEN}`)
      .send({});

    expect(res.status).toBe(400);
  });
});

describe('Get Credential', () => {
  it('GET /api/credentials/:id → returns credential for authenticated user', async () => {
    const res = await request(app)
      .get('/api/credentials/TEST-001')
      .set('Authorization', `Bearer ${TEACHER_TOKEN}`);

    expect(res.status).toBe(200);
    expect(res.body.data.credential).toBeDefined();
    expect(res.body.data.credential.isPrincipalSigned).toBe(true);
    expect(res.body.data.credential.isTeacherVerified).toBe(true);
  });

  it('GET /api/credentials/:id/qr → returns QR data URL', async () => {
    const res = await request(app)
      .get('/api/credentials/TEST-001/qr')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`);

    expect(res.status).toBe(200);
    expect(res.body.data.qrDataUrl).toMatch(/^data:image\/png;base64,/);
  });
});

describe('Public Verification (unauthenticated)', () => {
  it('POST /api/public/verify → validates a document without auth', async () => {
    const res = await request(app)
      .post('/api/public/verify')
      .send({ rawJson: SAMPLE_CREDENTIAL_JSON });

    expect(res.status).toBe(200);
    expect(res.body.data.isValid).toBe(true);
  });

  it('POST /api/public/verify → 400 for missing body', async () => {
    const res = await request(app)
      .post('/api/public/verify')
      .send({});

    expect(res.status).toBe(400);
  });

  it('GET /api/public/verify/:id → validates by credential ID', async () => {
    const res = await request(app).get('/api/public/verify/TEST-001');
    expect(res.status).toBe(200);
    expect(res.body.data.isValid).toBe(true);
  });
});

describe('Admin Endpoints', () => {
  it('GET /api/admin/credentials → returns all credentials for SUPERADMIN', async () => {
    const res = await request(app)
      .get('/api/admin/credentials')
      .set('Authorization', `Bearer ${SUPERADMIN_TOKEN}`);

    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.data.credentials)).toBe(true);
  });

  it('GET /api/admin/credentials → 403 for TEACHER', async () => {
    const res = await request(app)
      .get('/api/admin/credentials')
      .set('Authorization', `Bearer ${TEACHER_TOKEN}`);

    expect(res.status).toBe(403);
  });

  it('GET /api/admin/status → returns system status', async () => {
    const res = await request(app)
      .get('/api/admin/status')
      .set('Authorization', `Bearer ${SUPERADMIN_TOKEN}`);

    expect(res.status).toBe(200);
    expect(res.body.data.fabric).toBeDefined();
    expect(res.body.data.signing).toBeDefined();
  });
});

describe('Polygon Anchor Confirm', () => {
  it('POST /api/credentials/:id/anchor/confirm → PRINCIPAL can confirm', async () => {
    const res = await request(app)
      .post('/api/credentials/TEST-001/anchor/confirm')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ polygonTxHash: '0x' + 'a'.repeat(64) });

    expect(res.status).toBe(200);
    expect(res.body.data.anchored).toBe(true);
  });

  it('POST /api/credentials/:id/anchor/confirm → 400 for invalid tx hash', async () => {
    const res = await request(app)
      .post('/api/credentials/TEST-001/anchor/confirm')
      .set('Authorization', `Bearer ${PRINCIPAL_TOKEN}`)
      .send({ polygonTxHash: 'not-a-hash' });

    expect(res.status).toBe(400);
  });
});
