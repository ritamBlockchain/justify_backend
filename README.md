# JustifAi Academic Credential Backend

A production-ready Node.js/Express backend that interfaces with the `AcademicCertContract` Hyperledger Fabric chaincode, with full **HSM (PKCS#11)** and **AWS KMS** signing integration.

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────────┐
│                         HTTP Clients                                  │
│     (University Portal · Employer Verifier · Mobile App · QR Scanner) │
└──────────────────────┬───────────────────────────────────────────────┘
                       │ HTTPS
┌──────────────────────▼───────────────────────────────────────────────┐
│                   Express.js REST API                                  │
│   ┌─────────────┐  ┌──────────────┐  ┌──────────────────────────┐   │
│   │  Auth (JWT) │  │  Rate Limit  │  │  Input Validation        │   │
│   └─────────────┘  └──────────────┘  └──────────────────────────┘   │
│                                                                        │
│   ┌──────────────────────────────────────────────────────────────┐   │
│   │                 Credential Controller                          │   │
│   │  upload · bulk · approve · verify · getDoc · publicVerify     │   │
│   └────────────────────────┬─────────────────────────────────────┘   │
└────────────────────────────┼─────────────────────────────────────────┘
                             │
        ┌────────────────────┼─────────────────────────┐
        │                    │                           │
┌───────▼────────┐  ┌────────▼──────────┐  ┌───────────▼───────────┐
│ Signing Service │  │  Fabric Gateway   │  │   Polygon Bridge      │
│  (Orchestrator) │  │  (submit/eval)    │  │   (anchor confirm)    │
└──────┬──────────┘  └────────┬──────────┘  └───────────────────────┘
       │                      │
  ┌────┴──────┐         ┌─────▼─────┐
  │  PRIMARY  │         │ HLF Peer  │
  │  HSM      │         │ CouchDB   │
  │ (PKCS#11) │         └───────────┘
  └─────┬─────┘
  FALLBACK │
  ┌────────▼──────┐
  │  AWS KMS      │
  │ (ECC NIST P256)│
  └───────────────┘
```

### Signing Flow (PrincipalApprove)

```
Principal HTTP Request
        │
        ▼
1. Read credential from Fabric (GetDocumentForQR)
        │
        ▼
2. Build signing payload:
   "JUSTIFAI_CREDENTIAL_APPROVAL|credentialId=...|contentHash=...|timestamp=...|action=PRINCIPAL_APPROVE"
        │
        ▼
3. HSM available? ──YES──► Sign inside HSM (private key never leaves hardware)
        │                   Return: ECDSA_SHA256 DER signature (hex)
       NO
        ▼
4. KMS fallback ─────────► SHA-256 digest sent to AWS KMS
                            AWS KMS signs inside its HSM boundary
                            Return: DER signature (hex)
        │
        ▼
5. Format signature string:
   "<provider>:<keyId>:<algo>:<hexSig>:<timestamp>:<payloadHash>"
        │
        ▼
6. Submit PrincipalApprove(credentialId, signatureString) to Fabric
        │
        ▼
7. Chaincode: sets IsPrincipalSigned=true, triggers auto-Polygon-anchor
```

---

## Role Matrix

| Action                    | PRINCIPAL | TEACHER | STUDENT | SUPERADMIN |
|---------------------------|:---------:|:-------:|:-------:|:----------:|
| Upload credential         |     ✓     |         |         |     ✓      |
| Bulk upload               |     ✓     |         |         |     ✓      |
| Approve (maker-checker)   |     ✓*    |         |         |     ✓      |
| Verify by ID              |           |    ✓    |         |     ✓      |
| Verify by JSON            |           |    ✓    |         |     ✓      |
| Get credential            |     ✓     |    ✓    |    ✓    |     ✓      |
| Generate QR               |     ✓     |    ✓    |         |     ✓      |
| Public verify             |    open   |  open   |  open   |    open    |
| Confirm Polygon anchor    |     ✓     |         |         |     ✓      |
| List all credentials      |           |         |         |     ✓      |
| View system status        |           |         |         |     ✓      |

*Cannot approve own upload (Maker-Checker enforced in chaincode)

---

## Project Structure

```
justifai-backend/
├── src/
│   ├── config/
│   │   └── index.js              # Environment config loader
│   ├── controllers/
│   │   └── credential.controller.js  # Business logic layer
│   ├── middleware/
│   │   ├── auth.middleware.js    # JWT auth + role-based authorization
│   │   └── validators.js         # Express-validator rules
│   ├── routes/
│   │   └── index.js              # Route definitions
│   ├── services/
│   │   ├── hsm.service.js        # PKCS#11 HSM integration
│   │   ├── kms.service.js        # AWS KMS integration
│   │   ├── signing.service.js    # Signing orchestrator (HSM → KMS fallback)
│   │   └── fabric.service.js     # Hyperledger Fabric Gateway client
│   ├── utils/
│   │   └── logger.js             # Winston structured logger
│   ├── tests/
│   │   └── credential.test.js    # Integration tests
│   └── index.js                  # App entry point
├── .env.example                  # Environment variable template
└── package.json
```

---

## Setup

### Prerequisites

- Node.js ≥ 18
- A running Hyperledger Fabric network with the `AcademicCertContract` deployed
- (Optional) SoftHSM2 for HSM emulation in development
- AWS account with a KMS asymmetric key (ECC_NIST_P256)

### 1. Install Dependencies

```bash
cd justifai-backend
npm install
```

### 2. Configure Environment

```bash
cp .env.example .env
# Edit .env with your actual values
```

### 3. (Optional) HSM Setup with SoftHSM2

```bash
# Install SoftHSM2
sudo apt-get install softhsm2   # Ubuntu/Debian
brew install softhsm             # macOS

# Initialize a slot
softhsm2-util --init-token --slot 0 --label "justifai" --pin 1234 --so-pin 1234

# Generate an EC key pair on the HSM
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
  --login --pin 1234 \
  --keypairgen --key-type EC:prime256v1 \
  --label "justifai-signing-key" --id 01

# Update .env:
# HSM_ENABLED=true
# HSM_LIB_PATH=/usr/lib/softhsm/libsofthsm2.so
# HSM_PIN=1234
```

### 4. AWS KMS Key Setup

```bash
# Create an asymmetric ECC key for signing
aws kms create-key \
  --key-usage SIGN_VERIFY \
  --key-spec ECC_NIST_P256 \
  --description "JustifAi credential signing key" \
  --region ap-south-1

# Note the KeyId and KeyArn — add to .env
```

### 5. Run

```bash
# Development (mock Fabric mode if no crypto material)
npm run dev

# Production
NODE_ENV=production npm start

# Tests
npm test
```

---

## API Reference

### Authentication

All protected endpoints require: `Authorization: Bearer <jwt_token>`

**Issue a token (dev only):**
```http
POST /api/auth/token
Content-Type: application/json

{
  "role": "PRINCIPAL",
  "userId": "principal-p1",
  "password": "any-password-in-dev"
}
```

---

### Upload a Credential

```http
POST /api/credentials/upload
Authorization: Bearer <PRINCIPAL_TOKEN>

{
  "credentialId": "CRED-2026-001",
  "issuerDid": "did:web:kbcnmu.ac.in",
  "jsonContent": "{\"studentId\":\"S001\",\"studentName\":\"Alice Sharma\",\"degree\":\"B.Tech\",\"department\":\"CS\",\"grade\":\"First Class\",\"year\":\"2026\"}",
  "hsmKeyId": "justifai-signing-key",
  "kmsKeyId": "arn:aws:kms:ap-south-1:123:key/abc"
}
```

**Response:**
```json
{
  "success": true,
  "credentialUrn": "urn:did:kbc:CRED-2026-001",
  "data": {
    "credentialId": "CRED-2026-001",
    "merkleHash": "a1b2c3d4...",
    "message": "Credential uploaded. Awaiting Principal Approval."
  }
}
```

---

### Approve (Sign) a Credential

```http
POST /api/credentials/CRED-2026-001/approve
Authorization: Bearer <DIFFERENT_PRINCIPAL_TOKEN>

{
  "forceKms": false
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "credentialId": "CRED-2026-001",
    "approved": true,
    "signingProvider": "AWS-KMS",
    "keyId": "arn:aws:kms:ap-south-1:123:key/abc",
    "algorithm": "ECDSA_SHA_256",
    "signedAt": "2026-04-15T10:30:00.000Z",
    "message": "Credential approved. Polygon anchoring initiated."
  }
}
```

---

### Teacher Verify

```http
POST /api/credentials/CRED-2026-001/verify
Authorization: Bearer <TEACHER_TOKEN>
```

---

### Public Verification (No Auth)

```http
POST /api/public/verify

{
  "rawJson": "{\"studentId\":\"S001\",\"studentName\":\"Alice Sharma\",\"degree\":\"B.Tech\",\"department\":\"CS\",\"grade\":\"First Class\",\"year\":\"2026\"}"
}
```

---

### Confirm Polygon Anchor (Bridge Callback)

```http
POST /api/credentials/CRED-2026-001/anchor/confirm
Authorization: Bearer <PRINCIPAL_OR_SUPERADMIN_TOKEN>

{
  "polygonTxHash": "0xabc123...64hexchars"
}
```

---

## Signing Format Reference

The `signature` string submitted to `PrincipalApprove(credentialId, signature)` follows this format:

```
<provider>:<keyId>:<algorithm>:<hexSignature>:<ISO8601timestamp>:<payloadHash>

Example:
AWS-KMS:arn:aws:kms:ap-south-1:123:key/abc:ECDSA_SHA_256:3045022100abc...:2026-04-15T10:30:00.000Z:d4e5f6...
```

The chaincode stores this verbatim in `vc.Proof.Signature`. The backend's `verifyCredentialSignature()` can re-parse and re-verify it at any time.

---

## Production Checklist

- [ ] Replace `/api/auth/token` with real SSO (Keycloak / LDAP)
- [ ] Set `NODE_ENV=production`
- [ ] Use RS256 JWT (asymmetric) — configure public key in auth middleware
- [ ] Point `HSM_LIB_PATH` to your real HSM vendor library (Thales, Utimaco, AWS CloudHSM)
- [ ] Restrict CORS `origin` to your frontend domain
- [ ] Enable TLS termination (nginx / ALB in front of this service)
- [ ] Set up log aggregation (CloudWatch, Datadog)
- [ ] Configure Polygon bridge relayer to call `/api/credentials/:id/anchor/confirm`
- [ ] Set up Fabric network with proper MSP, TLS, and CA certificates







































If you are new to this and working on your local machine, you obviously don't have a physical Hardware Security Module box sitting on your desk!

Instead, developers use a software emulator called SoftHSM2 to mimic a real HSM for testing and development. Your application code will interact with SoftHSM2 exactly as it would with real hardware.

Here is the step-by-step guide to installing SoftHSM2 and creating your first key on your Mac:

1. Install SoftHSM2
Since you are on a Mac, you can install it easily using Homebrew:

bash
brew install softhsm
2. Initialize a Token (Slot)
In HSM terminology, a "token" is like a virtual secure smart-card slot. You need to initialize one and give it a PIN (this is the HSM_PIN your backend uses). Run this in your terminal:

bash
softhsm2-util --init-token --slot 0 --label "JustifAi-Token"
It will prompt you to enter:

SO PIN (Security Officer PIN): e.g., 123456
User PIN: e.g., 1234 (This is normal PIN you'll put in your backend config)
3. Generate the Signing Key inside the HSM
Now we need to tell the HSM to generate the actual Private/Public keypair inside that slot, and we'll label it justifai-signing-key so your backend can find it. Run this command:

bash
pkcs11-tool --module /opt/homebrew/lib/softhsm/libsofthsm2.so --login \
  --pin 1234 --keypairgen --key-type rsa:2048 --id 1234 \
  --label "justifai-signing-key"
(Note: SoftHSM2 usually installs its PKCS11 library to /opt/homebrew/lib/softhsm/libsofthsm2.so on modern Apple Silicon Macs).

4. Configure your .env File
Now that your virtual HSM is running and holds the key, you configure your backend to use it! Use these settings in your .env:

env
# Enable the HSM
HSM_ENABLED=true
# The path where Homebrew installed the SoftHSM library
HSM_LIB_PATH=/opt/homebrew/lib/softhsm/libsofthsm2.so
# The slot number we initialized
HSM_SLOT_ID=0
# The User PIN you set in Step 2
HSM_PIN=1234
# The exact label you gave the key in Step 3
HSM_KEY_LABEL=justifai-signing-key
And that's it! When you boot up your Node.js application, hsm.service.js will log into SoftHSM using 1234, find the key named justifai-signing-key, and start using it for cryptographic signatures!