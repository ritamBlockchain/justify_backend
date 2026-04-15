// src/routes/index.js
// ─────────────────────────────────────────────────────────────────────────────
// Route Definitions
//
// Route Overview:
//   POST  /api/auth/token                           → Issue JWT (dev only)
//
//   POST  /api/credentials/upload                   → Upload credential [PRINCIPAL]
//   POST  /api/credentials/bulk-upload              → Bulk upload       [PRINCIPAL]
//   POST  /api/credentials/:id/approve              → Sign/Approve      [PRINCIPAL]
//   POST  /api/credentials/:id/verify               → Verify by ID      [TEACHER]
//   POST  /api/credentials/verify-by-json           → Verify by JSON    [TEACHER]
//   GET   /api/credentials/:id                      → Get credential    [ALL authed]
//   GET   /api/credentials/:id/qr                   → Get QR code       [PRINCIPAL|TEACHER]
//   POST  /api/credentials/:id/anchor/confirm       → Confirm anchor    [PRINCIPAL|SUPERADMIN]
//
//   POST  /api/public/verify                        → Public verify (no auth)
//   GET   /api/public/verify/:id                    → Public verify by ID (no auth)
//
//   GET   /api/admin/credentials                    → List all          [SUPERADMIN]
//   GET   /api/admin/status                         → System status     [SUPERADMIN]
//   GET   /api/admin/signing/public-key             → KMS public key    [SUPERADMIN]
//
//   GET   /health                                   → Health check (no auth)
// ─────────────────────────────────────────────────────────────────────────────

const express = require('express');
const router  = express.Router();

const credentialController = require('../controllers/credential.controller');
const { authenticate, authorize, issueToken, ROLES } = require('../middleware/auth.middleware');
const {
  uploadCredentialValidator,
  bulkUploadValidator,
  credentialIdParam,
  approveValidator,
  verifyByJsonValidator,
  anchorConfirmValidator,
} = require('../middleware/validators');

const fabricService  = require('../services/fabric.service');
const signingService = require('../services/signing.service');
const hsmService     = require('../services/hsm.service');
const kmsService     = require('../services/kms.service');

// ─────────────────────────────────────────────────────────────────────────────
// Auth
// ─────────────────────────────────────────────────────────────────────────────
router.post('/auth/token', issueToken);

// ─────────────────────────────────────────────────────────────────────────────
// Credential routes (authenticated)
// ─────────────────────────────────────────────────────────────────────────────

// Upload (single)
router.post(
  '/credentials/upload',
  authenticate,
  authorize(ROLES.PRINCIPAL, ROLES.SUPERADMIN),
  uploadCredentialValidator,
  credentialController.uploadCredential
);

// Upload (bulk)
router.post(
  '/credentials/bulk-upload',
  authenticate,
  authorize(ROLES.PRINCIPAL, ROLES.SUPERADMIN),
  bulkUploadValidator,
  credentialController.bulkUploadCredentials
);

// Teacher verify by JSON (must come before /:credentialId routes to avoid conflict)
router.post(
  '/credentials/verify-by-json',
  authenticate,
  authorize(ROLES.TEACHER, ROLES.SUPERADMIN),
  verifyByJsonValidator,
  credentialController.verifyCredentialByJson
);

// Principal approve + sign
router.post(
  '/credentials/:credentialId/approve',
  authenticate,
  authorize(ROLES.PRINCIPAL, ROLES.SUPERADMIN),
  approveValidator,
  credentialController.approveCredential
);

// Teacher verify by ID
router.post(
  '/credentials/:credentialId/verify',
  authenticate,
  authorize(ROLES.TEACHER, ROLES.SUPERADMIN),
  credentialIdParam,
  credentialController.verifyCredentialById
);

// Get single credential (any authenticated user — chaincode enforces full verification)
router.get(
  '/credentials/:credentialId',
  authenticate,
  credentialIdParam,
  credentialController.getCredential
);

// Get QR code for a credential
router.get(
  '/credentials/:credentialId/qr',
  authenticate,
  authorize(ROLES.PRINCIPAL, ROLES.TEACHER, ROLES.SUPERADMIN),
  credentialIdParam,
  credentialController.getCredentialQR
);

// Confirm Polygon anchor (called by off-chain bridge)
router.post(
  '/credentials/:credentialId/anchor/confirm',
  authenticate,
  authorize(ROLES.PRINCIPAL, ROLES.SUPERADMIN),
  anchorConfirmValidator,
  credentialController.confirmAnchor
);

// ─────────────────────────────────────────────────────────────────────────────
// Public routes (no authentication)
// ─────────────────────────────────────────────────────────────────────────────

router.post('/public/verify',     credentialController.publicVerify);
router.get('/public/verify/:credentialId', credentialController.publicVerifyById);

// ─────────────────────────────────────────────────────────────────────────────
// Admin routes
// ─────────────────────────────────────────────────────────────────────────────

router.get(
  '/admin/credentials',
  authenticate,
  authorize(ROLES.SUPERADMIN),
  credentialController.getAllCredentials
);

// System-wide status dashboard
router.get(
  '/admin/status',
  authenticate,
  authorize(ROLES.SUPERADMIN),
  (req, res) => {
    res.json({
      success: true,
      timestamp: new Date().toISOString(),
      data: {
        fabric:  fabricService.getStatus(),
        signing: signingService.getStatus(),
      },
    });
  }
);

// Retrieve the KMS public key (for verifiers, on-chain anchoring, etc.)
router.get(
  '/admin/signing/public-key',
  authenticate,
  authorize(ROLES.SUPERADMIN),
  async (req, res) => {
    try {
      const pk = await signingService.getPublicKey();
      res.json({ success: true, data: pk });
    } catch (error) {
      res.status(500).json({ success: false, error: error.message });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// Health check
// ─────────────────────────────────────────────────────────────────────────────
router.get('/health', (req, res) => {
  const fabric  = fabricService.getStatus();
  const signing = signingService.getStatus();

  const healthy = fabric.ready && signing.activeProvider !== 'NONE';

  res.status(healthy ? 200 : 503).json({
    status:    healthy ? 'healthy' : 'degraded',
    timestamp: new Date().toISOString(),
    services: {
      fabric:         fabric.ready     ? 'UP' : 'DOWN',
      fabricMockMode: fabric.mockMode  ? true  : false,
      hsm:            signing.hsm.ready ? 'UP' : 'DOWN',
      kms:            signing.kms.ready ? 'UP' : 'DOWN',
      activeProvider: signing.activeProvider,
    },
  });
});

module.exports = router;
