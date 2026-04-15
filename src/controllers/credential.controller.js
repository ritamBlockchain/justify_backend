// src/controllers/credential.controller.js
// ─────────────────────────────────────────────────────────────────────────────
// Credential Controller
// Handles all HTTP request → Fabric chaincode interactions.
// ─────────────────────────────────────────────────────────────────────────────

const { validationResult } = require('express-validator');
const { v4: uuidv4 } = require('uuid');
const QRCode = require('qrcode');

const fabricService = require('../services/fabric.service');
const signingService = require('../services/signing.service');
const logger = require('../utils/logger');
const { CreateHsmKey } = require('../services/generatehsm.service');
const { CreateKmsKey } = require('../services/generatekms.service');  // ✅ was missing

// ─────────────────────────────────────────────────────────────────────────────
// Helper utilities
// ─────────────────────────────────────────────────────────────────────────────

const sendSuccess = (res, data, statusCode = 200, meta = {}) => {
  res.status(statusCode).json({
    success: true,
    timestamp: new Date().toISOString(),
    ...meta,
    data,
  });
};

const sendError = (res, message, statusCode = 500, details = null) => {
  logger.error('API Error', { statusCode, message, details });
  res.status(statusCode).json({
    success: false,
    timestamp: new Date().toISOString(),
    error: message,
    ...(details && { details }),
  });
};

const validateRequest = (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    sendError(res, 'Validation failed', 400, errors.array());
    return false;
  }
  return true;
};

// ─────────────────────────────────────────────────────────────────────────────
// PRINCIPAL endpoints
// ─────────────────────────────────────────────────────────────────────────────

/**
 * POST /api/credentials/upload
 * Upload a single W3C Verifiable Credential to the ledger.
 * Role: PRINCIPAL
 */
const uploadCredential = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    // ✅ Destructure from req.body first — avoids shadowing with outer let declarations
    const {
      credentialId,
      issuerDid,
      jsonContent,
      hsmKeyId: bodyHsmKeyId,   // ✅ renamed to avoid redeclaration conflict
      kmsKeyId: bodyKmsKeyId,
    } = req.body;

    // ✅ Resolve final key IDs: prefer request body, fall back to middleware-set values,
    //    and generate new keys only when truly absent (not just whitespace)
    let resolvedHsmKeyId = (bodyHsmKeyId || '').trim() || (req.hsmKeyId || '').trim();
    let resolvedKmsKeyId = (bodyKmsKeyId || '').trim() || (req.kmsKeyId || '').trim();

    if (!resolvedHsmKeyId) {
      resolvedHsmKeyId = await CreateHsmKey();
    }
    if (!resolvedKmsKeyId) {
      resolvedKmsKeyId = await CreateKmsKey();
    }

    // Generate a credentialId if not provided
    const id = credentialId || `CRED-${uuidv4().substring(0, 8).toUpperCase()}`;

    logger.info('Uploading credential', { credentialId: id, issuerDid });

    const merkleHash = await fabricService.submitTransaction(
      'PRINCIPAL',
      'UploadDocumentHashAndJson',
      [id, issuerDid, jsonContent, resolvedHsmKeyId, resolvedKmsKeyId]
    );

    sendSuccess(res, {
      credentialId: id,
      merkleHash,
      message: 'Credential uploaded successfully. Awaiting Principal Approval.',
    }, 201, { credentialUrn: `urn:did:kbc:${id}` });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
}; // over here we are invoking the uploaddocumenthashandjson function from the fabric chaincode

/**
 * POST /api/credentials/bulk-upload
 * Upload multiple credentials in a single batch transaction.
 * Role: PRINCIPAL
 */
const bulkUploadCredentials = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    const { items, hsmKeyId, kmsKeyId } = req.body;

    if (!Array.isArray(items) || items.length === 0) {
      return sendError(res, 'items must be a non-empty array', 400);
    }

    let resolvedHsmKeyId = (hsmKeyId || '').trim() || (req.hsmKeyId || '').trim();
    let resolvedKmsKeyId = (kmsKeyId || '').trim() || (req.kmsKeyId || '').trim();

    if (!resolvedHsmKeyId) {
      resolvedHsmKeyId = await CreateHsmKey();
    }
    if (!resolvedKmsKeyId) {
      resolvedKmsKeyId = await CreateKmsKey();
    }

    // Assign credentialIds if missing
    const processedItems = items.map(item => ({
      credentialId: item.credentialId || `CRED-${uuidv4().substring(0, 8).toUpperCase()}`,
      issuerDid: item.issuerDid,
      jsonContent: typeof item.jsonContent === 'string'
        ? item.jsonContent
        : JSON.stringify(item.jsonContent),
    }));

    logger.info('Bulk uploading credentials', { count: processedItems.length });

    const summary = await fabricService.submitTransaction(
      'PRINCIPAL',
      'BulkDocumentHashAndJson',
      [JSON.stringify(processedItems), resolvedHsmKeyId || '', resolvedKmsKeyId || '']
    );

    sendSuccess(res, {
      summary,
      processedCount: processedItems.length,
      credentialIds: processedItems.map(i => i.credentialId), // over here we are returning the credential ids
    }, 201); // the res gives all the values of the couchDb 

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

/**
 * POST /api/credentials/:credentialId/approve
 * Maker-Checker: A SECOND Principal approves and cryptographically signs.
 * Role: PRINCIPAL (different from uploader)
 *
 * This endpoint:
 *   1. Fetches the credential's Merkle hash from the ledger
 *   2. Signs it via HSM → KMS (with automatic fallback)
 *   3. Submits the signature to PrincipalApprove on the chaincode
 *   4. Triggers Polygon anchoring automatically (per the chaincode)
 */
const approveCredential = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    const { credentialId } = req.params;
    const { hsmKeyId, kmsKeyId, forceKms } = req.body;


    logger.info('Principal approving credential', { credentialId });

    // ── Step 1: Read the credential to get its content hash ──────────────
    let contentHash;
    try {
      const rawRecord = await fabricService.evaluateTransaction(
        'PRINCIPAL',
        'GetDocumentForQR',
        [credentialId]
      );
      contentHash = rawRecord?.proof?.contentHash;
    } catch {
      // If the credential isn't signed yet, use a placeholder for first-approval
      contentHash = `PENDING_APPROVAL_${credentialId}`;
    }

    if (!contentHash) {
      return sendError(res, 'Could not retrieve credential content hash', 404);
    }

    // ── Step 2: Sign via HSM/KMS ──────────────────────────────────────────
    const signingResult = await signingService.signCredential(
      contentHash,
      `urn:did:kbc:${credentialId}`,
      {
        forceKms: forceKms === true,
        hsmKeyId: hsmKeyId,
        kmsKeyId: kmsKeyId,
      }
    );

    logger.info('Signature generated', {
      credentialId,
      provider: signingResult.provider,
      algorithm: signingResult.algorithm,
    });

    // ── Step 3: Submit to chaincode (triggers auto-anchoring inside) ──────
    await fabricService.submitTransaction(
      'PRINCIPAL',
      'PrincipalApprove',
      [credentialId, signingResult.signatureString]
    );

    sendSuccess(res, {
      credentialId,
      approved: true,
      signingProvider: signingResult.provider,
      keyId: signingResult.keyId,
      algorithm: signingResult.algorithm,
      signedAt: signingResult.signedAt,
      message: 'Credential approved and cryptographically signed. Polygon anchoring initiated.',
    });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// TEACHER endpoints
// ─────────────────────────────────────────────────────────────────────────────

/**
 * POST /api/credentials/:credentialId/verify
 * Teacher verifies a credential by ID (after Principal approval).
 * Role: TEACHER
 */
const verifyCredentialById = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    const { credentialId } = req.params;

    logger.info('Teacher verifying credential by ID', { credentialId });

    await fabricService.submitTransaction(
      'TEACHER',
      'VerifyByTeacher',
      [credentialId]
    );

    sendSuccess(res, {
      credentialId,
      verified: true,
      message: 'Credential verified by Teacher successfully.',
    });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

/**
 * POST /api/credentials/verify-by-json
 * Teacher verifies a credential by submitting the original JSON document.
 * Role: TEACHER
 */
const verifyCredentialByJson = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    const { rawJson } = req.body;
    const jsonStr = typeof rawJson === 'string' ? rawJson : JSON.stringify(rawJson);

    logger.info('Teacher verifying credential by JSON content');

    const vc = await fabricService.submitTransaction(
      'TEACHER',
      'VerifyByTeacherWithJson',
      [jsonStr]
    );

    sendSuccess(res, {
      verified: true,
      credential: vc,
      message: 'Document verified by Teacher. Blockchain match confirmed.',
    });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// PUBLIC endpoints
// ─────────────────────────────────────────────────────────────────────────────

/**
 * GET /api/credentials/:credentialId
 * Retrieve a fully verified credential (both Principal + Teacher verified).
 * Role: Open (but credential must be fully verified)
 */
const getCredential = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    const { credentialId } = req.params;

    const vc = await fabricService.evaluateTransaction(
      'SUPERADMIN',
      'GetDocument',
      [credentialId]
    );

    sendSuccess(res, { credential: vc });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

/**
 * GET /api/credentials/:credentialId/qr
 * Generate a QR code for the credential.
 * Role: PRINCIPAL or TEACHER
 */
const getCredentialQR = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    const { credentialId } = req.params;
    const { format = 'base64' } = req.query;

    const vc = await fabricService.evaluateTransaction(
      req.user?.role || 'PRINCIPAL',
      'GetDocumentForQR',
      [credentialId]
    );

    if (!vc) return sendError(res, 'Credential not found', 404);

    const verifyUrl = `${process.env.API_BASE_URL || 'http://localhost:3000'}/api/public/verify/${credentialId}`;

    const qrPayload = JSON.stringify({
      url: verifyUrl,
      id: vc.id,
      issuer: vc.issuer,
      hash: vc.proof?.contentHash,
      polygonTxId: vc.polygonTxId,
    });

    let qrOutput;
    if (format === 'svg') {
      qrOutput = await QRCode.toString(qrPayload, { type: 'svg', width: 300 });
      res.setHeader('Content-Type', 'image/svg+xml');
      return res.send(qrOutput);
    } else if (format === 'png') {
      qrOutput = await QRCode.toBuffer(qrPayload, { type: 'png', width: 300 });
      res.setHeader('Content-Type', 'image/png');
      return res.send(qrOutput);
    } else {
      qrOutput = await QRCode.toDataURL(qrPayload, { width: 300 });
      sendSuccess(res, {
        credentialId,
        qrDataUrl: qrOutput,
        verifyUrl,
        credential: vc,
      });
    }

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

/**
 * POST /api/public/verify
 * Public verification — no authentication required.
 */
const publicVerify = async (req, res) => {
  try {
    const { rawJson } = req.body;

    if (!rawJson) {
      return sendError(res, 'rawJson is required', 400);
    }

    const jsonStr = typeof rawJson === 'string' ? rawJson : JSON.stringify(rawJson);

    const vc = await fabricService.evaluateTransaction(
      'SUPERADMIN',
      'PublicVerifyWithJson',
      [jsonStr]
    );

    sendSuccess(res, {
      isValid: true,
      credential: vc,
      message: 'Document verified successfully. This credential exists on the KBCNMU blockchain.',
    });

  } catch (error) {
    if (error.message?.includes('INVALID') || error.message?.includes('not found')) {
      return sendError(res, error.message, 422);
    }
    sendError(res, error.message, error.statusCode || 500);
  }
};

/**
 * GET /api/public/verify/:credentialId
 * Public verification by credential ID (for QR code scanning).
 */
const publicVerifyById = async (req, res) => {
  try {
    const { credentialId } = req.params;

    const vc = await fabricService.evaluateTransaction(
      'SUPERADMIN',
      'GetDocument',
      [credentialId]
    );

    if (!vc) return sendError(res, 'Credential not found', 404);

    sendSuccess(res, { isValid: true, credential: vc });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// SUPERADMIN endpoints
// ─────────────────────────────────────────────────────────────────────────────

/**
 * GET /api/admin/credentials
 * List all credentials in the ledger.
 * Role: SUPERADMIN
 */
const getAllCredentials = async (req, res) => {
  try {
    const credentials = await fabricService.evaluateTransaction(
      'SUPERADMIN',
      'GetAllDocumentDetails',
      []
    );

    sendSuccess(res, {
      credentials: credentials || [],
      count: credentials?.length || 0,
    });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// POLYGON ANCHORING endpoints
// ─────────────────────────────────────────────────────────────────────────────

/**
 * POST /api/credentials/:credentialId/anchor/confirm
 * Called by the off-chain bridge relayer after the Polygon tx is mined.
 * Role: PRINCIPAL or SUPERADMIN
 */
const confirmAnchor = async (req, res) => {
  if (!validateRequest(req, res)) return;

  try {
    const { credentialId } = req.params;
    const { polygonTxHash } = req.body;

    if (!polygonTxHash) {
      return sendError(res, 'polygonTxHash is required', 400);
    }

    logger.info('Confirming Polygon anchor', { credentialId, polygonTxHash });

    const result = await fabricService.submitTransaction(
      req.user?.role === 'SUPERADMIN' ? 'SUPERADMIN' : 'PRINCIPAL',
      'MerklehashAchoredConfirmation',
      [credentialId, polygonTxHash]
    );

    sendSuccess(res, {
      credentialId: result,
      polygonTxHash,
      anchored: true,
      message: 'Polygon anchor confirmed on ledger.',
    });

  } catch (error) {
    sendError(res, error.message, error.statusCode || 500);
  }
};

module.exports = {
  uploadCredential,
  bulkUploadCredentials,
  approveCredential,
  verifyCredentialById,
  verifyCredentialByJson,
  getCredential,
  getCredentialQR,
  publicVerify,
  publicVerifyById,
  getAllCredentials,
  confirmAnchor,
};