// src/middleware/validators.js
// Input validation rules for each route

const { body, param, query } = require('express-validator');

// ── Credential upload ──────────────────────────────────────────────────────

const uploadCredentialValidator = [
  body('issuerDid') // over this must be a string or an empty string 
    .optional()
    .isString().withMessage('issuerDid must be a string')
    .matches(/^did:/).withMessage('issuerDid must be a valid DID (e.g. did:web:university.edu)'),

  body('jsonContent')
    .notEmpty().withMessage('jsonContent is required')
    .custom((value) => {
      try {
        const parsed = typeof value === 'string' ? JSON.parse(value) : value;
        if (typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('jsonContent must be a JSON object');
        }
        return true;
      } catch (e) {
        throw new Error(`jsonContent is not valid JSON: ${e.message}`);
      }
    }),

  body('credentialId')
    .optional()
    .isString()
    .matches(/^[A-Za-z0-9\-_]+$/).withMessage('credentialId can only contain alphanumeric chars, dashes, and underscores')
    .isLength({ max: 64 }).withMessage('credentialId must be at most 64 characters'),

  body('hsmKeyId')
    .optional()
    .isString(),

  body('kmsKeyId')
    .optional()
    .isString(),
];

// ── Bulk upload ────────────────────────────────────────────────────────────

const bulkUploadValidator = [
  body('items')
    .isArray({ min: 1, max: 100 }).withMessage('items must be an array of 1–100 elements'),

  body('items.*.issuerDid')
    .notEmpty().withMessage('Each item must have an issuerDid'),

  body('items.*.jsonContent')
    .notEmpty().withMessage('Each item must have jsonContent')
    .custom((value) => {
      try {
        typeof value === 'string' ? JSON.parse(value) : value;
        return true;
      } catch {
        throw new Error('Each jsonContent must be valid JSON');
      }
    }),
];

// ── Credential ID param ────────────────────────────────────────────────────

const credentialIdParam = [
  param('credentialId')
    .notEmpty().withMessage('credentialId is required')
    .isString()
    .matches(/^[A-Za-z0-9\-_]+$/).withMessage('Invalid credentialId format'),
];

// ── Approve ────────────────────────────────────────────────────────────────

const approveValidator = [
  ...credentialIdParam,
  body('forceKms').optional().isBoolean(),
  body('hsmKeyId').optional().isString(),
  body('kmsKeyId').optional().isString(),
];

// ── Verify by JSON ─────────────────────────────────────────────────────────

const verifyByJsonValidator = [
  body('rawJson')
    .notEmpty().withMessage('rawJson is required')
    .custom((value) => {
      try {
        typeof value === 'string' ? JSON.parse(value) : value;
        return true;
      } catch {
        throw new Error('rawJson must be valid JSON');
      }
    }),
];

// ── Polygon anchor confirm ─────────────────────────────────────────────────

const anchorConfirmValidator = [
  ...credentialIdParam,
  body('polygonTxHash')
    .notEmpty().withMessage('polygonTxHash is required')
    .matches(/^0x[0-9a-fA-F]{64}$/).withMessage('polygonTxHash must be a valid Ethereum tx hash'),
];

module.exports = {
  uploadCredentialValidator,
  bulkUploadValidator,
  credentialIdParam,
  approveValidator,
  verifyByJsonValidator,
  anchorConfirmValidator,
};
