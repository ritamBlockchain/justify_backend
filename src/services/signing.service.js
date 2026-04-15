// src/services/signing.service.js
// ─────────────────────────────────────────────────────────────────────────────
// Signing Orchestrator Service
//
// Implements the dual-provider signing strategy described in the contract:
//
//   PRIMARY:   HSM (PKCS#11) — physical hardware boundary, non-exportable keys
//   FALLBACK:  AWS KMS       — cloud-based HSM-backed key management
//
// The smart contract's "Principal Approve" flow submits the resulting
// signature as the `signature` parameter. This service handles the
// entire signing lifecycle: hash computation, provider selection,
// retry logic, and audit formatting.
//
// Signature Format returned to the chaincode:
//   <provider>:<keyId>:<algorithm>:<hexSignature>:<timestamp>
//   e.g., HSM-PKCS11:justifai-signing-key:ECDSA_SHA256:3045...abcd:2026-01-15T...
// ─────────────────────────────────────────────────────────────────────────────

const crypto = require('crypto');
const hsmService = require('./hsm.service');
const kmsService = require('./kms.service');
const logger = require('../utils/logger');

class SigningService {
  /**
   * High-level signing entry point.
   * Attempts HSM first, falls back to KMS automatically.
   *
   * @param {string}  contentHash - The Merkle hash from the chaincode (hex)
   * @param {string}  credentialId - The credential URN (included in signed payload)
   * @param {object}  options
   * @param {boolean} options.forceKms   - Skip HSM and go straight to KMS
   * @param {boolean} options.forceHsm   - Fail if HSM unavailable (no fallback)
   * @param {string}  options.hsmKeyId   - Override HSM key label
   * @param {string}  options.kmsKeyId   - Override KMS key ARN/ID
   * @returns {Promise<SigningResult>}
   */
  async signCredential(contentHash, credentialId, options = {}) {
    // ── Construct the canonical payload to sign ───────────────────────────
    // We sign a deterministic, structured string that binds:
    //   - the Merkle content hash (tamper-evidence)
    //   - the credential ID (prevents cross-credential signature reuse)
    //   - the timestamp (prevents replay attacks)
    //   - the action label
    const now = new Date().toISOString();
    const signingPayload = this._buildSigningPayload(contentHash, credentialId, now);

    logger.info('Signing credential', {
      credentialId,
      contentHash: contentHash.substring(0, 16) + '...',
      payloadHash: crypto.createHash('sha256').update(signingPayload).digest('hex').substring(0, 16) + '...',
    });

    // ── Provider selection with automatic fallback ────────────────────────
    let result;
    let provider = 'UNKNOWN'; // who is the provider here  

    if (!options.forceKms && hsmService.isReady) {
      try {
        result = await hsmService.sign(signingPayload, options.hsmKeyId);
        provider = 'HSM-PKCS11'; // over here we are sogning the message using the hsm key 
      } catch (hsmError) {
        logger.warn('HSM signing failed — falling back to KMS', { error: hsmError.message });

        if (options.forceHsm) {
          throw new Error(`HSM signing failed and forceHsm=true: ${hsmError.message}`);
        }

        result = await kmsService.sign(signingPayload, options.kmsKeyId);
        provider = 'AWS-KMS-FALLBACK';
      }
    } else if (kmsService.isReady) {
      result = await kmsService.sign(signingPayload, options.kmsKeyId);
      provider = options.forceKms ? 'AWS-KMS-FORCED' : 'AWS-KMS';
    } else {
      throw new Error('No signing provider available — both HSM and KMS are offline');
    }
    // we are signing with either of this key either hsm or kms not at the particualr time 
    // both are dependant to each other if the Hsm goes down the kms suppprts or vice versa
    // ── Build the canonical signature string for the chaincode ────────────
    const signatureString = this._formatSignatureForChaincode(result, signingPayload, now);

    logger.info('Credential signed successfully', {
      credentialId,
      provider,
      algorithm: result.algorithm,
    });

    return {
      // This is the value passed directly to PrincipalApprove(signature)
      signatureString,

      // Full metadata for our backend audit trail
      provider,
      keyId: result.keyId,
      algorithm: result.algorithm,
      signedAt: result.signedAt,
      rawHex: result.signature, // signature either of the HSM or kMS

      // The payload that was signed (important for verification)
      signingPayload,
      payloadHash: crypto.createHash('sha256').update(signingPayload).digest('hex'),
    };
  }

  /**
   * Verify a signature produced by signCredential().
   * Works regardless of which provider was used (parses the signatureString).
   *
   * @param {string} signatureString  - The formatted string from signCredential()
   * @param {string} contentHash      - The Merkle hash to verify against
   * @param {string} credentialId     - The credential URN
   * @returns {Promise<{valid: boolean, provider: string, keyId: string}>}
   */
  async verifyCredentialSignature(signatureString, contentHash, credentialId) {
    const parsed = this._parseSignatureString(signatureString);
    if (!parsed) {
      return { valid: false, reason: 'Invalid signature format' };
    }



    const { provider, keyId, algorithm, hexSignature, timestamp } = parsed;

    // Reconstruct the exact payload that was originally signed
    const signingPayload = this._buildSigningPayload(contentHash, credentialId, timestamp);

    let valid = false;
    try {
      if (provider.startsWith('HSM') && hsmService.isReady) {
        valid = await hsmService.verify(signingPayload, hexSignature, keyId);
      } else if (provider.startsWith('AWS') && kmsService.isReady) {
        valid = await kmsService.verify(signingPayload, hexSignature, keyId, algorithm);
      } else {
        // Software-only verification using the embedded hash comparison
        // This is a degraded mode — warns that full cryptographic verification isn't possible
        logger.warn('Full cryptographic verification unavailable — using hash comparison only');
        const expectedHash = crypto.createHash('sha256').update(signingPayload).digest('hex');
        valid = parsed.payloadHash === expectedHash;
      }
    } catch (error) {
      logger.error('Signature verification error', { error: error.message });
      valid = false;
    }

    return {
      valid,
      provider,
      keyId,
      algorithm,
      signedAt: timestamp,
    };
  }

  /**
   * Convenience method: compute the same deterministic Merkle hash
   * that the chaincode generates for a given JSON document.
   * Useful for frontend pre-verification before calling the chaincode.
   *
   * @param {object} subjectData - Parsed credential subject JSON
   * @returns {string} hex hash
   */
  computeMerkleHash(subjectData) {
    const keys = Object.keys(subjectData).sort();
    const parts = keys.map(k => `${k}:${subjectData[k]}|`).join('');
    return crypto.createHash('sha256').update(parts).digest('hex');
  }

  /**
   * Get public key for the configured KMS key (useful for distributing to verifiers).
   */
  async getPublicKey() {
    if (kmsService.isReady) {
      return kmsService.getPublicKey();
    }
    throw new Error('KMS not available to retrieve public key');
  }

  /**
   * Composite health status of all signing providers.
   */
  getStatus() {
    return {
      hsm: hsmService.getStatus(),
      kms: kmsService.getStatus(),
      activeProvider: hsmService.isReady ? 'HSM-PKCS11'
        : kmsService.isReady ? 'AWS-KMS'
          : 'NONE',
    };
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  /**
   * Build a canonical, deterministic payload string that is safe to sign.
   * This binds the content hash to a specific credential and moment in time.
   */
  _buildSigningPayload(contentHash, credentialId, timestamp) {
    // Structured canonical form — order matters for determinism
    return [
      'JUSTIFAI_CREDENTIAL_APPROVAL',
      `credentialId=${credentialId}`,
      `contentHash=${contentHash}`,
      `timestamp=${timestamp}`,
      `action=PRINCIPAL_APPROVE`,
    ].join('|');
  }

  /**
   * Format the signing result into a compact string for storage on the ledger.
   * Format: <provider>:<keyId>:<algorithm>:<hexSignature>:<timestamp>:<payloadHash>
   */
  _formatSignatureForChaincode(result, signingPayload, timestamp) {
    const payloadHash = crypto.createHash('sha256').update(signingPayload).digest('hex');
    return [
      result.provider || 'UNKNOWN',
      result.keyId || 'unknown-key',
      result.algorithm || 'ECDSA_SHA256',
      result.signature,
      timestamp,
      payloadHash,
    ].join(':');
  }

  /**
   * Parse a formatted signature string back into its components.
   */
  _parseSignatureString(signatureString) {
    if (!signatureString || typeof signatureString !== 'string') return null;

    const parts = signatureString.split(':');
    // Minimum 6 parts (hex signature itself can't contain ':' but we use 6 fixed parts)
    if (parts.length < 6) return null;

    // The hex signature is part[3], but the timestamp is an ISO string
    // which may contain ':' — so we extract from the end
    const payloadHash = parts[parts.length - 1];
    const timestamp = parts[parts.length - 2];
    const hexSignature = parts.slice(3, parts.length - 2).join(''); // re-join if any extra
    const algorithm = parts[2];
    const keyId = parts[1];
    const provider = parts[0];

    return { provider, keyId, algorithm, hexSignature, timestamp, payloadHash };
  }
}

module.exports = new SigningService();
