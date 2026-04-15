// src/services/hsm.service.js
// ─────────────────────────────────────────────────────────────────────────────
// HSM Service — PKCS#11 Integration
//
// Provides cryptographic signing using a Hardware Security Module (HSM).
// In production: connects to a real HSM (Thales, Utimaco, AWS CloudHSM, etc.)
//                via the PKCS#11 interface standard.
// In development: connects to SoftHSM2, a software emulation of a real HSM.
//
// The HSM NEVER exports the private key. All signing operations happen
// inside the HSM boundary — we send the digest IN, the signature comes OUT.
// ─────────────────────────────────────────────────────────────────────────────

const crypto = require('crypto');
const config = require('../config');
const logger = require('../utils/logger');

import { CreateHsmKey } from './generatehsm.service';

// We attempt to load the PKCS#11 native addon.
// If it's not available (CI, Docker without HSM), we fall through gracefully.
let pkcs11js = null;
try {
  pkcs11js = require('pkcs11js');
} catch (e) {
  logger.warn('pkcs11js native addon not available — HSM features will be disabled');
}

// ─────────────────────────────────────────────────────────────────────────────
// PKCS#11 Mechanism constants
// ─────────────────────────────────────────────────────────────────────────────
const CKM_SHA256_RSA_PKCS = 0x00000040; // these are all the constants for the pkcs11js library according to the HSM prefixes 
const CKM_ECDSA_SHA256 = 0x00001042;
const CKO_PRIVATE_KEY = 0x00000003;
const CKA_LABEL = 0x00000003;
const CKA_CLASS = 0x00000000;
const CKF_SERIAL_SESSION = 0x00000004;
const CKF_RW_SESSION = 0x00000002;

class HSMService {
  constructor() {
    this.pkcs11 = null;
    this.session = null;
    this.slotId = config.hsm.slotId;
    this.pin = config.hsm.pin;
    this.keyLabel = config.hsm.keyLabel;
    this.libPath = config.hsm.libPath;
    this.isReady = false;
    this.keyHandle = null;
  }

  // ─── Lifecycle ─────────────────────────────────────────────────────────────

  /**
   * Initialise PKCS#11 library, open session, login, and locate the key.
   * Must be called once at application startup when HSM_ENABLED=true.
   */
  async initialize() {
    if (!config.hsm.enabled) {
      logger.info('HSM disabled by configuration — skipping initialization');
      return false;
    }

    if (!pkcs11js) {
      logger.warn('HSM enabled but pkcs11js is not installed — HSM unavailable');
      return false;
    }

    try {
      this.pkcs11 = new pkcs11js.PKCS11();
      this.pkcs11.load(this.libPath);
      this.pkcs11.C_Initialize();

      const slots = this.pkcs11.C_GetSlotList(true);
      if (!slots || slots.length === 0) {
        throw new Error('No HSM slots available');
      }

      const slot = slots[this.slotId] ?? slots[0];

      // Open an R/W session on the selected slot
      this.session = this.pkcs11.C_OpenSession(
        slot,
        CKF_SERIAL_SESSION | CKF_RW_SESSION
      );

      // Authenticate with the HSM PIN
      this.pkcs11.C_Login(this.session, pkcs11js.CKU_USER, this.pin);

      // Find the private key by label
      this.keyHandle = this._findPrivateKeyByLabel(this.keyLabel);

      if (!this.keyHandle) {
        throw new Error(`HSM key with label "${this.keyLabel}" not found`);
      }

      this.isReady = true;
      logger.info('HSM initialized successfully', { slotId: slot, keyLabel: this.keyLabel });
      return true;

    } catch (error) {
      logger.error('HSM initialization failed', { error: error.message });
      this.isReady = false;
      return false;
    }
  }

  /**
   * Gracefully close the PKCS#11 session and finalize the library.
   */
  async destroy() {
    if (!this.pkcs11 || !this.session) return;
    try {
      this.pkcs11.C_Logout(this.session);
      this.pkcs11.C_CloseSession(this.session);
      this.pkcs11.C_Finalize();
      logger.info('HSM session closed');
    } catch (e) {
      logger.warn('Error closing HSM session', { error: e.message });
    }
  }

  // ─── Core API ──────────────────────────────────────────────────────────────

  /**
   * Sign the given data using the HSM private key.
   * Returns a hex-encoded DER signature string.
   *
   * @param {string|Buffer} data  - Raw data to sign (will be SHA-256 digested inside HSM)
   * @param {string}        keyId - The HSM key label to use (defaults to configured label)
   * @returns {Promise<{signature: string, keyId: string, algorithm: string, signedAt: string}>}
   */
  async sign(data, keyId = this.keyLabel) {
    if (!this.isReady) {
      throw new Error('HSM is not available — use KMS fallback');
    }

    const dataBuffer = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');

    // Use the correct mechanism based on key type
    // Defaulting to ECDSA SHA-256 (common in HSMs for performance)
    const mechanism = { mechanism: CKM_ECDSA_SHA256 };

    this.pkcs11.C_SignInit(this.session, mechanism, this.keyHandle);
    const signatureBuffer = this.pkcs11.C_Sign(this.session, dataBuffer, Buffer.alloc(512));

    const signatureHex = signatureBuffer.toString('hex');

    logger.info('HSM signing completed', { keyId, algorithm: 'ECDSA_SHA256' });

    return {
      signature: signatureHex,
      keyId: keyId,
      algorithm: 'ECDSA_SHA256',
      provider: 'HSM-PKCS11',
      signedAt: new Date().toISOString(),
    };
  }

  /**
   * Verify a signature against the corresponding public key in the HSM.
   *
   * @param {string|Buffer} data      - Original data
   * @param {string}        signature - Hex-encoded signature
   * @param {string}        keyId     - HSM key label
   * @returns {Promise<boolean>}
   */
  async verify(data, signature, keyId = this.keyLabel) {
    if (!this.isReady) {
      throw new Error('HSM is not available');
    }

    const dataBuffer = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const signatureBuffer = Buffer.from(signature, 'hex');

    // Find public key by label
    const pubKeyHandle = this._findPublicKeyByLabel(keyId);
    if (!pubKeyHandle) throw new Error(`Public key "${keyId}" not found in HSM`);

    const mechanism = { mechanism: CKM_ECDSA_SHA256 };
    this.pkcs11.C_VerifyInit(this.session, mechanism, pubKeyHandle);

    try {
      this.pkcs11.C_Verify(this.session, dataBuffer, signatureBuffer);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Get HSM health/status.
   */
  getStatus() {
    return {
      enabled: config.hsm.enabled,
      ready: this.isReady,
      provider: 'PKCS11',
      libPath: this.libPath,
      slotId: this.slotId,
      keyLabel: this.keyLabel,
    };
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  _findPrivateKeyByLabel(label) {
    return this._findKeyByLabel(label, CKO_PRIVATE_KEY);
  }

  _findPublicKeyByLabel(label) {
    return this._findKeyByLabel(label, 0x00000002 /* CKO_PUBLIC_KEY */);
  }

  _findKeyByLabel(label, keyClass) {
    const template = [
      { type: CKA_CLASS, value: Buffer.alloc(4).fill(keyClass) },
      { type: CKA_LABEL, value: Buffer.from(label, 'utf8') },
    ];

    this.pkcs11.C_FindObjectsInit(this.session, template);
    const handles = this.pkcs11.C_FindObjects(this.session, 1);
    this.pkcs11.C_FindObjectsFinal(this.session);

    return handles.length > 0 ? handles[0] : null;
  }
}

// Singleton export
module.exports = new HSMService();
