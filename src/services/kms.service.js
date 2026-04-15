// src/services/kms.service.js
// ─────────────────────────────────────────────────────────────────────────────
// KMS Service — AWS Key Management Service Integration
//
// Provides cryptographic signing via AWS KMS asymmetric keys.
// This is the PRIMARY fallback when a physical HSM is unavailable,
// and acts as the "Approving Principal Cloud Signing" path described in the
// smart contract comments.
//
// Key type in AWS KMS: ECC_NIST_P256 with ECDSA_SHA_256 signing algorithm.
// (RSA_2048 with RSASSA_PKCS1_V1_5_SHA_256 is also supported — see config.)
// ─────────────────────────────────────────────────────────────────────────────

const {
  KMSClient,
  SignCommand,
  VerifyCommand,
  GetPublicKeyCommand,
  DescribeKeyCommand,
} = require('@aws-sdk/client-kms');

const crypto = require('crypto');
const config = require('../config'); // what is the config over here 
const logger = require('../utils/logger');

// ─────────────────────────────────────────────────────────────────────────────
// Signing algorithms supported by AWS KMS
// ─────────────────────────────────────────────────────────────────────────────
const SIGNING_ALGORITHMS = {
  ECDSA_SHA_256: 'ECDSA_SHA_256',
  ECDSA_SHA_384: 'ECDSA_SHA_384',
  RSASSA_PKCS1_V1_5_SHA_256: 'RSASSA_PKCS1_V1_5_SHA_256',
  RSASSA_PSS_SHA_256: 'RSASSA_PSS_SHA_256',
};

const DEFAULT_ALGORITHM = SIGNING_ALGORITHMS.ECDSA_SHA_256; // default algo for signing 

class KMSService {
  constructor() {
    this.client = null;
    this.keyId = config.aws.kms.keyId;
    this.keyArn = config.aws.kms.keyArn;
    this.algorithm = DEFAULT_ALGORITHM;
    this.isReady = false;
    this._publicKeyCache = null; // cache public key to avoid repeated calls
  }

  // ─── Lifecycle ─────────────────────────────────────────────────────────────

  /**
   * Initialize the AWS KMS client and validate key access.
   */
  async initialize() {
    try {
      const clientConfig = {
        region: config.aws.region,
      };

      // If credentials are explicitly provided (non-IAM-role environments)
      if (config.aws.accessKeyId && config.aws.secretAccessKey) {
        clientConfig.credentials = {
          accessKeyId: config.aws.accessKeyId,
          secretAccessKey: config.aws.secretAccessKey,
        };
      }

      this.client = new KMSClient(clientConfig);

      // Validate that the key exists and is usable
      if (this.keyId || this.keyArn) {
        await this._describeKey();
        this.isReady = true;
        logger.info('AWS KMS initialized successfully', {
          keyId: this.keyId,
          region: config.aws.region,
          algorithm: this.algorithm,
        });
      } else {
        logger.warn('AWS KMS: No key ID or ARN configured — KMS disabled');
        this.isReady = false;
      }

      return this.isReady;
    } catch (error) {
      logger.error('AWS KMS initialization failed', { error: error.message });
      this.isReady = false;
      return false;
    }
  }

  // ─── Core API ──────────────────────────────────────────────────────────────

  /**
   * Sign data using the configured AWS KMS key.
   * AWS KMS signs the SHA-256 digest of the data internally.
   *
   * @param {string|Buffer} data      - Data to sign
   * @param {string}        [keyId]   - Override key ID (defaults to configured key)
   * @param {string}        [algorithm] - Signing algorithm
   * @returns {Promise<SigningResult>}
   */
  async sign(data, keyId = null, algorithm = null) {
    this._assertReady();

    const targetKeyId = keyId || this.keyArn || this.keyId;
    const targetAlgo = algorithm || this.algorithm;
    const dataBuffer = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');

    // Pre-hash the message so we send MessageType: DIGEST to KMS
    // This is more efficient and avoids KMS message size limits.
    const digest = crypto.createHash('sha256').update(dataBuffer).digest();

    const command = new SignCommand({
      KeyId: targetKeyId,
      Message: digest,
      MessageType: 'DIGEST',   // We pre-hash; KMS signs the digest
      SigningAlgorithm: targetAlgo,
    });

    const response = await this.client.send(command);
    const signatureHex = Buffer.from(response.Signature).toString('hex');

    logger.info('KMS signing completed', {
      keyId: targetKeyId,
      algorithm: targetAlgo,
    });

    return {
      signature: signatureHex,
      keyId: targetKeyId,
      algorithm: targetAlgo,
      provider: 'AWS-KMS',
      signedAt: new Date().toISOString(),
      // The full signing result in base64 (useful for W3C LD Proof inclusion)
      signatureBase64: Buffer.from(response.Signature).toString('base64'),
    };
  }

  /**
   * Verify a signature using AWS KMS.
   *
   * @param {string|Buffer} data      - Original data
   * @param {string}        signature - Hex-encoded DER signature
   * @param {string}        [keyId]   - KMS Key ID / ARN
   * @param {string}        [algorithm]
   * @returns {Promise<boolean>}
   */
  async verify(data, signature, keyId = null, algorithm = null) {
    this._assertReady();

    const targetKeyId = keyId || this.keyArn || this.keyId;
    const targetAlgo = algorithm || this.algorithm;
    const dataBuffer = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const sigBuffer = Buffer.from(signature, 'hex');
    const digest = crypto.createHash('sha256').update(dataBuffer).digest();

    const command = new VerifyCommand({
      KeyId: targetKeyId,
      Message: digest,
      MessageType: 'DIGEST',
      Signature: sigBuffer,
      SigningAlgorithm: targetAlgo,
    });

    try {
      const response = await this.client.send(command);
      return response.SignatureValid === true;
    } catch (error) {
      logger.warn('KMS verification failed', { error: error.message });
      return false;
    }
  }

  /**
   * Retrieve the public key associated with the KMS asymmetric key.
   * Useful for on-chain verification or distributing to verifiers.
   * Result is cached after the first call.
   *
   * @returns {Promise<{publicKeyPem: string, keySpec: string}>}
   */
  async getPublicKey(keyId = null) {
    this._assertReady();

    // Return cached version if available
    if (!keyId && this._publicKeyCache) {
      return this._publicKeyCache;
    }

    const targetKeyId = keyId || this.keyArn || this.keyId;

    const command = new GetPublicKeyCommand({ KeyId: targetKeyId });
    const response = await this.client.send(command);

    // DER-encoded public key → PEM
    const derBuffer = Buffer.from(response.PublicKey);
    const pemHeader = '-----BEGIN PUBLIC KEY-----';
    const pemFooter = '-----END PUBLIC KEY-----';
    const b64 = derBuffer.toString('base64');
    const lines = b64.match(/.{1,64}/g).join('\n');
    const pem = `${pemHeader}\n${lines}\n${pemFooter}`;

    const result = {
      publicKeyPem: pem,
      publicKeyDerHex: derBuffer.toString('hex'),
      keySpec: response.KeySpec,
      keyUsage: response.KeyUsage,
      algorithms: response.SigningAlgorithms,
    };

    if (!keyId) this._publicKeyCache = result;

    return result;
  }

  /**
   * Get KMS service health/status.
   */
  getStatus() {
    return {
      enabled: !!(this.keyId || this.keyArn),
      ready: this.isReady,
      provider: 'AWS-KMS',
      keyId: this.keyId,
      keyArn: this.keyArn,
      region: config.aws.region,
      algorithm: this.algorithm,
    };
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  _assertReady() {
    if (!this.isReady || !this.client) {
      throw new Error('AWS KMS is not initialized or unavailable');
    }
  }

  async _describeKey() {
    const targetKeyId = this.keyArn || this.keyId;
    const command = new DescribeKeyCommand({ KeyId: targetKeyId });
    const response = await this.client.send(command);

    const metadata = response.KeyMetadata;
    if (metadata.KeyState !== 'Enabled') {
      throw new Error(`KMS key is not enabled — state: ${metadata.KeyState}`);
    }
    if (metadata.KeyUsage !== 'SIGN_VERIFY') {
      throw new Error(`KMS key purpose must be SIGN_VERIFY — got: ${metadata.KeyUsage}`);
    }

    logger.debug('KMS key validated', {
      keyId: metadata.KeyId,
      keySpec: metadata.KeySpec,
      keyUsage: metadata.KeyUsage,
      state: metadata.KeyState,
    });
  }
}

// Singleton export
module.exports = new KMSService();
