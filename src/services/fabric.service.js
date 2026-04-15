// src/services/fabric.service.js
// ─────────────────────────────────────────────────────────────────────────────
// Hyperledger Fabric Gateway Service
//
// Connects to the Fabric peer using the new Fabric Gateway SDK (v1.x).
// Manages per-role identity connections for PRINCIPAL, TEACHER, SUPERADMIN.
// Provides submit (write) and evaluate (read) wrappers for all chaincode calls.
// ─────────────────────────────────────────────────────────────────────────────

const { connect, hash } = require('@hyperledger/fabric-gateway');
const grpc = require('@grpc/grpc-js');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const config = require('../config');
const logger = require('../utils/logger');

// ─────────────────────────────────────────────────────────────────────────────
// Role → identity mapping
// ─────────────────────────────────────────────────────────────────────────────
const ROLES = {
  PRINCIPAL:  'PRINCIPAL',
  TEACHER:    'TEACHER',
  SUPERADMIN: 'SUPERADMIN',
  STUDENT:    'STUDENT',
};

class FabricService {
  constructor() {
    this.connections = {}; // keyed by role
    this.grpcClients  = {}; // gRPC channel per role
    this.isReady      = false;
  }

  // ─── Lifecycle ─────────────────────────────────────────────────────────────

  async initialize() {
    try {
      // In development/test mode without real crypto material, we operate
      // in "mock mode" — all chaincode calls return mock responses.
      if (config.server.isDev && !this._cryptoMaterialExists()) {
        logger.warn('Fabric crypto material not found — running in MOCK MODE');
        this._enableMockMode();
        return true;
      }

      // Load TLS certificate for the peer
      const tlsCert = fs.readFileSync(config.fabric.tlsRootCert);

      // Establish one Gateway connection per role
      for (const role of Object.values(ROLES).filter(r => config.fabric.identities[r])) {
        await this._connectRole(role, tlsCert);
      }

      this.isReady = true;
      logger.info('Hyperledger Fabric Gateway initialized', {
        channel:   config.fabric.channelName,
        chaincode: config.fabric.chaincodeName,
        mspId:     config.fabric.mspId,
        roles:     Object.keys(this.connections),
      });

      return true;
    } catch (error) {
      logger.error('Fabric Gateway initialization failed', { error: error.message });
      if (config.server.isDev) {
        logger.warn('Falling back to mock mode due to initialization error');
        this._enableMockMode();
        return true;
      }
      return false;
    }
  }

  async destroy() {
    for (const role of Object.keys(this.connections)) {
      try {
        this.connections[role].gateway.close();
        this.grpcClients[role].close();
      } catch (e) { /* ignore */ }
    }
    logger.info('Fabric Gateway connections closed');
  }

  // ─── Chaincode Interaction ──────────────────────────────────────────────────

  /**
   * SUBMIT a transaction (write to ledger).
   * Used for: UploadDocumentHashAndJson, PrincipalApprove, VerifyByTeacher, etc.
   *
   * @param {string}   role         - Fabric identity role (PRINCIPAL, TEACHER, SUPERADMIN)
   * @param {string}   functionName - Chaincode function name
   * @param {string[]} args         - Function arguments (all strings per Fabric convention)
   * @returns {Promise<any>}        - Parsed JSON response from chaincode
   */
  async submitTransaction(role, functionName, args = []) {
    if (this._mockMode) {
      return this._mockSubmit(functionName, args);
    }

    const conn = this._getConnection(role);
    const network  = conn.gateway.getNetwork(config.fabric.channelName);
    const contract = network.getContract(config.fabric.chaincodeName);

    logger.debug('Submitting transaction', { role, function: functionName, argsCount: args.length });

    try {
      const resultBytes = await contract.submitTransaction(functionName, ...args);
      return this._parseResult(resultBytes);
    } catch (error) {
      logger.error('Fabric submitTransaction failed', {
        function: functionName,
        error:    error.message,
      });
      throw this._wrapFabricError(error);
    }
  }

  /**
   * EVALUATE a transaction (read from ledger — no consensus needed).
   * Used for: GetDocument, GetAllDocumentDetails, PublicVerifyWithJson, etc.
   *
   * @param {string}   role         - Fabric identity role
   * @param {string}   functionName - Chaincode function name
   * @param {string[]} args         - Function arguments
   * @returns {Promise<any>}        - Parsed JSON response
   */
  async evaluateTransaction(role, functionName, args = []) {
    if (this._mockMode) {
      return this._mockEvaluate(functionName, args);
    }

    const conn = this._getConnection(role);
    const network  = conn.gateway.getNetwork(config.fabric.channelName);
    const contract = network.getContract(config.fabric.chaincodeName);

    logger.debug('Evaluating transaction', { role, function: functionName });

    try {
      const resultBytes = await contract.evaluateTransaction(functionName, ...args);
      return this._parseResult(resultBytes);
    } catch (error) {
      logger.error('Fabric evaluateTransaction failed', {
        function: functionName,
        error:    error.message,
      });
      throw this._wrapFabricError(error);
    }
  }

  getStatus() {
    return {
      ready:     this.isReady,
      mockMode:  this._mockMode || false,
      channel:   config.fabric.channelName,
      chaincode: config.fabric.chaincodeName,
      mspId:     config.fabric.mspId,
      peerEndpoint: config.fabric.peerEndpoint,
      connectedRoles: Object.keys(this.connections),
    };
  }

  // ─── Private: Connection Management ────────────────────────────────────────

  async _connectRole(role, tlsCertBuffer) {
    const identityConfig = config.fabric.identities[role];
    if (!identityConfig) return;

    const certPem = fs.readFileSync(identityConfig.cert).toString();
    const keyPem  = fs.readFileSync(identityConfig.key).toString();

    // Build gRPC channel with TLS
    const credentials = grpc.credentials.createSsl(tlsCertBuffer);
    const grpcClient  = new grpc.Client(config.fabric.peerEndpoint, credentials, {
      'grpc.ssl_target_name_override': 'peer0.org1.example.com',
    });

    // Build identity signer from the key PEM
    const privateKey = crypto.createPrivateKey(keyPem);

    const gateway = connect({
      client: grpcClient,
      identity: {
        mspId:       config.fabric.mspId,
        credentials: Buffer.from(certPem),
      },
      signer: {
        sign: async (digest) => {
          return crypto.sign(null, digest, privateKey);
        },
      },
      hash: hash.sha256,
    });

    this.grpcClients[role]  = grpcClient;
    this.connections[role]  = { gateway };

    logger.debug('Fabric connection established for role', { role });
  }

  _getConnection(role) {
    // Default to SUPERADMIN for public reads if a specific role isn't connected
    const conn = this.connections[role]
              || this.connections['SUPERADMIN']
              || this.connections['PRINCIPAL'];

    if (!conn) {
      throw new Error(`No Fabric connection available for role: ${role}`);
    }

    return conn;
  }

  _cryptoMaterialExists() {
    return config.fabric.identities.PRINCIPAL?.cert
      && fs.existsSync(config.fabric.identities.PRINCIPAL.cert);
  }

  _parseResult(bytes) {
    if (!bytes || bytes.length === 0) return null;
    const str = Buffer.from(bytes).toString('utf8');
    try {
      return JSON.parse(str);
    } catch {
      return str; // Return raw string if not JSON (e.g., plain hash return)
    }
  }

  _wrapFabricError(error) {
    const msg = error.message || '';

    if (msg.includes('access denied'))         return Object.assign(new Error(msg), { statusCode: 403 });
    if (msg.includes('not found'))             return Object.assign(new Error(msg), { statusCode: 404 });
    if (msg.includes('already'))               return Object.assign(new Error(msg), { statusCode: 409 });
    if (msg.includes('INVALID'))               return Object.assign(new Error(msg), { statusCode: 422 });
    if (msg.includes('pending verification'))  return Object.assign(new Error(msg), { statusCode: 202 });

    return Object.assign(new Error(`Fabric error: ${msg}`), { statusCode: 500 });
  }

  // ─── Mock Mode (development without Fabric) ─────────────────────────────────

  _enableMockMode() {
    this._mockMode = true;
    this.isReady   = true;
  }

  _mockSubmit(functionName, args) {
    logger.debug('[MOCK] submitTransaction', { functionName, args });

    const mockResponses = {
      UploadDocumentHashAndJson: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2',
      BulkDocumentHashAndJson:   'BatchProcessed: 3 documents',
      PrincipalApprove:          null,
      VerifyByTeacher:           null,
      MerklehashAchoredConfirmation: 'urn:did:kbc:MOCK-001',
    };

    return mockResponses[functionName] ?? null;
  }

  _mockEvaluate(functionName, args) {
    logger.debug('[MOCK] evaluateTransaction', { functionName, args });

    const mockVc = {
      docType:           'VC',
      '@context':        ['https://www.w3.org/2018/credentials/v1'],
      id:                `urn:did:kbc:${args[0] || 'MOCK-001'}`,
      type:              ['VerifiableCredential', 'AcademicDegreeCredential'],
      issuer:            'did:web:university.example.com',
      issuanceDate:      '2026-04-15T10:30:00Z',
      credentialSubject: {
        studentId:  'S001',
        studentName:'Alice Sharma',
        degree:     'Bachelor of Technology',
        department: 'Computer Science',
        grade:      'First Class',
        year:       '2026',
      },
      proof: {
        type:        'HSM-KMS-Signed-2026',
        created:     '2026-04-15T10:30:00Z',
        contentHash: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2',
        signature:   'mock-signature-string',
        proofPurpose:'assertionMethod',
      },
      isPrincipalSigned: true,
      isTeacherVerified: true,
      isAnchored:        true,
      polygonTxId:       '0xMockPolygonTxHash',
      uploadedBy:        'mock-principal-id',
      signedBy:          'mock-approver-id',
      hsmKeyId:          'mock-hsm-key',
      kmsKeyId:          'mock-kms-key',
    };

    const mockResponses = {
      GetDocument:         mockVc,
      GetDocumentForQR:    mockVc,
      PublicVerifyWithJson:mockVc,
      VerifyByTeacherWithJson: mockVc,
      GetAllDocumentDetails: [mockVc],
    };

    return mockResponses[functionName] ?? null;
  }
}

module.exports = new FabricService();
