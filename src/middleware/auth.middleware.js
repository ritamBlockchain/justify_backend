// src/middleware/auth.middleware.js
// ─────────────────────────────────────────────────────────────────────────────
// Authentication & Authorization Middleware
//
// JWTs are issued by a separate Auth service (e.g., University SSO / Keycloak).
// Each token carries a `role` claim matching the Fabric identity roles:
//   PRINCIPAL | TEACHER | STUDENT | SUPERADMIN
//
// In production, the JWT is validated against the public key of your IdP.
// ─────────────────────────────────────────────────────────────────────────────

const jwt = require('jsonwebtoken');
const config = require('../config');
const logger = require('../utils/logger');

const ROLES = {
  PRINCIPAL:  'PRINCIPAL',
  TEACHER:    'TEACHER',
  STUDENT:    'STUDENT',
  SUPERADMIN: 'SUPERADMIN',
};

/**
 * Authenticate: verify Bearer JWT and attach decoded payload to req.user.
 */
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      success: false,
      error:   'Authorization header missing or malformed. Expected: Bearer <token>',
    });
  }

  const token = authHeader.substring(7);

  try {
    const decoded = jwt.verify(token, config.jwt.secret, {
      algorithms: ['HS256', 'RS256'], // support both symmetric and asymmetric
    });

    req.user = {
      id:       decoded.sub || decoded.id,
      role:     decoded.role,
      mspId:    decoded.mspId || config.fabric.mspId,
      email:    decoded.email,
      name:     decoded.name,
      iat:      decoded.iat,
      exp:      decoded.exp,
    };

    logger.debug('Authenticated request', { userId: req.user.id, role: req.user.role });
    next();

  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({ success: false, error: 'Token expired' });
    }
    if (error.name === 'JsonWebTokenError') {
      return res.status(401).json({ success: false, error: 'Invalid token' });
    }
    return res.status(401).json({ success: false, error: 'Authentication failed' });
  }
};

/**
 * Authorize: factory function that creates a middleware for a list of allowed roles.
 * Usage: authorize(ROLES.PRINCIPAL, ROLES.SUPERADMIN)
 */
const authorize = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ success: false, error: 'Not authenticated' });
    }

    const userRole = req.user.role;

    if (!allowedRoles.includes(userRole)) {
      logger.warn('Authorization denied', {
        userId:       req.user.id,
        userRole,
        allowedRoles,
        path:         req.path,
      });
      return res.status(403).json({
        success: false,
        error:   `Access denied. Required role: ${allowedRoles.join(' or ')}. Your role: ${userRole}`,
      });
    }

    next();
  };
};

// ─────────────────────────────────────────────────────────────────────────────
// Auth Controller — issue tokens (for development / internal use)
// In production: integrate with your existing SSO (Keycloak, Auth0, etc.)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * POST /api/auth/token
 * Issues a JWT for a given role.
 * !! FOR DEVELOPMENT ONLY — replace with real SSO in production !!
 */
const issueToken = (req, res) => {
  const { role, userId, password } = req.body;

  // Basic role validation
  if (!Object.values(ROLES).includes(role)) {
    return res.status(400).json({
      success: false,
      error:   `Invalid role. Must be one of: ${Object.values(ROLES).join(', ')}`,
    });
  }

  // !! In production: validate userId + password against your directory (LDAP, AD, etc.) !!
  // For dev: any non-empty password is accepted
  if (!userId || !password) {
    return res.status(400).json({ success: false, error: 'userId and password are required' });
  }

  const payload = {
    sub:   userId,
    id:    userId,
    role,
    email: `${userId}@university.example.com`,
    name:  `${role} User`,
    mspId: config.fabric.mspId,
  };

  const token = jwt.sign(payload, config.jwt.secret, {
    expiresIn: config.jwt.expiresIn,
    algorithm: 'HS256',
  });

  logger.info('Token issued', { userId, role });

  return res.json({
    success: true,
    token,
    expiresIn: config.jwt.expiresIn,
    role,
    userId,
    warning: config.server.isDev
      ? 'DEV MODE: This token endpoint is for development only. Use SSO in production.'
      : undefined,
  });
};

module.exports = {
  authenticate,
  authorize,
  issueToken,
  ROLES,
};
