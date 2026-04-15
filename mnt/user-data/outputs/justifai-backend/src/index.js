// src/index.js
// ─────────────────────────────────────────────────────────────────────────────
// JustifAi Backend — Application Entry Point
// ─────────────────────────────────────────────────────────────────────────────

const express    = require('express');
const helmet     = require('helmet');
const cors       = require('cors');
const morgan     = require('morgan');
const rateLimit  = require('express-rate-limit');

const config         = require('./config');
const logger         = require('./utils/logger');
const routes         = require('./routes');
const fabricService  = require('./services/fabric.service');
const hsmService     = require('./services/hsm.service');
const kmsService     = require('./services/kms.service');

// ─────────────────────────────────────────────────────────────────────────────
// Express App Setup
// ─────────────────────────────────────────────────────────────────────────────

const app = express();

// ── Security headers ─────────────────────────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'"],
    },
  },
}));

// ── CORS ─────────────────────────────────────────────────────────────────────
app.use(cors({
  origin: config.server.isDev
    ? '*'
    : [config.server.apiBaseUrl], // Tighten in production
  methods:     ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));

// ── Body parsing ─────────────────────────────────────────────────────────────
app.use(express.json({ limit: '5mb' }));          // For bulk uploads
app.use(express.urlencoded({ extended: true }));

// ── HTTP request logging ──────────────────────────────────────────────────────
app.use(morgan(config.server.isDev ? 'dev' : 'combined', {
  stream: { write: (msg) => logger.http(msg.trim()) },
}));

// ── Global rate limiter ───────────────────────────────────────────────────────
const limiter = rateLimit({
  windowMs:         config.rateLimit.windowMs,
  max:              config.rateLimit.max,
  standardHeaders:  true,
  legacyHeaders:    false,
  message: {
    success: false,
    error:   'Too many requests — please try again later.',
  },
});
app.use('/api', limiter);

// ── Public verify gets a more generous limit ──────────────────────────────────
const publicVerifyLimiter = rateLimit({
  windowMs: 60 * 1000,   // 1 minute
  max:      30,
  message: { success: false, error: 'Too many verification requests' },
});
app.use('/api/public', publicVerifyLimiter);

// ─────────────────────────────────────────────────────────────────────────────
// Routes
// ─────────────────────────────────────────────────────────────────────────────

app.use('/api', routes);

// Root
app.get('/', (req, res) => {
  res.json({
    name:        'JustifAi Academic Credential API',
    version:     '1.0.0',
    description: 'Hyperledger Fabric + HSM/KMS backed W3C Verifiable Credential system',
    docs:        `${config.server.apiBaseUrl}/api/health`,
    timestamp:   new Date().toISOString(),
  });
});

// ── 404 handler ───────────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error:   `Route not found: ${req.method} ${req.path}`,
  });
});

// ── Global error handler ──────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  logger.error('Unhandled error', {
    path:    req.path,
    method:  req.method,
    error:   err.message,
    stack:   config.server.isDev ? err.stack : undefined,
  });

  res.status(err.statusCode || 500).json({
    success: false,
    error:   config.server.isDev ? err.message : 'Internal server error',
    ...(config.server.isDev && { stack: err.stack }),
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Startup
// ─────────────────────────────────────────────────────────────────────────────

async function bootstrap() {
  logger.info('╔══════════════════════════════════════╗');
  logger.info('║      JustifAi Backend Starting       ║');
  logger.info('╚══════════════════════════════════════╝');
  logger.info(`Environment: ${config.server.nodeEnv}`);

  // 1. Initialize HSM (optional — will gracefully degrade to KMS)
  logger.info('Initializing HSM...');
  const hsmReady = await hsmService.initialize();
  logger.info(`HSM: ${hsmReady ? '✓ Ready' : '✗ Unavailable (KMS fallback active)'}`);

  // 2. Initialize AWS KMS
  logger.info('Initializing AWS KMS...');
  const kmsReady = await kmsService.initialize();
  logger.info(`KMS: ${kmsReady ? '✓ Ready' : '✗ Unavailable'}`);

  if (!hsmReady && !kmsReady) {
    logger.warn('⚠️  WARNING: No signing provider available. PrincipalApprove will fail.');
  }

  // 3. Initialize Fabric Gateway
  logger.info('Initializing Hyperledger Fabric Gateway...');
  const fabricReady = await fabricService.initialize();
  logger.info(`Fabric: ${fabricReady ? '✓ Ready' : '✗ Failed'}`);

  if (!fabricReady && !config.server.isDev) {
    logger.error('Fabric Gateway initialization failed in production mode — exiting');
    process.exit(1);
  }

  // 4. Start HTTP server
  const server = app.listen(config.server.port, () => {
    logger.info(`✓ Server listening on port ${config.server.port}`);
    logger.info(`✓ API Base: ${config.server.apiBaseUrl}/api`);
    logger.info(`✓ Health:   ${config.server.apiBaseUrl}/api/health`);
  });

  // ── Graceful shutdown ─────────────────────────────────────────────────────
  const shutdown = async (signal) => {
    logger.info(`${signal} received — shutting down gracefully`);

    server.close(async () => {
      logger.info('HTTP server closed');
      await fabricService.destroy();
      await hsmService.destroy();
      logger.info('All connections closed — goodbye');
      process.exit(0);
    });

    // Force-kill after 15 seconds
    setTimeout(() => {
      logger.error('Forced shutdown after timeout');
      process.exit(1);
    }, 15_000);
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT',  () => shutdown('SIGINT'));

  process.on('unhandledRejection', (reason) => {
    logger.error('Unhandled Promise Rejection', { reason });
  });
}

bootstrap().catch((err) => {
  logger.error('Fatal startup error', { error: err.message, stack: err.stack });
  process.exit(1);
});

module.exports = app; // Export for testing
