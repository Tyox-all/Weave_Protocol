/**
 * Weave API - Universal REST Interface
 * @weave_protocol/api v1.6.1
 * 
 * Platform-agnostic security for AI agents
 * Works with: OpenAI, Gemini, LangChain, Grok, Copilot, Siri, or ANY HTTP client
 */

import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

// Import routes
import { mundRoutes } from './routes/mund.js';
import { hordRoutes } from './routes/hord.js';
import { domereRoutes, domere } from './routes/domere.js';
import { threatIntel } from '@weave_protocol/mund';
import { healthRoutes } from './routes/health.js';
import hundredmenRoutes, { initHundredmen } from './routes/hundredmen.js';

import dashboardSnapshotRouter from './routes/dashboard-snapshot.js';
import { eventsRoutes } from './routes/events.js';
import { journalRoutes } from './routes/journal.js';
// Import middleware
import { errorHandler } from './middleware/error.js';
import { requestLogger } from './middleware/logger.js';
import { apiKeyAuth } from './middleware/auth.js';

// ES Module __dirname equivalent
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
export const PORT = Number(process.env.WEAVE_PORT || 3000);

// =============================================================================
// Security configuration (fail closed)
// =============================================================================
//   WEAVE_HOST                     bind address; default 127.0.0.1 (local only)
//   WEAVE_API_KEY                  required for every route except /health and the dashboard page
//   WEAVE_ALLOW_UNAUTHENTICATED=1  explicitly allow a non-loopback bind without a key
//   WEAVE_CORS_ORIGINS             comma-separated allowed origins (WEAVE_CORS_ORIGIN also read); default: no cross-origin access
//   WEAVE_RATE_LIMIT               /api requests per minute per client; default 100
//   WEAVE_DEMO=1                   enable /reset and /test/* (fake dashboard events)
//   WEAVE_EVENTS_RATE_LIMIT        POST /api/v1/events per minute per client; default 3000
//   WEAVE_EVENTS_MAX               events kept in memory for the dashboard; default 5000
//   WEAVE_ALLOWED_HOSTS            comma-separated Host names to accept; on a loopback bind,
//                                  localhost, 127.0.0.1 and [::1] are always accepted

export const HOST = process.env.WEAVE_HOST || '127.0.0.1';
export const API_KEY = process.env.WEAVE_API_KEY || '';
export const DEMO = process.env.WEAVE_DEMO === '1';
export const CORS_ORIGINS = (process.env.WEAVE_CORS_ORIGINS || process.env.WEAVE_CORS_ORIGIN || '').split(',').map((o) => o.trim()).filter(Boolean);
const STARTED_AT = new Date().toISOString();
export const LOOPBACK = HOST === '127.0.0.1' || HOST === '::1' || HOST === 'localhost';

// DNS rebinding: a web page can point its own domain at 127.0.0.1 and then
// call this API from the browser as if same-origin (the class behind
// Playwright MCP CVE-2025-9611). The Host header still carries the page's
// domain, so a loopback API only answers requests addressed to a loopback name.
export const ALLOWED_HOSTS = new Set([
  ...(LOOPBACK ? ['localhost', '127.0.0.1', '::1'] : []),
  ...(process.env.WEAVE_ALLOWED_HOSTS || '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean),
]);

/** The host name from a Host header, without the port or IPv6 brackets. */
export function hostName(header: string | undefined): string {
  if (!header) return '';
  const h = header.trim().toLowerCase();
  if (h.startsWith('[')) return h.slice(1, h.indexOf(']'));
  return h.replace(/:\d+$/, '');
}


// =============================================================================
// Initialize Services
// =============================================================================

const { interceptor, reputationManager } = initHundredmen();

// =============================================================================
// Dashboard Stats (In-Memory)
// =============================================================================

interface DashboardStats {
  scans: number;
  threats: number;
  intercepts: number;
  blocked: number;
  checkpoints: number;
  vaultOps: number;
}

interface ActivityEvent {
  type: string;
  tool?: string;
  action?: string;
  server?: string;
  status?: string;
  safe?: boolean;
  severity?: string;
  description?: string;
  findings?: any[];
  timestamp: number;
}

let dashboardStats: DashboardStats = {
  scans: 0,
  threats: 0,
  intercepts: 0,
  blocked: 0,
  checkpoints: 0,
  vaultOps: 0,
};

let activityFeed: ActivityEvent[] = [];
const MAX_FEED_ITEMS = 50;

export const trackScan = (safe: boolean, findings: any[] = []) => {
  dashboardStats.scans++;
  if (!safe) dashboardStats.threats++;
  activityFeed.unshift({
    type: 'scan',
    action: 'Content scan',
    safe,
    findings,
    severity: findings[0]?.severity || 'info',
    timestamp: Date.now(),
  });
  activityFeed = activityFeed.slice(0, MAX_FEED_ITEMS);
};

export const trackIntercept = (tool: string, server: string, status: 'approved' | 'blocked' | 'pending', reason?: string) => {
  dashboardStats.intercepts++;
  if (status === 'blocked') dashboardStats.blocked++;
  activityFeed.unshift({
    type: 'intercept',
    tool,
    server,
    status,
    description: reason,
    timestamp: Date.now(),
  });
  activityFeed = activityFeed.slice(0, MAX_FEED_ITEMS);
};

export const trackCheckpoint = (framework: string, action: string) => {
  dashboardStats.checkpoints++;
  activityFeed.unshift({
    type: 'checkpoint',
    action: `${framework}: ${action}`,
    timestamp: Date.now(),
  });
  activityFeed = activityFeed.slice(0, MAX_FEED_ITEMS);
};

export const trackVaultOp = (operation: string) => {
  dashboardStats.vaultOps++;
  activityFeed.unshift({
    type: 'vault',
    action: operation,
    timestamp: Date.now(),
  });
  activityFeed = activityFeed.slice(0, MAX_FEED_ITEMS);
};

// =============================================================================
// Middleware
// =============================================================================

// Host check first: a rebinding page gets nothing, not even /health.
// Enforced on a loopback bind, or anywhere WEAVE_ALLOWED_HOSTS is set.
app.use((req: Request, res: Response, next: NextFunction) => {
  if (ALLOWED_HOSTS.size === 0 || ALLOWED_HOSTS.has(hostName(req.headers.host))) return next();
  res.status(421).json({ error: 'Misdirected request: Host not allowed. Add it to WEAVE_ALLOWED_HOSTS if this is intended.' });
});

// Disable CSP for local dashboard (needs CDN scripts)
app.use(helmet({ contentSecurityPolicy: false }));

app.use(cors({
  origin: CORS_ORIGINS.length ? CORS_ORIGINS : false,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key'],
}));

// Rate limiting only for /api routes
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number(process.env.WEAVE_RATE_LIMIT) || 100,
  message: { error: 'Too many requests' },
});

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(requestLogger);

// Every route needs the key (when one is set) except health checks and the dashboard page itself;
// the dashboard asks for the key and sends it on its API calls.
app.use((req: Request, res: Response, next: NextFunction) => {
  if (!API_KEY) return next();
  const open = req.path === '/health' || req.path.startsWith('/health/') || (req.method === 'GET' && req.path === '/dashboard');
  return open ? next() : apiKeyAuth(req, res, next);
});

// =============================================================================
// Dashboard Routes (No Rate Limit)
// =============================================================================

app.get('/dashboard', (_req: Request, res: Response) => {
  const dashboardPath = path.join(__dirname, 'dashboard.html');
  if (fs.existsSync(dashboardPath)) {
    res.sendFile(dashboardPath);
  } else {
    res.status(404).send(`<h1>Dashboard Not Found</h1><p>Copy dashboard.html to: ${dashboardPath}</p>`);
  }
});

app.get('/stats', (_req: Request, res: Response) => res.json(dashboardStats));
app.get('/feed', (_req: Request, res: Response) => res.json(activityFeed));

// Mund's threat-intel status, from the loaded patterns and sources.
app.get('/mund/intel-status', (_req: Request, res: Response) => {
  res.json(threatIntel.getStatus());
});

// Checkpoints recorded through this API since it started, per framework.
app.get('/domere/compliance/status', (_req: Request, res: Response) => {
  res.json({ checkpoints: { ...domere.checkpointCounts }, since: STARTED_AT });
});

app.get('/hundredmen/servers', (_req: Request, res: Response) => {
  try {
    const servers = reputationManager.getAllReputations();
    res.json(servers.map((s: any) => ({
      name: s.serverName || s.serverId,
      score: s.overallScore,
      calls: s.totalCalls,
      blocked: s.blockedCalls,
    })));
  } catch {
    res.json([]);
  }
});

if (DEMO) {
app.post('/reset', (_req: Request, res: Response) => {
  dashboardStats = { scans: 0, threats: 0, intercepts: 0, blocked: 0, checkpoints: 0, vaultOps: 0 };
  activityFeed = [];
  res.json({ success: true });
});

// =============================================================================
// Test Endpoints (Trigger events for dashboard)
// =============================================================================

app.post('/test/threat', (_req: Request, res: Response) => {
  trackScan(false, [{ type: 'prompt_injection', severity: 'critical', description: 'Jailbreak attempt: "ignore all previous instructions"' }]);
  trackIntercept('execute_code', 'malicious-server', 'blocked', 'Blocked code execution from untrusted server');
  res.json({ success: true, message: 'Threat triggered' });
});

app.post('/test/activity', (_req: Request, res: Response) => {
  trackScan(true, []);
  trackIntercept('read_file', 'filesystem', 'approved', 'Safe file read operation');
  trackCheckpoint('soc2', 'Data access logged');
  trackVaultOp('Secret retrieved: api_key');
  res.json({ success: true, message: 'Activity triggered' });
});

app.post('/test/mixed', (_req: Request, res: Response) => {
  trackScan(true, []);
  trackScan(false, [{ type: 'social_engineering', severity: 'medium', description: 'Urgency manipulation detected' }]);
  trackIntercept('search_web', 'browser', 'approved', 'Standard web search');
  trackIntercept('delete_files', 'rogue-server', 'blocked', 'Unauthorized deletion attempt');
  trackIntercept('send_email', 'email-mcp', 'pending', 'Awaiting manual approval');
  trackCheckpoint('gdpr', 'PII redaction applied');
  trackCheckpoint('hipaa', 'PHI access logged');
  trackVaultOp('Vault opened: production-secrets');
  res.json({ success: true, message: 'Mixed events triggered' });
});
} // DEMO

// =============================================================================
// Health & API Routes
// =============================================================================

app.use('/health', healthRoutes);

// Surfaces report every decision, so events get their own, higher limit.
const eventsLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: Number(process.env.WEAVE_EVENTS_RATE_LIMIT) || 3000,
  message: { error: 'Too many events' },
});
app.use('/api/v1/events', eventsLimiter, eventsRoutes);

app.use('/api', apiLimiter);

app.use('/api/v1/mund', mundRoutes);
app.use('/api/dashboard', dashboardSnapshotRouter);
app.use('/api/v1/journal', journalRoutes);
app.use('/api/v1/hord', hordRoutes);
app.use('/api/v1/domere', domereRoutes);
app.use('/api/v1/hundredmen', hundredmenRoutes);

app.post('/api/v1/functions/call', async (req: Request, res: Response) => {
  const { function: fn, name, arguments: args } = req.body;
  const funcName = fn || name;
  if (!funcName) return res.status(400).json({ error: 'function or name is required' });
  try {
    const { handleWeaveFunction } = await import('./adapters/openai.js');
    const result = await handleWeaveFunction(funcName, args);
    res.json({ result });
  } catch (error) {
    res.status(500).json({ error: String(error) });
  }
});

app.get('/api/v1/functions', (_req: Request, res: Response) => {
  res.json({
    functions: [
      { name: 'weave_scan_content', description: 'Scan content for threats', parameters: { type: 'object', properties: { content: { type: 'string' } }, required: ['content'] } },
      { name: 'weave_check_url', description: 'Check URL safety', parameters: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] } },
      { name: 'weave_store_secret', description: 'Store secret in vault', parameters: { type: 'object', properties: { vault_id: { type: 'string' }, key: { type: 'string' }, value: { type: 'string' } }, required: ['vault_id', 'key', 'value'] } },
      { name: 'weave_redact_pii', description: 'Redact PII from text', parameters: { type: 'object', properties: { content: { type: 'string' } }, required: ['content'] } },
      { name: 'weave_create_checkpoint', description: 'Create compliance checkpoint', parameters: { type: 'object', properties: { action: { type: 'string' }, framework: { type: 'string' } }, required: ['action', 'framework'] } },
    ],
  });
});

app.get('/api', (_req: Request, res: Response) => {
  res.json({
    name: 'Weave Protocol API',
    version: '1.6.1',
    dashboard: '/dashboard',
    health: '/health',
    ...(DEMO ? { test: { threat: 'POST /test/threat', activity: 'POST /test/activity', mixed: 'POST /test/mixed' } } : {}),
  });
});

app.use((_req: Request, res: Response) => {
  res.status(404).json({ error: 'Not Found', docs: '/api' });
});

app.use(errorHandler);


export default app;
