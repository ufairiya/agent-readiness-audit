import express from 'express';
import cors from 'cors';
import { rateLimit } from 'express-rate-limit';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { lookup } from 'dns/promises';
import net from 'net';
import fs from 'fs';
import path from 'path';
import { Resend } from 'resend';

const execFileAsync = promisify(execFile);

// ---------------------------------------------------------------------------
// Configuration (set these as environment variables on Render)
// ---------------------------------------------------------------------------
//   RESEND_API_KEY   Resend API key (required to send reports)
//   FROM_EMAIL       Sender on a domain verified in Resend, e.g.
//                    "STALLIONi Audits <audits@stallioni.com>" (required)
//   LEADS_EMAIL      Optional internal address that gets a BCC of every report
//   REPLY_TO_EMAIL   Optional address that receives customer replies (e.g. a team inbox)
//   ALLOWED_ORIGINS  Comma-separated sites allowed to call the API
//                    (default: https://devapp.stallioni.com)
//   TRUST_PROXY      Which proxies to trust for the visitor's IP: a hop count (e.g. 2) or
//                    Express subnet names/CIDRs, plus "cloudflare" for Cloudflare's ranges
//                    (default: loopback, linklocal, uniquelocal, cloudflare)
//   AUDIT_TIMEOUT_MS Max time for one audit run (default: 240000 = 4 minutes)
const RESEND_API_KEY = process.env.RESEND_API_KEY;
const FROM_EMAIL = process.env.FROM_EMAIL;
const LEADS_EMAIL = process.env.LEADS_EMAIL;
const REPLY_TO_EMAIL = process.env.REPLY_TO_EMAIL;
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://devapp.stallioni.com')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);
// Cloudflare's published proxy ranges (https://www.cloudflare.com/ips/, checked 2026-12-24)
const CLOUDFLARE_RANGES = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
  '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
  '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
  '2a06:98c0::/29', '2c0f:f248::/32',
];
// A request arrives as visitor -> Cloudflare (public IP) -> Render's internal proxies (10.x).
// Both proxy layers must be trusted, or req.ip is a Cloudflare address shared by many visitors.
// Express takes the last address that isn't trusted, so a faked X-Forwarded-For entry is ignored.
const TRUST_PROXY_RAW = (process.env.TRUST_PROXY || 'loopback, linklocal, uniquelocal, cloudflare').trim();
const TRUST_PROXY = /^\d+$/.test(TRUST_PROXY_RAW)
  ? Number(TRUST_PROXY_RAW)
  : TRUST_PROXY_RAW.split(',')
      .map((p) => p.trim())
      .filter(Boolean)
      .flatMap((p) => (p.toLowerCase() === 'cloudflare' ? CLOUDFLARE_RANGES : [p]));
const AUDIT_TIMEOUT_MS = Number(process.env.AUDIT_TIMEOUT_MS) || 240000;

// Don't crash on startup when email isn't configured: `new Resend()` throws without a key,
// which kept the service from ever listening. Start anyway and refuse audits with a clear error.
const resend = RESEND_API_KEY ? new Resend(RESEND_API_KEY) : null;
const emailConfigured = Boolean(resend && FROM_EMAIL);
if (!RESEND_API_KEY) console.error('[Config] RESEND_API_KEY is not set: audit requests will be refused.');
if (!FROM_EMAIL) console.error('[Config] FROM_EMAIL is not set: audit requests will be refused.');

const app = express();

// Render (and Cloudflare in front of it) proxy every request. Without this, every visitor
// appears to have the proxy's IP, so the rate limit below would be shared by all visitors.
app.set('trust proxy', TRUST_PROXY);

app.use(cors({ origin: ALLOWED_ORIGINS, methods: ['POST', 'OPTIONS'] }));
app.use(express.json({ limit: '10kb' }));

// Rate limit: max 3 audits per visitor IP per hour
const auditLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 3,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many audit requests. Please try again in an hour.' },
});

// Simple in-memory sequential queue (prevents RAM overload)
const jobQueue = [];
let isProcessing = false;

// ---------------------------------------------------------------------------
// SSRF protection: only audit hosts that resolve to public IP addresses
// ---------------------------------------------------------------------------
const blockedRanges = new net.BlockList();
for (const [addr, prefix] of [
  ['0.0.0.0', 8], // "this" network
  ['10.0.0.0', 8], // private
  ['100.64.0.0', 10], // carrier-grade NAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local / cloud metadata
  ['172.16.0.0', 12], // private
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.168.0.0', 16], // private
  ['198.18.0.0', 15], // benchmarking
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved + broadcast
]) {
  blockedRanges.addSubnet(addr, prefix, 'ipv4');
}
for (const [addr, prefix] of [
  ['::', 128], // unspecified
  ['::1', 128], // loopback
  ['fc00::', 7], // unique local
  ['fe80::', 10], // link-local
  ['ff00::', 8], // multicast
]) {
  blockedRanges.addSubnet(addr, prefix, 'ipv6');
}

function isBlockedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) return blockedRanges.check(ip, 'ipv4');
  if (family === 6) {
    // IPv4-mapped IPv6 (::ffff:10.0.0.1) must be checked as IPv4
    const mapped = ip.toLowerCase().match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return blockedRanges.check(mapped[1], 'ipv4');
    return blockedRanges.check(ip, 'ipv6');
  }
  return true;
}

async function toSafePublicUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length > 2048) return null;
  let parsed;
  try {
    parsed = new URL(/^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`);
  } catch {
    return null;
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) return null;
  if (parsed.username || parsed.password) return null;

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return null;
  }
  // Bare IP addresses are checked directly; names are resolved and every address must be public.
  if (net.isIP(host)) return isBlockedIp(host) ? null : parsed.href;
  try {
    const addresses = await lookup(host, { all: true, verbatim: true });
    if (addresses.length === 0 || addresses.some((a) => isBlockedIp(a.address))) return null;
  } catch {
    return null; // domain doesn't resolve
  }
  return parsed.href;
}

// ---------------------------------------------------------------------------
// Background worker
// ---------------------------------------------------------------------------
async function sendFailureEmail(email, domain) {
  try {
    await resend.emails.send({
      from: FROM_EMAIL,
      to: [email],
      ...(LEADS_EMAIL ? { bcc: [LEADS_EMAIL] } : {}),
      ...(REPLY_TO_EMAIL ? { replyTo: REPLY_TO_EMAIL } : {}),
      subject: `We couldn't complete the automated audit for ${domain}`,
      html: `
        <p>Hi,</p>
        <p>Our automated <strong>AI Website Agent-Readiness</strong> scanner couldn't finish checking <strong>${domain}</strong>.
        This often happens when a site blocks automated visitors, which AI agents may run into as well.</p>
        <p>Reply to this email and <strong>STALLIONi NET SOLUTIONS</strong> will run a manual review for you.</p>
      `,
    });
    console.log(`[Worker] Failure notice emailed to ${email}`);
  } catch (err) {
    console.error(`[Worker] Could not send failure notice to ${email}:`, err.message);
  }
}

async function processQueue() {
  if (isProcessing || jobQueue.length === 0) return;
  isProcessing = true;

  const { url, email } = jobQueue.shift();
  const domain = new URL(url).hostname.replace(/^www\./, '');
  const safeName = domain.replace(/[^a-z0-9.-]/gi, '_');
  const pdfPath = path.resolve(`${safeName}-agent-readiness-report.pdf`);
  const jsonPath = path.resolve(`${safeName}-audit.json`);

  try {
    console.log(`[Worker] Starting audit for ${url} (${email}); ${jobQueue.length} more queued`);
    await execFileAsync('node', ['audit-and-report.mjs', url], { timeout: AUDIT_TIMEOUT_MS });

    if (!fs.existsSync(pdfPath)) {
      throw new Error('Audit finished but no PDF report was produced');
    }
    const pdfBuffer = fs.readFileSync(pdfPath);

    const { error } = await resend.emails.send({
      from: FROM_EMAIL,
      to: [email],
      ...(LEADS_EMAIL ? { bcc: [LEADS_EMAIL] } : {}), // Capture the lead internally
      ...(REPLY_TO_EMAIL ? { replyTo: REPLY_TO_EMAIL } : {}), // Customer replies go to the team inbox
      subject: `Your AI Website Agent-Readiness Report: ${domain}`,
      html: `
        <p>Hi,</p>
        <p>Your automated <strong>AI Website Agent-Readiness Report</strong> for <strong>${domain}</strong> is attached.</p>
        <p>Want a full manual customer-journey test and implementation plan? Reply to this email to book a 15-minute review with <strong>STALLIONi NET SOLUTIONS</strong>.</p>
      `,
      attachments: [
        {
          filename: `${safeName}-agent-readiness-report.pdf`,
          content: pdfBuffer,
        },
      ],
    });
    // The Resend SDK reports API errors (e.g. unverified sender domain) in the result instead of throwing
    if (error) throw new Error(`Resend rejected the report email: ${error.message || JSON.stringify(error)}`);
    console.log(`[Worker] Report emailed to ${email}`);
  } catch (err) {
    console.error(`[Worker] Failed for ${url}:`, err.killed ? `audit timed out after ${AUDIT_TIMEOUT_MS} ms` : err.message);
    if (!/Resend rejected/.test(err.message)) await sendFailureEmail(email, domain);
  } finally {
    // Clean up temporary files
    if (fs.existsSync(pdfPath)) fs.unlinkSync(pdfPath);
    if (fs.existsSync(jsonPath)) fs.unlinkSync(jsonPath);
    isProcessing = false;
    processQueue(); // Process next job
  }
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
// Health check for Render and for quick manual checks
app.get('/health', (req, res) => {
  res.json({ ok: true, emailConfigured, queued: jobQueue.length, processing: isProcessing });
});

app.post('/api/request-audit', auditLimiter, async (req, res) => {
  if (!emailConfigured) {
    return res.status(503).json({ error: 'The audit service is not fully set up yet. Please try again later.' });
  }

  const { url, email } = req.body || {};
  const safeUrl = await toSafePublicUrl(url);

  if (!safeUrl) {
    return res.status(400).json({ error: 'Please enter a valid public website URL.' });
  }
  if (typeof email !== 'string' || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }

  // The forwarded chain is logged so the proxy setting can be checked against real traffic
  console.log(`[API] Audit requested for ${safeUrl} from ${req.ip} (forwarded chain: ${req.headers['x-forwarded-for'] || 'none'})`);
  jobQueue.push({ url: safeUrl, email });
  processQueue();

  return res.json({
    success: true,
    message: 'Your audit has started! Check your inbox in 1–2 minutes.',
  });
});

// Return JSON (not an HTML error page) for bad request bodies, so the form can show the message
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status || err.statusCode || 500;
  res.status(status).json({ error: status < 500 ? 'Invalid request.' : 'Something went wrong. Please try again.' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () =>
  console.log(`Audit API running on port ${PORT}; allowed origins: ${ALLOWED_ORIGINS.join(', ')}; trust proxy: ${TRUST_PROXY_RAW}; email configured: ${emailConfigured}`)
);
