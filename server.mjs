import express from 'express';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { execFile } from 'child_process';
import { promisify } from 'util';
import fs from 'fs';
import path from 'path';
import { Resend } from 'resend';

const execFileAsync = promisify(execFile);
const app = express();
const resend = new Resend(process.env.RESEND_API_KEY);

app.use(cors()); // In production, restrict to your website domain
app.use(express.json());

// Rate limit: max 3 audits per IP per hour
const auditLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 3,
  message: { error: 'Too many audit requests. Please try again in an hour.' },
});

// Simple in-memory sequential queue (prevents RAM overload)
const jobQueue = [];
let isProcessing = false;

// Basic SSRF protection: block localhost and private IPs
function isSafePublicUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`);
    if (!['http:', 'https:'].includes(parsed.protocol)) return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host.startsWith('127.') ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      host.startsWith('169.254.') ||
      host.endsWith('.local')
    ) {
      return false;
    }
    return parsed.href;
  } catch {
    return false;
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
    console.log(`[Worker] Starting audit for ${url} (${email})`);
    await execFileAsync('node', ['audit-and-report.mjs', url], { timeout: 90000 });

    if (fs.existsSync(pdfPath)) {
      const pdfBuffer = fs.readFileSync(pdfPath);

      await resend.emails.send({
        from: 'STALLIONi Audits <audits@yourdomain.com>', // Use your verified domain
        to: [email],
        bcc: ['leads@yourdomain.com'], // Capture the lead internally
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
      console.log(`[Worker] Report emailed to ${email}`);
    }
  } catch (err) {
    console.error(`[Worker] Failed for ${url}:`, err.message);
    // Optional: send a polite email explaining the site blocked automated access (great sales hook!)
  } finally {
    // Clean up temporary files
    if (fs.existsSync(pdfPath)) fs.unlinkSync(pdfPath);
    if (fs.existsSync(jsonPath)) fs.unlinkSync(jsonPath);
    isProcessing = false;
    processQueue(); // Process next job
  }
}

app.post('/api/request-audit', auditLimiter, (req, res) => {
  const { url, email } = req.body || {};
  const safeUrl = isSafePublicUrl(url || '');

  if (!safeUrl) {
    return res.status(400).json({ error: 'Please enter a valid public website URL.' });
  }
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }

  jobQueue.push({ url: safeUrl, email });
  processQueue();

  return res.json({
    success: true,
    message: 'Your audit has started! Check your inbox in 1–2 minutes.',
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Audit API running on port ${PORT}`));

