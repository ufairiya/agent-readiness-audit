import fs from 'fs';
import path from 'path';
import { chromium } from 'playwright';
import AxeBuilder from '@axe-core/playwright';

const targetUrl = process.argv[2];
if (!targetUrl) {
  console.error('Usage: node audit-and-report.mjs <https://example.com>');
  process.exit(1);
}

const normalizedUrl = targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`;
const domain = new URL(normalizedUrl).hostname.replace(/^www\./, '');
const safeName = domain.replace(/[^a-z0-9.-]/gi, '_');
const timestamp = new Date().toLocaleDateString('en-IN', {
  year: 'numeric',
  month: 'long',
  day: 'numeric',
});

const esc = (str = '') =>
  String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

async function fetchText(url) {
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) return { ok: false, status: res.status, text: '' };
    return { ok: true, status: res.status, text: await res.text() };
  } catch {
    return { ok: false, status: 0, text: '' };
  }
}


function checkAiBots(robotsText) {
  const bots = ['GPTBot', 'OAI-SearchBot', 'ClaudeBot', 'PerplexityBot', 'Google-Extended'];
  const lines = robotsText.split(/\r?\n/).map((l) => l.trim());
  const results = {};

  for (const bot of bots) {
    let inSection = false;
    let blocked = false;
    for (const line of lines) {
      if (/^user-agent:/i.test(line)) {
        const agent = line.split(':')[1]?.trim() || '';
        inSection = agent.toLowerCase() === bot.toLowerCase();
      } else if (inSection && /^disallow:\s*\/\s*$/i.test(line)) {
        blocked = true;
      }
    }
    results[bot] = blocked ? 'Blocked' : 'Allowed';
  }
  return results;
}

// Playwright waits for every web font before a screenshot, so one stuck font request used to
// fail the whole audit. Fall back to a direct browser capture, then to no screenshot at all.
async function captureScreenshot(page) {
  try {
    const buffer = await page.screenshot({ fullPage: false, type: 'jpeg', quality: 75, timeout: 10000 });
    return buffer.toString('base64');
  } catch (err) {
    console.warn(`Screenshot failed (${err.message.split('\n')[0]}). Trying a direct capture...`);
  }
  let timer;
  try {
    const capture = async () => {
      const cdp = await page.context().newCDPSession(page);
      const { data } = await cdp.send('Page.captureScreenshot', { format: 'jpeg', quality: 75 });
      return data;
    };
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('timed out after 10 seconds')), 10000);
    });
    return await Promise.race([capture(), timeout]);
  } catch (err) {
    console.warn(`Direct capture failed (${err.message}). Continuing without a screenshot.`);
    return '';
  } finally {
    clearTimeout(timer);
  }
}

console.log(`\nRunning AI Website Agent-Readiness Audit on ${normalizedUrl}...`);

const origin = new URL(normalizedUrl).origin;
const [robotsRes, sitemapRes, llmsRes] = await Promise.all([
  fetchText(`${origin}/robots.txt`),
  fetchText(`${origin}/sitemap.xml`),
  fetchText(`${origin}/llms.txt`),
]);

const aiBots = robotsRes.ok ? checkAiBots(robotsRes.text) : {};
const blockedBots = Object.entries(aiBots)
  .filter(([, status]) => status === 'Blocked')
  .map(([bot]) => bot);

const browser = await chromium.launch({
  args: [
    '--no-sandbox',
    '--disable-setuid-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
  ],
});

const context = await browser.newContext({
  viewport: { width: 1366, height: 900 },
  userAgent:
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
});
const page = await context.newPage();


let pageTitle = '';
let metaDescription = '';
let canonical = '';
let h1Count = 0;
let schemas = [];
let unlabeledButtons = 0;
let unlabeledInputs = 0;
let imagesMissingAlt = 0;
let axeViolations = [];
let screenshotBase64 = '';

try {
  let response = await page.goto(normalizedUrl, {
    waitUntil: 'domcontentloaded',
    timeout: 60000,
  });

  // Retry once if the server returns a temporary 5xx error (like Cloudflare 520/502/503)
  if (!response || response.status() >= 500) {
    console.log(`Received HTTP ${response?.status() || 'no response'}. Retrying in 3 seconds...`);
    await page.waitForTimeout(3000);
    response = await page.goto(normalizedUrl, {
      waitUntil: 'domcontentloaded',
      timeout: 60000,
    });
  }

  // Give dynamic JS/widgets up to 8s to finish, but don't fail if polling continues
  await page.waitForLoadState('networkidle', { timeout: 8000 }).catch(() => {});
  await page.waitForTimeout(1500);

  const httpStatus = response ? response.status() : 0;
  const currentTitle = (await page.title()).trim();
  const isBlockedOrError =
    httpStatus >= 400 ||
    httpStatus === 0 ||
    /520:|502:|503:|504:|just a moment|attention required|access denied|cloudflare/i.test(currentTitle);

  if (isBlockedOrError) {
    const errorShot = path.resolve(`${safeName}-error.png`);
    await page.screenshot({ path: errorShot });
    console.error(`\n[AUDIT ABORTED] Target site did not load normally.`);
    console.error(`- HTTP Status: ${httpStatus}`);
    console.error(`- Page Title:  ${currentTitle}`);
    console.error(`- Screenshot:  ${errorShot}`);
    console.error(`Tip: If this is a Cloudflare 403/Challenge, test with a staging URL or allowlisted IP.\n`);
    await browser.close();
    process.exit(1);
  }



  // Capture screenshot for the PDF report
  screenshotBase64 = await captureScreenshot(page);

  // Extract DOM & semantic metadata
  const domData = await page.evaluate(() => {
    const title = document.title?.trim() || '';
    const metaDesc =
      document.querySelector('meta[name="description"]')?.getAttribute('content')?.trim() || '';
    const canon = document.querySelector('link[rel="canonical"]')?.getAttribute('href') || '';
    const h1s = document.querySelectorAll('h1').length;

    const jsonLd = [];
    document.querySelectorAll('script[type="application/ld+json"]').forEach((el) => {
      try {
        const parsed = JSON.parse(el.textContent || '{}');
        const items = Array.isArray(parsed) ? parsed : parsed['@graph'] || [parsed];
        items.forEach((item) => {
          if (item['@type']) {
            jsonLd.push(Array.isArray(item['@type']) ? item['@type'].join(', ') : item['@type']);
          }
        });
      } catch {
        jsonLd.push('Invalid JSON-LD');
      }
    });

    const buttons = Array.from(document.querySelectorAll('button, [role="button"]'));
    const badButtons = buttons.filter((b) => {
      const text = (b.textContent || '').trim();
      const aria = b.getAttribute('aria-label') || b.getAttribute('aria-labelledby') || b.getAttribute('title');
      return !text && !aria;
    }).length;

    const inputs = Array.from(
      document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]), select, textarea')
    );
    const badInputs = inputs.filter((inp) => {
      // Skip fields that visitors and assistive tech never reach (e.g. anti-spam honeypots).
      // Opacity and off-screen position are not reasons to skip: accessible custom controls use both.
      if (inp.closest('[aria-hidden="true"]') || !inp.checkVisibility({ visibilityProperty: true })) return false;
      const id = inp.getAttribute('id');
      const hasLabel = id && document.querySelector(`label[for="${CSS.escape(id)}"]`);
      const wrapped = inp.closest('label');
      const aria = inp.getAttribute('aria-label') || inp.getAttribute('aria-labelledby');
      return !hasLabel && !wrapped && !aria;
    }).length;

    const imgs = Array.from(document.querySelectorAll('img'));
    const badImgs = imgs.filter((img) => !img.hasAttribute('alt')).length;

    return { title, metaDesc, canon, h1s, jsonLd, badButtons, badInputs, badImgs };
  });

  pageTitle = domData.title;
  metaDescription = domData.metaDesc;
  canonical = domData.canon;
  h1Count = domData.h1s;
  schemas = [...new Set(domData.jsonLd)];
  unlabeledButtons = domData.badButtons;
  unlabeledInputs = domData.badInputs;
  imagesMissingAlt = domData.badImgs;

  // Run axe-core WCAG 2.1 AA audit
  const axeResults = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
    .analyze();

  axeViolations = axeResults.violations.map((v) => ({
    id: v.id,
    impact: v.impact || 'moderate',
    help: v.help,
    helpUrl: (v.helpUrl || '').split('?')[0],
    nodes: v.nodes.length,
  }));
} catch (err) {
  console.error('Error loading page:', err.message);
  await browser.close();
  process.exit(1);
}

// --- Scoring Logic (Automated Baseline) ---
const isHttps = normalizedUrl.startsWith('https://');
let discoverability = 0;
if (isHttps) discoverability += 5;
if (robotsRes.ok) discoverability += 5;
if (sitemapRes.ok) discoverability += 5;
if (blockedBots.length === 0) discoverability += 5;

let understanding = 0;
if (pageTitle) understanding += 5;
if (metaDescription) understanding += 3;
if (h1Count === 1) understanding += 4;
const hasInvalidSchema = schemas.includes('Invalid JSON-LD');
if (schemas.length > 0 && !hasInvalidSchema) understanding += 6;
if (llmsRes.ok) understanding += 2;

const seriousAxe = axeViolations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
const criticalAxe = seriousAxe.length;
let accessibility = 20;
accessibility -= Math.min(10, criticalAxe * 2);
accessibility -= Math.min(5, unlabeledButtons);
accessibility -= Math.min(5, unlabeledInputs);
accessibility = Math.max(0, accessibility);

const automatedTotal = discoverability + understanding + accessibility; // Out of 60 automated points
const projectedPercent = Math.round((automatedTotal / 60) * 100);

let readinessBand = 'Significant Barriers';
if (projectedPercent >= 90) readinessBand = 'High Readiness (Automated Scope)';
else if (projectedPercent >= 80) readinessBand = 'Strong Readiness';
else if (projectedPercent >= 60) readinessBand = 'Developing Readiness';
else if (projectedPercent >= 40) readinessBand = 'Basic Readiness';

// Specific advice for the most common serious/critical axe-core rules.
// Rules not listed here fall back to axe's own description and help page.
const AXE_ADVICE = {
  'color-contrast': { issue: 'Low color contrast', fix: 'Darken the text or lighten its background to reach a contrast ratio of at least 4.5:1 (3:1 for large text).' },
  'image-alt': { issue: 'Images without alternative text', fix: 'Add concise alt text to informative images and empty alt="" to decorative ones.' },
  'link-name': { issue: 'Links without readable text', fix: 'Give every link visible text or an aria-label that says where it goes.' },
  'button-name': { issue: 'Buttons without readable text', fix: 'Give every button visible text or an aria-label that says what it does.' },
  label: { issue: 'Form fields without labels', fix: 'Associate every field with a <label for="..."> or an aria-label.' },
  'select-name': { issue: 'Dropdowns without labels', fix: 'Associate every dropdown with a <label for="..."> or an aria-label.' },
  'html-has-lang': { issue: 'Page language not declared', fix: 'Add a lang attribute to the <html> tag, for example lang="en".' },
  'document-title': { issue: 'Page has no title', fix: 'Add a short, descriptive <title> to the page.' },
  'frame-title': { issue: 'Embedded frames without titles', fix: 'Add a title attribute to every iframe that describes its content.' },
};
const MAX_AXE_RECOMMENDATIONS = 5;

// Leave out rules already covered by the title and label checks, so one problem isn't listed twice
const axeToRecommend = seriousAxe
  .filter((v) => !(unlabeledInputs > 0 && ['label', 'select-name'].includes(v.id)))
  .filter((v) => !(unlabeledButtons > 0 && v.id === 'button-name'))
  .filter((v) => !(!pageTitle && v.id === 'document-title'))
  .sort((a, b) => (b.impact === 'critical') - (a.impact === 'critical') || b.nodes - a.nodes);

// Build prioritized recommendations automatically
const recommendations = [];
if (!isHttps) recommendations.push({ p: 'P1', issue: 'Site not served over HTTPS', fix: 'Enforce SSL/TLS across all pages and redirect HTTP to HTTPS.' });
if (blockedBots.length > 0) recommendations.push({ p: 'P1', issue: `AI Crawlers blocked in robots.txt (${blockedBots.join(', ')})`, fix: 'Review robots.txt and Cloudflare WAF rules to allow verified AI search bots.' });
if (unlabeledButtons > 0) recommendations.push({ p: 'P1', issue: `${unlabeledButtons} unlabeled button(s) detected`, fix: 'Add descriptive text or aria-label attributes so AI agents can identify clickable controls.' });
if (unlabeledInputs > 0) recommendations.push({ p: 'P1', issue: `${unlabeledInputs} form input(s) missing labels`, fix: 'Associate every input with a <label for="..."> or aria-label for reliable form completion.' });
if (!pageTitle) recommendations.push({ p: 'P2', issue: 'Page title missing', fix: 'Add a short, descriptive <title> that names the page and the business.' });
if (!metaDescription) recommendations.push({ p: 'P2', issue: 'Meta description missing', fix: 'Add a <meta name="description"> that sums up the page in one or two sentences.' });
if (h1Count !== 1) recommendations.push({ p: 'P2', issue: h1Count === 0 ? 'No main heading (H1) found' : `${h1Count} main headings (H1) found`, fix: 'Use exactly one <h1> that states what the page is about, and <h2> or lower for other headings.' });
if (hasInvalidSchema) recommendations.push({ p: 'P2', issue: 'Invalid JSON-LD structured data', fix: 'Fix the JSON syntax errors in the page\'s <script type="application/ld+json"> blocks, then check them at validator.schema.org.' });
if (!robotsRes.ok) recommendations.push({ p: 'P2', issue: 'robots.txt not found at /robots.txt', fix: 'Add a robots.txt file at the site root that allows trusted crawlers and lists your sitemap.' });
if (schemas.length === 0) recommendations.push({ p: 'P2', issue: 'No JSON-LD structured data found', fix: 'Implement Schema.org markup (Organization, Product, Service, or LocalBusiness).' });
if (!sitemapRes.ok) recommendations.push({ p: 'P2', issue: 'XML Sitemap not found at /sitemap.xml', fix: 'Generate and submit a valid XML sitemap for crawler discovery.' });
const listedAxe = axeToRecommend.slice(0, MAX_AXE_RECOMMENDATIONS);
for (const v of listedAxe) {
  const advice = AXE_ADVICE[v.id] || { issue: v.help, fix: `Fix the affected elements by following this guide: ${v.helpUrl}` };
  recommendations.push({ p: 'P2', issue: `${advice.issue} (${v.nodes} element${v.nodes === 1 ? '' : 's'})`, fix: advice.fix });
}
if (axeToRecommend.length > MAX_AXE_RECOMMENDATIONS) {
  const extra = axeToRecommend.length - MAX_AXE_RECOMMENDATIONS;
  recommendations.push({ p: 'P2', issue: `${extra} more serious/critical accessibility issue${extra === 1 ? '' : 's'}`, fix: 'Resolve the remaining high-impact issues found by the accessibility scan (section 3).' });
}
if (!canonical) recommendations.push({ p: 'P3', issue: 'Canonical URL missing', fix: 'Add <link rel="canonical" href="..."> with the page\'s preferred address to avoid duplicate versions.' });
if (!llmsRes.ok) recommendations.push({ p: 'P3', issue: 'No /llms.txt index found', fix: 'Add an optional /llms.txt file summarizing core services, pricing, and policies for AI agents.' });
if (imagesMissingAlt > 0 && !listedAxe.some((v) => v.id === 'image-alt')) recommendations.push({ p: 'P3', issue: `${imagesMissingAlt} image(s) missing alt attributes`, fix: 'Add concise alt text to informative images and empty alt="" to decorative ones.' });

const reportData = {
  url: normalizedUrl,
  domain,
  timestamp,
  scores: {
    discoverability,
    understanding,
    accessibility,
    automatedTotal,
    automatedMax: 60,
    projectedPercent,
    readinessBand,
  },
  checks: {
    isHttps,
    robotsTxt: robotsRes.ok,
    sitemapXml: sitemapRes.ok,
    llmsTxt: llmsRes.ok,
    aiBots,
    pageTitle,
    metaDescription,
    canonical,
    h1Count,
    schemas,
    unlabeledButtons,
    unlabeledInputs,
    imagesMissingAlt,
  },
  axeViolations,
  recommendations,
};

// Save JSON evidence
const jsonPath = path.resolve(`${safeName}-audit.json`);
fs.writeFileSync(jsonPath, JSON.stringify(reportData, null, 2));

// --- Generate Client-Readable Branded HTML ---
const badge = (ok, yesText = 'Pass', noText = 'Fail') =>
  `<span class="badge ${ok ? 'pass' : 'fail'}">${ok ? yesText : noText}</span>`;

const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', Arial, sans-serif; color: #1e293b; margin: 0; padding: 0; font-size: 12px; line-height: 1.5; }
  .header { background: #0f172a; color: #ffffff; padding: 28px 36px; display: flex; justify-content: space-between; align-items: center; }
  .brand { font-size: 11px; letter-spacing: 1.4px; text-transform: uppercase; color: #38bdf8; font-weight: 700; }
  .header h1 { margin: 4px 0 0; font-size: 22px; font-weight: 700; }
  .header-meta { text-align: right; font-size: 11px; color: #cbd5e1; }
  .container { padding: 24px 36px; }
  .disclaimer { background: #f8fafc; border-left: 3px solid #64748b; padding: 10px 14px; font-size: 10.5px; color: #475569; margin-bottom: 20px; }
  .score-banner { display: flex; gap: 16px; margin-bottom: 22px; }
  .score-main { flex: 1; background: #0f172a; color: #fff; border-radius: 8px; padding: 18px 20px; }
  .score-main .num { font-size: 34px; font-weight: 800; color: #38bdf8; line-height: 1.1; }
  .score-main .band { font-size: 13px; font-weight: 600; margin-top: 4px; }
  .score-main .sub { font-size: 10.5px; color: #94a3b8; margin-top: 4px; }
  .score-cards { flex: 2; display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
  .card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }
  .card .label { font-size: 10.5px; color: #64748b; text-transform: uppercase; font-weight: 600; }
  .card .val { font-size: 20px; font-weight: 700; color: #0f172a; margin-top: 4px; }
  h2 { font-size: 15px; color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 5px; margin: 22px 0 12px; break-after: avoid; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 11.5px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  tr { break-inside: avoid; }
  th { background: #f1f5f9; color: #334155; font-weight: 700; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 10px; font-weight: 700; text-transform: uppercase; }
  .badge.pass { background: #dcfce7; color: #166534; }
  .badge.fail { background: #fee2e2; color: #991b1b; }
  .badge.warn { background: #fef3c7; color: #92400e; }
  .p1 { color: #b91c1c; font-weight: 700; }
  .p2 { color: #b45309; font-weight: 700; }
  .p3 { color: #1d4ed8; font-weight: 700; }
  .screenshot { display: block; width: var(--shot-width, 85%); border: 1px solid #cbd5e1; border-radius: 6px; margin: 8px auto 0; }
  .keep-together { break-inside: avoid; }
  .footer { margin-top: 28px; padding-top: 10px; border-top: 1px solid #e2e8f0; font-size: 10px; color: #64748b; text-align: center; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">STALLIONi NET SOLUTIONS — AI Website Agent-Readiness</div>
      <h1>Technical Readiness Audit Report</h1>
    </div>
    <div class="header-meta">
      <div><strong>Target:</strong> ${esc(domain)}</div>
      <div><strong>Date:</strong> ${esc(timestamp)}</div>
      <div><strong>Package:</strong> Readiness Audit (Automated Baseline)</div>
    </div>
  </div>

  <div class="container">
    <div class="disclaimer">
      <strong>Assessment Note:</strong> This report reflects automated technical diagnostics across Discoverability (20), Content Understanding (20), and Accessibility &amp; Interaction (20). Workflow Completion (25) and Security &amp; Governance (15) require manual journey testing and stakeholder verification. This is a proprietary consulting assessment by STALLIONi NET SOLUTIONS, not a legal accessibility certification.
    </div>

    <div class="score-banner">
      <div class="score-main">
        <div class="num">${projectedPercent}%</div>
        <div class="band">${esc(readinessBand)}</div>
        <div class="sub">Automated Score: ${automatedTotal} / 60 pts</div>
      </div>
      <div class="score-cards">
        <div class="card">
          <div class="label">Discoverability</div>
          <div class="val">${discoverability} / 20</div>
        </div>
        <div class="card">
          <div class="label">Understanding</div>
          <div class="val">${understanding} / 20</div>
        </div>
        <div class="card">
          <div class="label">Accessibility</div>
          <div class="val">${accessibility} / 20</div>
        </div>
      </div>
    </div>

    <h2>1. Discoverability &amp; AI Crawler Access</h2>
    <table>
      <tr><th>Check</th><th>Status</th><th>Details</th></tr>
      <tr><td>HTTPS Security</td><td>${badge(isHttps)}</td><td>${esc(normalizedUrl)}</td></tr>
      <tr><td>robots.txt Accessible</td><td>${badge(robotsRes.ok)}</td><td>HTTP ${robotsRes.status || 'Error'}</td></tr>
      <tr><td>XML Sitemap (/sitemap.xml)</td><td>${badge(sitemapRes.ok)}</td><td>HTTP ${sitemapRes.status || 'Error'}</td></tr>
      <tr><td>AI Index (/llms.txt)</td><td>${badge(llmsRes.ok, 'Found', 'Missing')}</td><td>Optional machine-readable summary for AI agents</td></tr>
      <tr>
        <td>AI Search Bot Rules</td>
        <td>${badge(blockedBots.length === 0, 'Open', 'Restricted')}</td>
        <td>${blockedBots.length ? `Blocked: ${esc(blockedBots.join(', '))}` : 'No major AI search bots explicitly blocked in robots.txt'}</td>
      </tr>
    </table>

    <h2>2. Content Understanding &amp; Structured Data</h2>
    <table>
      <tr><th>Signal</th><th>Status</th><th>Observed Value</th></tr>
      <tr><td>Page Title</td><td>${badge(Boolean(pageTitle))}</td><td>${esc(pageTitle || 'Missing')}</td></tr>
      <tr><td>Meta Description</td><td>${badge(Boolean(metaDescription))}</td><td>${esc(metaDescription || 'Missing')}</td></tr>
      <tr><td>Primary Heading (H1)</td><td>${badge(h1Count === 1, 'Optimal', 'Review')}</td><td>${h1Count} H1 tag(s) found</td></tr>
      <tr><td>Canonical URL</td><td>${badge(Boolean(canonical), 'Present', 'Missing')}</td><td>${esc(canonical || 'Not specified')}</td></tr>
      <tr><td>Schema.org (JSON-LD)</td><td>${badge(schemas.length > 0 && !hasInvalidSchema)}</td><td>${schemas.length ? esc(schemas.join(', ')) : 'No structured data detected'}</td></tr>
    </table>

    <div class="keep-together">
    <h2>3. Accessibility &amp; Agent Interaction Controls</h2>
    <table>
      <tr><th>Interaction Metric</th><th>Count</th><th>Status</th></tr>
      <tr><td>Unlabeled Buttons / Controls</td><td>${unlabeledButtons}</td><td>${badge(unlabeledButtons === 0)}</td></tr>
      <tr><td>Form Inputs Missing Labels</td><td>${unlabeledInputs}</td><td>${badge(unlabeledInputs === 0)}</td></tr>
      <tr><td>Images Missing Alt Text</td><td>${imagesMissingAlt}</td><td>${badge(imagesMissingAlt === 0)}</td></tr>
      <tr><td>WCAG 2.1 AA Violations (axe-core)</td><td>${axeViolations.length}</td><td>${badge(axeViolations.length === 0)}</td></tr>
    </table>
    </div>

    ${
      axeViolations.length > 0
        ? `<table>
            <tr><th>Rule ID</th><th>Impact</th><th>Issue Description</th><th>Elements</th></tr>
            ${axeViolations
              .map(
                (v) => `<tr>
                  <td><code>${esc(v.id)}</code></td>
                  <td><span class="badge ${v.impact === 'critical' || v.impact === 'serious' ? 'fail' : 'warn'}">${esc(v.impact)}</span></td>
                  <td>${esc(v.help)}</td>
                  <td>${v.nodes}</td>
                </tr>`
              )
              .join('')}
          </table>`
        : ''
    }

    <h2>4. Prioritized Recommendations</h2>
    ${
      recommendations.length > 0
        ? `<table>
            <tr><th>Priority</th><th>Identified Issue</th><th>Recommended Action</th></tr>
            ${recommendations
              .map(
                (r) => `<tr>
                  <td class="${r.p.toLowerCase()}">${r.p}</td>
                  <td><strong>${esc(r.issue)}</strong></td>
                  <td>${esc(r.fix)}</td>
                </tr>`
              )
              .join('')}
          </table>`
        : '<p>No critical automated issues detected. Proceed to manual customer-journey and security testing.</p>'
    }

    <div class="keep-together">
    <h2>5. Visual Snapshot (Tested Viewport)</h2>
    ${
      screenshotBase64
        ? `<img class="screenshot" src="data:image/jpeg;base64,${screenshotBase64}" alt="Website Snapshot" />`
        : '<p>A screenshot could not be captured for this site. The other results in this report are not affected.</p>'
    }

    <div class="footer">
      Prepared by STALLIONi NET SOLUTIONS | AI Website Agent-Readiness Practice | Free Automated Baseline Report
    </div>
    </div>
  </div>
</body>
</html>`;

// Render formatted PDF
const pdfPath = path.resolve(`${safeName}-agent-readiness-report.pdf`);
const pdfPage = await browser.newPage();
await pdfPage.setContent(html, { waitUntil: 'networkidle' });
async function renderPdf(shotWidth) {
  await pdfPage.evaluate((w) => document.documentElement.style.setProperty('--shot-width', w), shotWidth);
  const buffer = await pdfPage.pdf({
    format: 'A4',
    printBackground: true,
    margin: { top: '12mm', bottom: '12mm', left: '0mm', right: '0mm' },
  });
  const pages = (buffer.toString('latin1').match(/\/Type\s*\/Page\b/g) || []).length;
  return { buffer, pages };
}

// If the screenshot doesn't fit on the current page it moves to the next one and leaves a gap.
// Shrink it only when that saves a page, and then only as much as needed.
let pdf = await renderPdf('85%');
if (screenshotBase64) {
  const smallest = await renderPdf('45%');
  if (smallest.pages < pdf.pages) {
    pdf = smallest;
    for (const width of ['70%', '57%']) {
      const attempt = await renderPdf(width);
      if (attempt.pages === smallest.pages) {
        pdf = attempt;
        break;
      }
    }
  }
}
fs.writeFileSync(pdfPath, pdf.buffer);

await browser.close();

console.log(`\nAudit complete!`);
console.log(`- Score: ${projectedPercent}% (${readinessBand})`);
console.log(`- JSON Evidence: ${jsonPath}`);
console.log(`- Client PDF:    ${pdfPath}\n`);
