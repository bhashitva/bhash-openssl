// Use the browser's Indic text shaping for both prose and Bhash source code.
const { readFile, mkdir } = require('node:fs/promises');
const { marked } = require('marked');
const { chromium } = require('playwright');

const styles = `
  body {
    margin: 0;
    color: #182e40;
    font: 10.8pt/1.54 "Noto Sans Devanagari", "Nirmala UI", sans-serif;
  }
  h1, h2, h3 { break-after: avoid; line-height: 1.35; color: #123d57; }
  h1 { margin: 0 0 12pt; font-size: 23pt; }
  h2 { margin: 16pt 0 7pt; font-size: 16pt; border-bottom: 1pt solid #9fccc7; }
  h3 { margin: 11pt 0 4pt; font-size: 13pt; color: #006762; }
  p, li { orphans: 2; widows: 2; }
  p, ul, ol { margin: 5pt 0; }
  li { margin-bottom: 3pt; }
  a { color: #005b7d; text-decoration: underline; text-underline-offset: 2pt; }
  code {
    font-family: "DejaVu Sans Mono", Consolas, monospace, "Noto Sans Devanagari", "Nirmala UI";
    font-size: 9.2pt;
    overflow-wrap: anywhere;
  }
  pre, .entry, tr { break-inside: avoid; }
  pre {
    color: #102e48;
    background: #f1f5f8;
    border-left: 2.5pt solid #428b91;
    margin: 7pt 0;
    padding: 7pt 9pt;
    white-space: pre-wrap;
    line-height: 1.45;
  }
  pre code { font-size: 8.9pt; }
  pre.long { break-inside: auto; orphans: 4; widows: 4; }
  p:has(+ pre), h3:has(+ p + pre) { break-after: avoid; }
  p code:not(.signature), td code { display: inline-block; max-width: 100%; }
  body.cli { font-size: 10.6pt; line-height: 1.48; }
  .cli h2 { margin: 12pt 0 5pt; }
  .cli p, .cli ol, .cli ul { margin: 4pt 0; }
  code.language-bhash, .signature {
    font-family: "Noto Sans Devanagari", "Nirmala UI", "DejaVu Sans Mono", monospace;
    font-size: 10pt;
  }
  .entry { padding: 1pt 0 5pt; border-bottom: 0.5pt solid #d4e2e6; }
  .entry h3 { margin-top: 7pt; }
  .entry p { margin: 3pt 0; }
  .signature { display: block; background: #eff6f6; padding: 3pt 6pt; }
  .entry p:last-child { font-size: 9pt; color: #455d6d; }
  table { width: 100%; border-collapse: collapse; margin: 8pt 0; font-size: 10pt; }
  th, td { text-align: left; vertical-align: top; padding: 4pt 6pt; border-bottom: 0.5pt solid #c4d5df; }
  th { color: #fff; background: #174659; }
  tr:nth-child(even) { background: #f5f8fa; }
`;

async function render(browser, name) {
  const markdown = await readFile(name + '.md', 'utf8');
  const page = await browser.newPage();
  await page.route('**/*', route => route.abort());
  await page.setContent(`<!doctype html><html lang="hi"><head>
    <meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <style>${styles}</style></head>
    <body class="${name === 'CLI-HI' ? 'cli' : 'api'}">${marked.parse(markdown)}</body></html>`);
  const title = await page.evaluate(({ root, revision, releaseTag }) => {
    for (const block of document.querySelectorAll('pre')) {
      if (block.textContent.split('\n').length > 30) block.classList.add('long');
    }
    // Keep each API signature, its contract and the source link on one page.
    for (const heading of document.querySelectorAll('h3')) {
      const signature = heading.nextElementSibling?.querySelector('code');
      if (!signature?.textContent.startsWith('फलन ')) continue;
      signature.classList.add('signature');
      const entry = document.createElement('section');
      entry.className = 'entry';
      heading.before(entry);
      entry.append(heading);
      while (entry.nextElementSibling?.tagName === 'P') {
        entry.append(entry.nextElementSibling);
      }
    }
    for (const link of document.querySelectorAll('a[href]')) {
      const href = link.getAttribute('href');
      if (href.startsWith('#')) {
        if (!document.getElementById(href.slice(1))) throw Error('Missing anchor ' + href);
      } else if (href.endsWith('-HI.md') && releaseTag) {
        link.href = root + '/releases/download/' + encodeURIComponent(releaseTag) + '/' + href.replace('.md', '.pdf');
      } else if (!href.startsWith('https://')) {
        link.href = root + '/blob/' + revision + '/' + href;
      }
    }
    document.title = document.querySelector('h1').textContent;
    return document.title;
  }, {
    root: 'https://github.com/bhashitva/bhash-openssl',
    revision: process.env.GITHUB_SHA || 'main',
    releaseTag: process.env.RELEASE_TAG
  });
  await page.evaluate(() => document.fonts.ready);
  const banner = 'width:100%;margin:0 18mm;color:#456173;font:9pt Arial,sans-serif;display:flex;justify-content:space-between';
  await page.pdf({
    path: 'output/pdf/' + name + '.pdf',
    format: 'A4', printBackground: true, outline: true, tagged: true,
    margin: { top: '21mm', bottom: '20mm', left: '18mm', right: '18mm' },
    displayHeaderFooter: true,
    headerTemplate: `<div style="${banner}"><b>BhashOpenSSL</b><span>${name}</span></div>`,
    footerTemplate: `<div style="${banner}"><span>${title}</span>
      <span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>`
  });
  await page.close();
}

async function main() {
  await mkdir('output/pdf', { recursive: true });
  const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN });
  try {
    for (const name of ['CLI-HI', 'API-HI']) {
      await render(browser, name);
    }
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
