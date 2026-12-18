#!/usr/bin/env node
import fs from 'node:fs';
import dns from 'node:dns/promises';

const args = process.argv.slice(2);
const failOnWarning = args.includes('--fail-on-warning');
const domainTokens = args
  .filter((a) => !a.startsWith('-'))
  .flatMap((a) => a.split(/[\s,;]+/))
  .map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/^www\./, ''))
  .filter((d) => d && d.includes('.'));
const domains = [...new Set(domainTokens)];

if (domains.length === 0 || args.includes('-h') || args.includes('--help')) {
  console.log('Usage: spfguard <domain> [domain2 ...] [--fail-on-warning]\nExample: spfguard acme.com client.io\nLive web report & $19/mo drift monitor: https://spfguard.cloud.run');
  process.exit(args.includes('-h') || args.includes('--help') ? 0 : 1);
}

async function resolveTxt(host) {
  try {
    const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=TXT`, {
      signal: AbortSignal.timeout(4000),
    });
    if (res.ok) {
      const j = await res.json();
      return (j.Answer || [])
        .filter((a) => a.type === 16)
        .map((a) => {
          const s = String(a.data || '').trim();
          const chunks = s.match(/"([^"\\]*(\\.[^"\\]*)*)"/g);
          if (chunks && chunks.length > 0) {
            return chunks.map((m) => m.slice(1, -1).replace(/\\"/g, '"')).join('');
          }
          return s.replace(/^"|"$/g, '');
        });
    }
  } catch {
    // fallback
  }
  try {
    return (await dns.resolveTxt(host)).map((c) => c.join(''));
  } catch {
    return [];
  }
}

async function countSpf(domain, depth = 0, ancestors = new Set(), memo = new Map()) {
  const key = domain.toLowerCase();
  if (depth > 8 || ancestors.has(key)) {
    return { lookups: 0, voidLookups: 0, records: [], error: null, tree: [] };
  }
  if (depth > 0 && memo.has(key)) {
    const c = memo.get(key);
    return { lookups: c.lookups, voidLookups: c.voidLookups, records: [], error: null, tree: [] };
  }
  const nextAncestors = new Set(ancestors);
  nextAncestors.add(key);

  const txts = await resolveTxt(key);
  const spfs = txts.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (depth === 0 && spfs.length === 0) return { lookups: 0, voidLookups: 0, records: [], error: 'MISSING_SPF', tree: [] };
  if (depth === 0 && spfs.length > 1) return { lookups: 0, voidLookups: 0, records: spfs, error: 'DUPLICATE_SPF_PERMERROR', tree: [] };
  if (spfs.length === 0) {
    memo.set(key, { lookups: 0, voidLookups: 1 });
    return { lookups: 0, voidLookups: 1, records: [], error: 'VOID_LOOKUP', tree: [] };
  }

  let lookups = 0;
  let voidLookups = 0;
  const tree = [];
  for (const tok of spfs[0].trim().split(/\s+/)) {
    const m = tok.match(/^[+\-~?]?(include|redirect|a|mx|ptr|exists)(?:(?::|=)(.+))?$/i);
    if (!m) continue;
    lookups += 1;
    const mech = m[1].toLowerCase();
    const target = (m[2] || '').split('/')[0].toLowerCase();
    if ((mech === 'include' || mech === 'redirect') && target) {
      const wasRedundant = memo.has(target);
      const sub = await countSpf(target, depth + 1, nextAncestors, memo);
      lookups += sub.lookups;
      voidLookups += sub.voidLookups;
      tree.push({ depth: depth + 1, label: `${mech}:${target}${wasRedundant ? ' [redundant]' : ''}`, lookups: 1 + sub.lookups });
      tree.push(...sub.tree);
    } else {
      tree.push({ depth: depth + 1, label: tok, lookups: 1 });
    }
  }
  memo.set(key, { lookups, voidLookups });
  const error = lookups > 10 ? 'EXCEEDS_10_LOOKUP_PERMERROR' : voidLookups > 2 ? 'VOID_LOOKUP_PERMERROR' : null;
  return { lookups, voidLookups, records: spfs, error, tree };
}

async function auditOne(domain) {
  const spf = await countSpf(domain);
  const dmarcTxts = (await resolveTxt(`_dmarc.${domain}`)).filter((r) => /^v=DMARC1(\s|;|$)/i.test(r.trim()));
  const dmarc = dmarcTxts[0] || '';
  const policyMatch = dmarc.match(/\bp=([a-z]+)/i);
  const dmarcPolicy = policyMatch ? policyMatch[1].toLowerCase() : 'missing';
  const spfStatus = spf.error || (spf.lookups >= 9 ? 'WARN_NEAR_LIMIT' : 'PASS');
  const reportUrl = `https://spfguard.cloud.run/r/${domain}`;
  const hasCritical = Boolean(spf.error || dmarcPolicy === 'missing');
  const hasWarning = spfStatus === 'WARN_NEAR_LIMIT' || dmarcPolicy === 'none';
  return { domain, spf, dmarc, dmarcPolicy, spfStatus, reportUrl, hasCritical, hasWarning };
}

const results = [];
for (const d of domains) {
  const res = await auditOne(d);
  results.push(res);
  console.log(`\nSPFGuard Recursive DNS Audit — ${res.domain}`);
  console.log('------------------------------------------------------------');
  console.log(`SPF Status  : ${res.spfStatus} (${res.spf.lookups}/10 lookups, ${res.spf.voidLookups} void)`);
  console.log(`DMARC Policy: ${res.dmarcPolicy === 'missing' ? 'MISSING (CRITICAL)' : `p=${res.dmarcPolicy}`}`);
  if (domains.length === 1 && res.spf.tree.length > 0) {
    console.log('\nRecursive SPF Lookup Tree:');
    for (const n of res.spf.tree) {
      console.log(`${'  '.repeat(n.depth)}↳ ${n.label} (+${n.lookups})`);
    }
  }
  console.log(`Live report : ${res.reportUrl}`);
}

const failedResults = results.filter((r) => r.hasCritical || (failOnWarning && r.hasWarning));
console.log('\nNeed DFY SPF flattening ($99) or multi-domain drift alerts ($19-$39/mo)? https://spfguard.cloud.run/#pricing\n');

const first = results[0];
if (process.env.GITHUB_OUTPUT && first) {
  const outLines = [
    `spf-lookups=${first.spf.lookups}`,
    `spf-status=${first.spfStatus}`,
    `dmarc-policy=${first.dmarcPolicy}`,
    `report-url=${first.reportUrl}`,
    `failed-count=${failedResults.length}`,
  ].join('\n') + '\n';
  fs.appendFileSync(process.env.GITHUB_OUTPUT, outLines);
}

if (process.env.GITHUB_STEP_SUMMARY) {
  const overallBadge = failedResults.length > 0 ? '🔴 FAIL' : results.some((r) => r.hasWarning) ? '🟡 WARN' : '🟢 PASS';
  const rows = results.map((r) => {
    const icon = r.hasCritical ? '🔴' : r.hasWarning ? '🟡' : '🟢';
    return `| ${icon} \`${r.domain}\` | \`${r.spfStatus}\` (${r.spf.lookups}/10) | \`${r.dmarcPolicy}\` | [Live Report](${r.reportUrl}) |`;
  });
  const summary = [
    `### ${overallBadge} SPFGuard DNS Audit (${results.length} ${results.length === 1 ? 'domain' : 'domains'})`,
    '',
    '| Domain | SPF (RFC 7208) | DMARC | Report |',
    '| --- | --- | --- | --- |',
    ...rows,
    failedResults.length > 0
      ? `\n> ⚠️ **Action required:** ${failedResults.length} domain(s) need attention before invoices or sales emails hit Spam. Need a verified 24-hour copy-paste DNS diff + 90-day drift watch? [SPFGuard $99 DFY Remediation Pack](https://spfguard.cloud.run/#pricing).`
      : '',
    '',
  ].join('\n');
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
}

if (failedResults.length > 0) {
  process.exit(1);
}
