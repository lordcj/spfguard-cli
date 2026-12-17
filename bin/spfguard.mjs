#!/usr/bin/env node
import dns from 'node:dns/promises';

const rawDomain = (process.argv[2] || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/^www\./, '');
if (!rawDomain || rawDomain === '-h' || rawDomain === '--help') {
  console.log('Usage: spfguard <domain>\nExample: spfguard acme.com\nLive web report & $19/mo drift monitor: https://spfguard.cloud.run');
  process.exit(rawDomain ? 0 : 1);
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
          return s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1).replace(/"\s+"/g, '') : s;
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

async function countSpf(domain, depth = 0, seen = new Set()) {
  if (depth > 8 || seen.has(domain)) return { lookups: 0, voidLookups: 0, records: [], error: null, tree: [] };
  seen.add(domain);
  const txts = await resolveTxt(domain);
  const spfs = txts.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (depth === 0 && spfs.length === 0) return { lookups: 0, voidLookups: 0, records: [], error: 'MISSING_SPF', tree: [] };
  if (depth === 0 && spfs.length > 1) return { lookups: 0, voidLookups: 0, records: spfs, error: 'DUPLICATE_SPF_PERMERROR', tree: [] };
  if (spfs.length === 0) return { lookups: 0, voidLookups: 1, records: [], error: 'VOID_LOOKUP', tree: [] };

  let lookups = 0;
  let voidLookups = 0;
  const tree = [];
  for (const tok of spfs[0].trim().split(/\s+/)) {
    const m = tok.match(/^[+\-~?]?(include|redirect|a|mx|ptr|exists)(?:(?::|=)(.+))?$/i);
    if (!m) continue;
    lookups += 1;
    const mech = m[1].toLowerCase();
    const target = (m[2] || '').split('/')[0];
    if ((mech === 'include' || mech === 'redirect') && target) {
      const sub = await countSpf(target, depth + 1, seen);
      lookups += sub.lookups;
      voidLookups += sub.voidLookups;
      tree.push({ depth: depth + 1, label: `${mech}:${target}`, lookups: 1 + sub.lookups });
      tree.push(...sub.tree);
    } else {
      tree.push({ depth: depth + 1, label: tok, lookups: 1 });
    }
  }
  const error = lookups > 10 ? 'EXCEEDS_10_LOOKUP_PERMERROR' : voidLookups > 2 ? 'VOID_LOOKUP_PERMERROR' : null;
  return { lookups, voidLookups, records: spfs, error, tree };
}

const spf = await countSpf(rawDomain);
const dmarcTxts = (await resolveTxt(`_dmarc.${rawDomain}`)).filter((r) => /^v=DMARC1(\s|;|$)/i.test(r.trim()));
const dmarc = dmarcTxts[0] || '';
const policyMatch = dmarc.match(/\bp=([a-z]+)/i);
const dmarcPolicy = policyMatch ? policyMatch[1].toLowerCase() : 'missing';

console.log(`\nSPFGuard Recursive DNS Audit — ${rawDomain}`);
console.log('------------------------------------------------------------');
console.log(`SPF Status  : ${spf.error || (spf.lookups >= 8 ? 'WARN_NEAR_LIMIT' : 'PASS')} (${spf.lookups}/10 lookups, ${spf.voidLookups} void)`);
console.log(`DMARC Policy: ${dmarcPolicy === 'missing' ? 'MISSING (CRITICAL)' : `p=${dmarcPolicy}`}`);
if (spf.tree.length > 0) {
  console.log('\nRecursive SPF Lookup Tree:');
  for (const n of spf.tree) {
    console.log(`${'  '.repeat(n.depth)}↳ ${n.label} (+${n.lookups})`);
  }
}
console.log(`\nFull interactive report & badge: https://spfguard.cloud.run/r/${rawDomain}`);
console.log('Need DFY SPF flattening ($99) or daily drift alerts ($19/mo)? https://spfguard.cloud.run/#pricing\n');

if (spf.error || dmarcPolicy === 'missing') {
  process.exit(1);
}
