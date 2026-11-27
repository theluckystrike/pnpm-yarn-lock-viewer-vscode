'use strict';
// Offline zero-cloud parser and static auditor for pnpm-lock.yaml, yarn.lock (v1 & Berry) and bun.lock.

function stripQuotes(s) {
  const t = String(s || '').trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

function splitPkgKey(rawKey) {
  let k = stripQuotes(rawKey).replace(/:\s*$/, '').trim();
  if (k.startsWith('/')) k = k.slice(1);
  // Strip peer dependency suffix like (react@18.2.0) or _react@18.2.0
  const parenIdx = k.indexOf('(');
  const base = parenIdx > 0 ? k.slice(0, parenIdx) : k;
  // Find last @ that is not at index 0
  const at = base.lastIndexOf('@');
  if (at > 0) {
    const name = base.slice(0, at);
    let version = base.slice(at + 1);
    const under = version.indexOf('_');
    if (under > 0) version = version.slice(0, under);
    return { name, version };
  }
  return { name: base, version: '' };
}

function hostFromUrl(url) {
  if (!url) return 'default (registry.npmjs.org)';
  const s = String(url).trim();
  if (/^workspace:/i.test(s) || /^link:/i.test(s)) return 'workspace';
  if (/^file:/i.test(s)) return 'file:';
  if (/^(git\+|git:\/\/|github:|ssh:\/\/)/i.test(s)) return 'git';
  const m = s.match(/^(https?):\/\/([^/\s]+)/i);
  if (m) return `${m[1].toLowerCase()}://${m[2].toLowerCase()}`;
  return s.slice(0, 60);
}

function detectIntegrityAlg(hash) {
  if (!hash) return 'missing';
  const s = String(hash).trim();
  if (/^sha512-/i.test(s)) return 'sha512';
  if (/^sha384-/i.test(s)) return 'sha384';
  if (/^sha256-/i.test(s)) return 'sha256';
  if (/^sha1-/i.test(s)) return 'sha1';
  if (/^[0-9a-f]{40,}$/i.test(s)) return 'hex';
  return 'other';
}

function parsePnpmLock(text) {
  const lines = text.split(/\r?\n/);
  let lockVersion = 'unknown';
  const packages = [];
  const workspaces = [];
  const depEdges = new Map();
  let topSection = '';
  let currentImporter = null;
  let importerSub = '';
  let currentPkg = null;
  let inPkgDeps = false;
  let currentSnap = null;
  let inSnapDeps = false;

  const pkgMap = new Map();

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    if (!raw.trim() || raw.trim().startsWith('#')) continue;
    const indent = raw.search(/\S/);
    const trimmed = raw.trim();

    if (indent === 0) {
      const m = trimmed.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
      if (m) {
        topSection = m[1];
        currentImporter = null;
        currentPkg = null;
        currentSnap = null;
        inPkgDeps = false;
        inSnapDeps = false;
        if (m[1] === 'lockfileVersion' && m[2]) {
          lockVersion = stripQuotes(m[2]);
        }
      }
      continue;
    }

    if (topSection === 'importers') {
      if (indent === 2 && trimmed.endsWith(':')) {
        const impName = stripQuotes(trimmed.slice(0, -1));
        currentImporter = {
          name: impName,
          line: lineNo,
          deps: [],
          devDeps: [],
          workspaceLinks: [],
          rawLines: [raw],
        };
        workspaces.push(currentImporter);
        importerSub = '';
      } else if (currentImporter) {
        currentImporter.rawLines.push(raw);
        if (indent === 4 && trimmed.endsWith(':')) {
          importerSub = stripQuotes(trimmed.slice(0, -1));
        } else if (indent === 6) {
          const dm = trimmed.match(/^(['"]?[^:'"]+['"]?):\s*(.*)$/);
          if (dm) {
            const depName = stripQuotes(dm[1]);
            const val = stripQuotes(dm[2]);
            if (importerSub === 'devDependencies') currentImporter.devDeps.push(depName);
            else if (importerSub === 'dependencies' || importerSub === 'optionalDependencies') currentImporter.deps.push(depName);
            if (/^workspace:|^link:/i.test(val)) {
              currentImporter.workspaceLinks.push(`${depName} -> ${val}`);
            }
          }
        } else if (indent === 8) {
          const vm = trimmed.match(/^version:\s*(.+)$/);
          if (vm && /^workspace:|^link:/i.test(stripQuotes(vm[1]))) {
            const prevDep = currentImporter.deps[currentImporter.deps.length - 1] || currentImporter.devDeps[currentImporter.devDeps.length - 1] || 'pkg';
            currentImporter.workspaceLinks.push(`${prevDep} -> ${stripQuotes(vm[1])}`);
          }
        }
      }
      continue;
    }

    if (topSection === 'packages') {
      if (indent === 2 && trimmed.endsWith(':')) {
        const keyStr = trimmed.slice(0, -1);
        const { name, version } = splitPkgKey(keyStr);
        currentPkg = {
          key: stripQuotes(keyStr),
          name,
          version: version || '0.0.0',
          line: lineNo,
          resolved: '',
          integrity: '',
          deps: [],
          rawLines: [raw],
        };
        packages.push(currentPkg);
        pkgMap.set(`${name}@${currentPkg.version}`, currentPkg);
        inPkgDeps = false;
      } else if (currentPkg) {
        currentPkg.rawLines.push(raw);
        if (indent === 4) {
          inPkgDeps = /^(dependencies|optionalDependencies|peerDependencies):/.test(trimmed);
          const im = trimmed.match(/integrity:\s*([^\s,}]+)/);
          if (im) currentPkg.integrity = stripQuotes(im[1]);
          const tm = trimmed.match(/tarball:\s*([^\s,}]+)/);
          if (tm) currentPkg.resolved = stripQuotes(tm[1]);
          const rm = trimmed.match(/registry:\s*([^\s,}]+)/);
          if (rm && !currentPkg.resolved) currentPkg.resolved = stripQuotes(rm[1]);
          const dm = trimmed.match(/directory:\s*([^\s,}]+)/);
          if (dm && !currentPkg.resolved) currentPkg.resolved = `file:${stripQuotes(dm[1])}`;
        } else if (indent >= 6) {
          if (inPkgDeps) {
            const depM = trimmed.match(/^(['"]?[^:'"]+['"]?):\s*(.+)$/);
            if (depM) {
              const dName = stripQuotes(depM[1]);
              currentPkg.deps.push(dName);
            }
          } else {
            const im = trimmed.match(/^integrity:\s*(.+)$/);
            if (im) currentPkg.integrity = stripQuotes(im[1]);
            const tm = trimmed.match(/^tarball:\s*(.+)$/);
            if (tm) currentPkg.resolved = stripQuotes(tm[1]);
          }
        }
      }
      continue;
    }

    if (topSection === 'snapshots') {
      if (indent === 2 && trimmed.endsWith(':')) {
        const { name, version } = splitPkgKey(trimmed.slice(0, -1));
        currentSnap = `${name}@${version}`;
        if (!depEdges.has(currentSnap)) depEdges.set(currentSnap, []);
        inSnapDeps = false;
      } else if (currentSnap) {
        if (indent === 4) {
          inSnapDeps = /^(dependencies|optionalDependencies):/.test(trimmed);
        } else if (indent >= 6 && inSnapDeps) {
          const dm = trimmed.match(/^(['"]?[^:'"]+['"]?):\s*(.+)$/);
          if (dm) {
            const dName = stripQuotes(dm[1]);
            const dVer = stripQuotes(dm[2]).split('(')[0];
            depEdges.get(currentSnap).push(`${dName}@${dVer}`);
            const pObj = pkgMap.get(currentSnap);
            if (pObj && !pObj.deps.includes(dName)) pObj.deps.push(dName);
          }
        }
      }
    }
  }

  for (const p of packages) {
    if (!depEdges.has(`${p.name}@${p.version}`) && p.deps.length) {
      depEdges.set(`${p.name}@${p.version}`, p.deps.slice());
    }
  }

  return {
    format: 'pnpm',
    lockVersion,
    packages,
    workspaces,
    depEdges,
  };
}

function parseYarnLock(text) {
  const lines = text.split(/\r?\n/);
  const isBerry = /__metadata:/.test(text);
  let lockVersion = isBerry ? 'berry' : 'v1';
  const verMatch = text.match(/^\s*version:\s*(\d+)/m);
  if (isBerry && verMatch) lockVersion = `berry-v${verMatch[1]}`;

  const packages = [];
  const workspaces = [];
  const depEdges = new Map();

  let current = null;
  let inDeps = false;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = raw.search(/\S/);

    if (indent === 0 && trimmed.endsWith(':')) {
      const header = trimmed.slice(0, -1);
      if (header === '__metadata') {
        current = null;
        continue;
      }
      const firstSpec = header.split(',')[0].trim();
      const cleaned = stripQuotes(firstSpec);
      const { name } = splitPkgKey(cleaned);
      current = {
        key: cleaned,
        name: name || cleaned,
        version: '',
        line: lineNo,
        resolved: '',
        integrity: '',
        deps: [],
        rawLines: [raw],
      };
      packages.push(current);
      inDeps = false;
      continue;
    }

    if (!current) continue;
    current.rawLines.push(raw);

    if (indent === 2) {
      inDeps = /^(dependencies|optionalDependencies):?/.test(trimmed);
      if (inDeps) continue;
      // v1: version "1.2.3"  |  berry: version: 1.2.3
      const vm = trimmed.match(/^version:?\s+(.+)$/);
      if (vm) { current.version = stripQuotes(vm[1]); continue; }
      const rm = trimmed.match(/^(?:resolved|resolution):?\s+(.+)$/);
      if (rm) {
        const val = stripQuotes(rm[1]);
        current.resolved = val;
        if (/workspace:/i.test(val)) {
          workspaces.push({
            name: current.name,
            line: current.line,
            deps: current.deps,
            devDeps: [],
            workspaceLinks: [val],
            rawLines: current.rawLines,
          });
        }
        continue;
      }
      const im = trimmed.match(/^(?:integrity|checksum):?\s+(.+)$/);
      if (im) { current.integrity = stripQuotes(im[1]); continue; }
    } else if (indent >= 4 && inDeps) {
      const dm = trimmed.match(/^(['"]?[^:'"\s]+['"]?):?\s+(.+)$/);
      if (dm) current.deps.push(stripQuotes(dm[1]));
    }
  }

  for (const p of packages) {
    if (!p.version) {
      const sp = splitPkgKey(p.key);
      p.version = sp.version || '0.0.0';
    }
    depEdges.set(`${p.name}@${p.version}`, p.deps.slice());
  }

  return {
    format: 'Yarn',
    lockVersion,
    packages,
    workspaces,
    depEdges,
  };
}

function stripJsonc(text) {
  // Remove // and /* */ comments outside strings and strip trailing commas
  let out = '';
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const next = text[i + 1];
    if (inStr) {
      out += ch;
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      out += '\n';
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function parseBunLock(text) {
  let obj;
  try {
    obj = JSON.parse(stripJsonc(text));
  } catch (e) {
    throw new Error(`Invalid bun.lock JSONC: ${e.message}`);
  }
  const lockVersion = obj.lockfileVersion != null ? String(obj.lockfileVersion) : '0';
  const packages = [];
  const workspaces = [];
  const depEdges = new Map();
  const lines = text.split(/\r?\n/);

  const findLine = (needle) => {
    const idx = lines.findIndex((l) => l.includes(`"${needle}"`));
    return idx >= 0 ? idx + 1 : 1;
  };

  if (obj.workspaces && typeof obj.workspaces === 'object') {
    for (const [wsPath, wsCfg] of Object.entries(obj.workspaces)) {
      const deps = wsCfg && wsCfg.dependencies ? Object.keys(wsCfg.dependencies) : [];
      const devDeps = wsCfg && wsCfg.devDependencies ? Object.keys(wsCfg.devDependencies) : [];
      const links = [];
      for (const [k, v] of Object.entries(wsCfg.dependencies || {})) {
        if (/^workspace:/i.test(String(v))) links.push(`${k} -> ${v}`);
      }
      workspaces.push({
        name: (wsCfg && wsCfg.name) || wsPath || '.',
        line: findLine(wsPath || 'workspaces'),
        deps,
        devDeps,
        workspaceLinks: links,
        rawLines: [JSON.stringify(wsCfg, null, 2)],
      });
    }
  }

  if (obj.packages && typeof obj.packages === 'object') {
    for (const [key, tuple] of Object.entries(obj.packages)) {
      if (!Array.isArray(tuple) || !tuple.length) continue;
      const spec = String(tuple[0] || key);
      const { name, version } = splitPkgKey(spec);
      const resolved = typeof tuple[1] === 'string' ? tuple[1] : '';
      const meta = tuple[2] && typeof tuple[2] === 'object' ? tuple[2] : {};
      const integrity = typeof tuple[3] === 'string' ? tuple[3] : (meta.integrity || '');
      const deps = meta.dependencies ? Object.keys(meta.dependencies) : [];
      packages.push({
        key,
        name: name || key,
        version: version || '0.0.0',
        line: findLine(key),
        resolved,
        integrity,
        deps,
        rawLines: [JSON.stringify(tuple, null, 2)],
      });
      depEdges.set(`${name || key}@${version || '0.0.0'}`, deps);
    }
  }

  return {
    format: 'Bun',
    lockVersion,
    packages,
    workspaces,
    depEdges,
  };
}

function computeMaxDepth(workspaces, packages, depEdges) {
  // BFS depth from workspace direct deps or top-level packages
  const byName = new Map();
  for (const p of packages) {
    if (!byName.has(p.name)) byName.set(p.name, []);
    byName.get(p.name).push(`${p.name}@${p.version}`);
  }
  const roots = new Set();
  for (const w of workspaces) {
    for (const d of w.deps.concat(w.devDeps || [])) {
      for (const k of (byName.get(d) || [])) roots.add(k);
    }
  }
  if (!roots.size) {
    for (const p of packages.slice(0, 50)) roots.add(`${p.name}@${p.version}`);
  }
  let maxDepth = packages.length ? 1 : 0;
  const visited = new Set();
  const queue = [];
  for (const r of roots) {
    visited.add(r);
    queue.push([r, 1]);
  }
  while (queue.length) {
    const [cur, depth] = queue.shift();
    if (depth > maxDepth) maxDepth = depth;
    if (depth >= 25) continue;
    const nexts = depEdges.get(cur) || [];
    for (const n of nexts) {
      const targets = depEdges.has(n) ? [n] : (byName.get(n) || []);
      for (const t of targets) {
        if (!visited.has(t)) {
          visited.add(t);
          queue.push([t, depth + 1]);
        }
      }
    }
  }
  return maxDepth;
}

function parseLockfile(bufOrText, fileName = 'pnpm-lock.yaml') {
  const text = Buffer.isBuffer(bufOrText) ? bufOrText.toString('utf8') : String(bufOrText || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const lower = String(fileName || '').toLowerCase();

  let rawParsed;
  if (lower.endsWith('bun.lock') || text.trimStart().startsWith('{')) {
    rawParsed = parseBunLock(text);
  } else if (lower.endsWith('yarn.lock') || /# yarn lockfile v1|__metadata:/i.test(text.slice(0, 400))) {
    rawParsed = parseYarnLock(text);
  } else {
    rawParsed = parsePnpmLock(text);
  }

  // Group versions by package name for duplicate detection
  const versionsByName = new Map();
  for (const p of rawParsed.packages) {
    if (!versionsByName.has(p.name)) versionsByName.set(p.name, new Set());
    versionsByName.get(p.name).add(p.version);
  }

  const duplicates = [];
  const dupSet = new Set();
  for (const [name, verSet] of versionsByName.entries()) {
    if (verSet.size > 1) {
      dupSet.add(name);
      const versions = Array.from(verSet).sort();
      const firstPkg = rawParsed.packages.find((x) => x.name === name);
      duplicates.push({
        name,
        count: versions.length,
        versions,
        line: firstPkg ? firstPkg.line : 1,
      });
    }
  }
  duplicates.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  // Registry summary & findings
  const registryCounts = new Map();
  const findings = [];
  const rows = [];

  for (let i = 0; i < rawParsed.packages.length; i += 1) {
    const p = rawParsed.packages[i];
    const regHost = hostFromUrl(p.resolved);
    const alg = detectIntegrityAlg(p.integrity);
    const isWorkspace = regHost === 'workspace' || /^workspace:|^link:/i.test(p.version);
    const isDup = dupSet.has(p.name);

    const regEntry = registryCounts.get(regHost) || { registry: regHost, count: 0, missingIntegrity: 0, insecureHttp: 0 };
    regEntry.count += 1;
    if (!isWorkspace && alg === 'missing') regEntry.missingIntegrity += 1;
    if (/^http:\/\//i.test(p.resolved)) regEntry.insecureHttp += 1;
    registryCounts.set(regHost, regEntry);

    const rowFindings = [];
    const addFind = (severity, category, rule, message) => {
      const f = { severity, category, rule, line: p.line, target: `${p.name}@${p.version}`, message };
      rowFindings.push(f);
      findings.push(f);
    };

    if (/^http:\/\//i.test(p.resolved)) {
      addFind('error', 'registry', 'insecure-http-registry', `Package resolved over plain HTTP (${p.resolved}). Use HTTPS to prevent MITM tampering.`);
    }
    if (!isWorkspace && alg === 'missing') {
      addFind('warning', 'integrity', 'missing-integrity-hash', 'Resolved package has no SHA-512 integrity hash recorded in lockfile.');
    } else if (alg === 'sha1') {
      addFind('warning', 'integrity', 'weak-sha1-integrity', 'Package uses legacy SHA-1 integrity hash instead of SHA-512.');
    }
    if (regHost === 'git' || regHost === 'file:') {
      addFind('warning', 'registry', 'non-registry-resolution', `Package resolves from ${regHost} source (${p.resolved}) instead of an immutable registry tarball.`);
    } else if (
      !isWorkspace
      && regHost !== 'default (registry.npmjs.org)'
      && !/^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)$/i.test(regHost)
      && !/^http:\/\//i.test(p.resolved)
    ) {
      addFind('warning', 'registry', 'custom-registry-host', `Package resolves from non-default registry host: ${regHost}.`);
    }
    if (isDup) {
      const vers = Array.from(versionsByName.get(p.name)).sort().join(', ');
      addFind('warning', 'duplicates', 'duplicate-package-version', `Package "${p.name}" is resolved to ${versionsByName.get(p.name).size} versions (${vers}).`);
    }

    const errCount = rowFindings.filter((x) => x.severity === 'error').length;
    const warnCount = rowFindings.filter((x) => x.severity === 'warning').length;
    const badge = isDup ? `dup x${versionsByName.get(p.name).size}` : (isWorkspace ? 'workspace' : alg);
    const risk = errCount > 0 ? `${errCount} error(s)` : (warnCount > 0 ? `${warnCount} warning(s)` : 'ok');

    rows.push({
      index: i + 1,
      line: p.line,
      name: p.name,
      version: p.version,
      kind: isWorkspace ? 'workspace' : 'package',
      registry: regHost,
      integrity: alg,
      badge,
      risk,
      isDuplicate: isDup,
      errorCount: errCount,
      warningCount: warnCount,
      raw: p.rawLines.join('\n'),
      findings: rowFindings,
      attrs: [
        { key: 'Package', value: p.name },
        { key: 'Version', value: p.version },
        { key: 'Registry / Source', value: p.resolved || 'default (registry.npmjs.org)' },
        { key: 'Integrity', value: p.integrity || '(none)' },
        { key: 'Hash Algorithm', value: alg },
        { key: 'Dependencies', value: p.deps.length ? p.deps.join(', ') : '(none)' },
        { key: 'Duplicate Versions', value: isDup ? Array.from(versionsByName.get(p.name)).sort().join(', ') : 'No (unique)' },
      ],
    });
  }

  const registries = Array.from(registryCounts.values()).sort((a, b) => b.count - a.count);
  const maxDepth = computeMaxDepth(rawParsed.workspaces, rawParsed.packages, rawParsed.depEdges);
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format: rawParsed.format,
      lockVersion: rawParsed.lockVersion,
      fileName,
    },
    totalLines,
    packages: rawParsed.packages,
    duplicates,
    workspaces: rawParsed.workspaces.map((w) => ({
      name: w.name,
      line: w.line,
      depCount: w.deps.length,
      devDepCount: (w.devDeps || []).length,
      workspaceLinks: w.workspaceLinks || [],
    })),
    registries,
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      packageCount: rawParsed.packages.length,
      duplicateCount: duplicates.length,
      workspaceCount: rawParsed.workspaces.length,
      registryCount: registries.length,
      maxDepth,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Lockfile Integrity & Duplicate Audit', ''];
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    out.push(`## ${fileName}`);
    out.push('');
    out.push(`- **Format:** ${parsed.meta.format} (lockfile v${parsed.meta.lockVersion})`);
    out.push(`- **Resolved Packages:** ${s.packageCount}`);
    out.push(`- **Duplicate Packages:** ${s.duplicateCount}`);
    out.push(`- **Workspaces / Importers:** ${s.workspaceCount}`);
    out.push(`- **Max Dependency Depth:** ${s.maxDepth}`);
    out.push(`- **Findings:** ${s.findingErrors} error(s), ${s.findingWarnings} warning(s)`);
    out.push('');
    if (parsed.duplicates.length) {
      out.push('### Duplicate Package Versions');
      out.push('');
      out.push('| Package | Copies | Versions |');
      out.push('| --- | ---: | --- |');
      for (const d of parsed.duplicates) {
        out.push(`| \`${d.name}\` | ${d.count} | ${d.versions.join(', ')} |`);
      }
      out.push('');
    }
    if (parsed.findings.length) {
      out.push('### Findings');
      out.push('');
      out.push('| Severity | Rule | Line | Target | Message |');
      out.push('| --- | --- | ---: | --- | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const toMap = (p) => {
    const m = new Map();
    for (const pkg of p.packages) {
      if (!m.has(pkg.name)) m.set(pkg.name, new Set());
      m.get(pkg.name).add(pkg.version);
    }
    return m;
  };
  const lm = toMap(leftParsed);
  const rm = toMap(rightParsed);
  const allNames = Array.from(new Set([...lm.keys(), ...rm.keys()])).sort();
  const added = [];
  const removed = [];
  const changed = [];

  for (const name of allNames) {
    const lv = lm.has(name) ? Array.from(lm.get(name)).sort().join(', ') : null;
    const rv = rm.has(name) ? Array.from(rm.get(name)).sort().join(', ') : null;
    if (!lv && rv) added.push({ name, version: rv });
    else if (lv && !rv) removed.push({ name, version: lv });
    else if (lv !== rv) changed.push({ name, left: lv, right: rv });
  }

  const out = [
    `# Lockfile Diff: ${leftName} vs ${rightName}`,
    '',
    `- **${leftName}:** ${leftParsed.stats.packageCount} packages, ${leftParsed.stats.duplicateCount} duplicates, ${leftParsed.stats.findingErrors} errors`,
    `- **${rightName}:** ${rightParsed.stats.packageCount} packages, ${rightParsed.stats.duplicateCount} duplicates, ${rightParsed.stats.findingErrors} errors`,
    `- **Changes:** +${added.length} added, -${removed.length} removed, ~${changed.length} version changes`,
    '',
  ];
  if (changed.length) {
    out.push('## Version Changes', '', '| Package | Baseline | Target |', '| --- | --- | --- |');
    for (const c of changed) out.push(`| \`${c.name}\` | ${c.left} | ${c.right} |`);
    out.push('');
  }
  if (added.length) {
    out.push('## Added Packages', '', '| Package | Version |', '| --- | --- |');
    for (const a of added) out.push(`| \`${a.name}\` | ${a.version} |`);
    out.push('');
  }
  if (removed.length) {
    out.push('## Removed Packages', '', '| Package | Version |', '| --- | --- |');
    for (const r of removed) out.push(`| \`${r.name}\` | ${r.version} |`);
    out.push('');
  }
  return out.join('\n');
}

function csvEsc(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,package,version,registry,integrity_alg,duplicate,errors,warnings'];
  for (const r of parsed.rows) {
    lines.push([
      r.line,
      csvEsc(r.name),
      csvEsc(r.version),
      csvEsc(r.registry),
      csvEsc(r.integrity),
      r.isDuplicate ? 'yes' : 'no',
      r.errorCount,
      r.warningCount,
    ].join(','));
  }
  return `${lines.join('\n')}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Package Inventory: ${fileName}`,
    '',
    `Format: ${parsed.meta.format} (v${parsed.meta.lockVersion}) | Packages: ${parsed.stats.packageCount} | Duplicates: ${parsed.stats.duplicateCount}`,
    '',
    '| Line | Package | Version | Registry | Integrity | Duplicate |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | \`${r.name}\` | \`${r.version}\` | ${r.registry} | ${r.integrity} | ${r.isDuplicate ? 'Yes' : 'No'} |`);
  }
  out.push('');
  return out.join('\n');
}

module.exports = {
  parseLockfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
