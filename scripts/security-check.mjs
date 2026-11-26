import { readdir, readFile } from "node:fs/promises";
import path from "node:path";

const ROOT_DIR = path.resolve(new URL("..", import.meta.url).pathname);
const SRC_DIR = path.join(ROOT_DIR, "src");
const MIGRATIONS_DIR = path.join(ROOT_DIR, "migrations");

const FORBIDDEN_SRC_PATTERNS = [
  { name: "console output", regex: /\bconsole\.(log|info|debug|warn|error)\s*\(/g },
  { name: "dynamic eval", regex: /\beval\s*\(/g },
  { name: "dynamic Function constructor", regex: /\bnew\s+Function\s*\(/g },
  { name: "PEM private key material", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: "AWS access key literal", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "service-account private_key JSON", regex: /"private_key"\s*:/g },
  { name: "hardcoded Glasshouse bearer credential", regex: /["'`](?:gh|ghs)_[A-Za-z0-9_-]{40,}["'`]/g },
];

async function collectFiles(dir, extension) {
  const entries = await readdir(dir, { withFileTypes: true });
  const results = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...(await collectFiles(fullPath, extension)));
    } else if (entry.isFile() && entry.name.endsWith(extension)) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

async function checkSourceFiles() {
  const failures = [];
  const files = [
    ...(await collectFiles(SRC_DIR, ".ts")),
    ...(await collectFiles(SRC_DIR, ".js")),
    ...(await collectFiles(SRC_DIR, ".mjs")),
  ];

  for (const filePath of files) {
    const relPath = path.relative(ROOT_DIR, filePath);
    const content = await readFile(filePath, "utf8");
    for (const rule of FORBIDDEN_SRC_PATTERNS) {
      rule.regex.lastIndex = 0;
      if (rule.regex.test(content)) {
        failures.push(`${relPath}: forbidden pattern detected (${rule.name})`);
      }
    }
  }
  return failures;
}

async function checkMigrations() {
  const failures = [];
  const sqlFiles = await collectFiles(MIGRATIONS_DIR, ".sql");
  if (sqlFiles.length === 0) {
    return ["migrations/: no SQL migrations found"];
  }

  let combinedSql = "";
  for (const filePath of sqlFiles) {
    const relPath = path.relative(ROOT_DIR, filePath);
    const content = await readFile(filePath, "utf8");
    combinedSql += `\n-- ${relPath}\n${content}\n`;

    if (/\b(?:CREATE|ALTER)\s+ROLE\s+glasshouse_(?:app|authenticator)\b[^\n;]*\b(?:SUPERUSER|BYPASSRLS)\b/i.test(content)) {
      failures.push(`${relPath}: runtime role must not be SUPERUSER or BYPASSRLS`);
    }
  }

  const createdTables = new Set();
  for (const match of combinedSql.matchAll(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][A-Za-z0-9_]*)/gi)) {
    const tableName = match[1];
    if (tableName) {
      createdTables.add(tableName.toLowerCase());
    }
  }

  for (const tableName of createdTables) {
    const enableRegex = new RegExp(`ALTER\\s+TABLE\\s+${tableName}\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`, "i");
    const forceRegex = new RegExp(`ALTER\\s+TABLE\\s+${tableName}\\s+FORCE\\s+ROW\\s+LEVEL\\s+SECURITY`, "i");
    if (!enableRegex.test(combinedSql)) {
      failures.push(`migrations/: table '${tableName}' is missing ENABLE ROW LEVEL SECURITY`);
    }
    if (!forceRegex.test(combinedSql)) {
      failures.push(`migrations/: table '${tableName}' is missing FORCE ROW LEVEL SECURITY`);
    }
  }

  return failures;
}

const failures = [...(await checkSourceFiles()), ...(await checkMigrations())];
if (failures.length > 0) {
  process.stderr.write("Security static checks failed:\n");
  for (const failure of failures) {
    process.stderr.write(`- ${failure}\n`);
  }
  process.exit(1);
}

process.stdout.write("Security static checks passed.\n");
