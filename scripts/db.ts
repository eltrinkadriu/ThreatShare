/**
 * Apply SQL migrations and run the database isolation tests against Supabase Postgres.
 *
 *   pnpm db:migrate   apply supabase/migrations/*.sql that are not yet recorded
 *   pnpm db:test      run supabase/tests/*.sql (each test rolls itself back)
 *
 * Requires SUPABASE_DB_URL in .env (Project Settings → Database → connection string).
 * Paste it yourself; it contains the database password and must never be committed.
 * Applied versions are recorded in supabase_migrations.schema_migrations, the same table the
 * Supabase CLI uses.
 */
import { readdir, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import postgres from 'postgres';

const root = resolve(import.meta.dirname, '..');
const command = process.argv[2];
const url = process.env.SUPABASE_DB_URL;

if (!url) {
  console.error('SUPABASE_DB_URL is not set. Add the Supabase Postgres connection string to .env (never commit it).');
  process.exit(1);
}
if (command !== 'migrate' && command !== 'test') {
  console.error('usage: tsx scripts/db.ts <migrate|test>');
  process.exit(1);
}

const sql = postgres(url, { ssl: 'require', max: 1, onnotice: () => {} });

async function sqlFiles(dir: string) {
  return (await readdir(join(root, dir))).filter((f) => f.endsWith('.sql')).sort();
}

async function migrate() {
  await sql.unsafe(`
    create schema if not exists supabase_migrations;
    create table if not exists supabase_migrations.schema_migrations (
      version text primary key, statements text[], name text
    );`);
  const applied = new Set(
    (await sql<{ version: string }[]>`select version from supabase_migrations.schema_migrations`).map((r) => r.version),
  );
  for (const file of await sqlFiles('supabase/migrations')) {
    const m = /^(\d+)_(.+)\.sql$/.exec(file);
    if (!m) throw new Error(`bad migration file name: ${file}`);
    const [, version, name] = m;
    if (applied.has(version!)) {
      console.log(`= ${file} (already applied)`);
      continue;
    }
    const text = await readFile(join(root, 'supabase/migrations', file), 'utf8');
    await sql.begin(async (tx) => {
      await tx.unsafe(text);
      await tx`insert into supabase_migrations.schema_migrations (version, name, statements) values (${version!}, ${name!}, ${[text]})`;
    });
    console.log(`+ ${file} applied`);
  }
}

async function runTests() {
  let failed = 0;
  for (const file of await sqlFiles('supabase/tests')) {
    const text = await readFile(join(root, 'supabase/tests', file), 'utf8');
    try {
      await sql.unsafe(text);
      console.log(`PASS ${file}`);
    } catch (err) {
      failed++;
      // Make sure a failed test never leaves an open transaction behind.
      await sql.unsafe('rollback').catch(() => {});
      console.error(`FAIL ${file}: ${(err as Error).message}`);
    }
  }
  if (failed) process.exitCode = 1;
}

try {
  if (command === 'migrate') await migrate();
  else await runTests();
} finally {
  await sql.end();
}
