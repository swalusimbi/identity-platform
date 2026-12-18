import { describe, it, expect, afterAll, beforeEach } from "vitest";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import os from "os";
import path from "path";
import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import { sql } from "../src/db";
import {
  MIGRATION_MARKERS,
  readJournal,
  journalExists,
  databaseIsPopulated,
  detectAppliedMigrations,
  baselineJournal,
  assertSafeToMigrate,
  countJournalRows,
  assertJournalIntegrity,
} from "../src/db/adoption";

/**
 * The test database is itself the adoption scenario: populated by
 * `drizzle-kit push` in global setup, with no migrations journal.
 */

afterAll(async () => {
  // Leave the database journal-less again for other runs
  await sql`DROP SCHEMA IF EXISTS drizzle CASCADE`;
});

describe("database adoption", () => {
  it("freezes adoption markers to the pre-journal prefix (0000 through 0008)", () => {
    const markerTags = MIGRATION_MARKERS.map((m) => m.tag);
    const leadingJournalTags = readJournal()
      .slice(0, MIGRATION_MARKERS.length)
      .map((e) => e.tag);
    expect(markerTags).toEqual(leadingJournalTags);
  });

  it("recognizes a push managed database and refuses to migrate it", async () => {
    expect(await journalExists(sql)).toBe(false);
    expect(await databaseIsPopulated(sql)).toBe(true);

    await expect(assertSafeToMigrate(sql)).rejects.toThrow(/baseline/i);
  });

  it("detects the legacy applied prefix from the live schema", async () => {
    const applied = await detectAppliedMigrations(sql);
    expect(applied).toEqual(MIGRATION_MARKERS.map((m) => m.tag));
  });

  it("baselines the legacy prefix and migrates forward cleanly", async () => {
    const applied = await detectAppliedMigrations(sql);
    await baselineJournal(sql, applied);

    expect(await journalExists(sql)).toBe(true);
    const rows = await sql`
      SELECT hash, created_at FROM drizzle.__drizzle_migrations ORDER BY id`;
    expect(rows.length).toBe(applied.length);
    // Timestamps come from the journal, hashes from the real files
    expect(Number(rows[rows.length - 1].created_at)).toBe(
      readJournal()[applied.length - 1].when
    );
    expect(rows[0].hash).toMatch(/^[0-9a-f]{64}$/);

    // The guard passes for a valid leading prefix and migrate applies newer migrations
    await assertSafeToMigrate(sql);
    await migrate(drizzle(sql), { migrationsFolder: "drizzle" });
    const after = await sql`
      SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations`;
    expect(after[0].count).toBe(readJournal().length);

    // Subsequent guard + migrate is a clean no-op
    await assertSafeToMigrate(sql);
    await migrate(drizzle(sql), { migrationsFolder: "drizzle" });
    const second = await sql`
      SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations`;
    expect(second[0].count).toBe(readJournal().length);
  });
});

describe("adoption safety (FUP-02 and REV-09)", () => {
  // Each test starts journal-less; the outer afterAll drops the schema
  beforeEach(async () => {
    await sql`DROP SCHEMA IF EXISTS drizzle CASCADE`;
  });

  it("refuses to re-baseline over an existing journal and adds nothing", async () => {
    const applied = await detectAppliedMigrations(sql);
    await baselineJournal(sql, applied);
    const before = await countJournalRows(sql);

    await expect(baselineJournal(sql, applied)).rejects.toThrow(/already exists/i);
    expect(await countJournalRows(sql)).toBe(before);
  });

  it("leaves no journal when a bad tag aborts the baseline", async () => {
    await expect(
      baselineJournal(sql, ["0000_known_maria_hill", "9999_does_not_exist"])
    ).rejects.toThrow(/not in the journal/i);

    // The pre-write validation ran before any transaction, so nothing
    // was created, no schema, no partial journal
    expect(await journalExists(sql)).toBe(false);
  });

  it("rolls back earlier inserts when a later journal insert fails", async () => {
    await sql`CREATE SCHEMA drizzle`;
    await sql`
      CREATE TABLE drizzle.__drizzle_migrations (
        id SERIAL PRIMARY KEY CHECK (id < 2),
        hash text NOT NULL,
        created_at bigint
      )`;

    const applied = await detectAppliedMigrations(sql);
    await expect(baselineJournal(sql, applied)).rejects.toThrow();

    expect(await countJournalRows(sql)).toBe(0);
  });

  it("rejects an empty journal on a populated database", async () => {
    await sql`CREATE SCHEMA IF NOT EXISTS drizzle`;
    await sql`
      CREATE TABLE drizzle.__drizzle_migrations (
        id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint
      )`;

    await expect(assertSafeToMigrate(sql)).rejects.toThrow(/incomplete/i);
  });

  it("rejects a journal whose recorded prefix is not authentic", async () => {
    await sql`CREATE SCHEMA drizzle`;
    await sql`
      CREATE TABLE drizzle.__drizzle_migrations (
        id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint
      )`;
    const journal = readJournal();
    for (const entry of journal) {
      await sql`
        INSERT INTO drizzle.__drizzle_migrations (hash, created_at)
        VALUES ('deadbeef', ${entry.when})`;
    }

    await expect(assertJournalIntegrity(sql)).rejects.toThrow(
      /does not match the expected migration history/i
    );
  });

  it("rejects a journal that is ahead of _journal.json", async () => {
    await baselineJournal(sql, readJournal().map((e) => e.tag));
    await sql`
      INSERT INTO drizzle.__drizzle_migrations (hash, created_at)
      VALUES ('futurehash', ${Date.now() + 1000})`;

    await expect(assertSafeToMigrate(sql)).rejects.toThrow(/ahead/i);
  });

  it("migrates forward past 0008 with an index-only migration without needing a marker", async () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "identity-drizzle-"));
    try {
      cpSync("drizzle", tempDir, { recursive: true });
      const journalPath = path.join(tempDir, "meta/_journal.json");
      const journal = JSON.parse(readFileSync(journalPath, "utf8")) as {
        version: string;
        dialect: string;
        entries: { idx: number; version: string; when: number; tag: string; breakpoints: boolean }[];
      };
      const last = journal.entries[journal.entries.length - 1];
      const nextTag = "9999_index_only_probe";
      writeFileSync(
        path.join(tempDir, `${nextTag}.sql`),
        'CREATE INDEX IF NOT EXISTS "tmp_rev09_probe_idx" ON "audit_logs" ("client_id");\nDROP INDEX IF EXISTS "tmp_rev09_probe_idx";\n'
      );
      journal.entries.push({
        idx: last.idx + 1,
        version: last.version,
        when: last.when + 1000,
        tag: nextTag,
        breakpoints: true,
      });
      writeFileSync(journalPath, JSON.stringify(journal, null, 2));

      await baselineJournal(sql, await detectAppliedMigrations(sql, tempDir), tempDir);
      await expect(assertSafeToMigrate(sql, tempDir)).resolves.toBeUndefined();
      await migrate(drizzle(sql), { migrationsFolder: tempDir });
      expect(await countJournalRows(sql)).toBe(journal.entries.length);
      await expect(assertSafeToMigrate(sql, tempDir)).resolves.toBeUndefined();
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
