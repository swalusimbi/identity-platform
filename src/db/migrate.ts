import "dotenv/config";
import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import postgres from "postgres";
import { assertSafeToMigrate } from "./adoption";

/**
 * Apply pending migrations from drizzle/ and exit. The single migrate
 * path for hosts (`npm run db:migrate`, `npm run db:migrate:prod`) and
 * the container entrypoint. Refuses populated databases that lack the
 * migrations journal, those must be baselined first
 * (docs/operations/adopting-an-existing-database.md).
 */
async function run() {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is required");
  }
  const sql = postgres(process.env.DATABASE_URL, { max: 1 });
  try {
    await assertSafeToMigrate(sql);
    await migrate(drizzle(sql), { migrationsFolder: "drizzle" });
    console.log("✓ Migrations applied");
  } finally {
    await sql.end();
  }
}

run().catch((err) => {
  console.error("Migration failed:", err);
  process.exit(1);
});
