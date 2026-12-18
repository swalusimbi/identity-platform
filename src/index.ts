import type { Server } from "http";
import app from "./app";
import { env } from "./utils/env";
import { sql } from "./db";
import { redis } from "./db/redis";
import { scheduleRefreshTokenCleanup } from "./jobs/cleanup";

const SHUTDOWN_TIMEOUT_MS = 10_000;

async function start() {
  try {
    await redis.connect();
    console.log("✓ Redis connected");
  } catch (err) {
    console.warn("⚠ Redis connection failed — rate limiting disabled:", err);
  }

  const stopCleanup = scheduleRefreshTokenCleanup();

  const onListening = () => {
    console.log(`✓ Identity Platform listening on ${env.BIND_HOST ?? "all interfaces"}, port ${env.PORT}`);
    console.log(`  Environment: ${env.NODE_ENV}`);
    console.log(`  URL: ${env.SERVICE_URL}`);
  };

  const server: Server = env.BIND_HOST
    ? app.listen(env.PORT, env.BIND_HOST, onListening)
    : app.listen(env.PORT, onListening);

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}, shutting down gracefully...`);

    stopCleanup();

    const forceTimer = setTimeout(() => {
      console.error("Graceful shutdown timed out, forcing exit");
      process.exit(1);
    }, SHUTDOWN_TIMEOUT_MS);
    forceTimer.unref();

    try {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await sql.end({ timeout: 5 });
      if (redis.status === "ready") {
        await redis.quit().catch(() => redis.disconnect());
      } else {
        redis.disconnect();
      }
      clearTimeout(forceTimer);
      process.exit(0);
    } catch (err) {
      console.error("Error during graceful shutdown:", err);
      clearTimeout(forceTimer);
      process.exit(1);
    }
  };

  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}

start().catch(console.error);
