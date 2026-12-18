import Redis from "ioredis";
import { env } from "../utils/env";

export const redis = new Redis(env.REDIS_URL, {
  connectTimeout: 2_000,
  commandTimeout: 1_000,
  maxRetriesPerRequest: 1,
  lazyConnect: true,
});

redis.on("error", (err) => console.error("Redis error:", err));
