import * as argon2 from "argon2";
import { AppError } from "../utils/errors";

// memoryCost: 64MB, timeCost: 3, parallelism: 2
// This takes ~200ms per hash — fast enough for login, brutal for attackers
const HASH_OPTIONS: argon2.Options = {
  type: argon2.argon2id, // Hybrid — resists both GPU and side-channel attacks
  memoryCost: 65536, // 64 MB
  timeCost: 3,
  parallelism: 2,
};

// Keep at most 3 Argon2 jobs running concurrently so libuv's default 4-thread
// pool always retains a thread for DNS and file I/O, and cap the waiting queue
// so login floods fail fast with 503 instead of building unbounded latency.
const MAX_CONCURRENT_HASHES = 3;
const MAX_QUEUED_HASHES = 25;

export function createConcurrencyGate(maxConcurrent: number, maxQueued: number) {
  let active = 0;
  const queue: Array<() => void> = [];

  return async function runWithGate<T>(task: () => Promise<T>): Promise<T> {
    if (active >= maxConcurrent) {
      if (queue.length >= maxQueued) {
        throw AppError.serviceUnavailable(
          "Service is temporarily busy, please retry shortly",
          "SERVICE_BUSY"
        );
      }
      await new Promise<void>((resolve) => queue.push(resolve));
    }

    active += 1;
    try {
      return await task();
    } finally {
      active -= 1;
      const next = queue.shift();
      if (next) next();
    }
  };
}

const runArgon2 = createConcurrencyGate(MAX_CONCURRENT_HASHES, MAX_QUEUED_HASHES);

// Lazily computed once per process for constant-time unknown-email login checks.
let dummyHashPromise: Promise<string> | undefined;

function getDummyHash(): Promise<string> {
  dummyHashPromise ??= argon2.hash("dummy-password-for-timing", HASH_OPTIONS);
  return dummyHashPromise;
}

export async function hashPassword(password: string): Promise<string> {
  return runArgon2(() => argon2.hash(password, HASH_OPTIONS));
}

export async function verifyPassword(
  hash: string,
  password: string
): Promise<boolean> {
  return runArgon2(async () => {
    try {
      return await argon2.verify(hash, password);
    } catch {
      return false;
    }
  });
}

export async function verifyDummyPassword(password: string): Promise<void> {
  const dummyHash = await getDummyHash();
  await verifyPassword(dummyHash, password);
}
