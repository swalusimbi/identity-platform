import { Request, Response, NextFunction } from "express";
import { ZodError } from "zod";

export class AppError extends Error {
  constructor(
    public statusCode: number,
    message: string,
    public code: string
  ) {
    super(message);
    this.name = "AppError";
  }

  static badRequest(message: string, code: string) {
    return new AppError(400, message, code);
  }
  static unauthorized(message: string, code: string) {
    return new AppError(401, message, code);
  }
  static forbidden(message: string, code: string) {
    return new AppError(403, message, code);
  }
  static notFound(message: string, code: string) {
    return new AppError(404, message, code);
  }
  static conflict(message: string, code: string) {
    return new AppError(409, message, code);
  }
  static tooMany(message: string, code: string) {
    return new AppError(429, message, code);
  }
  static badGateway(message: string, code: string) {
    return new AppError(502, message, code);
  }
  static serviceUnavailable(message: string, code: string) {
    return new AppError(503, message, code);
  }
}

/**
 * Detect Postgres unique constraint violations (SQLSTATE 23505), whether
 * raised directly by postgres.js or wrapped in DrizzleQueryError.cause.
 */
export function isUniqueViolation(err: unknown, constraint?: string): boolean {
  const candidates = [err, (err as { cause?: unknown } | null)?.cause];
  for (const candidate of candidates) {
    if (!candidate || typeof candidate !== "object") continue;
    const pg = candidate as {
      code?: unknown;
      constraint_name?: unknown;
      constraint?: unknown;
    };
    if (pg.code !== "23505") continue;
    if (!constraint) return true;
    return pg.constraint_name === constraint || pg.constraint === constraint;
  }
  return false;
}

interface ExposedClientError extends Error {
  status: number;
  expose: true;
  type?: string;
}

/** An http-errors 4xx marked safe to show, as body-parser raises */
function isExposedClientError(err: Error): err is ExposedClientError {
  const { status, expose } = err as Partial<ExposedClientError>;
  return expose === true && typeof status === "number" && status >= 400 && status < 500;
}

const bodyErrors: Record<string, { message: string; code: string }> = {
  "entity.parse.failed": { message: "Request body is not valid JSON", code: "INVALID_JSON" },
  "entity.too.large": { message: "Request body is too large", code: "PAYLOAD_TOO_LARGE" },
  "encoding.unsupported": { message: "Unsupported content encoding", code: "UNSUPPORTED_ENCODING" },
  "charset.unsupported": { message: "Unsupported charset", code: "UNSUPPORTED_CHARSET" },
};

export function errorHandler(
  err: Error,
  _req: Request,
  res: Response,
  _next: NextFunction
) {
  // Zod validation errors → 400 with field details
  if (err instanceof ZodError) {
    res.status(400).json({
      error: "Validation failed",
      code: "VALIDATION_ERROR",
      details: err.issues.map((e) => ({
        field: e.path.join("."),
        message: e.message,
      })),
    });
    return;
  }

  if (err instanceof AppError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
    });
    return;
  }

  // Client errors raised by express's body parsing: malformed JSON, an
  // oversized body, a bad or unsupported encoding
  if (isExposedClientError(err)) {
    const known = bodyErrors[err.type ?? ""];
    res.status(err.status).json({
      error: known?.message ?? err.message,
      code: known?.code ?? "BAD_REQUEST",
    });
    return;
  }

  // Unknown errors — log full trace, return generic message
  console.error("Unhandled error:", err);
  res.status(500).json({ error: "Internal server error", code: "INTERNAL_ERROR" });
}
