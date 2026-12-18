import { Router, Request, Response } from "express";
import { getPublicJwks } from "../services/token";

const router = Router();

router.get("/.well-known/jwks.json", async (_req: Request, res: Response) => {
  try {
    const keys = await getPublicJwks();

    res
      .set("Cache-Control", "public, max-age=300, stale-while-revalidate=86400")
      .json({ keys });
  } catch {
    res.status(503).json({
      error: "JWKS is not configured",
      code: "JWKS_NOT_CONFIGURED",
    });
  }
});

export default router;
