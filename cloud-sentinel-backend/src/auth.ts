import { createHash, timingSafeEqual } from "node:crypto";
import type { Context, MiddlewareHandler } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";

export const SESSION_COOKIE = "sentinel_session";
export const DEFAULT_SESSION_TTL_SECONDS = 12 * 60 * 60;

export interface AuthService {
  isEnabled(): boolean;
  validate(token: string | undefined): boolean;
  isAuthenticated(context: Context): boolean;
  login(context: Context, token: string): boolean;
  logout(context: Context): void;
  middleware: MiddlewareHandler;
}

export interface AuthOptions {
  token: string;
  secureCookies: boolean;
  sessionTtlSeconds?: number;
}

function digest(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

function readBearerToken(context: Context): string | undefined {
  const header = context.req.header("authorization");
  if (!header) {
    return undefined;
  }

  const [scheme, ...parts] = header.trim().split(/\s+/);
  if (scheme?.toLowerCase() !== "bearer") {
    return undefined;
  }

  const token = parts.join(" ");
  return token.length > 0 ? token : undefined;
}

export function createAuthService(options: AuthOptions): AuthService {
  const enabled = options.token.length > 0;
  const expectedDigest = enabled ? digest(options.token) : undefined;
  const ttl = options.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS;

  const validate = (token: string | undefined): boolean => {
    if (!enabled) {
      return true;
    }
    if (!token || !expectedDigest) {
      return false;
    }

    const candidateDigest = digest(token);
    return timingSafeEqual(candidateDigest, expectedDigest);
  };

  const isAuthenticated = (context: Context): boolean => {
    if (!enabled) {
      return true;
    }

    const bearer = readBearerToken(context);
    if (validate(bearer)) {
      return true;
    }

    return validate(getCookie(context, SESSION_COOKIE));
  };

  const login = (context: Context, token: string): boolean => {
    if (!enabled) {
      return true;
    }
    if (!validate(token)) {
      return false;
    }

    setCookie(context, SESSION_COOKIE, token, {
      httpOnly: true,
      secure: options.secureCookies,
      sameSite: "Strict",
      path: "/",
      maxAge: ttl,
    });
    return true;
  };

  const logout = (context: Context): void => {
    deleteCookie(context, SESSION_COOKIE, {
      path: "/",
      secure: options.secureCookies,
      sameSite: "Strict",
    });
  };

  const middleware: MiddlewareHandler = async (context, next) => {
    if (!isAuthenticated(context)) {
      return context.json({ error: "unauthorized" }, 401);
    }
    await next();
  };

  return {
    isEnabled: () => enabled,
    validate,
    isAuthenticated,
    login,
    logout,
    middleware,
  };
}
