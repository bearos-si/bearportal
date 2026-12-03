import { GoogleAuth } from "google-auth-library";
import { HttpError } from "./errors.ts";

export type RemoveManagedIdentity = (issuer: string, subject: string) => Promise<void>;

export function createManagedIdentityRemover(
  projectId: string,
  transport: typeof fetch = fetch,
  auth: Pick<GoogleAuth, "getAccessToken"> = new GoogleAuth({
    scopes: "https://www.googleapis.com/auth/cloud-platform",
  }),
): RemoveManagedIdentity {
  return async (issuer, subject) => {
    if (issuer !== `https://securetoken.google.com/${projectId}`) {
      throw new HttpError(409, "IDENTITY_PROJECT_MISMATCH", "The linked identity belongs to a different Google Identity Platform project.");
    }
    let response: Response;
    try {
      const token = await auth.getAccessToken();
      if (!token) throw new Error("Missing access token");
      response = await transport(
        `https://identitytoolkit.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/accounts:delete`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
          body: JSON.stringify({ localId: subject }),
          signal: AbortSignal.timeout(15_000),
          redirect: "error",
        },
      );
    } catch {
      throw new HttpError(503, "IDENTITY_ADMIN_UNAVAILABLE", "Google Identity Platform deletion is temporarily unavailable. Check the server credentials and retry.", true);
    }
    if (response.ok) return;
    if (response.status === 400 || response.status === 404) {
      const result = await response.json().catch(() => null) as { error?: { message?: string } } | null;
      if (result?.error?.message === "USER_NOT_FOUND") return;
    }
    if (response.status === 401 || response.status === 403) {
      throw new HttpError(503, "IDENTITY_ADMIN_FORBIDDEN", "The server needs permission to delete users in this Google Identity Platform project.");
    }
    throw new HttpError(503, "IDENTITY_ADMIN_UNAVAILABLE", "Google Identity Platform could not delete this account. Try again.", true);
  };
}
