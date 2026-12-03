import type { Queryable } from "../../../packages/servers/src/allocate.ts";
import { lockBillingCheckout } from "./billing.ts";
import { HttpError } from "./errors.ts";
import { lockAccountEmail, lockCustomerAccount, lockManagedIdentity } from "./identity-accounts.ts";
import type { RemoveManagedIdentity } from "./identity-platform-admin.ts";

export type AccountAction = "disable" | "delete";

// The caller must use the users alias u and an operator context that can see active roles.
export const userCanBeClosed = `
  NOT EXISTS (SELECT 1 FROM operator_roles r WHERE r.user_id=u.id AND r.revoked_at IS NULL)
  AND NOT EXISTS (
    SELECT 1 FROM organizations o
    LEFT JOIN billing_subscriptions b ON b.organization_id=o.id
    LEFT JOIN onboarding_requests q ON q.organization_id=o.id
    WHERE o.owner_user_id=u.id AND (
      q.state='installing'
      OR (b.cancel_requested_at IS NULL AND b.status IS DISTINCT FROM 'canceled' AND (
        q.state='installed' OR q.last_error_code='OUTCOME_UNKNOWN'
        OR EXISTS (
          SELECT 1 FROM deployments d WHERE d.organization_id=o.id AND d.lifecycle_state<>'deleted'
          AND (d.lifecycle_state NOT IN ('draft','onboarding') OR d.mail_verified OR d.dns_writes_accepted
            OR d.installer_status IN ('succeeded','tls_pending','dns_partial')
            OR EXISTS (SELECT 1 FROM installer_runs i WHERE i.deployment_id=d.id
              AND i.mode='apply' AND i.status IN ('succeeded','tls_pending','dns_partial')))
        )
      ))
    )
  )`;

export async function closeCustomerAccount(
  db: Queryable,
  userId: string,
  expectedVersion: number,
  action: AccountAction,
  closeBilling: (db: Queryable, organizationId: string) => Promise<void>,
  removeIdentity?: RemoveManagedIdentity,
): Promise<void> {
  const identity = (await db.query<{ identity_subject: string; verified_email: string | null }>(
    "SELECT identity_subject,verified_email FROM users WHERE id=$1", [userId],
  )).rows[0];
  if (!identity) throw new HttpError(404, "NOT_FOUND", "User not found.");
  const linkedIdentities = () => db.query<{ issuer: string; subject: string }>(
    "SELECT issuer,subject FROM identity_accounts WHERE user_id=$1 ORDER BY issuer,subject", [userId],
  );
  for (const { issuer, subject } of (await linkedIdentities()).rows) {
    await lockManagedIdentity(db, issuer, subject);
  }
  if (identity.verified_email) await lockAccountEmail(db, identity.verified_email);
  await lockCustomerAccount(db, identity.identity_subject);

  // Billing synchronization takes the billing row before writing user or setup state.
  const organizations = await db.query<{ id: string }>(
    "SELECT id FROM organizations WHERE owner_user_id=$1 ORDER BY id", [userId],
  );
  const organizationIds = organizations.rows.map(({ id }) => id);
  for (const id of organizationIds) await lockBillingCheckout(db, id);
  await db.query(
    "SELECT organization_id FROM billing_subscriptions WHERE organization_id=ANY($1::uuid[]) ORDER BY organization_id FOR UPDATE",
    [organizationIds],
  );
  const user = (await db.query<{ version: number; blacklisted_at: Date | null }>(
    "SELECT version,blacklisted_at FROM users WHERE id=$1 FOR NO KEY UPDATE", [userId],
  )).rows[0];
  if (!user) throw new HttpError(404, "NOT_FOUND", "User not found.");
  if (user.version !== expectedVersion) {
    throw new HttpError(409, "VERSION_CONFLICT", "This user changed. Refresh the Users tab and try again.");
  }
  if (action === "disable" && user.blacklisted_at) {
    throw new HttpError(409, "ACCOUNT_DISABLED", "This user is already blacklisted.");
  }
  // Wait for a worker that is preparing or applying installation, then check its latest outcome.
  await db.query(
    "SELECT organization_id FROM onboarding_requests WHERE organization_id=ANY($1::uuid[]) ORDER BY organization_id FOR UPDATE",
    [organizationIds],
  );
  const eligible = await db.query(`SELECT 1 FROM users u WHERE u.id=$1 AND ${userCanBeClosed}`, [userId]);
  if (!eligible.rows.length) {
    throw new HttpError(409, "USER_NOT_DELETABLE", "Only customers with a canceled subscription or without a BearMail deployment are eligible. Wait for any setup in progress to finish.");
  }
  const bindings = action === "delete" ? (await linkedIdentities()).rows : [];
  if (bindings.length && !removeIdentity) {
    throw new HttpError(503, "IDENTITY_ADMIN_UNAVAILABLE", "Configure Google Identity Platform before deleting an account with a linked identity.");
  }
  for (const id of organizationIds) await closeBilling(db, id);

  await db.query(
    `UPDATE allocation_requests SET state='cancelled',cancelled_at=now(),version=version+1,updated_at=now()
     WHERE organization_id=ANY($1::uuid[]) AND state<>'cancelled'`, [organizationIds],
  );
  await db.query(
    `UPDATE onboarding_requests SET state='attention', last_error_code='ACCOUNT_CLOSED', lease_expires_at=NULL, updated_at=now()
     WHERE organization_id=ANY($1::uuid[]) AND state IN ('queued','waiting_resources')`, [organizationIds],
  );
  await db.query(
    `UPDATE organizations SET status='cancelled',version=version+1,updated_at=now()
     WHERE id=ANY($1::uuid[]) AND status='active'`, [organizationIds],
  );
  if (action === "disable") {
    await db.query("UPDATE users SET status='disabled',blacklisted_at=now(),version=version+1,updated_at=now() WHERE id=$1", [userId]);
    return;
  }

  await db.query("UPDATE organizations SET name='Deleted customer' WHERE owner_user_id=$1", [userId]);
  await db.query("DELETE FROM users WHERE id=$1", [userId]);
  for (const { issuer, subject } of bindings) await removeIdentity!(issuer, subject);
}
