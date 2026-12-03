ALTER TABLE users RENAME COLUMN deleted_at TO blacklisted_at;
ALTER TABLE users RENAME CONSTRAINT users_deleted_are_disabled TO users_blacklisted_are_disabled;
GRANT DELETE ON users TO bearportal_app;
CREATE POLICY users_delete_admin ON users AS RESTRICTIVE FOR DELETE
  USING (bearportal_actor() = 'platform_administrator');

-- Keep operational history when an account and its sign-in identity are erased.
ALTER TABLE organizations ALTER COLUMN owner_user_id DROP NOT NULL,
  DROP CONSTRAINT organizations_owner_user_id_fkey,
  ADD FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE SET NULL,
  ADD CONSTRAINT organizations_active_have_owner CHECK (owner_user_id IS NOT NULL OR status = 'cancelled');
ALTER TABLE identity_accounts DROP CONSTRAINT identity_accounts_user_id_fkey,
  ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE operator_roles ALTER COLUMN user_id DROP NOT NULL,
  DROP CONSTRAINT operator_roles_user_id_fkey,
  ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  ADD CONSTRAINT operator_roles_active_have_user CHECK (user_id IS NOT NULL OR revoked_at IS NOT NULL);
ALTER TABLE invitations ALTER COLUMN created_by DROP NOT NULL,
  DROP CONSTRAINT invitations_created_by_fkey,
  DROP CONSTRAINT invitations_consumed_by_fkey,
  ADD FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
  ADD FOREIGN KEY (consumed_by) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE host_enrollments ALTER COLUMN requested_by DROP NOT NULL,
  DROP CONSTRAINT host_enrollments_requested_by_fkey,
  ADD FOREIGN KEY (requested_by) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE operator_authorizations DROP CONSTRAINT operator_authorizations_target_user_id_fkey,
  DROP CONSTRAINT operator_authorizations_consumed_by_fkey,
  ADD FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE,
  ADD FOREIGN KEY (consumed_by) REFERENCES users(id) ON DELETE SET NULL;
