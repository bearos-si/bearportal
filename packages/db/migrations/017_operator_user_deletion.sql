ALTER TABLE users ADD COLUMN deleted_at timestamptz;
ALTER TABLE users ADD CONSTRAINT users_deleted_are_disabled
  CHECK (deleted_at IS NULL OR status = 'disabled');

-- Infrastructure operators must be able to exclude every current operator from deletion.
CREATE POLICY operator_roles_infrastructure_read ON operator_roles FOR SELECT
  USING (bearportal_actor() = 'infrastructure_operator' AND revoked_at IS NULL);
