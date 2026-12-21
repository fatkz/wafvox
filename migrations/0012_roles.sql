UPDATE waf.memberships SET role = 'read_only' WHERE role = 'billing';
UPDATE waf.invitations SET role = 'read_only' WHERE role = 'billing';
UPDATE waf.platform_staff SET role = 'support' WHERE role = 'billing';

ALTER TABLE waf.memberships DROP CONSTRAINT memberships_role_check;
ALTER TABLE waf.memberships ADD CONSTRAINT memberships_role_check CHECK (role IN ('owner', 'admin', 'security_analyst', 'developer', 'publisher', 'read_only'));
ALTER TABLE waf.invitations DROP CONSTRAINT invitations_role_check;
ALTER TABLE waf.invitations ADD CONSTRAINT invitations_role_check CHECK (role IN ('owner', 'admin', 'security_analyst', 'developer', 'publisher', 'read_only'));
ALTER TABLE waf.platform_staff DROP CONSTRAINT platform_staff_role_check;
ALTER TABLE waf.platform_staff ADD CONSTRAINT platform_staff_role_check CHECK (role IN ('operator', 'support'));
