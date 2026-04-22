-- Optional password for /exec/run when ssh_private_key is placeholder or empty.
-- Apply: mysql -u ... openclaw_mw < sql/migration_add_ssh_password.sql

ALTER TABLE servers
  ADD COLUMN ssh_password TEXT NULL
  COMMENT 'SSH password for Paramiko when key is placeholder; encrypt at rest in production'
  AFTER ssh_private_key;
