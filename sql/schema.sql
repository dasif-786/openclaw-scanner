-- MW-style `servers` table for Cloudways four-way decision (ARCHITECTURE.md Step 3a).
-- Apply: mysql -u root openclaw_mw < sql/schema.sql

CREATE TABLE IF NOT EXISTS servers (
  id              INT PRIMARY KEY AUTO_INCREMENT,
  customer_id     VARCHAR(255) NOT NULL,
  server_ip       VARCHAR(45)  NOT NULL,
  server_name     VARCHAR(255),
  ssh_user        VARCHAR(255) DEFAULT 'master',
  ssh_private_key TEXT NOT NULL,
  ssh_password    TEXT NULL,
  connected       TINYINT(1) DEFAULT 0,
  is_active       TINYINT(1) DEFAULT 1,
  created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY idx_server_ip (server_ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
