"""
MW Database access layer.

Looks up Cloudways server IPs and retrieves SSH private keys.

All Cloudways servers (connected and disconnected) are in the DB.
If an IP is NOT in the DB at all, it is not a Cloudways server.

Environment variables:
  MW_DB_HOST     — database host (default: localhost)
  MW_DB_PORT     — database port (default: 3306)
  MW_DB_USER     — database user
  MW_DB_PASSWORD — database password
  MW_DB_NAME     — database name

Table schema expected:
  CREATE TABLE servers (
    id              INT PRIMARY KEY AUTO_INCREMENT,
    customer_id     VARCHAR(255) NOT NULL,
    server_ip       VARCHAR(45)  NOT NULL,
    server_name     VARCHAR(255),
    ssh_user        VARCHAR(255) DEFAULT 'master',
    ssh_private_key TEXT NOT NULL,
    connected       TINYINT(1) DEFAULT 0,
    is_active       TINYINT(1) DEFAULT 1,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY idx_server_ip (server_ip)
  );

  connected = 1  → user has connected this server from Cloudways UI (SSH ready)
  connected = 0  → server exists but user has not connected it yet
  is_active = 1  → server record is valid (soft-delete flag)
"""

import os
import pymysql
from contextlib import contextmanager


def _get_db_config():
    return {
        "host": os.environ.get("MW_DB_HOST", "localhost"),
        "port": int(os.environ.get("MW_DB_PORT", "3306")),
        "user": os.environ.get("MW_DB_USER", ""),
        "password": os.environ.get("MW_DB_PASSWORD", ""),
        "database": os.environ.get("MW_DB_NAME", ""),
        "charset": "utf8mb4",
        "cursorclass": pymysql.cursors.DictCursor,
        "connect_timeout": 5,
        "read_timeout": 5,
    }


@contextmanager
def get_connection():
    conn = pymysql.connect(**_get_db_config())
    try:
        yield conn
    finally:
        conn.close()


def lookup_server_by_ip(ip: str) -> dict | None:
    """
    Look up a server by IP address. Returns ALL Cloudways servers
    (both connected and disconnected).

    Returns dict with customer_id, server_ip, ssh_user, server_name, connected
    or None if the IP is not a Cloudways server at all.
    """
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT customer_id, server_ip, ssh_user, server_name, connected "
                "FROM servers WHERE server_ip = %s AND is_active = 1",
                (ip,),
            )
            return cursor.fetchone()


def get_ssh_key_for_server(ip: str) -> dict | None:
    """
    Get the SSH private key for a connected server by IP.
    Only returns keys for servers where connected = 1.
    """
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT customer_id, server_ip, ssh_user, ssh_private_key "
                "FROM servers WHERE server_ip = %s AND is_active = 1 AND connected = 1",
                (ip,),
            )
            return cursor.fetchone()


def get_ssh_key_by_customer(customer_id: str) -> dict | None:
    """
    Get the SSH private key for a customer (first connected server).
    Only returns keys for servers where connected = 1.
    """
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT customer_id, server_ip, ssh_user, ssh_private_key "
                "FROM servers WHERE customer_id = %s AND is_active = 1 AND connected = 1 "
                "ORDER BY id LIMIT 1",
                (customer_id,),
            )
            return cursor.fetchone()
