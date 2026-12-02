"""
db.py — MySQL connection and helper functions for FraudLens.

Connects to the MySQL database selected by the DB_* environment variables.
All database operations are centralized here for maintainability.
"""

import hashlib
import json
import os
import traceback

import mysql.connector
from mysql.connector import Error as MySQLError
from dotenv import load_dotenv


load_dotenv()


class DatabaseUnavailableError(MySQLError):
    """Raised when the application cannot reach the configured MySQL server."""


# MySQL connection configuration
#
# The application is centrally backed by one MySQL database. Prefer the
# explicit DB_* variables used by the deployment configuration, while
# retaining MYSQL_* compatibility for existing local environments.
DB_CONFIG = {
    "host": os.environ.get("DB_HOST") or os.environ.get("MYSQL_HOST", "mysql-4350779-fraudlens.f.aivencloud.com"),
    "user": os.environ.get("DB_USER") or os.environ.get("MYSQL_USER", ""),
    "password": os.environ.get("DB_PASSWORD") or os.environ.get("MYSQL_PASSWORD", ""),
    "database": os.environ.get("DB_NAME") or os.environ.get("MYSQL_DATABASE", "defaultdb"),
    "port": int(os.environ.get("DB_PORT") or os.environ.get("MYSQL_PORT", "20023")),
}

# Keep all server-side account operations on the selected central database.
# A different database is never selected through browser state or local storage.
print(f"[DB] MySQL Host: {DB_CONFIG['host']}")
print(f"[DB] MySQL User: {DB_CONFIG['user']}")
print(f"[DB] MySQL Port: {DB_CONFIG['port']}")
print(f"[DB] MySQL Database: {DB_CONFIG['database']}")
print(f"[DB] MySQL Connection Configured")


def get_db_connection():
    """
    Create and return a new MySQL database connection.
    
    Returns:
        connection: MySQL connection object
        
    Raises:
        MySQLError: If connection fails
    """
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        if connection.is_connected():
            return connection
    except MySQLError as e:
        raise DatabaseUnavailableError(
            f"Failed to connect to MySQL at {DB_CONFIG['host']}:{DB_CONFIG['port']}: {e}"
        ) from e


def check_user_by_email(email):
    """
    Check if a user exists by email.
    
    Args:
        email (str): User's email address
        
    Returns:
        dict: User data if found, None otherwise
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT id, full_name, email, password, is_active, created_at FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()
        return user
    except DatabaseUnavailableError:
        raise
    except MySQLError as e:
        print(f"Database error in check_user_by_email: {e}")
        traceback.print_exc()
        return None
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def create_user(full_name, email, password_hash):
    """
    Create a new user in the database.
    
    Args:
        full_name (str): User's full name
        email (str): User's email address (unique)
        password_hash (str): Hashed password
        
    Returns:
        dict: Created user data with id, or None if failed
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        
        # Insert new user
        cursor.execute(
            "INSERT INTO users (full_name, email, password) VALUES (%s, %s, %s)",
            (full_name, email, password_hash)
        )
        conn.commit()
        
        # Retrieve the created user
        user_id = cursor.lastrowid
        cursor.execute(
            "SELECT id, full_name, email, is_active, created_at FROM users WHERE id = %s",
            (user_id,)
        )
        user = cursor.fetchone()
        return user
        
    except DatabaseUnavailableError:
        raise
    except MySQLError as e:
        if conn:
            conn.rollback()
        print(f"Database error in create_user: {e}")
        traceback.print_exc()
        return None
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def get_user_by_id(user_id):
    """
    Retrieve user by ID.
    
    Args:
        user_id (int): User's ID
        
    Returns:
        dict: User data if found, None otherwise
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, full_name, email, is_active, created_at FROM users WHERE id = %s",
            (user_id,)
        )
        user = cursor.fetchone()
        return user
    except MySQLError as e:
        print(f"Database error in get_user_by_id: {e}")
        traceback.print_exc()
        return None
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def get_all_users():
    """
    Retrieve all users from the database.
    
    Returns:
        list: List of user dictionaries, empty list if none or error
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT id, full_name, email, is_active, created_at FROM users ORDER BY created_at DESC")
        users = cursor.fetchall()
        return users if users else []
    except MySQLError as e:
        print(f"Database error in get_all_users: {e}")
        traceback.print_exc()
        return []
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def ensure_password_reset_tokens_table():
    """Create the password_reset_tokens table if it does not already exist."""
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                token_hash VARCHAR(255) NOT NULL,
                expires_at DATETIME NOT NULL,
                used BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uq_password_reset_token_hash (token_hash),
                KEY idx_password_reset_user_id (user_id),
                CONSTRAINT fk_password_reset_tokens_user
                    FOREIGN KEY (user_id) REFERENCES users(id)
                    ON DELETE CASCADE
            ) ENGINE=InnoDB
            """
        )
        conn.commit()
        return True
    except DatabaseUnavailableError:
        raise
    except MySQLError as e:
        if conn:
            conn.rollback()
        print(f"Database error in ensure_password_reset_tokens_table: {e}")
        traceback.print_exc()
        return False
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def create_password_reset_token(user_id, raw_token, expires_at):
    """Store a hashed replacement token only."""
    conn = None
    cursor = None
    try:
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, used)
            VALUES (%s, %s, %s, FALSE)
            """,
            (user_id, token_hash, expires_at)
        )
        conn.commit()
        return True
    except DatabaseUnavailableError:
        raise
    except MySQLError as e:
        if conn:
            conn.rollback()
        print(f"Database error in create_password_reset_token: {e}")
        traceback.print_exc()
        return False
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def get_password_reset_token_record(raw_token):
    """Return the active reset-token record for a raw token, if one exists."""
    conn = None
    cursor = None
    try:
        if not raw_token:
            return None
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT id, user_id, token_hash, expires_at, used, created_at
            FROM password_reset_tokens
            WHERE token_hash = %s
            LIMIT 1
            """,
            (token_hash,)
        )
        return cursor.fetchone()
    except DatabaseUnavailableError:
        raise
    except MySQLError as e:
        print(f"Database error in get_password_reset_token_record: {e}")
        traceback.print_exc()
        return None
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def mark_password_reset_token_used(raw_token):
    """Mark a reset token as used if it still exists and is valid."""
    conn = None
    cursor = None
    try:
        if not raw_token:
            return False
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE password_reset_tokens SET used = TRUE WHERE token_hash = %s AND used = FALSE",
            (token_hash,)
        )
        conn.commit()
        return cursor.rowcount > 0
    except DatabaseUnavailableError:
        raise
    except MySQLError as e:
        if conn:
            conn.rollback()
        print(f"Database error in mark_password_reset_token_used: {e}")
        traceback.print_exc()
        return False
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def update_user_password(user_id, password_hash):
    """Update the user's password with a new hashed value."""
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE users SET password = %s WHERE id = %s",
            (password_hash, user_id)
        )
        conn.commit()
        return cursor.rowcount > 0
    except DatabaseUnavailableError:
        raise
    except MySQLError as e:
        if conn:
            conn.rollback()
        print(f"Database error in update_user_password: {e}")
        traceback.print_exc()
        return False
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def _insert_scan(sql, values):
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(sql, values)
        conn.commit()
        return True
    except MySQLError as e:
        if conn:
            conn.rollback()
        print(f"Database error while saving scan: {e}")
        return False
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def save_sms_scan(user_id, message, result, risk_score):
    return _insert_scan(
        "INSERT INTO sms_scans (user_id, message, result, risk_score) VALUES (%s, %s, %s, %s)",
        (user_id, message, result, risk_score)
    )


def save_link_scan(user_id, url, result, risk_score):
    return _insert_scan(
        "INSERT INTO link_scans (user_id, url, result, risk_score) VALUES (%s, %s, %s, %s)",
        (user_id, url, result, risk_score)
    )


def save_qr_scan(user_id, qr_content, result, risk_score):
    return _insert_scan(
        "INSERT INTO qr_scans (user_id, qr_content, result, risk_score) VALUES (%s, %s, %s, %s)",
        (user_id, qr_content, result, risk_score)
    )


def _column_names_from_cursor(cursor):
    rows = cursor.fetchall()
    return {
        row["Field"] if isinstance(row, dict) else row[0]
        for row in rows
    }


def _scan_table_columns(cursor, table_name):
    if table_name not in {"email_scans", "file_scans"}:
        raise ValueError("Unsupported scanner table")
    cursor.execute(f"SHOW COLUMNS FROM `{table_name}`")
    return _column_names_from_cursor(cursor)


def _save_extended_scan(table_name, fields):
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        columns = _scan_table_columns(cursor, table_name)
        insert_columns = []
        values = []
        missing_required = []
        for candidates, value, required, label in fields:
            column = next((candidate for candidate in candidates if candidate in columns), None)
            if column is None:
                if required:
                    missing_required.append(label)
                continue
            insert_columns.append(f"`{column}`")
            values.append(value)

        if missing_required:
            print(
                f"Database schema mismatch while saving {table_name}: "
                f"missing required columns for {', '.join(missing_required)}"
            )
            return False

        placeholders = ", ".join(["%s"] * len(values))
        sql = (
            f"INSERT INTO `{table_name}` ({', '.join(insert_columns)}) "
            f"VALUES ({placeholders})"
        )
        cursor.execute(sql, tuple(values))
        conn.commit()
        return True
    except MySQLError as e:
        if conn:
            conn.rollback()
        print(f"Database error while saving {table_name}: {e}")
        return False
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def save_email_scan(user_id, sender, reply_to, subject, result, risk_score,
                     indicators, suspicious_urls):
    return _save_extended_scan("email_scans", [
        (("user_id",), user_id, True, "user_id"),
        (("sender_email", "sender"), sender, False, "sender"),
        (("reply_to",), reply_to, False, "reply_to"),
        (("email_subject", "subject"), subject, False, "subject"),
        (("result",), result, True, "result"),
        (("risk_score",), risk_score, True, "risk_score"),
        (("scan_reasons", "indicators"), json.dumps(indicators or []), False, "scan_reasons"),
        (("suspicious_urls",), json.dumps(suspicious_urls or []), False, "suspicious_urls"),
    ])


def save_file_scan(user_id, original_filename, file_type, file_size, result,
                   risk_score, indicators, suspicious_urls):
    return _save_extended_scan("file_scans", [
        (("user_id",), user_id, True, "user_id"),
        (("filename", "original_filename"), original_filename, True, "filename"),
        (("file_type",), file_type, True, "file_type"),
        (("file_size",), file_size, True, "file_size"),
        (("result",), result, True, "result"),
        (("risk_score",), risk_score, True, "risk_score"),
        (("scan_reasons", "indicators"), json.dumps(indicators or []), False, "scan_reasons"),
        (("suspicious_urls",), json.dumps(suspicious_urls or []), False, "suspicious_urls"),
    ])


def _history_select(cursor, table_name, scan_type, value_candidates):
    if table_name in {"email_scans", "file_scans"}:
        columns = _scan_table_columns(cursor, table_name)
    else:
        cursor.execute(f"SHOW COLUMNS FROM `{table_name}`")
        columns = _column_names_from_cursor(cursor)

    required = {"user_id", "result", "risk_score", "created_at"}
    if not required.issubset(columns):
        raise ValueError(f"{table_name} is missing required history columns")
    value_columns = [
        next((candidate for candidate in candidates if candidate in columns), None)
        for candidates in value_candidates
    ]
    value_columns = [column for column in value_columns if column]
    if not value_columns:
        raise ValueError(f"{table_name} has no supported history label column")
    label_expression = "CONCAT_WS(' - ', " + ", ".join(
        f"NULLIF(CAST(`{column}` AS CHAR), '')" for column in value_columns
    ) + ")"
    return (
        f"SELECT %s AS scan_type, {label_expression} AS input_value, "
        f"result, risk_score, created_at FROM `{table_name}` WHERE user_id = %s"
    )


def get_scan_history(user_id, limit=10):
    """Return only this user's latest scans across all scan tables."""
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        scan_tables = [
            ("sms_scans", "SMS Scan", [("message",)]),
            ("link_scans", "Link Check", [("url",)]),
            ("qr_scans", "QR Scan", [("qr_content",)]),
            ("email_scans", "Email Scan", [("email_subject", "subject"), ("sender_email", "sender")]),
            ("file_scans", "File Scan", [("filename", "original_filename"), ("file_type",)]),
        ]
        fragments = []
        parameters = []
        for table_name, scan_type, value_candidates in scan_tables:
            try:
                fragments.append(_history_select(cursor, table_name, scan_type, value_candidates))
            except (MySQLError, ValueError) as e:
                print(f"Database warning: omitting {table_name} from scan history: {e}")
                continue
            parameters.extend((scan_type, user_id))
        if not fragments:
            return []
        query = (
            "SELECT scan_type, input_value, result, risk_score, created_at FROM ("
            + " UNION ALL ".join(fragments)
            + ") AS scan_history ORDER BY created_at DESC LIMIT %s"
        )
        cursor.execute(query, (*parameters, limit))
        return cursor.fetchall() or []
    except MySQLError as e:
        print(f"Database error while reading scan history: {e}")
        return []
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def _admin_scan_select(cursor, table_name, scan_type, value_candidates):
    if table_name in {"email_scans", "file_scans"}:
        columns = _scan_table_columns(cursor, table_name)
    else:
        cursor.execute(f"SHOW COLUMNS FROM `{table_name}`")
        columns = _column_names_from_cursor(cursor)

    required = {"user_id", "result", "created_at"}
    if not required.issubset(columns):
        raise ValueError(f"{table_name} is missing required admin scan columns")
    value_columns = [
        next((candidate for candidate in candidates if candidate in columns), None)
        for candidates in value_candidates
    ]
    value_columns = [column for column in value_columns if column]
    content_expression = (
        "CONCAT_WS(' - ', " + ", ".join(
            f"NULLIF(CAST(s.`{column}` AS CHAR), '')" for column in value_columns
        ) + ")"
        if value_columns else "NULL"
    )
    return (
        f"SELECT %s AS scan_type, u.full_name AS user_name, u.email AS user_email, "
        f"{content_expression} AS scanned_content, s.result, s.created_at "
        f"FROM `{table_name}` s JOIN users u ON u.id = s.user_id"
    )


def get_admin_scan_records(email_filter=""):
    """Return all users' scan records, optionally filtering by user email."""
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        scan_tables = [
            ("sms_scans", "SMS Scans", [("message",)]),
            ("link_scans", "Link Scans", [("url",)]),
            ("qr_scans", "QR Scans", [("qr_content",)]),
            ("email_scans", "Email Scans", [
                ("email_subject", "subject"),
                ("sender_email", "sender"),
                ("reply_to",),
            ]),
            ("file_scans", "File Scans", [
                ("filename", "original_filename"),
                ("file_type",),
            ]),
        ]
        fragments = []
        parameters = []
        for table_name, scan_type, value_candidates in scan_tables:
            fragment = _admin_scan_select(
                cursor, table_name, scan_type, value_candidates
            )
            if email_filter:
                fragment += " WHERE u.email LIKE %s"
                parameters.extend((scan_type, f"%{email_filter}%"))
            else:
                parameters.append(scan_type)
            fragments.append(fragment)

        query = (
            "SELECT scan_type, user_name, user_email, scanned_content, result, created_at "
            "FROM (" + " UNION ALL ".join(fragments) +
            ") AS admin_scan_records ORDER BY created_at DESC"
        )
        cursor.execute(query, tuple(parameters))
        return cursor.fetchall() or []
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()


def get_scan_stats(user_id):
    """Return aggregate counts for only this user's scans."""
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        scan_tables = ("sms_scans", "link_scans", "qr_scans", "email_scans", "file_scans")
        fragments = []
        parameters = []
        for table_name in scan_tables:
            try:
                if table_name in {"email_scans", "file_scans"}:
                    columns = _scan_table_columns(cursor, table_name)
                else:
                    cursor.execute(f"SHOW COLUMNS FROM `{table_name}`")
                    columns = _column_names_from_cursor(cursor)
                if not {"user_id", "risk_score"}.issubset(columns):
                    print(f"Database warning: omitting {table_name} from scan stats: required columns are missing")
                    continue
            except MySQLError as e:
                print(f"Database warning: omitting {table_name} from scan stats: {e}")
                continue
            fragments.append(f"SELECT risk_score FROM `{table_name}` WHERE user_id = %s")
            parameters.append(user_id)

        if not fragments:
            return {"total": 0, "threats": 0, "safe": 0, "average_risk": 0, "risk_level": "No data"}

        cursor.execute(
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(CASE WHEN risk_score >= 40 THEN 1 ELSE 0 END), 0) AS threats, "
            "COALESCE(SUM(CASE WHEN risk_score < 40 THEN 1 ELSE 0 END), 0) AS safe, "
            "COALESCE(AVG(risk_score), 0) AS average_risk FROM ("
            + " UNION ALL ".join(fragments)
            + ") AS user_scans",
            tuple(parameters),
        )
        row = cursor.fetchone() or {}
        total = int(row.get("total") or 0)
        average_risk = float(row.get("average_risk") or 0)
        risk_level = "High" if average_risk >= 70 else "Medium" if average_risk >= 40 else "Low"
        return {
            "total": total,
            "threats": int(row.get("threats") or 0),
            "safe": int(row.get("safe") or 0),
            "average_risk": average_risk,
            "risk_level": risk_level if total else "No data"
        }
    except MySQLError as e:
        print(f"Database error while reading scan stats: {e}")
        return {"total": 0, "threats": 0, "safe": 0, "average_risk": 0, "risk_level": "No data"}
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()