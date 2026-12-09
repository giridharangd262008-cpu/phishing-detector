# backend/database.py
import sys
import os
import mysql.connector
from mysql.connector import Error

# Add project root to sys.path to allow config import
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

def get_db_connection(include_db=True):
    """
    Establish a connection to the MySQL database.
    If include_db is False, connects to the server without selecting a specific database.
    """
    try:
        connection = mysql.connector.connect(
            host=config.DB_HOST,
            port=config.DB_PORT,
            user=config.DB_USER,
            password=config.DB_PASSWORD,
            database=config.DB_NAME if include_db else None,
            connect_timeout=3  # fast timeout if server is not running
        )
        return connection
    except Error as e:
        print(f"[DATABASE ERROR] Could not connect to MySQL: {e}", file=sys.stderr)
        return None

def init_db():
    """
    Initializes the MySQL database and tables if they do not exist.
    """
    print("Initializing MySQL database...")
    
    # 1. Connect to MySQL server (without selecting a DB) to create DB
    conn = get_db_connection(include_db=False)
    if conn is None:
        print("[DATABASE WARNING] Skipping database initialization because MySQL server is unreachable. "
              "Please make sure your MySQL service is running and credentials in config.py are correct.")
        return False
        
    try:
        cursor = conn.cursor()
        # Create database if it doesn't exist
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{config.DB_NAME}` DEFAULT CHARACTER SET utf8mb4")
        conn.commit()
    except Error as e:
        print(f"[DATABASE ERROR] Failed to create database: {e}", file=sys.stderr)
        return False
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()
            
    # 2. Reconnect with the database selected to create tables
    conn = get_db_connection(include_db=True)
    if conn is None:
        return False
        
    try:
        cursor = conn.cursor()
        
        # Create blacklist table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS `blacklist` (
                `id` INT AUTO_INCREMENT PRIMARY KEY,
                `url_pattern` VARCHAR(255) NOT NULL UNIQUE,
                `reason` TEXT,
                `date_added` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        """)
        
        # Create scan_history table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS `scan_history` (
                `id` INT AUTO_INCREMENT PRIMARY KEY,
                `url` TEXT NOT NULL,
                `risk_score` INT NOT NULL,
                `risk_level` VARCHAR(50) NOT NULL,
                `is_phishing` TINYINT(1) NOT NULL,
                `scan_date` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        """)
        
        conn.commit()
        print("MySQL Database initialized successfully.")
        return True
    except Error as e:
        print(f"[DATABASE ERROR] Failed to create tables: {e}", file=sys.stderr)
        return False
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

# Database helper functions

def add_to_blacklist(url_pattern: str, reason: str) -> bool:
    """Adds a URL pattern to the blacklist."""
    conn = get_db_connection()
    if not conn:
        return False
    try:
        cursor = conn.cursor()
        query = "INSERT INTO `blacklist` (url_pattern, reason) VALUES (%s, %s) ON DUPLICATE KEY UPDATE reason=%s"
        cursor.execute(query, (url_pattern.strip(), reason.strip(), reason.strip()))
        conn.commit()
        return True
    except Error as e:
        print(f"[DATABASE ERROR] Failed to add to blacklist: {e}", file=sys.stderr)
        return False
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

def remove_from_blacklist(blacklist_id: int) -> bool:
    """Removes a URL pattern from the blacklist by ID."""
    conn = get_db_connection()
    if not conn:
        return False
    try:
        cursor = conn.cursor()
        query = "DELETE FROM `blacklist` WHERE id = %s"
        cursor.execute(query, (blacklist_id,))
        conn.commit()
        return True
    except Error as e:
        print(f"[DATABASE ERROR] Failed to remove from blacklist: {e}", file=sys.stderr)
        return False
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

def get_blacklist(search_query: str = None) -> list:
    """Retrieves all blacklist entries, optionally filtered by a search query."""
    conn = get_db_connection()
    if not conn:
        return []
    try:
        cursor = conn.cursor(dictionary=True)
        if search_query:
            query = "SELECT * FROM `blacklist` WHERE url_pattern LIKE %s ORDER BY date_added DESC"
            cursor.execute(query, (f"%{search_query}%",))
        else:
            query = "SELECT * FROM `blacklist` ORDER BY date_added DESC"
            cursor.execute(query)
        return cursor.fetchall()
    except Error as e:
        print(f"[DATABASE ERROR] Failed to fetch blacklist: {e}", file=sys.stderr)
        return []
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

def check_blacklist_match(url: str) -> dict:
    """
    Checks if a URL matches any blacklisted pattern.
    Checks exact matches, domain matches, or substring patterns.
    """
    blacklist = get_blacklist()
    url_lower = url.lower().strip()
    
    for entry in blacklist:
        pattern = entry["url_pattern"].lower().strip()
        # Clean prefix like http:// or https:// from pattern to check domains
        clean_pattern = re.sub(r"^https?://(www\.)?", "", pattern)
        clean_url = re.sub(r"^https?://(www\.)?", "", url_lower)
        
        # If the pattern is found in the url, we match it (e.g. domain match)
        if clean_pattern in clean_url or pattern in url_lower:
            return entry
    return None

def add_scan_record(url: str, risk_score: int, risk_level: str, is_phishing: bool) -> bool:
    """Logs a URL scan event in the database history."""
    conn = get_db_connection()
    if not conn:
        return False
    try:
        cursor = conn.cursor()
        query = "INSERT INTO `scan_history` (url, risk_score, risk_level, is_phishing) VALUES (%s, %s, %s, %s)"
        cursor.execute(query, (url, risk_score, risk_level, 1 if is_phishing else 0))
        conn.commit()
        return True
    except Error as e:
        print(f"[DATABASE ERROR] Failed to log scan record: {e}", file=sys.stderr)
        return False
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

def get_scan_history(limit: int = 10) -> list:
    """Fetches recent scan records."""
    conn = get_db_connection()
    if not conn:
        return []
    try:
        cursor = conn.cursor(dictionary=True)
        query = "SELECT * FROM `scan_history` ORDER BY scan_date DESC LIMIT %s"
        cursor.execute(query, (limit,))
        return cursor.fetchall()
    except Error as e:
        print(f"[DATABASE ERROR] Failed to fetch scan history: {e}", file=sys.stderr)
        return []
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()

def get_statistics() -> dict:
    """Aggregates security scan statistics from the history and blacklist."""
    stats = {
        "total_scans": 0,
        "safe_scans": 0,
        "suspicious_scans": 0,
        "phishing_scans": 0,
        "blacklist_count": 0
    }
    
    conn = get_db_connection()
    if not conn:
        return stats
        
    try:
        cursor = conn.cursor()
        
        # 1. Total and count by risk levels
        cursor.execute("SELECT COUNT(*), risk_level FROM `scan_history` GROUP BY risk_level")
        results = cursor.fetchall()
        for count, level in results:
            stats["total_scans"] += count
            if level.upper() == "SAFE":
                stats["safe_scans"] += count
            elif level.upper() in ["LOW RISK", "MODERATE RISK", "SUSPICIOUS"]:
                stats["suspicious_scans"] += count
            elif level.upper() in ["HIGH RISK", "PHISHING"]:
                stats["phishing_scans"] += count
                
        # 2. Count blacklist entries
        cursor.execute("SELECT COUNT(*) FROM `blacklist`")
        stats["blacklist_count"] = cursor.fetchone()[0]
        
        return stats
    except Error as e:
        print(f"[DATABASE ERROR] Failed to compile statistics: {e}", file=sys.stderr)
        return stats
    finally:
        if conn.is_connected():
            cursor.close()
            conn.close()
