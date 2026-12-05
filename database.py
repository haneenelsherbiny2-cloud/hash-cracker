
import sqlite3
from pathlib import Path
from logger import log_event, log_error

# Keep the database in the main project folder
DB_PATH = Path(__file__).resolve().parent / "hash_cracker.db"


def initialize_database():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hash_value TEXT,
        plaintext TEXT,
        time_taken REAL,
        total_attempts INTEGER
    )
    """)

    conn.commit()
    conn.close()

    log_event("Database initialized successfully")


def save_result(hash_value, plaintext, time_taken, total_attempts):
    conn = None

    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
        INSERT INTO results
        (hash_value, plaintext, time_taken, total_attempts)
        VALUES (?, ?, ?, ?)
        """, (hash_value, plaintext, time_taken, total_attempts))

        conn.commit()

        result_id = cursor.lastrowid

        log_event(
            f"Successful result saved | "
            f"ID: {result_id} | "
            f"Hash: {hash_value} | "
            f"Plaintext: {plaintext} | "
            f"Time: {time_taken} seconds | "
            f"Attempts: {total_attempts}"
        )

        return result_id

    except sqlite3.Error as error:
        log_error(f"Database error: {error}")
        raise

    finally:
        if conn is not None:
            conn.close()


def get_all_results():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM results")

    results = cursor.fetchall()

    conn.close()

    return results


if __name__ == "__main__":
    initialize_database()
    print("Database is ready!")
