"""
User Management & Provisioning CLI for YemenScan.

Allows administrators and developers to:
- Create or reset users with proper Argon2id password hashing.
- Assign roles (admin, user).
- Manage users directly in PostgreSQL.
- List all existing registered users.

Usage:
    python create_user.py                                               # List users or create default admin
    python create_user.py --username user1 --password Password123!      # Create user
    python create_user.py --username boss --password BossPass123! --role admin
"""

import argparse
import getpass
import sys
import os
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Add current directory to path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

load_dotenv(os.path.join(BASE_DIR, ".env"))

from models.user import User, UserRole
from core.security import get_password_hash, validate_password_strength


def get_postgres_engine():
    db_url = (os.getenv("DATABASE_URL") or "").strip()
    if not db_url:
        raise RuntimeError(
            "DATABASE_URL environment variable is required (configure it in .env; no hardcoded default credentials)."
        )
    if db_url.startswith("postgresql://"):
        db_url = db_url.replace("postgresql://", "postgresql+psycopg2://", 1)
    return create_engine(db_url, connect_args={"connect_timeout": 5})


def add_or_update_user(engine_target, username, email, password, role="user", is_active=True):
    Session = sessionmaker(bind=engine_target)
    session = Session()
    try:
        # Check if users table exists
        User.__table__.create(bind=engine_target, checkfirst=True)

        user = session.query(User).filter(
            (User.username == username) | (User.email == email)
        ).first()

        hashed = get_password_hash(password)
        if user:
            user.username = username
            user.email = email
            user.hashed_password = hashed
            user.role = role
            user.is_active = is_active
            action = "Updated existing"
        else:
            user = User(
                username=username,
                email=email,
                hashed_password=hashed,
                role=role,
                is_active=is_active
            )
            session.add(user)
            action = "Created new"

        session.commit()
        session.refresh(user)
        return True, f"{action} user '{username}' (id={user.id}, role={user.role})"
    except Exception as e:
        session.rollback()
        return False, str(e)
    finally:
        session.close()


def list_users(engine_target, label):
    print(f"\n--- Registered Users in {label} ---")
    Session = sessionmaker(bind=engine_target)
    session = Session()
    try:
        User.__table__.create(bind=engine_target, checkfirst=True)
        users = session.query(User).all()
        if not users:
            print("  (No users found)")
            return []
        for u in users:
            print(f"  [ID: {u.id}] Username: {u.username:<16} Email: {u.email:<25} Role: {u.role:<10} Active: {u.is_active}")
        return users
    except Exception as e:
        print(f"  Could not read {label}: {e}")
        return []
    finally:
        session.close()


def main():
    parser = argparse.ArgumentParser(description="YemenScan User Provisioning Tool")
    parser.add_argument("--username", "-u", type=str, help="Username to create or update")
    parser.add_argument("--email", "-e", type=str, help="Email address (default: <username>@yemenscan.ye)")
    parser.add_argument("--password", "-p", type=str, help="Account password")
    parser.add_argument("--role", "-r", choices=["admin", "user"], default="user", help="User role (default: user)")
    parser.add_argument("--list", "-l", action="store_true", help="List all users")
    parser.add_argument(
        "--bootstrap-admin",
        action="store_true",
        help="Initialize first admin account using --password, YEMENSCAN_BOOTSTRAP_ADMIN_PASSWORD, or interactive prompt",
    )
    args = parser.parse_args()

    pg_eng = get_postgres_engine()

    # If --list or no user creation arguments provided
    if args.list or (not args.username and not args.password and not args.bootstrap_admin):
        try:
            with pg_eng.connect():
                pass
            users_pg = list_users(pg_eng, "PostgreSQL")
        except Exception as e:
            print(f"\n--- PostgreSQL ---: Connection unavailable ({type(e).__name__})")
            sys.exit(1)

        if not args.list and not users_pg:
            print(
                "\n[!] No users exist in PostgreSQL. Default hardcoded admin passwords are disabled.\n"
                "    Bootstrap an administrator explicitly with:\n"
                "      python create_user.py --bootstrap-admin --username admin --email admin@example.com\n"
                "    (Password will be read from --password, YEMENSCAN_BOOTSTRAP_ADMIN_PASSWORD, or secure prompt.)"
            )
            return

    if args.bootstrap_admin:
        args.username = (args.username or "admin").strip().lower()
        args.role = UserRole.admin.value
        if not args.password:
            env_pwd = (os.getenv("YEMENSCAN_BOOTSTRAP_ADMIN_PASSWORD") or "").strip()
            if env_pwd:
                args.password = env_pwd
            elif sys.stdin.isatty():
                p1 = getpass.getpass("Enter strong password for initial admin: ")
                p2 = getpass.getpass("Confirm password: ")
                if p1 != p2:
                    print("[!] Passwords do not match.")
                    sys.exit(1)
                args.password = p1
            else:
                print(
                    "[!] Refusing to bootstrap admin without an explicit password. "
                    "Provide --password or set YEMENSCAN_BOOTSTRAP_ADMIN_PASSWORD."
                )
                sys.exit(1)

    if args.username and not args.password:
        env_pwd = (os.getenv("YEMENSCAN_BOOTSTRAP_ADMIN_PASSWORD") or "").strip() if args.role == "admin" else ""
        if env_pwd:
            args.password = env_pwd
        elif sys.stdin.isatty():
            p1 = getpass.getpass(f"Enter strong password for '{args.username}': ")
            p2 = getpass.getpass("Confirm password: ")
            if p1 != p2:
                print("[!] Passwords do not match.")
                sys.exit(1)
            args.password = p1
        else:
            print("[!] Password is required via --password or interactive prompt.")
            sys.exit(1)

    if args.username and args.password:
        is_strong, pwd_err = validate_password_strength(args.password)
        if not is_strong:
            print(f"[!] Weak password rejected: {pwd_err}")
            sys.exit(1)

        username = args.username.strip().lower()
        email = (args.email or f"{username}@yemenscan.ye").strip().lower()
        password = args.password
        role = args.role

        print(f"\n[*] Provisioning user: {username} ({role})...")

        ok_pg, msg_pg = add_or_update_user(pg_eng, username, email, password, role)
        print(f"  [PostgreSQL] : {'SUCCESS' if ok_pg else 'FAILED'} - {msg_pg}")
        if not ok_pg:
            sys.exit(1)

        print("\n[✔] Provisioning complete! Account ready:")
        print(f"    - Username / Email : {username}  (or {email})")
        print("    - Password         : [REDACTED]")
        print(f"    - Role             : {role}")


if __name__ == "__main__":
    main()
