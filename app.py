from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime
from http import HTTPStatus
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "parking.db"
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8000"))


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt, digest = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt).split("$", 1)[1], digest)


def init_db() -> None:
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS slots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL UNIQUE,
                level TEXT NOT NULL,
                type TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'vacant',
                sensor_updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS reservations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                slot_id INTEGER NOT NULL,
                vehicle_number TEXT NOT NULL,
                payment_status TEXT NOT NULL DEFAULT 'pending',
                entry_time TEXT,
                exit_time TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id),
                FOREIGN KEY (slot_id) REFERENCES slots (id)
            );
            """
        )

        existing = conn.execute("SELECT COUNT(*) FROM slots").fetchone()[0]
        if existing == 0:
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            slots = [
                ("A1", "Basement 1", "Compact", "vacant"),
                ("A2", "Basement 1", "Compact", "vacant"),
                ("A3", "Basement 1", "EV Charging", "vacant"),
                ("B1", "Ground", "Standard", "vacant"),
                ("B2", "Ground", "Standard", "occupied"),
                ("B3", "Ground", "Accessible", "vacant"),
                ("C1", "Level 1", "Standard", "vacant"),
                ("C2", "Level 1", "SUV", "occupied"),
                ("C3", "Level 1", "SUV", "vacant"),
                ("D1", "Level 2", "Standard", "vacant"),
                ("D2", "Level 2", "EV Charging", "vacant"),
                ("D3", "Level 2", "Compact", "vacant"),
            ]
            conn.executemany(
                "INSERT INTO slots (code, level, type, status, sensor_updated_at) VALUES (?, ?, ?, ?, ?)",
                [(code, level, slot_type, status, now) for code, level, slot_type, status in slots],
            )


def render_template(template_name: str, **context: object) -> bytes:
    template = (TEMPLATES_DIR / template_name).read_text(encoding="utf-8")
    for key, value in context.items():
        template = template.replace("{{ " + key + " }}", str(value))
    return template.encode("utf-8")


def html_escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


class SmartParkingHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path.startswith("/static/"):
            self.serve_static(parsed.path.removeprefix("/static/"))
            return

        if parsed.path in ("/", "/login"):
            self.page_login()
        elif parsed.path == "/signup":
            self.page_signup()
        elif parsed.path == "/dashboard":
            self.page_dashboard()
        elif parsed.path == "/logout":
            self.send_response(HTTPStatus.SEE_OTHER)
            self.clear_session()
            self.send_header("Location", "/login")
            self.end_headers()
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Page not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        routes = {
            "/signup": self.handle_signup,
            "/login": self.handle_login,
            "/reserve": self.handle_reserve,
            "/pay": self.handle_pay,
            "/entry": self.handle_entry,
            "/exit": self.handle_exit,
            "/sensor": self.handle_sensor,
        }
        handler = routes.get(parsed.path)
        if handler:
            handler()
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Page not found")

    def get_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")
        return {key: values[0] for key, values in parse_qs(body).items()}

    def get_current_user(self) -> sqlite3.Row | None:
        cookies = self.headers.get("Cookie", "")
        session_token = None
        for item in cookies.split(";"):
            if item.strip().startswith("session="):
                session_token = item.strip().split("=", 1)[1]
                break
        if not session_token:
            return None
        try:
            user_id, signature = session_token.split(":", 1)
        except ValueError:
            return None
        expected = hmac.new(b"smart-parking-demo", user_id.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None
        with get_db() as conn:
            return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def set_session(self, user_id: int) -> None:
        signature = hmac.new(b"smart-parking-demo", str(user_id).encode(), hashlib.sha256).hexdigest()
        self.send_header("Set-Cookie", f"session={user_id}:{signature}; HttpOnly; SameSite=Lax; Path=/")

    def clear_session(self) -> None:
        self.send_header("Set-Cookie", "session=; Max-Age=0; Path=/")

    def page_login(self, message: str = "") -> None:
        user = self.get_current_user()
        if user:
            self.redirect("/dashboard")
            return
        self.respond(render_template("login.html", message=message))

    def page_signup(self, message: str = "") -> None:
        self.respond(render_template("signup.html", message=message))

    def page_dashboard(self, notice: str = "") -> None:
        user = self.get_current_user()
        if not user:
            self.redirect("/login")
            return
        with get_db() as conn:
            slots = conn.execute("SELECT * FROM slots ORDER BY code").fetchall()
            reservations = conn.execute(
                """
                SELECT reservations.*, slots.code, slots.level, slots.type
                FROM reservations
                JOIN slots ON slots.id = reservations.slot_id
                WHERE user_id = ?
                ORDER BY reservations.id DESC
                """,
                (user["id"],),
            ).fetchall()

        slot_cards = "".join(self.slot_card(slot) for slot in slots)
        reservation_rows = "".join(self.reservation_row(row) for row in reservations)
        if not reservation_rows:
            reservation_rows = "<tr><td colspan='7' class='empty'>No reservations yet.</td></tr>"

        vacant = sum(1 for slot in slots if slot["status"] == "vacant")
        occupied = len(slots) - vacant
        self.respond(
            render_template(
                "dashboard.html",
                name=html_escape(user["name"]),
                notice=notice,
                slot_cards=slot_cards,
                reservation_rows=reservation_rows,
                total=len(slots),
                vacant=vacant,
                occupied=occupied,
            )
        )

    def slot_card(self, slot: sqlite3.Row) -> str:
        status = slot["status"]
        disabled = "disabled" if status != "vacant" else ""
        return f"""
        <article class="slot {status}">
            <div>
                <strong>{html_escape(slot["code"])}</strong>
                <span>{html_escape(slot["level"])} · {html_escape(slot["type"])}</span>
            </div>
            <span class="badge">{status.title()}</span>
            <form method="post" action="/reserve">
                <input type="hidden" name="slot_id" value="{slot["id"]}">
                <input name="vehicle_number" placeholder="Vehicle no." required {disabled}>
                <button {disabled}>Reserve</button>
            </form>
        </article>
        """

    def reservation_row(self, row: sqlite3.Row) -> str:
        entry_label = "Entered" if row["entry_time"] else "Mark Entry"
        exit_label = "Exited" if row["exit_time"] else "Mark Exit"
        pay_label = "Paid" if row["payment_status"] == "paid" else "Pay"
        return f"""
        <tr>
            <td>{html_escape(row["code"])}</td>
            <td>{html_escape(row["vehicle_number"])}</td>
            <td>{html_escape(row["level"])}</td>
            <td>{html_escape(row["payment_status"].title())}</td>
            <td>{html_escape(row["created_at"])}</td>
            <td>
                <form method="post" action="/pay"><input type="hidden" name="reservation_id" value="{row["id"]}"><button {'disabled' if row["payment_status"] == 'paid' else ''}>{pay_label}</button></form>
            </td>
            <td class="actions">
                <form method="post" action="/entry"><input type="hidden" name="reservation_id" value="{row["id"]}"><button {'disabled' if row["entry_time"] else ''}>{entry_label}</button></form>
                <form method="post" action="/exit"><input type="hidden" name="reservation_id" value="{row["id"]}"><button {'disabled' if row["exit_time"] else ''}>{exit_label}</button></form>
            </td>
        </tr>
        """

    def handle_signup(self) -> None:
        form = self.get_form()
        name = form.get("name", "").strip()
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        if not name or not email or len(password) < 6:
            self.page_signup("Please enter a name, valid email, and password of at least 6 characters.")
            return
        try:
            with get_db() as conn:
                cursor = conn.execute(
                    "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (name, email, hash_password(password), datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                )
            self.send_response(HTTPStatus.SEE_OTHER)
            self.set_session(cursor.lastrowid)
            self.send_header("Location", "/dashboard")
            self.end_headers()
        except sqlite3.IntegrityError:
            self.page_signup("An account with this email already exists.")

    def handle_login(self) -> None:
        form = self.get_form()
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        with get_db() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            self.page_login("Invalid email or password.")
            return
        self.send_response(HTTPStatus.SEE_OTHER)
        self.set_session(user["id"])
        self.send_header("Location", "/dashboard")
        self.end_headers()

    def handle_reserve(self) -> None:
        user = self.require_user()
        if not user:
            return
        form = self.get_form()
        slot_id = form.get("slot_id", "")
        vehicle_number = form.get("vehicle_number", "").strip().upper()
        if not vehicle_number:
            self.page_dashboard("Enter a vehicle number before reserving.")
            return
        with get_db() as conn:
            slot = conn.execute("SELECT * FROM slots WHERE id = ?", (slot_id,)).fetchone()
            if not slot or slot["status"] != "vacant":
                self.page_dashboard("That slot is no longer available.")
                return
            conn.execute("UPDATE slots SET status = 'occupied', sensor_updated_at = ? WHERE id = ?", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), slot_id))
            conn.execute(
                "INSERT INTO reservations (user_id, slot_id, vehicle_number, created_at) VALUES (?, ?, ?, ?)",
                (user["id"], slot_id, vehicle_number, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
        self.redirect("/dashboard")

    def handle_pay(self) -> None:
        self.update_reservation("payment_status = 'paid'", "Payment completed.")

    def handle_entry(self) -> None:
        self.update_reservation("entry_time = ?", "Vehicle entry recorded.", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def handle_exit(self) -> None:
        user = self.require_user()
        if not user:
            return
        reservation_id = self.get_form().get("reservation_id", "")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with get_db() as conn:
            row = conn.execute("SELECT * FROM reservations WHERE id = ? AND user_id = ?", (reservation_id, user["id"])).fetchone()
            if row:
                conn.execute("UPDATE reservations SET exit_time = ? WHERE id = ?", (now, reservation_id))
                conn.execute("UPDATE slots SET status = 'vacant', sensor_updated_at = ? WHERE id = ?", (now, row["slot_id"]))
        self.redirect("/dashboard")

    def handle_sensor(self) -> None:
        user = self.require_user()
        if not user:
            return
        form = self.get_form()
        slot_id = form.get("slot_id", "")
        status = form.get("status", "vacant")
        if status not in {"vacant", "occupied"}:
            status = "vacant"
        with get_db() as conn:
            conn.execute("UPDATE slots SET status = ?, sensor_updated_at = ? WHERE id = ?", (status, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), slot_id))
        self.redirect("/dashboard")

    def update_reservation(self, assignment: str, notice: str, value: str | None = None) -> None:
        user = self.require_user()
        if not user:
            return
        reservation_id = self.get_form().get("reservation_id", "")
        with get_db() as conn:
            if value is None:
                conn.execute(f"UPDATE reservations SET {assignment} WHERE id = ? AND user_id = ?", (reservation_id, user["id"]))
            else:
                conn.execute(f"UPDATE reservations SET {assignment} WHERE id = ? AND user_id = ?", (value, reservation_id, user["id"]))
        self.redirect("/dashboard")

    def require_user(self) -> sqlite3.Row | None:
        user = self.get_current_user()
        if not user:
            self.redirect("/login")
            return None
        return user

    def serve_static(self, filename: str) -> None:
        path = (STATIC_DIR / filename).resolve()
        if not str(path).startswith(str(STATIC_DIR.resolve())) or not path.exists():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        content_type = "text/css" if path.suffix == ".css" else "application/javascript"
        self.respond(path.read_bytes(), content_type)

    def respond(self, body: bytes, content_type: str = "text/html; charset=utf-8") -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, location: str) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


if __name__ == "__main__":
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), SmartParkingHandler)
    print(f"Smart Parking Allocation System running on {HOST}:{PORT}")
    server.serve_forever()
