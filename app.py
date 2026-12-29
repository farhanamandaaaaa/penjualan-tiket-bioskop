
import os
import uuid
import sqlite3
from functools import wraps
from urllib.parse import quote
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort, send_from_directory
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "bioskop_premium_secret_2026"

DATABASE = os.path.join(app.root_path, "bioskop.db")
UPLOAD_FOLDER = os.path.join(app.root_path, "uploads")

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# =========================
# DATABASE DAN MIGRASI
# =========================

def add_column_if_missing(conn, table, column, definition):
    columns = [
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    ]

    if column not in columns:
        conn.execute(
            f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
        )


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT DEFAULT 'admin'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS movies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            genre TEXT,
            duration INTEGER,
            rating TEXT,
            description TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS studios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            rows INTEGER,
            cols INTEGER
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS showtimes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            movie_id INTEGER,
            studio_id INTEGER,
            show_date TEXT,
            show_time TEXT,
            price INTEGER
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer TEXT,
            showtime_id INTEGER,
            seat TEXT,
            total INTEGER,
            status TEXT DEFAULT 'Booked'
        )
    """)

    # Tambahkan kolom baru tanpa menghapus data lama.
    add_column_if_missing(conn, "users", "full_name", "TEXT")
    add_column_if_missing(conn, "movies", "poster", "TEXT")

    add_column_if_missing(conn, "tickets", "customer_user_id", "INTEGER")
    add_column_if_missing(conn, "tickets", "payment_status", "TEXT DEFAULT 'Paid'")
    add_column_if_missing(conn, "tickets", "qr_token", "TEXT")
    add_column_if_missing(conn, "tickets", "verified", "INTEGER DEFAULT 0")

    # Akun admin bawaan jika belum ada.
    conn.execute("""
        INSERT OR IGNORE INTO users (username, password, role)
        VALUES ('admin', 'admin123', 'admin')
    """)

    conn.commit()
    conn.close()


init_db()


# =========================
# LOGIN DAN HAK AKSES
# =========================

def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu.")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            flash("Halaman ini khusus administrator.")
            return redirect(url_for("home"))

        return function(*args, **kwargs)

    return wrapper


def customer_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Silakan login sebagai pelanggan terlebih dahulu.")
            return redirect(url_for("login"))

        if session.get("role") != "customer":
            flash("Fitur ini khusus pelanggan.")
            return redirect(url_for("home"))

        return function(*args, **kwargs)

    return wrapper


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or not username or not password:
            return render_template(
                "register.html",
                error="Semua data wajib diisi."
            )

        if len(password) < 6:
            return render_template(
                "register.html",
                error="Password minimal 6 karakter."
            )

        if password != confirm_password:
            return render_template(
                "register.html",
                error="Konfirmasi password tidak sama."
            )

        conn = get_db()

        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if existing:
            conn.close()
            return render_template(
                "register.html",
                error="Username sudah digunakan."
            )

        conn.execute("""
            INSERT INTO users (username, password, role, full_name)
            VALUES (?, ?, 'customer', ?)
        """, (
            username,
            generate_password_hash(password),
            full_name
        ))

        conn.commit()
        conn.close()

        flash("Pendaftaran berhasil. Silakan login.")
        return redirect(url_for("login"))

    return render_template("register.html", error=None)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user:
            stored_password = user["password"]

            # Mendukung password lama admin dan password hash baru.
            password_valid = False

            if stored_password.startswith(("scrypt:", "pbkdf2:")):
                password_valid = check_password_hash(
                    stored_password, password
                )
            else:
                password_valid = stored_password == password

                # Ubah password lama menjadi hash setelah login berhasil.
                if password_valid:
                    conn.execute(
                        "UPDATE users SET password = ? WHERE id = ?",
                        (generate_password_hash(password), user["id"])
                    )
                    conn.commit()

            if password_valid:
                session.clear()
                session["user_id"] = user["id"]
                session["user"] = user["username"]
                session["role"] = user["role"]

                if user["role"] == "admin":
                    conn.close()
                    return redirect(url_for("dashboard"))

                conn.close()
                return redirect(url_for("home"))

        conn.close()
        error = "Username atau password salah."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    flash("Kamu sudah keluar dari akun.")
    return redirect(url_for("home"))


# =========================
# POSTER FILM
# =========================

@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


# =========================
# HALAMAN PELANGGAN
# =========================

@app.route("/")
def home():
    conn = get_db()

    movies = conn.execute("""
        SELECT * FROM movies
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template("home.html", movies=movies)


@app.route("/movie/<int:movie_id>")
def movie_detail(movie_id):
    conn = get_db()

    movie = conn.execute(
        "SELECT * FROM movies WHERE id = ?",
        (movie_id,)
    ).fetchone()

    if not movie:
        conn.close()
        return "Film tidak ditemukan.", 404

    showtimes = conn.execute("""
        SELECT
            showtimes.*,
            studios.name AS studio_name
        FROM showtimes
        LEFT JOIN studios ON showtimes.studio_id = studios.id
        WHERE showtimes.movie_id = ?
        ORDER BY showtimes.show_date, showtimes.show_time
    """, (movie_id,)).fetchall()

    conn.close()

    return render_template(
        "movie_detail.html",
        movie=movie,
        showtimes=showtimes
    )


# =========================
# PEMESANAN TIKET PELANGGAN
# =========================

@app.route("/booking/<int:showtime_id>", methods=["GET", "POST"])
@customer_required
def booking(showtime_id):
    conn = get_db()

    showtime = conn.execute("""
        SELECT
            showtimes.*,
            movies.title AS title,
            studios.name AS studio_name,
            studios.rows AS studio_rows,
            studios.cols AS studio_cols
        FROM showtimes
        LEFT JOIN movies ON showtimes.movie_id = movies.id
        LEFT JOIN studios ON showtimes.studio_id = studios.id
        WHERE showtimes.id = ?
    """, (showtime_id,)).fetchone()

    if not showtime:
        conn.close()
        return "Jadwal tidak ditemukan.", 404

    booked_seats = conn.execute("""
        SELECT seat FROM tickets
        WHERE showtime_id = ?
        AND status != 'Cancelled'
    """, (showtime_id,)).fetchall()

    booked_seats = [row["seat"].upper() for row in booked_seats]

    if request.method == "POST":
        seat = request.form.get("seat", "").strip().upper()

        if not seat:
            conn.close()
            flash("Silakan pilih nomor kursi.")
            return redirect(url_for("booking", showtime_id=showtime_id))

        # Pastikan kursi sesuai ukuran studio.
        rows = int(showtime["studio_rows"] or 0)
        cols = int(showtime["studio_cols"] or 0)

        if rows < 1 or cols < 1 or len(seat) < 2:
            conn.close()
            flash("Data kursi studio belum valid.")
            return redirect(url_for("booking", showtime_id=showtime_id))

        row_letter = seat[0]
        seat_number = seat[1:]

        if (
            not row_letter.isalpha()
            or not seat_number.isdigit()
            or ord(row_letter) - ord("A") >= rows
            or int(seat_number) < 1
            or int(seat_number) > cols
        ):
            conn.close()
            flash("Nomor kursi tidak sesuai dengan studio.")
            return redirect(url_for("booking", showtime_id=showtime_id))

        existing = conn.execute("""
            SELECT id FROM tickets
            WHERE showtime_id = ?
            AND UPPER(seat) = ?
            AND status != 'Cancelled'
        """, (showtime_id, seat)).fetchone()

        if existing:
            conn.close()
            flash("Kursi tersebut sudah dipesan.")
            return redirect(url_for("booking", showtime_id=showtime_id))

        user = conn.execute(
            "SELECT * FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

        customer = user["full_name"] or user["username"]
        token = uuid.uuid4().hex

        cursor = conn.execute("""
            INSERT INTO tickets
            (customer, showtime_id, seat, total, status,
             customer_user_id, payment_status, qr_token, verified)
            VALUES (?, ?, ?, ?, 'Pending', ?, 'Pending', ?, 0)
        """, (
            customer,
            showtime_id,
            seat,
            showtime["price"],
            session["user_id"],
            token
        ))

        ticket_id = cursor.lastrowid
        conn.commit()
        conn.close()

        return redirect(url_for("payment", ticket_id=ticket_id))

    user = conn.execute(
        "SELECT * FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    customer_name = user["full_name"] or user["username"]

    conn.close()

    return render_template(
        "booking.html",
        showtime=showtime,
        booked_seats=booked_seats,
        customer_name=customer_name
    )


# =========================
# PEMBAYARAN QR SIMULASI
# =========================

@app.route("/payment/<int:ticket_id>")
@customer_required
def payment(ticket_id):
    conn = get_db()

    ticket = conn.execute("""
        SELECT
            tickets.*,
            movies.title AS title,
            showtimes.show_date AS show_date,
            showtimes.show_time AS show_time
        FROM tickets
        JOIN showtimes ON tickets.showtime_id = showtimes.id
        JOIN movies ON showtimes.movie_id = movies.id
        WHERE tickets.id = ?
        AND tickets.customer_user_id = ?
    """, (ticket_id, session["user_id"])).fetchone()

    conn.close()

    if not ticket:
        return "Tiket tidak ditemukan.", 404

    if ticket["payment_status"] == "Paid":
        return redirect(url_for("my_tickets"))

    payment_data = f"BIOSKOP-PREMIUM-SIMULASI|{ticket['id']}|{ticket['qr_token']}"

    payment_qr_url = (
        "https://api.qrserver.com/v1/create-qr-code/"
        "?size=240x240&data=" + quote(payment_data)
    )

    return render_template(
        "payment.html",
        ticket=ticket,
        payment_qr_url=payment_qr_url
    )


@app.route("/payment/confirm/<int:ticket_id>", methods=["POST"])
@customer_required
def confirm_payment(ticket_id):
    conn = get_db()

    ticket = conn.execute("""
        SELECT id FROM tickets
        WHERE id = ? AND customer_user_id = ?
    """, (ticket_id, session["user_id"])).fetchone()

    if not ticket:
        conn.close()
        return "Tiket tidak ditemukan.", 404

    conn.execute("""
        UPDATE tickets
        SET payment_status = 'Paid',
            status = 'Booked'
        WHERE id = ?
    """, (ticket_id,))

    conn.commit()
    conn.close()

    flash("Pembayaran simulasi berhasil. Tiket kamu sudah aktif!")
    return redirect(url_for("my_tickets"))


# =========================
# TIKET SAYA
# =========================

@app.route("/my-tickets")
@customer_required
def my_tickets():
    conn = get_db()

    tickets = conn.execute("""
        SELECT
            tickets.*,
            movies.title AS title,
            showtimes.show_date AS show_date,
            showtimes.show_time AS show_time
        FROM tickets
        JOIN showtimes ON tickets.showtime_id = showtimes.id
        JOIN movies ON showtimes.movie_id = movies.id
        WHERE tickets.customer_user_id = ?
        ORDER BY tickets.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    ticket_data = []

    for ticket in tickets:
        item = dict(ticket)

        if item["qr_token"]:
            verify_url = url_for(
                "verify_ticket",
                token=item["qr_token"],
                _external=True
            )

            item["qr_image"] = (
                "https://api.qrserver.com/v1/create-qr-code/"
                "?size=200x200&data=" + quote(verify_url)
            )
        else:
            item["qr_image"] = None

        ticket_data.append(item)

    return render_template(
        "my_tickets.html",
        tickets=ticket_data
    )


# =========================
# VERIFIKASI QR TIKET
# =========================

@app.route("/verify-ticket/<token>")
@admin_required
def verify_ticket(token):
    conn = get_db()

    ticket = conn.execute("""
        SELECT
            tickets.*,
            movies.title AS title,
            showtimes.show_date AS show_date,
            showtimes.show_time AS show_time,
            studios.name AS studio_name
        FROM tickets
        JOIN showtimes ON tickets.showtime_id = showtimes.id
        JOIN movies ON showtimes.movie_id = movies.id
        LEFT JOIN studios ON showtimes.studio_id = studios.id
        WHERE tickets.qr_token = ?
    """, (token,)).fetchone()

    if not ticket:
        conn.close()
        return "QR tiket tidak valid.", 404

    if ticket["payment_status"] != "Paid":
        conn.close()
        return "Tiket belum dibayar.", 403

    if ticket["verified"]:
        conn.close()
        return "Tiket ini sudah pernah digunakan.", 403

    conn.execute(
        "UPDATE tickets SET verified = 1 WHERE id = ?",
        (ticket["id"],)
    )

    conn.commit()
    conn.close()

    return render_template("ticket_valid.html", ticket=ticket)


# =========================
# ADMIN DASHBOARD
# =========================

@app.route("/dashboard")
@admin_required
def dashboard():
    conn = get_db()

    stats = {
        "movies": conn.execute(
            "SELECT COUNT(*) FROM movies"
        ).fetchone()[0],

        "studios": conn.execute(
            "SELECT COUNT(*) FROM studios"
        ).fetchone()[0],

        "showtimes": conn.execute(
            "SELECT COUNT(*) FROM showtimes"
        ).fetchone()[0],

        "tickets": conn.execute(
            "SELECT COUNT(*) FROM tickets"
        ).fetchone()[0]
    }

    conn.close()

    return render_template("dashboard.html", stats=stats)


# =========================
# KELOLA FILM
# =========================

@app.route("/movies")
@admin_required
def movies():
    conn = get_db()
    data = conn.execute(
        "SELECT * FROM movies ORDER BY id DESC"
    ).fetchall()
    conn.close()

    return render_template("movies.html", movies=data)


@app.route("/movies/add", methods=["GET", "POST"])
@admin_required
def add_movie():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        genre = request.form.get("genre", "")
        duration = request.form.get("duration", 0)
        rating = request.form.get("rating", "")
        description = request.form.get("description", "")

        poster_file = request.files.get("poster")
        poster_name = None

        if not title:
            flash("Judul film wajib diisi.")
            return redirect(url_for("add_movie"))

        if poster_file and poster_file.filename:
            if not allowed_file(poster_file.filename):
                flash("Format poster harus JPG, JPEG, PNG, atau WEBP.")
                return redirect(url_for("add_movie"))

            extension = secure_filename(
                poster_file.filename
            ).rsplit(".", 1)[1].lower()

            poster_name = f"{uuid.uuid4().hex}.{extension}"

            poster_file.save(
                os.path.join(UPLOAD_FOLDER, poster_name)
            )

        conn = get_db()

        conn.execute("""
            INSERT INTO movies
            (title, genre, duration, rating, description, poster)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (title, genre, duration, rating, description, poster_name))

        conn.commit()
        conn.close()

        flash("Film berhasil ditambahkan!")
        return redirect(url_for("movies"))

    return render_template("movies.html", movies=[])

@app.route("/movies/edit/<int:movie_id>", methods=["GET", "POST"])
@admin_required
def edit_movie(movie_id):
    conn = get_db()

    movie = conn.execute(
        "SELECT * FROM movies WHERE id = ?", (movie_id,)
    ).fetchone()

    if not movie:
        conn.close()
        flash("Film tidak ditemukan.")
        return redirect(url_for("movies"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        genre = request.form.get("genre", "").strip()
        duration = request.form.get("duration", 0)
        rating = request.form.get("rating", "")
        description = request.form.get("description", "")

        poster_file = request.files.get("poster")
        poster_name = movie["poster"]

        if not title:
            conn.close()
            flash("Judul film wajib diisi.")
            return redirect(url_for("edit_movie", movie_id=movie_id))

        if poster_file and poster_file.filename:
            if not allowed_file(poster_file.filename):
                conn.close()
                flash("Poster harus JPG, JPEG, PNG, atau WEBP.")
                return redirect(url_for("edit_movie", movie_id=movie_id))

            extension = secure_filename(
                poster_file.filename
            ).rsplit(".", 1)[1].lower()

            poster_name = f"{uuid.uuid4().hex}.{extension}"

            poster_file.save(
                os.path.join(app.config["UPLOAD_FOLDER"], poster_name)
            )

        conn.execute("""
            UPDATE movies
            SET title = ?, genre = ?, duration = ?,
                rating = ?, description = ?, poster = ?
            WHERE id = ?
        """, (
            title, genre, duration,
            rating, description, poster_name, movie_id
        ))

        conn.commit()
        conn.close()

        flash("Data film berhasil diperbarui.")
        return redirect(url_for("movies"))

    conn.close()
    return render_template("edit_movie.html", movie=movie)



@app.route("/movies/delete/<int:movie_id>")
@admin_required
def delete_movie(movie_id):
    conn = get_db()
    conn.execute("DELETE FROM movies WHERE id = ?", (movie_id,))
    conn.commit()
    conn.close()

    flash("Film berhasil dihapus.")
    return redirect(url_for("movies"))


# =========================
# KELOLA STUDIO
# =========================

@app.route("/studios")
@admin_required
def studios():
    conn = get_db()
    data = conn.execute(
        "SELECT * FROM studios ORDER BY id DESC"
    ).fetchall()
    conn.close()

    return render_template("studios.html", studios=data)


@app.route("/studios/add", methods=["GET", "POST"])
@admin_required
def add_studio():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        rows = request.form.get("rows", 0)
        cols = request.form.get("cols", 0)

        if not name:
            flash("Nama studio wajib diisi.")
            return redirect(url_for("add_studio"))

        conn = get_db()
        conn.execute("""
            INSERT INTO studios (name, rows, cols)
            VALUES (?, ?, ?)
        """, (name, rows, cols))
        conn.commit()
        conn.close()

        flash("Studio berhasil ditambahkan.")
        return redirect(url_for("studios"))

    return render_template("studios.html", studios=[])


@app.route("/studios/delete/<int:studio_id>")
@admin_required
def delete_studio(studio_id):
    conn = get_db()
    conn.execute("DELETE FROM studios WHERE id = ?", (studio_id,))
    conn.commit()
    conn.close()

    flash("Studio berhasil dihapus.")
    return redirect(url_for("studios"))


# =========================
# KELOLA JADWAL
# =========================

@app.route("/showtimes")
@admin_required
def showtimes():
    conn = get_db()

    data = conn.execute("""
        SELECT
            showtimes.*,
            movies.title AS movie_title,
            studios.name AS studio_name
        FROM showtimes
        LEFT JOIN movies ON showtimes.movie_id = movies.id
        LEFT JOIN studios ON showtimes.studio_id = studios.id
        ORDER BY showtimes.show_date DESC, showtimes.show_time
    """).fetchall()

    movies_data = conn.execute(
        "SELECT * FROM movies"
    ).fetchall()

    studios_data = conn.execute(
        "SELECT * FROM studios"
    ).fetchall()

    conn.close()

    return render_template(
        "showtimes.html",
        showtimes=data,
        movies=movies_data,
        studios=studios_data
    )


@app.route("/showtimes/add", methods=["GET", "POST"])
@admin_required
def add_showtime():
    if request.method == "POST":
        movie_id = request.form.get("movie_id")
        studio_id = request.form.get("studio_id")
        show_date = request.form.get("show_date")
        show_time = request.form.get("show_time")
        price = request.form.get("price", 0)

        conn = get_db()
        conn.execute("""
            INSERT INTO showtimes
            (movie_id, studio_id, show_date, show_time, price)
            VALUES (?, ?, ?, ?, ?)
        """, (movie_id, studio_id, show_date, show_time, price))
        conn.commit()
        conn.close()

        flash("Jadwal berhasil ditambahkan.")
        return redirect(url_for("showtimes"))

    return redirect(url_for("showtimes"))


@app.route("/showtimes/delete/<int:showtime_id>")
@admin_required
def delete_showtime(showtime_id):
    conn = get_db()
    conn.execute(
        "DELETE FROM showtimes WHERE id = ?",
        (showtime_id,)
    )
    conn.commit()
    conn.close()

    flash("Jadwal berhasil dihapus.")
    return redirect(url_for("showtimes"))


# =========================
# KELOLA TIKET ADMIN
# =========================

@app.route("/tickets")
@admin_required
def tickets():
    conn = get_db()

    data = conn.execute("""
        SELECT
            tickets.*,
            movies.title AS movie_title,
            showtimes.show_date AS show_date,
            showtimes.show_time AS show_time
        FROM tickets
        LEFT JOIN showtimes ON tickets.showtime_id = showtimes.id
        LEFT JOIN movies ON showtimes.movie_id = movies.id
        ORDER BY tickets.id DESC
    """).fetchall()

    schedules = conn.execute("""
        SELECT
            showtimes.*,
            movies.title AS movie_title
        FROM showtimes
        LEFT JOIN movies ON showtimes.movie_id = movies.id
    """).fetchall()

    conn.close()

    return render_template(
        "tickets.html",
        tickets=data,
        showtimes=schedules
    )


@app.route("/tickets/add", methods=["POST"])
@admin_required
def add_ticket():
    customer = request.form.get("customer", "").strip()
    showtime_id = request.form.get("showtime_id")
    seat = request.form.get("seat", "").strip().upper()

    conn = get_db()

    schedule = conn.execute(
        "SELECT price FROM showtimes WHERE id = ?",
        (showtime_id,)
    ).fetchone()

    if not customer or not seat or not schedule:
        conn.close()
        flash("Data tiket tidak lengkap.")
        return redirect(url_for("tickets"))

    existing = conn.execute("""
        SELECT id FROM tickets
        WHERE showtime_id = ?
        AND UPPER(seat) = ?
        AND status != 'Cancelled'
    """, (showtime_id, seat)).fetchone()

    if existing:
        conn.close()
        flash("Kursi tersebut sudah dipesan.")
        return redirect(url_for("tickets"))

    conn.execute("""
        INSERT INTO tickets
        (customer, showtime_id, seat, total, status, payment_status)
        VALUES (?, ?, ?, ?, 'Booked', 'Paid')
    """, (customer, showtime_id, seat, schedule["price"]))

    conn.commit()
    conn.close()

    flash("Tiket berhasil ditambahkan.")
    return redirect(url_for("tickets"))


# =========================
# LAPORAN
# =========================

@app.route("/reports")
@admin_required
def reports():
    conn = get_db()

    total = conn.execute("""
        SELECT COALESCE(SUM(total), 0)
        FROM tickets
        WHERE status != 'Cancelled'
        AND payment_status = 'Paid'
    """).fetchone()[0]

    conn.close()

    return render_template("reports.html", total=total)


# =========================
# KELOLA PENGGUNA
# =========================

@app.route("/users")
@admin_required
def users():
    conn = get_db()
    data = conn.execute(
        "SELECT * FROM users ORDER BY id DESC"
    ).fetchall()
    conn.close()

    return render_template("users.html", users=data)

 # ============================
# SCAN QR TIKET
# ============================

@app.route("/scan-ticket")
@admin_required
def scan_ticket():
    return render_template("scan_ticket.html")


# =========================
# JALANKAN WEBSITE
# =========================

if __name__ == "__main__":
    app.run(debug=True)
