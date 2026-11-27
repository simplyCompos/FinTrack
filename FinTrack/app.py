import sqlite3
import os
from pathlib import Path
from functools import wraps
from decimal import Decimal, InvalidOperation
from datetime import date, timedelta
from dotenv import load_dotenv
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash,
    jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect, CSRFError
load_dotenv()
import calendar
app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECRET_KEY не знайдено. Перевір файл .env.")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
csrf = CSRFProtect(app)
@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    app.logger.warning("CSRF ERROR: %s", error.description)
    return f"Помилка CSRF: {error.description}", 400

DATABASE = Path(__file__).parent / "database.db"

def get_db_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection

def init_db():
    connection = get_db_connection()

    try:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS categories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                type TEXT NOT NULL CHECK(type IN ('income', 'expense')),

                UNIQUE(id, user_id),

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                category_id INTEGER NOT NULL,
                amount INTEGER NOT NULL CHECK(amount > 0),
                type TEXT NOT NULL CHECK(type IN ('income', 'expense')),
                date TEXT NOT NULL,
                description TEXT,

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE,

                FOREIGN KEY (category_id, user_id)
                    REFERENCES categories(id, user_id)
                    ON DELETE CASCADE
            );
        """)

        connection.commit()

    finally:
        connection.close()

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({
                    "error": "Необхідна авторизація"
                }), 401

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not 3 <= len(username) <= 30:
            flash("Логін повинен містити від 3 до 30 символів.")
            return redirect(url_for("register"))

        if len(email) > 254:
            flash("Email не повинен перевищувати 254 символи.")
            return redirect(url_for("register"))

        if not username or not email or not password:
            flash("Заповніть усі поля.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Пароль повинен містити щонайменше 8 символів.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        connection = get_db_connection()

        try:
            cursor = connection.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, password_hash)
            )
            user_id = cursor.lastrowid

            default_categories = [
                ("Зарплата", "income"),
                ("Подарунки", "income"),
                ("Їжа", "expense"),
                ("Транспорт", "expense"),
                ("Розваги", "expense"),
                ("Інше", "expense")
            ]

            connection.executemany(
                "INSERT INTO categories (user_id, name, type) VALUES (?, ?, ?)",
                [(user_id, name, kind) for name, kind in default_categories]
            )

            connection.commit()
            flash("Реєстрація успішна! Тепер увійдіть.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            connection.rollback()
            flash("Такий логін або email уже використовується.")
            return redirect(url_for("register"))

        finally:
            connection.close()

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = get_db_connection()

        try:
            user = connection.execute(
                "SELECT * FROM users WHERE email = ?",
                (email,)
            ).fetchone()

        except sqlite3.Error:
            app.logger.exception("Помилка під час авторизації")
            flash("Сталася помилка бази даних. Спробуйте пізніше.")
            return redirect(url_for("login"))

        finally:
            connection.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))

        flash("Неправильний email або пароль.")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    connection = get_db_connection()
    user_id = session["user_id"]

    # Загальні фінансові показники
    totals = connection.execute("""
        SELECT
            COALESCE(SUM(CASE WHEN type = 'income' THEN amount ELSE 0 END), 0) AS income,
            COALESCE(SUM(CASE WHEN type = 'expense' THEN amount ELSE 0 END), 0) AS expenses
        FROM transactions
        WHERE user_id = ?
    """, (user_id,)).fetchone()

    balance = totals["income"] - totals["expenses"]

    # Фільтр історії за датами
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")

    conditions = ["t.user_id = ?"]
    parameters = [user_id]

    if date_from:
        conditions.append("t.date >= ?")
        parameters.append(date_from)

    if date_to:
        conditions.append("t.date <= ?")
        parameters.append(date_to)

    transactions = connection.execute(f"""
        SELECT t.*, c.name AS category_name
        FROM transactions t
        JOIN categories c ON t.category_id = c.id
        WHERE {" AND ".join(conditions)}
        ORDER BY t.date DESC, t.id DESC
    """, parameters).fetchall()

    categories = connection.execute("""
        SELECT * FROM categories
        WHERE user_id = ?
        ORDER BY type, name
    """, (user_id,)).fetchall()

    connection.close()

    return render_template(
        "dashboard.html",
        username=session["username"],
        income=totals["income"] / 100,
        expenses=totals["expenses"] / 100,
        balance=balance / 100,
        transactions=transactions,
        categories=categories,
        date_from=date_from,
        date_to=date_to
    )

@app.route("/transaction/add", methods=["POST"])
@login_required
def add_transaction():
    user_id = session["user_id"]

    transaction_type = request.form.get("type", "")
    category_id = request.form.get("category_id", "")
    amount_text = request.form.get("amount", "").strip().replace(",", ".")
    transaction_date = request.form.get("date", "")
    description = request.form.get("description", "").strip()

    if transaction_type not in ("income", "expense"):
        flash("Неправильний тип операції.")
        return redirect(url_for("dashboard"))

    try:
        amount = Decimal(amount_text)

        if (
            not amount.is_finite()
            or amount <= 0
            or amount > Decimal("9999999999.99")
            or amount != amount.quantize(Decimal("0.01"))
        ):
            raise InvalidOperation

        amount_kopecks = int(amount * 100)

    except (InvalidOperation, ValueError):
        flash("Введіть правильну суму з точністю до двох знаків після коми.")
        return redirect(url_for("dashboard"))

    try:
        if not transaction_date:
            raise ValueError

        date.fromisoformat(transaction_date)

    except (ValueError, TypeError):
        flash("Введіть правильну дату.")
        return redirect(url_for("dashboard"))

    connection = get_db_connection()

    try:
        category = connection.execute("""
            SELECT id FROM categories
            WHERE id = ? AND user_id = ? AND type = ?
        """, (category_id, user_id, transaction_type)).fetchone()

        if category is None:
            flash("Виберіть правильну категорію.")
            return redirect(url_for("dashboard"))

        connection.execute("""
            INSERT INTO transactions
            (user_id, category_id, amount, type, date, description)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            user_id,
            category_id,
            amount_kopecks,
            transaction_type,
            transaction_date,
            description
        ))

        connection.commit()

    except sqlite3.Error:
        connection.rollback()
        app.logger.exception("Помилка під час додавання транзакції.")
        flash("Не вдалося зберегти операцію. Спробуйте ще раз.")
        return redirect(url_for("dashboard"))

    finally:
        connection.close()

    flash("Операцію успішно додано!")
    return redirect(url_for("dashboard"))

@app.route("/transaction/delete/<int:transaction_id>", methods=["POST"])
@login_required
def delete_transaction(transaction_id):
    connection = get_db_connection()

    try:
        cursor = connection.execute("""
            DELETE FROM transactions
            WHERE id = ? AND user_id = ?
        """, (transaction_id, session["user_id"]))

        connection.commit()

        if cursor.rowcount > 0:
            flash("Операцію видалено.")
        else:
            flash("Операцію не знайдено.")

    except sqlite3.Error:
        connection.rollback()
        app.logger.exception("Помилка під час видалення транзакції.")
        flash("Не вдалося видалити операцію.")

    finally:
        connection.close()

    return redirect(url_for("dashboard"))

@app.route("/categories", methods=["GET", "POST"])
@login_required
def manage_categories():
    user_id = session["user_id"]
    conn = get_db_connection()

    try:
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            category_type = request.form.get("type", "")

            if not name or len(name) > 40:
                flash("Назва категорії має містити від 1 до 40 символів.")
                return redirect(url_for("manage_categories"))

            if category_type not in ("income", "expense"):
                flash("Неправильний тип категорії.")
                return redirect(url_for("manage_categories"))

            existing = conn.execute("""
                SELECT id FROM categories
                WHERE user_id = ? AND type = ? AND name = ? COLLATE NOCASE
            """, (user_id, category_type, name)).fetchone()

            if existing:
                flash("Така категорія вже існує.")
                return redirect(url_for("manage_categories"))

            conn.execute("""
                INSERT INTO categories (user_id, name, type)
                VALUES (?, ?, ?)
            """, (user_id, name, category_type))

            conn.commit()

            flash("Категорію успішно додано!")
            return redirect(url_for("manage_categories"))

        categories = conn.execute("""
            SELECT * FROM categories
            WHERE user_id = ?
            ORDER BY type, name
        """, (user_id,)).fetchall()

        return render_template(
            "categories.html",
            categories=categories
        )

    except sqlite3.Error:
        conn.rollback()
        app.logger.exception("Помилка під час роботи з категоріями.")
        flash("Не вдалося виконати операцію з категоріями.")
        return redirect(url_for("manage_categories"))

    finally:
        conn.close()

@app.route("/delete_category/<int:category_id>", methods=["POST"])
@login_required
def delete_category(category_id):
    user_id = session["user_id"]
    conn = get_db_connection()

    try:
        category = conn.execute("""
            SELECT id FROM categories
            WHERE id = ? AND user_id = ?
        """, (category_id, user_id)).fetchone()

        if category is None:
            flash("Категорію не знайдено.")
            return redirect(url_for("manage_categories"))

        used = conn.execute("""
            SELECT COUNT(*) AS total
            FROM transactions
            WHERE category_id = ? AND user_id = ?
        """, (category_id, user_id)).fetchone()["total"]

        if used > 0:
            flash("Не можна видалити категорію, до якої прив'язані операції.")
            return redirect(url_for("manage_categories"))

        conn.execute("""
            DELETE FROM categories
            WHERE id = ? AND user_id = ?
        """, (category_id, user_id))

        conn.commit()

        flash("Категорію успішно видалено!")
        return redirect(url_for("manage_categories"))

    except sqlite3.Error:
        conn.rollback()
        app.logger.exception("Помилка під час видалення категорії.")
        flash("Не вдалося видалити категорію.")

    finally:
        conn.close()

    return redirect(url_for("manage_categories"))

@app.route("/edit_category/<int:category_id>", methods=["GET", "POST"])
@login_required
def edit_category(category_id):
    user_id = session["user_id"]
    conn = get_db_connection()

    try:
        category = conn.execute("""
            SELECT * FROM categories
            WHERE id = ? AND user_id = ?
        """, (category_id, user_id)).fetchone()

        if category is None:
            flash("Категорію не знайдено.")
            return redirect(url_for("manage_categories"))

        used = conn.execute("""
            SELECT COUNT(*) AS total
            FROM transactions
            WHERE category_id = ? AND user_id = ?
        """, (category_id, user_id)).fetchone()["total"] > 0

        if request.method == "POST":
            name = request.form.get("name", "").strip()

            if not name or len(name) > 40:
                flash("Назва має містити від 1 до 40 символів.")
                return redirect(url_for(
                    "edit_category",
                    category_id=category_id
                ))

            if used:
                category_type = category["type"]
            else:
                category_type = request.form.get("type", "")

                if category_type not in ("income", "expense"):
                    flash("Неправильний тип категорії.")
                    return redirect(url_for(
                        "edit_category",
                        category_id=category_id
                    ))

            existing = conn.execute("""
                SELECT id FROM categories
                WHERE user_id = ?
                  AND type = ?
                  AND name = ? COLLATE NOCASE
                  AND id != ?
            """, (user_id, category_type, name, category_id)).fetchone()

            if existing:
                flash("Категорія з такою назвою вже існує.")
                return redirect(url_for(
                    "edit_category",
                    category_id=category_id
                ))

            conn.execute("""
                UPDATE categories
                SET name = ?, type = ?
                WHERE id = ? AND user_id = ?
            """, (name, category_type, category_id, user_id))

            conn.commit()

            flash("Категорію успішно оновлено!")
            return redirect(url_for("manage_categories"))

        return render_template(
            "edit_category.html",
            category=category,
            used=used
        )

    except sqlite3.Error:
        conn.rollback()
        app.logger.exception("Помилка під час редагування категорії.")
        flash("Не вдалося обробити категорію. Спробуйте ще раз.")
        return redirect(url_for("manage_categories"))

    finally:
        conn.close()

@app.route("/edit_transaction/<int:transaction_id>", methods=["GET", "POST"])
@login_required
def edit_transaction(transaction_id):
    user_id = session["user_id"]
    conn = get_db_connection()

    try:
        # Отримуємо операцію поточного користувача
        transaction = conn.execute("""
            SELECT *
            FROM transactions
            WHERE id = ? AND user_id = ?
        """, (transaction_id, user_id)).fetchone()

        if transaction is None:
            flash("Операцію не знайдено.")
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            transaction_type = request.form.get("type", "")
            try:
                category_id = int(request.form.get("category_id", ""))
            except (ValueError, TypeError):
                flash("Вибрана категорія недоступна.")
                return redirect(url_for("edit_transaction", transaction_id=transaction_id))
            amount_text = request.form.get("amount", "").strip().replace(",", ".")
            transaction_date = request.form.get("date", "")
            description = request.form.get("description", "").strip()

            # Перевіряємо тип операції
            if transaction_type not in ("income", "expense"):
                flash("Неправильний тип операції.")
                return redirect(url_for("edit_transaction", transaction_id=transaction_id))

            # Перевіряємо суму
            try:
                amount = Decimal(amount_text)

                if (
                    not amount.is_finite()
                    or amount <= 0
                    or amount > Decimal("9999999999.99")
                    or amount != amount.quantize(Decimal("0.01"))
                ):
                    raise InvalidOperation

                amount_in_kopecks = int(amount * 100)

            except (InvalidOperation, ValueError):
                flash("Введіть правильну суму.")
                return redirect(url_for("edit_transaction", transaction_id=transaction_id))

            # Перевіряємо дату
            try:
                if not transaction_date:
                    raise ValueError

                date.fromisoformat(transaction_date)

            except (ValueError, TypeError):
                flash("Введіть правильну дату.")
                return redirect(url_for("edit_transaction", transaction_id=transaction_id))

            # Перевіряємо категорію
            category = conn.execute("""
                SELECT id FROM categories
                WHERE id = ? AND user_id = ? AND type = ?
            """, (category_id, user_id, transaction_type)).fetchone()

            if category is None:
                flash("Вибрана категорія недоступна.")
                return redirect(url_for("edit_transaction", transaction_id=transaction_id))

            # Оновлюємо операцію
            conn.execute("""
                UPDATE transactions
                SET category_id = ?,
                    type = ?,
                    amount = ?,
                    date = ?,
                    description = ?
                WHERE id = ? AND user_id = ?
            """, (
                category_id,
                transaction_type,
                amount_in_kopecks,
                transaction_date,
                description,
                transaction_id,
                user_id
            ))

            conn.commit()

            flash("Операцію успішно оновлено!")
            return redirect(url_for("dashboard"))

        # Отримуємо категорії користувача
        categories = conn.execute("""
            SELECT * FROM categories
            WHERE user_id = ?
            ORDER BY name
        """, (user_id,)).fetchall()

        return render_template(
            "edit_transaction.html",
            transaction=transaction,
            categories=categories
        )

    except sqlite3.Error:
        conn.rollback()
        app.logger.exception("Помилка під час редагування транзакції.")
        flash("Не вдалося обробити операцію. Спробуйте ще раз.")
        return redirect(url_for("dashboard"))

    finally:
        conn.close()

@app.route("/api/analytics")
@login_required
def analytics():
    user_id = session["user_id"]
    period = request.args.get("period", "all")

    today = date.today()
    cutoff = None

    if period == "month":
        cutoff = today.replace(day=1)

    elif period in ("3months", "6months"):
        months = 3 if period == "3months" else 6

        # Визначаємо дату відповідно до календарних місяців
        month_index = today.year * 12 + today.month - 1 - months
        year = month_index // 12
        month = month_index % 12 + 1

        day = min(today.day, calendar.monthrange(year, month)[1])
        cutoff = date(year, month, day)

    elif period != "all":
        return jsonify({"error": "Неправильний період"}), 400

    conn = get_db_connection()

    try:
        # Підготовка фільтрів для запитів
        category_condition = ""
        monthly_condition = ""

        category_params = [user_id]
        monthly_params = [user_id]

        if cutoff is not None:
            category_condition = " AND transactions.date >= ?"
            monthly_condition = " AND date >= ?"

            category_params.append(cutoff.isoformat())
            monthly_params.append(cutoff.isoformat())

        # Витрати за категоріями
        category_data = conn.execute("""
            SELECT categories.name,
                   SUM(transactions.amount) AS total
            FROM transactions
            JOIN categories
                ON transactions.category_id = categories.id
            WHERE transactions.user_id = ?
              AND transactions.type = 'expense'
        """ + category_condition + """
            GROUP BY categories.id
            ORDER BY total DESC
        """, category_params).fetchall()

        # Доходи та витрати за місяцями
        monthly_data = conn.execute("""
            SELECT
                strftime('%Y-%m', date) AS month,
                SUM(CASE
                    WHEN type = 'income' THEN amount
                    ELSE 0
                END) AS income,
                SUM(CASE
                    WHEN type = 'expense' THEN amount
                    ELSE 0
                END) AS expenses
            FROM transactions
            WHERE user_id = ?
        """ + monthly_condition + """
            GROUP BY strftime('%Y-%m', date)
            ORDER BY month
        """, monthly_params).fetchall()

        return jsonify({
            "categories": [
                {
                    "name": row["name"],
                    "total": row["total"] / 100
                }
                for row in category_data
            ],
            "monthly": [
                {
                    "month": row["month"],
                    "income": row["income"] / 100,
                    "expenses": row["expenses"] / 100
                }
                for row in monthly_data
            ]
        })

    except sqlite3.Error:
        app.logger.exception("Помилка отримання аналітики")
        return jsonify({
            "error": "Не вдалося отримати аналітику"
        }), 500

    finally:
        conn.close()

def check_database():
    connection = get_db_connection()

    try:
        result = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        print("Перевірка цілісності БД:", result)

        foreign_keys = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if foreign_keys:
            print("Знайдено порушення зовнішніх ключів:", foreign_keys)
        else:
            print("Зовнішні ключі: OK")

    finally:
        connection.close()

if __name__ == "__main__":
    init_db()
    check_database()
    app.run(debug=True)
