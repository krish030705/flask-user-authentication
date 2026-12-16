
import os
import re
import sqlite3

from dotenv import load_dotenv

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import get_connection, initialize_database


# 1. Load environment variables
load_dotenv()


# 2. Create Flask application
app = Flask(__name__)


# 3. Application configuration
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY is missing. Please configure it in .env")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# 4. Enable CSRF protection
csrf = CSRFProtect(app)


# 5. Initialize database
initialize_database()


# 6. Home route
@app.route("/")
def home():
    return redirect(url_for("signin"))


# 7. User registration
@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Validate name
        if not name or len(name) < 2 or len(name) > 50:
            flash("Name must be between 2 and 50 characters.")
            return redirect(url_for("signup"))

        # Validate email
        email_pattern = r"^[\w.+-]+@[\w-]+\.[\w.-]+$"

        if not re.match(email_pattern, email):
            flash("Please enter a valid email address.")
            return redirect(url_for("signup"))

        # Validate password
        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("signup"))

        # Confirm password
        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("signup"))

        # Hash password
        password_hash = generate_password_hash(password)

        connection = get_connection()

        try:
            connection.execute(
                """
                INSERT INTO users (name, email, password)
                VALUES (?, ?, ?)
                """,
                (name, email, password_hash)
            )

            connection.commit()

        except sqlite3.IntegrityError as error:

            if "UNIQUE constraint failed" in str(error):
                flash("This email is already registered.")
            else:
                app.logger.exception("Database integrity error")
                flash("Unable to create account. Please try again.")

            return redirect(url_for("signup"))

        except sqlite3.Error:
            app.logger.exception("Database error")
            flash("Database error. Please try again.")

            return redirect(url_for("signup"))

        finally:
            connection.close()

        flash("Account created successfully. Please sign in.")
        return redirect(url_for("signin"))

    return render_template("signup.html")


# 8. User login
@app.route("/signin", methods=["GET", "POST"])
def signin():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = get_connection()

        try:
            user = connection.execute(
                "SELECT * FROM users WHERE email = ?",
                (email,)
            ).fetchone()

        finally:
            connection.close()

        if user and check_password_hash(user["password"], password):

            session.clear()
            session["user_id"] = user["id"]

            return redirect(url_for("welcome"))

        flash("Invalid email or password.")
        return redirect(url_for("signin"))

    return render_template("signin.html")


# 9. Protected welcome page
@app.route("/welcome")
def welcome():

    if "user_id" not in session:
        return redirect(url_for("signin"))

    connection = get_connection()

    try:
        user = connection.execute(
            "SELECT id, name, email FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    finally:
        connection.close()

    if user is None:
        session.clear()
        return redirect(url_for("signin"))

    return render_template("welcome.html", user=user)


# 10. User logout
@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash("You have been logged out.")

    return redirect(url_for("signin"))


# 11. Run application
if __name__ == "__main__":
    app.run(debug=True)
