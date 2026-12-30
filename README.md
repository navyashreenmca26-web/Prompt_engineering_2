# Prompt_engineering_2
Create a secure Python function called `validate_login` that performs user authentication with the following requirements:

1. Accept email and password as function parameters.
2. Validate the email format using regular expressions.
3. Validate password length and empty inputs.
4. Use bcrypt password hashing with a salt work factor of 12.
5. Include rate-limiting logic to prevent brute-force attacks, with a maximum of 3 failed attempts.
6. Return clear error messages for invalid email, empty password, short password and exceeded login attempts.
7. Handle common exceptions gracefully using try-except blocks.
8. Follow PEP 8 coding standards with meaningful variable names, proper indentation and comments.
9. Include a comprehensive docstring explaining parameter types and return values.
10. Use secure password verification against a previously stored password hash using `bcrypt.checkpw()`.
11. Avoid displaying or storing passwords in plain text.
12. Provide a simple example of function usage and expected output.
13. password should contain 8 characters.

Write clean, beginner-friendly, secure and well-structured Python code.

# Output

Python Program – Secure User Authentication


import re
import bcrypt

# Store registered users and login attempts
users = {}
login_attempts = {}


def register_user(email, password):
    """Register a user with a hashed password."""

    hashed_password = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12)
    )

    users[email] = hashed_password
    return "Registration successful."


def validate_login(email, password):
    """
    Validate user login credentials.

    Parameters:
        email (str): User's email address.
        password (str): User's password.

    Returns:
        tuple: Login status (bool) and message (str).
    """

    try:
        # Check empty inputs
        if not email or not password:
            return False, "Email and password are required."

        # Validate email format
        pattern = r'^[\w.-]+@[\w.-]+\.\w+$'

        if not re.fullmatch(pattern, email):
            return False, "Invalid email format."

        # Check login attempts
        if login_attempts.get(email, 0) >= 3:
            return False, "Account temporarily locked."

        # Check password length
        if len(password) < 8:
            return False, "Password must contain at least 8 characters."

        # Check registered user
        if email not in users:
            login_attempts[email] = login_attempts.get(email, 0) + 1
            return False, "Invalid email or password."

        # Verify password using bcrypt
        if bcrypt.checkpw(
            password.encode("utf-8"),
            users[email]
        ):
            login_attempts[email] = 0
            return True, "Login successful."

        login_attempts[email] = login_attempts.get(email, 0) + 1
        return False, "Invalid email or password."

    except (ValueError, TypeError):
        return False, "Invalid input."

    except Exception:
        return False, "An unexpected error occurred."


# Main program
try:
    email = input("Enter email: ")
    password = input("Create password: ")

    if not email or not password:
        print("Email and password are required.")

    elif not re.fullmatch(r'^[\w.-]+@[\w.-]+\.\w+$', email):
        print("Invalid email format.")

    elif len(password) < 8:
        print("Password must contain at least 8 characters.")

    else:
        print(register_user(email, password))

        print("\nLogin Verification")

        login_email = input("Enter email: ")
        login_password = input("Enter password: ")

        status, message = validate_login(
            login_email, login_password
        )

        print(message)

except Exception:
    print("Something went wrong.")
