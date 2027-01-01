"""Command-line interface for SecureCheck (Stages 1-3).

Security: the password is read with hidden input, analysed locally in
memory, and never saved, logged, printed back, or transmitted.
"""

import getpass

from analyzer import (
    analyze_password,
    has_digit,
    has_lowercase,
    has_special_character,
    has_uppercase,
    password_length,
)


def yes_no(value):
    """Turn True/False into a friendly Yes/No for display."""
    return "Yes" if value else "No"


def main():
    print("SecureCheck - Password Security Analyzer")
    print("Your password is checked locally and is never saved or sent anywhere.")
    print()

    # getpass hides the typing, unlike input() which shows it on screen.
    password = getpass.getpass("Enter a password to check (input hidden): ")

    if not password:
        print("No password entered. Nothing to check.")
        return

    classification, entropy_bits, suggestions = analyze_password(password)

    print()
    print(f"Length:             {password_length(password)} characters")
    print(f"Uppercase letter:   {yes_no(has_uppercase(password))}")
    print(f"Lowercase letter:   {yes_no(has_lowercase(password))}")
    print(f"Number:             {yes_no(has_digit(password))}")
    print(f"Special character:  {yes_no(has_special_character(password))}")
    print(f"Strength:           {classification}")
    print(f"Entropy (approx.):  {entropy_bits} bits")
    print("Entropy is only an approximation of unpredictability, not a guarantee.")
    print()
    print("Suggestions:")
    for suggestion in suggestions:
        print(f"  - {suggestion}")


if __name__ == "__main__":
    main()
