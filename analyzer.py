"""Core password-strength analysis for SecureCheck.

Security: this module only analyses a password in memory. It never saves,
logs, prints, or transmits the password, and it makes no network calls.
"""

import math
import re
import string


# Fictional/common weak patterns used only for detection (Stage 2).
# These are well-known examples, never real user passwords.
WEAK_PATTERNS = [
    "password",
    "123456",
    "12345678",
    "qwerty",
    "letmein",
    "admin",
    "welcome",
    "abc123",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
]

SPECIAL_CHARACTERS = string.punctuation  # !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~


# ---------- Stage 1: basic checks ----------

def password_length(password):
    """Return how many characters are in the password."""
    return len(password)


def has_uppercase(password):
    """Return True if at least one character is an uppercase letter."""
    for character in password:
        if character.isupper():
            return True
    return False


def has_lowercase(password):
    """Return True if at least one character is a lowercase letter."""
    for character in password:
        if character.islower():
            return True
    return False


def has_digit(password):
    """Return True if at least one character is a digit (0-9)."""
    for character in password:
        if character.isdigit():
            return True
    return False


def has_special_character(password):
    """Return True if at least one character is a special character."""
    for character in password:
        if character in SPECIAL_CHARACTERS:
            return True
    return False


def classify_strength(password):
    """Classify a password as "Weak", "Medium", or "Strong".

    Scoring (simple and explainable):
    - 1 point for length >= 8, 1 more for length >= 12
    - 1 point each for uppercase, lowercase, digit, special character
    A password under 8 characters, or containing a common weak pattern,
    is always Weak. Strong needs length >= 12 and at least 5 points.
    """
    if password_length(password) < 8 or contains_weak_pattern(password):
        return "Weak"

    score = 0
    if password_length(password) >= 8:
        score += 1
    if password_length(password) >= 12:
        score += 1
    if has_uppercase(password):
        score += 1
    if has_lowercase(password):
        score += 1
    if has_digit(password):
        score += 1
    if has_special_character(password):
        score += 1

    if score <= 2:
        return "Weak"
    if password_length(password) >= 12 and score >= 5:
        return "Strong"
    return "Medium"


# ---------- Stage 2: weak patterns and suggestions ----------

def contains_weak_pattern(password):
    """Return True if the password contains a common weak pattern.

    Comparison is case-insensitive, so "Password" and "PASSWORD"
    are both caught. Uses a regular expression built from the list.
    """
    if not password:
        return False
    pattern = "|".join(re.escape(word) for word in WEAK_PATTERNS)
    return re.search(pattern, password, re.IGNORECASE) is not None


def get_suggestions(password):
    """Return a list of plain-language suggestions to improve strength."""
    suggestions = []

    if password_length(password) < 12:
        suggestions.append("Make it longer (aim for at least 12 characters).")
    if not has_uppercase(password):
        suggestions.append("Add uppercase letters (A-Z).")
    if not has_lowercase(password):
        suggestions.append("Add lowercase letters (a-z).")
    if not has_digit(password):
        suggestions.append("Add numbers (0-9).")
    if not has_special_character(password):
        suggestions.append("Add special characters (for example !, @, #, $).")
    if contains_weak_pattern(password):
        suggestions.append("Avoid common words or sequences like 'password' or '123456'.")

    if not suggestions:
        suggestions.append("Looks good. Keep it unique and do not reuse it elsewhere.")
    return suggestions


# ---------- Stage 3: approximate entropy ----------

def character_pool_size(password):
    """Return N, the size of the character pool the password draws from.

    lowercase = 26, uppercase = 26, digits = 10, special characters = 32.
    """
    pool_size = 0
    if has_lowercase(password):
        pool_size += 26
    if has_uppercase(password):
        pool_size += 26
    if has_digit(password):
        pool_size += 10
    if has_special_character(password):
        pool_size += 32
    return pool_size


def entropy(password):
    """Return approximate entropy in bits: L x log2(N).

    L = password length, N = character-pool size. This is only an
    approximation of unpredictability, not a guarantee of safety:
    a long but predictable password can still be weak.
    """
    pool_size = character_pool_size(password)
    if not password or pool_size == 0:
        return 0.0
    return round(password_length(password) * math.log2(pool_size), 2)


# ---------- Combined analysis ----------

def analyze_password(password):
    """Analyse a password and return the results as a tuple.

    Returns:
        (classification, entropy_bits, suggestions)
        e.g. ("Strong", 78.66, ["Looks good. ..."])
    The password itself is never included in the result.
    """
    classification = classify_strength(password)
    entropy_bits = entropy(password)
    suggestions = get_suggestions(password)
    return classification, entropy_bits, suggestions
