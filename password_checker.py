import re
from getpass import getpass


COMMON_PASSWORDS = {
    "password", "password123", "123456", "12345678",
    "qwerty", "qwerty123", "admin", "admin123",
    "letmein", "welcome", "abc123", "iloveyou"
}

SEQUENTIAL_PATTERNS = [
    "1234", "2345", "3456", "4567", "5678", "6789",
    "abcd", "bcde", "cdef", "defg", "efgh",
    "qwer", "wert", "erty", "asdf", "sdfg", "zxcv"
]


def check_password(password):
    """Check password features, weak patterns, and return strength + suggestions."""
    suggestions = []
    warnings = []

    if len(password) < 8:
        suggestions.append("Use at least 8 characters; 12 or more is better.")
    elif len(password) < 12:
        suggestions.append("Consider making it 12 or more characters long.")

    has_uppercase = bool(re.search(r"[A-Z]", password))
    has_lowercase = bool(re.search(r"[a-z]", password))
    has_number = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))

    if not has_uppercase:
        suggestions.append("Add at least one uppercase letter (A-Z).")
    if not has_lowercase:
        suggestions.append("Add at least one lowercase letter (a-z).")
    if not has_number:
        suggestions.append("Add at least one number (0-9).")
    if not has_special:
        suggestions.append("Add a special character, such as !, @, #, or $.")

    # Check common passwords (case-insensitive)
    if password.lower() in COMMON_PASSWORDS:
        warnings.append("This is a commonly used password.")

    if re.search(r"(.)\1{3,}", password):
        warnings.append("It contains a character repeated 4 or more times in a row.")

    lower_password = password.lower()
    if any(pattern in lower_password for pattern in SEQUENTIAL_PATTERNS):
        warnings.append("It contains a predictable sequence (such as 1234, abcd, or qwer).")

    if "password" in lower_password:
        warnings.append("It contains the word 'password'.")

    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    score += sum([has_uppercase, has_lowercase, has_number, has_special])

    if warnings:
        score -= 2

    if len(password) < 8 or password.lower() in COMMON_PASSWORDS or score <= 3:
        strength = "Weak"
    elif score >= 6 and len(password) >= 12 and not warnings:
        strength = "Strong"
    else:
        strength = "Medium"

    if warnings:
        suggestions.extend(warnings)

    if strength == "Strong":
        suggestions.append("Good job! Avoid reusing this password on other accounts.")
    else:
        suggestions.append("Use a unique password or passphrase that is hard to guess.")

    return strength, suggestions, {
        "length": len(password),
        "uppercase": has_uppercase,
        "lowercase": has_lowercase,
        "number": has_number,
        "special": has_special,
        "warnings": warnings
    }


def main():
    print("=" * 40)
    print("       PASSWORD SECURITY CHECKER")
    print("=" * 40)
    print("Your password will be hidden while you type.")
    password = getpass("Enter a password to check: ")

    strength, suggestions, details = check_password(password)

    print("\n--- Password Check Results ---")
    print(f"Length: {details['length']} characters")
    print(f"Contains uppercase letters: {'Yes' if details['uppercase'] else 'No'}")
    print(f"Contains lowercase letters: {'Yes' if details['lowercase'] else 'No'}")
    print(f"Contains numbers: {'Yes' if details['number'] else 'No'}")
    print(f"Contains special characters: {'Yes' if details['special'] else 'No'}")
    print(f"\nPassword Strength: {strength}")

    if suggestions:
        print("\nSuggestions / Warnings:")
        for suggestion in suggestions:
            print(f"- {suggestion}")

if __name__ == "__main__":
    main()
