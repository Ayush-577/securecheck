# SecureCheck â€” Password Security Analyzer

SecureCheck is a small Python tool that checks how strong a password is â€”
entirely on your own computer. Type a password, and it instantly reports the
length, character checks, a **Weak / Medium / Strong** rating, an estimated
**entropy score in bits**, and plain-language suggestions for improvement.

It is available two ways:

- **Command line (CLI):** a fast terminal tool with hidden password input.
- **Web UI:** a local Streamlit app with a visual strength meter, checklist,
  entropy gauge, and a comparison table.

> **Privacy first:** SecureCheck never saves, logs, or transmits passwords.
> See [Security Guarantees](#security-guarantees) for the full list.

---

## Table of Contents

- [Features](#features)
- [Security Guarantees](#security-guarantees)
- [Architecture](#architecture)
- [How Entropy Works (and Why It's Only an Estimate)](#how-entropy-works-and-why-its-only-an-estimate)
- [Installation](#installation)
- [Running the Tests](#running-the-tests)
- [Using the CLI](#using-the-cli)
- [Using the Web UI](#using-the-web-ui)
- [Screenshots](#screenshots)
- [Project Structure](#project-structure)

---

## Features

- **Length, case, digit & symbol checks** â€” verifies uppercase letters,
  lowercase letters, numbers, and special characters are present.
- **Strength classification** â€” a simple, explainable **Weak / Medium /
  Strong** rating (short passwords and known weak patterns are always Weak).
- **Weak-pattern detection** â€” flags passwords containing common patterns
  such as `password`, `123456`, or `qwerty` (case-insensitive, e.g.
  `PASSWORD` is caught too).
- **Approximate entropy** â€” an estimated unpredictability score in bits
  (more on this below).
- **Improvement suggestions** â€” concrete, beginner-friendly tips like
  "Make it longer (aim for at least 12 characters)".
- **Two interfaces** â€” a terminal CLI and a local Streamlit web app that
  share exactly the same analysis logic.

---

## Security Guarantees

SecureCheck is built around one rule: **your password never leaves your
machine, and it never outlives the current analysis.**

| Guarantee | What it means |
|---|---|
| **100% local, in-memory analysis** | Every rule runs inside your local Python process. The password exists only in memory while it is being checked, and is gone when the analysis finishes. |
| **Zero file or database storage** | No password is ever written to disk, cached, or stored in any database. The web app deliberately uses no result caching. |
| **Zero logging** | No password is ever printed to logs, saved in history, or echoed back in output. The CLI also hides your typing as you enter it. |
| **Zero external APIs** | No network calls are made â€” not for analysis, not for fonts, scripts, or "phone-home" checks. The web app loads no external resources at all. |
| **Fictional examples only** | Every example, test, and screenshot in this project uses invented passwords (e.g. `FakePass123!`). Real passwords are never used anywhere in the codebase. |

---

## Architecture

SecureCheck follows **separation of concerns**: each file has one clear job,
and no two files do the same job.

```text
securecheck/
â”œâ”€â”€ analyzer.py             # ALL password rules (pure logic, no I/O)
â”œâ”€â”€ cli.py                  # Terminal interface (input + display only)
â”œâ”€â”€ app.py                  # Streamlit web interface (presentation only)
â””â”€â”€ tests/
    â””â”€â”€ test_analyzer.py    # Automated tests for analyzer.py
```

- **`analyzer.py` â€” the brain.** Every password rule lives here: length,
  case, digit, and symbol checks; weak-pattern detection; entropy; strength
  classification; and suggestions. It is pure logic â€” it never reads input,
  writes output, or touches the network. Its combined entry point
  `analyze_password()` returns `(classification, entropy_bits, suggestions)`.
- **`cli.py` â€” the terminal front door.** It reads a password with hidden
  input (`getpass`), calls `analyzer.py`, and prints the results. It contains
  no password rules of its own.
- **`app.py` â€” the web front door.** A thin presentation layer: it turns
  analyzer results into a visual meter, checklist, and tables. It imports the
  same functions from `analyzer.py` and duplicates no logic.
- **`tests/test_analyzer.py` â€” the safety net.** Automated tests that check
  each analyzer function in isolation using only fictional test passwords.

Because both interfaces import the same `analyzer.py`, the CLI and the web UI
can never disagree about what makes a password weak â€” there is only one
source of truth. This also makes the logic easy to test and easy to change.

---

## How Entropy Works (and Why It's Only an Estimate)

Entropy is a measure of **unpredictability**: roughly, how many guesses an
attacker would need on average. SecureCheck estimates it with:

```text
entropy â‰ˆ L Ã— logâ‚‚(N)
```

- **L** = password length (number of characters)
- **N** = the size of the character pool the password draws from:
  - lowercase letters: 26
  - uppercase letters: 26
  - digits: 10
  - special characters: 32

**Example:** the fictional password `FakePass123!` is 12 characters long and
uses all four pools, so N = 26 + 26 + 10 + 32 = 94. Its entropy is
12 Ã— logâ‚‚(94) â‰ˆ **78.66 bits**.

**Why this is only an estimate:**

1. **It assumes every character was chosen uniformly at random.** Real
   passwords rarely are â€” people reuse names, words, and keyboard patterns.
   A long but predictable password (for example `dragon42`) scores well on
   paper, yet dictionary attacks try common words first, so its true
   unpredictability is far lower.
2. **It only sees the character pool, not the content.** That's why
   SecureCheck pairs the entropy score with weak-pattern detection: a high
   score on a guessable password is a false comfort.
3. **It ignores context** such as password reuse, previous leaks, or
   account-specific attack rates.

Treat the entropy number as *context*, not a guarantee â€” length plus genuine
randomness is the reliable defense.

---

## Installation

**Prerequisites:** Python 3.9 or newer. Check with:

```bash
python --version
```

**Step 1 â€” Get the code**

```bash
git clone https://github.com
cd securecheck
```

(Or download the project folder and open a terminal inside it.)

**Step 2 â€” (Recommended) create a virtual environment**

```bash
python -m venv .venv
```

Activate it:

- **Windows:** `.venv\Scripts\activate`
- **macOS / Linux:** `source .venv/bin/activate`

**Step 3 â€” Install dependencies**

```bash
pip install -r requirements.txt
```

`requirements.txt` currently lists one package, `streamlit` (needed only for
the web UI). The CLI and tests run on the Python standard library alone.

---

## Running the Tests

The test suite verifies every analyzer rule using fictional passwords only.
From the project root:

```bash
python -m unittest discover -s tests
```

Add `-v` for verbose output listing each test:

```bash
python -m unittest discover -s tests -v
```

You should see output ending in `OK` â€” that means every check (length, case,
digits, symbols, weak patterns, entropy, classification, and suggestions)
passed.

---

## Using the CLI

Run the terminal tool from the project root:

```bash
python cli.py
```

1. You'll be prompted: `Enter a password to check (input hidden):`
   â€” your typing is hidden, like a real password prompt.
2. Press **Enter**, and SecureCheck prints:
   - length and Yes/No checks for uppercase, lowercase, digits, and special
     characters,
   - the **Weak / Medium / Strong** classification,
   - the approximate entropy in bits (with the "approximation" disclaimer),
   - a list of concrete improvement suggestions.
3. Press **Ctrl+C** (or close the terminal) when done â€” nothing is saved.

**Example session (fictional password):**

```text
SecureCheck - Password Security Analyzer
Your password is checked locally and is never saved or sent anywhere.

Enter a password to check (input hidden): ********

Length:             12 characters
Uppercase letter:   Yes
Lowercase letter:   Yes
Number:             Yes
Special character:  Yes
Strength:           Strong
Entropy (approx.):  78.66 bits
Entropy is only an approximation of unpredictability, not a guarantee.

Suggestions:
  - Looks good. Keep it unique and do not reuse it elsewhere.
```

---

## Using the Web UI

The Streamlit app gives you the same analysis with a visual interface: a
strength meter, a security checklist, an entropy gauge, improvement
suggestions, demo presets, and an interactive strength-comparison table.

Start the local server from the project root:

```bash
python -m streamlit run app.py
```

Then:

1. Your browser opens **http://localhost:8501** automatically (if not, open
   that address yourself).
2. Type a password into the masked input field â€” or click a demo preset
   (**Weak / Medium / Strong Sample**) to try the tool with fictional
   examples.
3. Read the classification, entropy estimate, checklist, and suggestions.
4. Stop the server any time with **Ctrl+C** in the terminal.

The app runs entirely on your machine; the password is analysed in memory and
is never written to disk, logged, cached, or sent anywhere.

---

## Screenshots

> All screenshots below use **fictional example passwords** (such as
> `FakePass123!` and the invented strong sample). No real password has ever
> been used in this project.

### Web UI â€” strong result

![Strong Analysis](assets/demo-strong.png)

### Web UI â€” weak result with pattern warning

![Weak Analysis](assets/demo-weak.png)

### CLI â€” full analysis output

![CLI Output](assets/demo-cli.png)

---

## Project Structure

```text
securecheck/
â”œâ”€â”€ .gitignore              # Files Git should ignore (caches, venv, PLAN.mdâ€¦)
â”œâ”€â”€ README.md               # This file
â”œâ”€â”€ requirements.txt        # Python dependencies (streamlit)
â”œâ”€â”€ analyzer.py             # Core analysis logic â€” the single source of truth
â”œâ”€â”€ cli.py                  # Command-line interface
â”œâ”€â”€ app.py                  # Streamlit web interface
â”œâ”€â”€ assets/                 # Screenshot images (fictional examples only)
â””â”€â”€ tests/
    â””â”€â”€ test_analyzer.py    # Automated tests (fictional inputs only)
```

---

*Built as a learning project focused on clean separation of concerns,
automated testing, and strict local-only privacy.*

