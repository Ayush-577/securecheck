"""SecureCheck — Streamlit interface for the password analyzer.

The UI is a thin presentation layer:
- analyzer.py owns every password rule (checks, weak patterns, entropy,
  classification, suggestions).
- app.py only calls those functions and turns their results into HTML.

Security:
- Passwords are analysed locally in memory and are never written to disk,
  logged, cached (no st.cache_data), or sent to an external service.
- The password itself is never placed into custom HTML, URLs, or logs.
- No external fonts, scripts, images, or APIs are loaded.
"""

import html

import streamlit as st

from analyzer import (
    analyze_password,
    contains_weak_pattern,
    entropy,
    get_suggestions,
    has_digit,
    has_lowercase,
    has_special_character,
    has_uppercase,
    password_length,
)

# ---------------------------------------------------------------------------
# Page configuration & constants
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="SecureCheck — Password Security Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Fictional demo strings only — safe to use in demos and GitHub screenshots.
# "Password123" deliberately triggers the weak-pattern warning; the strong
# sample is a 16-character fictional string used only to show strong output.
DEMO_PRESETS = (
    ("preset_weak", "Weak Sample", "Password123"),
    ("preset_medium", "Medium Sample", "Sample123"),
    ("preset_strong", "Strong Sample", "K9#mP2$vL8@qR4!z"),
)

# The five checklist rows. Labels and hints are presentation text; the actual
# pass/fail values always come from analyzer.py.
CHECK_SPECS = (
    ("Length", "At least 12 characters"),
    ("Uppercase", "Letters A–Z"),
    ("Lowercase", "Letters a–z"),
    ("Digits", "Numbers 0–9"),
    ("Special Characters", "Symbols such as ! @ # $"),
)

# Presentation-only mapping: how each analyzer classification looks in the UI.
# "level" maps to the liquid fill width (1/3, 2/3, full) and the ARIA value.
STATUS_STYLE = {
    "Weak": {"tone": "weak", "level": 1, "icon": "alert-triangle"},
    "Medium": {"tone": "medium", "level": 2, "icon": "alert-circle"},
    "Strong": {"tone": "strong", "level": 3, "icon": "shield-check"},
}

# Four visible entropy bands for the right-hand gauge. Presentation only:
# analyzer.py still owns the entropy value and classification.
ENTROPY_SCALE = (
    ("&lt; 40", "Weak"),
    ("40–59", "Fair"),
    ("60–79", "Strong"),
    ("80+", "Very Strong"),
)

# Small inline SVG icons (local markup — no icon font, no CDN, no network call).
ICONS = {
    "shield-check": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="m9 12 2 2 4-4"/>'
    ),
    "lock": (
        '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>'
        '<path d="M7 11V7a5 5 0 0 1 10 0v4"/>'
    ),
    "check": '<path d="M20 6 9 17l-5-5"/>',
    "x": '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
    "minus": '<path d="M5 12h14"/>',
    "alert-triangle": (
        '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/>'
        '<path d="M12 9v4"/><path d="M12 17h.01"/>'
    ),
    "alert-circle": (
        '<circle cx="12" cy="12" r="10"/>'
        '<path d="M12 8v4"/><path d="M12 16h.01"/>'
    ),
    "info": (
        '<circle cx="12" cy="12" r="10"/>'
        '<path d="M12 16v-4"/><path d="M12 8h.01"/>'
    ),
    "arrow-right": '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
    "copy": (
        '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>'
        '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'
    ),
    "dice": (
        '<rect x="3" y="3" width="18" height="18" rx="3" ry="3"/>'
        '<circle cx="8.5" cy="8.5" r="1.3" fill="currentColor" stroke="none"/>'
        '<circle cx="15.5" cy="8.5" r="1.3" fill="currentColor" stroke="none"/>'
        '<circle cx="12" cy="12" r="1.3" fill="currentColor" stroke="none"/>'
        '<circle cx="8.5" cy="15.5" r="1.3" fill="currentColor" stroke="none"/>'
        '<circle cx="15.5" cy="15.5" r="1.3" fill="currentColor" stroke="none"/>'
    ),
    "ruler": (
        '<path d="M21.3 8.7 15.3 2.7a1 1 0 0 0-1.4 0l-11 11a1 1 0 0 0 0 1.4l6 6a1 1 0 0 0 1.4 0l11-11a1 1 0 0 0 0-1.4z"/>'
        '<path d="m7.5 10.5 2 2"/><path d="m10.5 7.5 2 2"/>'
        '<path d="m13.5 4.5 2 2"/><path d="m4.5 13.5 2 2"/>'
    ),
}


def svg(name):
    """Return one small inline SVG icon."""
    return (
        '<svg class="sc-icon" viewBox="0 0 24 24" width="16" height="16" '
        'fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
        f'stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>'
    )


# ---------------------------------------------------------------------------
# Static content (fictional examples only — values come from analyzer.py)
# ---------------------------------------------------------------------------

# Fictional examples for the interactive Password Strength Table. The strings
# are invented for this demo; every displayed value (entropy, bar width) is
# computed live by analyzer.py (L × log₂(N)) so the table always matches the
# tool's own math. "dragon42" is included on purpose: it scores well on paper
# but still contains a common word.
STRENGTH_TABLE_PASSWORDS = (
    "cat9",
    "P@ss1",
    "dragon42",
    "Qwerty!23",
    "Sunset#742",
    "Winter!2024",
    "Mu9#vQ2!Lp7@",
    "K9#mP2$vL8@qR4!z",
)

STRENGTH_TABLE_PASSPHRASES = (
    "it",
    "mango",
    "Tingly",
    "Amendment",
    "Cactus-Hill",
    "Amendment-Tingly",
    "Tingly-Cactus-Amendment",
    "Amendment-Tingly-Gravitate",
)

# Right column: four tier summary cards (strongest first), each visually
# spanning two chart rows. Ranges mirror the entropy bands used by the gauge.
STRENGTH_TIERS = (
    ("Very Strong", "80+ bits"),
    ("Strong", "60–79 bits"),
    ("Medium", "40–59 bits"),
    ("Weak", "under 40 bits"),
)

# Shared scale for both modes: 176 bits clears the longest fictional example
# (a 3-word passphrase at ~166 bits), so every bar keeps a distinct width and
# the bright vertical edge at each fill's end marks its exact entropy position.
STRENGTH_BAR_MAX_BITS = 176.0

# Three practice cards: key, icon name, title, DON'T text, DO text.
PRACTICE_CARDS = (
    (
        "practice_unique", "copy", "Make it unique",
        "Reuse the same password on several accounts — one leak unlocks "
        "every door that shares it.",
        "Give every account its own password; a password manager can hold "
        "them all for you.",
    ),
    (
        "practice_random", "dice", "Make it random",
        "Build passwords from names, birthdays, or keyboard paths like "
        "qwerty — attackers try those first.",
        "Use a random generator, or string together four or more unrelated "
        "made-up words.",
    ),
    (
        "practice_long", "ruler", "Make it long",
        "Rely on short passwords with symbol swaps like P@ss1 — "
        "substitutions barely add strength.",
        "Aim for 12–16+ characters; every extra character multiplies the "
        "guesses an attacker needs.",
    ),
)

# Frequently asked questions: question, markdown answer.
FAQ_ITEMS = (
    (
        "Is it safe to type my real password here?",
        "The analysis never leaves this machine: every rule runs in "
        "`analyzer.py` inside your local Python process, and the typed value "
        "lives only in this browser session's memory. It is never written to "
        "disk, logged, cached, or sent to any external service. If you would "
        "rather not test a real secret, type a fictional password with a "
        "similar shape — the scores work the same.",
    ),
    (
        "How does SecureCheck estimate entropy, and why is it only an "
        "approximation?",
        "Entropy is estimated as L × log₂(N): the password's length times "
        "the base-2 logarithm of its character pool N — 26 lowercase "
        "letters, 26 uppercase, 10 digits, and 32 symbols. The formula "
        "assumes every character was chosen uniformly at random, and real "
        "passwords rarely are. A string like `dragon42` scores about 48 bits "
        "on paper, yet dictionary attacks try common words first, so its "
        "true unpredictability is far lower. That is why the tool also "
        "checks for known weak patterns: a high score on a guessable "
        "password is a false comfort.",
    ),
    (
        "How do attackers crack weak passwords?",
        "Two families of attack dominate. Brute-force tries every possible "
        "combination in turn — short passwords drawn from small character "
        "pools fall quickly. Dictionary and pattern attacks are smarter: "
        "they start from common words, previously leaked passwords, and "
        "predictable substitutions like @ for a or 3 for e, which catches "
        "passwords like P@ssw0rd almost instantly. Length plus randomness "
        "is the reliable defense — each added character multiplies the "
        "number of guesses an attacker needs.",
    ),
)


# ---------------------------------------------------------------------------
# Styling (pure CSS, no external resources)
# ---------------------------------------------------------------------------

STYLES = """
<style>
/* Self-hosted variable fonts (SIL OFL 1.1) served from ./static on this
   machine — no CDN, no external request. */
@font-face {
  font-family: "Geist";
  font-style: normal;
  font-weight: 500 700;
  font-display: swap;
  src: url("/app/static/fonts/geist-latin-var.woff2") format("woff2");
  unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA,
    U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193,
    U+2212, U+2215, U+FEFF, U+FFFD;
}
@font-face {
  font-family: "Geist Mono";
  font-style: normal;
  font-weight: 500 700;
  font-display: swap;
  src: url("/app/static/fonts/geist-mono-latin-var.woff2") format("woff2");
  unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA,
    U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193,
    U+2212, U+2215, U+FEFF, U+FFFD;
}

:root {
  color-scheme: dark;

  /* Strict 4-size type scale */
  --text-xs: 12px;
  --text-base: 16px;
  --text-lg: 20px;
  --text-xl: 32px;

  /* Self-hosted typefaces with system fallbacks */
  --sc-sans: "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
    "Helvetica Neue", Arial, sans-serif;
  --sc-mono: "Geist Mono", ui-monospace, "Cascadia Mono", "Cascadia Code",
    "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;

  /* Phosphor Lab palette — ink ground, cyan accent, raw triad */
  --sc-bg: #0A0F14;
  --sc-surface: #0D141A;
  --sc-text: #F0F6FC;
  --sc-text-2: #C9D6E2;
  --sc-muted: #8FA3B3;
  --sc-subtle: #6E8291;
  --sc-accent: #22D3EE;
  --sc-accent-bright: #67E8F9;
  --sc-weak: #F85149;
  --sc-weak-text: #FFA198;
  --sc-medium: #F59E0B;
  --sc-medium-text: #FCD34D;
  --sc-strong: #22D3EE;
  --sc-strong-text: #A5F3FC;

  /* Motion: fast UI steps, one settle curve for entrances and meters */
  --sc-ease: cubic-bezier(0.2, 0.8, 0.2, 1);
  --sc-ease-enter: cubic-bezier(0.22, 1, 0.36, 1);
  --sc-in: 150ms;
  --sc-out: 120ms;
  --sc-press: 90ms;
  --sc-field: 140ms;
}

/* ---------- Ambient canvas & Streamlit shell ---------- */
html, body { background-color: var(--sc-bg); }
.stApp, [data-testid="stAppViewContainer"] {
  font-family: var(--sc-sans);
  color: var(--sc-text);
  font-variant-numeric: tabular-nums;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}
/* Flat ink ground — no texture, no colour wash, no grid. */
.stApp { background-color: var(--sc-bg); }
.stApp button, .stApp input, .stApp textarea, .stApp select { font-family: var(--sc-sans); }
/* Exception: Streamlit draws expander chevrons and UI icons with the Material
   Symbols icon font, whose ligature text (arrow_right, arrow_drop_down, …)
   only resolves inside that font. The global font-family rules above would
   otherwise make the ligatures render as raw text overlapping the labels —
   always restore the icon font on icon elements. */
.stApp [data-testid="stExpanderToggleIcon"],
.stApp .material-symbols-rounded,
.stApp span[class*="material"] {
  font-family: "Material Symbols Rounded", "Material Icons" !important;
}
/* Keep the expander chevron and the question title on one row, zero overlap. */
[data-testid="stExpander"] summary {
  display: flex; align-items: center; gap: 10px;
}
[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stDecoration"],
[data-testid="stStatusWidget"], #MainMenu, [data-testid="stAppFooter"] {
  display: none !important;
}
/* Streamlit's hidden chrome ships with off-scale type defaults; pin it to
   tokens so no library size leaks into the page. */
.stApp [data-testid="stHeader"],
.stApp [data-testid="stHeader"] * {
  font-size: var(--text-base) !important; line-height: 24px !important; font-weight: 500 !important;
}
/* Field label: a quiet uppercase micro-header above the input. */
.stApp [data-testid="stWidgetLabel"],
.stApp [data-testid="stWidgetLabel"] * {
  font-family: var(--sc-mono) !important;
  font-size: var(--text-xs) !important; line-height: 16px !important; font-weight: 500 !important;
  letter-spacing: 0.08em !important; text-transform: uppercase !important;
}
.stApp [data-testid="stSkipToContent"] {
  font-family: var(--sc-sans) !important;
  font-size: var(--text-base) !important; line-height: 24px !important; font-weight: 500 !important;
}
.stApp [data-testid="stSkipToContent"]:focus-visible {
  outline: 2px solid var(--sc-accent) !important; outline-offset: 2px;
  background: var(--sc-surface); color: var(--sc-text) !important;
  border: 1px solid rgba(240, 246, 252, 0.12); border-radius: 2px;
  padding: 8px 16px; z-index: 20;
}
.block-container, [data-testid="stMainBlockContainer"] {
  max-width: 960px !important;
  padding: 32px 24px 48px !important;
}
[data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] { gap: 24px !important; }
/* Streamlit injects an anchor icon into every markdown heading; remove it from
   the layout and the tab order so keyboard focus moves straight to the input. */
.stApp [data-testid="stHeaderActionElements"] { display: none !important; }
/* Streamlit gives markdown blocks a -1rem bottom margin and its own font;
   our HTML owns its spacing and uses the Geist stack. */
.stApp [data-testid="stMarkdownContainer"] {
  margin-bottom: 0 !important;
  font-family: var(--sc-sans) !important;
}
.stApp .sc-icon { flex: none; display: block; }
.stApp ::selection { background: rgba(34, 211, 238, 0.30); color: var(--sc-text); }
@supports selector(::-webkit-scrollbar) {
  .stApp ::-webkit-scrollbar { width: 8px; height: 8px; }
  .stApp ::-webkit-scrollbar-button { display: none; width: 0; height: 0; }
  .stApp ::-webkit-scrollbar-track { background: transparent; }
  .stApp ::-webkit-scrollbar-thumb { background: rgba(240, 246, 252, 0.12); border-radius: 2px; }
  .stApp ::-webkit-scrollbar-thumb:hover { background: rgba(240, 246, 252, 0.20); }
  .stApp ::-webkit-scrollbar-corner { background: transparent; }
}
@supports not selector(::-webkit-scrollbar) {
  .stApp [data-testid="stMain"] { scrollbar-width: thin; scrollbar-color: rgba(240, 246, 252, 0.16) transparent; }
}

/* ---------- Layer 1: outer panels (raw flat slabs, visible borders) ---------- */
.stApp .st-key-analyzer_card,
.stApp .st-key-sample_bar,
.stApp .st-key-checks_card,
.stApp .st-key-entropy_card,
.stApp .st-key-strength_table,
.stApp .st-key-practice_unique,
.stApp .st-key-practice_random,
.stApp .st-key-practice_long,
.stApp .st-key-faq_card {
  box-sizing: border-box;
  background: #0D141A;
  border: 1px solid rgba(240, 246, 252, 0.22);
  border-radius: 2px;
  box-shadow: none;
}

/* ---------- Motion keyframes ---------- */
@keyframes fluidReveal {
  from { opacity: 0; transform: translateY(12px) scale(0.99); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}

/* ---------- Tertiary: minimalist top bar ---------- */
.stApp .sc-topbar {
  display: flex; align-items: center; justify-content: space-between;
  flex-wrap: wrap; gap: 16px 24px;
  padding: 0 0 24px;
  border-bottom: 1px dashed rgba(240, 246, 252, 0.22);
  animation: fluidReveal 0.5s var(--sc-ease-enter) 0ms both;
}
.stApp .sc-brand { display: flex; align-items: center; gap: 16px; min-width: 0; flex-wrap: wrap; }
.stApp .sc-mark {
  width: 32px; height: 32px; flex: none; display: grid; place-items: center;
  border-radius: 2px;
  background: rgba(34, 211, 238, 0.12);
  border: 1px solid rgba(34, 211, 238, 0.30);
  color: var(--sc-accent-bright);
}
.stApp .sc-mark .sc-icon { width: 16px; height: 16px; }
.stApp .sc-wordmark {
  font-family: var(--sc-mono);
  font-size: var(--text-base); line-height: 24px; font-weight: 600;
  letter-spacing: 0.02em; color: var(--sc-text);
}
.stApp .sc-brand-sep { width: 1px; height: 16px; background: rgba(240, 246, 252, 0.12); flex: none; }
.stApp .sc-tagline {
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-muted);
}
.stApp .sc-privacy-pill {
  display: inline-flex; align-items: center; gap: 8px; margin: 0;
  max-width: 100%; min-width: 0;
  padding: 8px 16px;
  border-radius: 2px;
  background: rgba(255, 255, 255, 0.03);
  border: 1px solid rgba(255, 255, 255, 0.07);
  color: var(--sc-text-2);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  font-variant-numeric: tabular-nums;
}
.stApp .sc-privacy-pill .sc-icon { width: 16px; height: 16px; color: var(--sc-accent-bright); }

/* ---------- Layout stack ---------- */
.stApp .st-key-workbench {
  background: transparent;
  border: 0;
  border-radius: 0;
  padding: 0 !important;
  gap: 24px !important;
  overflow: visible;
}
/* Both diagnostic cards share one internal rhythm: 16px between blocks. */
.stApp .sc-card-stack {
  display: flex; flex-direction: column; gap: 16px;
  width: 100%; height: 100%; min-width: 0;
}

/* ---------- Primary focal point: hero analyzer card (24px padding) ---------- */
.stApp .st-key-analyzer_card {
  padding: 24px !important;
  gap: 0 !important;
  animation: fluidReveal 0.5s var(--sc-ease-enter) 80ms both;
}
.stApp .sc-h2 {
  margin: 0; padding: 0;
  font-family: var(--sc-mono) !important;
  font-size: var(--text-lg); line-height: 28px; font-weight: 600;
  letter-spacing: -0.015em; color: var(--sc-text);
}

/* Password input — the input itself spans the field so the focus ring
   outlines the whole control (icon and Show button sit above it). */
.stApp .st-key-analyzer_card [data-testid="stTextInput"] { margin: 24px 0 0; }
.stApp .st-key-analyzer_card [data-testid="stWidgetLabel"] {
  display: block !important; margin: 0 0 8px !important; padding: 0 !important;
  color: var(--sc-muted) !important;
}
.stApp .st-key-analyzer_card [data-testid="stWidgetLabel"] p { margin: 0 !important; }
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] {
  --sc-field-icon: var(--sc-muted);
  position: relative;
  display: flex; align-items: center;
  height: 48px; min-height: 48px;
  background: rgba(255, 255, 255, 0.04) !important;
  border: 1px solid rgba(255, 255, 255, 0.08) !important;
  border-radius: 2px !important;
  box-shadow: none;
  transition:
    border-color var(--sc-field) var(--sc-ease),
    background-color var(--sc-field) var(--sc-ease),
    box-shadow var(--sc-field) var(--sc-ease);
}
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"]::before {
  content: ""; position: absolute; left: 16px; top: 50%; width: 16px; height: 16px;
  transform: translateY(-50%);
  background-color: var(--sc-field-icon);
  -webkit-mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='3' y='11' width='18' height='11' rx='2'/%3E%3Cpath d='M7 11V7a5 5 0 0 1 10 0v4'/%3E%3C/svg%3E") center / contain no-repeat;
  mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='3' y='11' width='18' height='11' rx='2'/%3E%3Cpath d='M7 11V7a5 5 0 0 1 10 0v4'/%3E%3C/svg%3E") center / contain no-repeat;
  pointer-events: none; z-index: 1;
  transition: background-color var(--sc-field) var(--sc-ease);
}
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"]:focus-within {
  --sc-field-icon: var(--sc-accent-bright);
  border-color: rgba(240, 246, 252, 0.16) !important;
  box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.14) !important;
}
.stApp .st-key-analyzer_card [data-testid="stTextInputField"] {
  flex: 1 1 auto; width: 100%; min-width: 0; height: 100% !important;
  padding: 0 96px 0 48px !important;
  background: transparent !important;
  color: var(--sc-text) !important;
  caret-color: var(--sc-accent-bright);
  font-family: var(--sc-sans);
  font-size: var(--text-base) !important; line-height: 24px !important; font-weight: 500 !important;
  font-variant-numeric: tabular-nums !important;
  border-radius: 2px;
  outline: none !important;
  box-shadow: none !important;
  text-overflow: ellipsis;
}
.stApp .st-key-analyzer_card [data-testid="stTextInputField"]:focus-visible {
  outline: 2px solid var(--sc-accent) !important;
  outline-offset: -3px !important;
}
.stApp .st-key-analyzer_card [data-testid="stTextInputField"][type="password"] {
  letter-spacing: 0.08em;
}
.stApp .st-key-analyzer_card [data-testid="stTextInputField"]::placeholder {
  color: var(--sc-subtle) !important; opacity: 1; letter-spacing: 0;
}
.stApp .st-key-analyzer_card [data-testid="stTextInputField"]:-webkit-autofill {
  -webkit-text-fill-color: var(--sc-text);
  box-shadow: inset 0 0 0 1000px #0D141A;
  caret-color: var(--sc-accent-bright);
}
/* Show / Hide sits above the input at the field's right edge. */
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] > div {
  position: absolute !important; top: 0; right: 8px; bottom: 0;
  display: flex; align-items: center;
  z-index: 2;
}
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button {
  display: inline-flex !important; align-items: center; justify-content: center; gap: 8px;
  width: auto !important; height: 32px; min-height: 0; margin: 0; padding: 0 8px;
  flex: none;
  border: 1px solid transparent !important;
  border-radius: 2px;
  background: transparent !important;
  box-shadow: none !important;
  color: var(--sc-muted) !important;
  font-family: var(--sc-sans);
  font-size: var(--text-xs) !important; line-height: 16px !important; font-weight: 500 !important;
  font-variant-numeric: tabular-nums !important;
  transition:
    transform var(--sc-out) var(--sc-ease),
    background-color var(--sc-out) var(--sc-ease),
    border-color var(--sc-out) var(--sc-ease),
    color var(--sc-out) var(--sc-ease);
}
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button::after { content: "Show"; }
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button[aria-pressed="true"]::after { content: "Hide"; }
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button:focus-visible {
  outline: 2px solid var(--sc-accent) !important; outline-offset: 0;
}
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button [data-testid="stIconMaterial"] {
  font-size: var(--text-base) !important;
  line-height: 16px !important;
}

/* Fluid strength meter */
.stApp .sc-tone-weak {
  --tone: #F85149;
  --tone-text: #FFA198;
  --tone-soft: rgba(248, 81, 73, 0.12);
  --tone-border: rgba(248, 81, 73, 0.34);
}
.stApp .sc-tone-medium {
  --tone: #F59E0B;
  --tone-text: #FCD34D;
  --tone-soft: rgba(245, 158, 11, 0.12);
  --tone-border: rgba(245, 158, 11, 0.34);
}
.stApp .sc-tone-strong {
  --tone: #22D3EE;
  --tone-text: #A5F3FC;
  --tone-soft: rgba(34, 211, 238, 0.12);
  --tone-border: rgba(34, 211, 238, 0.34);
}
.stApp .sc-tone-neutral {
  --tone: #8FA3B3;
  --tone-text: #C9D6E2;
  --tone-soft: rgba(147, 166, 168, 0.08);
  --tone-border: rgba(147, 166, 168, 0.24);
}
.stApp .sc-meter { margin-top: 24px; }
.stApp .sc-meter-head { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.stApp .sc-meter-label {
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--sc-muted);
}
.stApp .sc-badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 8px 16px;
  border-radius: 2px;
  border: 1px solid var(--tone-border);
  background: var(--tone-soft);
  color: var(--tone-text);
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  letter-spacing: 0.02em;
}
.stApp .sc-badge .sc-icon { width: 16px; height: 16px; }
.stApp .sc-bar {
  position: relative;
  box-sizing: border-box;
  height: 8px;
  margin-top: 16px;
  border-radius: 2px;
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(255, 255, 255, 0.07);
  overflow: hidden;
}
.stApp .sc-bar-fill {
  display: block;
  box-sizing: border-box;
  height: 100%;
  width: 0;
  border-radius: 2px;
  background-color: var(--tone);
  /* Segmented readout: dark gaps every 10px cut the fill into phosphor cells. */
  background-image: repeating-linear-gradient(
    90deg, transparent 0, transparent 10px,
    rgba(10, 15, 20, 0.55) 10px, rgba(10, 15, 20, 0.55) 12px
  );
  transition:
    width 0.55s cubic-bezier(0.22, 1, 0.36, 1),
    background-color 0.4s ease;
}
.stApp .sc-meter.sc-tone-weak .sc-bar-fill { width: 33.3333%; }
.stApp .sc-meter.sc-tone-medium .sc-bar-fill { width: 66.6667%; }
.stApp .sc-meter.sc-tone-strong .sc-bar-fill { width: 100%; }
.stApp .sc-meter.sc-tone-neutral .sc-bar-fill { width: 0; }

/* ---------- Tertiary: sample preset toolbar ---------- */
.stApp .st-key-sample_bar {
  padding: 16px 24px !important;
  gap: 16px !important;
  align-items: center !important;
  flex-wrap: wrap !important;
  min-height: 72px;
  animation: fluidReveal 0.5s var(--sc-ease-enter) 160ms both;
}
.stApp .st-key-sample_bar > [data-testid="stElementContainer"] {
  width: auto !important; flex: 0 0 auto !important; min-width: 0;
}
.stApp .st-key-sample_bar > [data-testid="stElementContainer"]:last-child { margin-left: auto; }
.stApp .st-key-sample_bar > [data-testid="stLayoutWrapper"] {
  flex: 0 1 auto !important; width: auto !important; min-width: 0 !important;
}
.stApp .sc-toolbar-label {
  margin: 0;
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-muted); white-space: nowrap;
}
.stApp .st-key-preset_row {
  gap: 8px !important; flex-wrap: wrap !important; align-items: center !important;
  background: transparent;
}
.stApp .st-key-preset_row > [data-testid="stElementContainer"] {
  width: auto !important; flex: 0 0 auto !important; min-width: 0 !important;
}
.stApp .st-key-preset_row button {
  width: auto !important;
  height: 40px; min-height: 40px;
  display: inline-flex !important; align-items: center; justify-content: center; gap: 8px;
  padding: 0 8px !important;
  border: 1px solid rgba(255, 255, 255, 0.08) !important;
  border-radius: 2px !important;
  background: rgba(255, 255, 255, 0.03) !important;
  color: var(--sc-text-2) !important;
  font-family: var(--sc-sans) !important;
  font-size: var(--text-xs) !important; line-height: 16px !important; font-weight: 500 !important;
  font-variant-numeric: tabular-nums !important;
  box-shadow: none !important;
  transition:
    transform var(--sc-out) var(--sc-ease),
    background-color var(--sc-out) var(--sc-ease),
    border-color var(--sc-out) var(--sc-ease),
    color var(--sc-out) var(--sc-ease);
}
.stApp .st-key-preset_row button:focus-visible {
  outline: 2px solid var(--sc-accent) !important; outline-offset: 2px;
}
.stApp .st-key-preset_row button [data-testid="stMarkdownContainer"],
.stApp .st-key-preset_row button p {
  margin: 0 !important; white-space: nowrap;
  font-family: var(--sc-sans) !important;
  font-size: var(--text-xs) !important; line-height: 16px !important; font-weight: 500 !important;
}
.stApp .st-key-preset_weak button::before,
.stApp .st-key-preset_medium button::before,
.stApp .st-key-preset_strong button::before {
  content: ""; width: 8px; height: 8px; border-radius: 2px;
  flex: none; background: var(--dot);
}
.stApp .st-key-preset_weak button { --dot: var(--sc-weak); }
.stApp .st-key-preset_medium button { --dot: var(--sc-medium); }
.stApp .st-key-preset_strong button { --dot: var(--sc-strong); }
.stApp .st-key-preset_clear button { color: var(--sc-muted) !important; }
.stApp .st-key-preset_clear button [data-testid="stIconMaterial"] {
  font-size: var(--text-base) !important; line-height: 16px !important;
}
.stApp .sc-demo-note {
  display: flex; align-items: center; gap: 8px; margin: 0;
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-subtle); white-space: nowrap;
}
.stApp .sc-demo-note .sc-icon { width: 16px; height: 16px; color: var(--sc-subtle); }
.stApp .sc-demo-note strong { color: var(--sc-muted); font-weight: 500; }

/* ---------- Secondary: 2-column diagnostic grid (16px gap) ---------- */
.stApp .st-key-breakdown_grid {
  background: transparent;
  padding: 0 !important;
  gap: 16px !important;
  animation: fluidReveal 0.5s var(--sc-ease-enter) 160ms both;
}
.stApp .st-key-breakdown_grid [data-testid="stHorizontalBlock"] {
  display: grid !important;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 16px !important;
  align-items: stretch;
}
.stApp .st-key-breakdown_grid [data-testid="stColumn"] {
  width: 100% !important; flex: none !important; min-width: 0 !important;
  display: flex; align-items: stretch;
  padding: 0 !important;
}
.stApp .st-key-breakdown_grid [data-testid="stColumn"] > [data-testid="stVerticalBlock"] {
  width: 100%; height: 100%; gap: 0 !important;
}
.stApp .st-key-breakdown_grid [data-testid="stColumn"] [data-testid="stLayoutWrapper"] {
  flex: 1 1 auto; width: 100%; display: flex; flex-direction: column;
}
.stApp .st-key-breakdown_grid [data-testid="stColumn"] [data-testid="stLayoutWrapper"] > [data-testid="stVerticalBlock"] {
  flex: 1 1 auto; width: 100%;
}
.stApp .st-key-checks_card,
.stApp .st-key-entropy_card {
  width: 100%; flex: 1 1 auto;
  padding: 24px !important;
  gap: 0 !important;
}
/* Let each card's inner stack fill the stretched card so the guidance block
   can anchor to the shared bottom edge when suggestions are sparse. */
.stApp .st-key-checks_card > [data-testid="stElementContainer"],
.stApp .st-key-entropy_card > [data-testid="stElementContainer"] {
  flex: 1 1 auto; min-height: 0;
}
.stApp .st-key-checks_card [data-testid="stElementContainer"],
.stApp .st-key-checks_card [data-testid="stMarkdown"],
.stApp .st-key-checks_card [data-testid="stMarkdown"] > div,
.stApp .st-key-checks_card [data-testid="stMarkdownContainer"],
.stApp .st-key-entropy_card [data-testid="stElementContainer"],
.stApp .st-key-entropy_card [data-testid="stMarkdown"],
.stApp .st-key-entropy_card [data-testid="stMarkdown"] > div,
.stApp .st-key-entropy_card [data-testid="stMarkdownContainer"] {
  height: 100%;
}
.stApp .sc-section-head {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  min-height: 32px;
}
.stApp .sc-section-sub {
  margin: 0;
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-muted);
}
.stApp .sc-count {
  flex: none; display: inline-flex; align-items: center;
  height: 32px; padding: 0 16px;
  border: 1px solid rgba(255, 255, 255, 0.07);
  border-radius: 2px;
  background: rgba(255, 255, 255, 0.04);
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  font-variant-numeric: tabular-nums;
  color: var(--sc-muted); white-space: nowrap;
}

/* Security check rows + suggestion rows — shared inner glass surfaces */
.stApp .sc-checks {
  list-style: none; margin: 0; padding: 0;
  display: flex; flex-direction: column; gap: 16px;
}
.stApp .sc-check-row,
.stApp .sc-suggestion-row {
  display: flex; align-items: center; gap: 16px;
  box-sizing: border-box;
  margin: 0; padding: 16px;
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(255, 255, 255, 0.07);
  border-radius: 2px;
}
.stApp .sc-check-icon {
  width: 24px; height: 24px; flex: none; display: grid; place-items: center;
  color: var(--sc-muted);
}
.stApp .sc-check-icon .sc-icon { width: 16px; height: 16px; }
.stApp .sc-check-row.is-pass .sc-check-icon { color: var(--sc-strong); }
.stApp .sc-check-row.is-fail .sc-check-icon { color: var(--sc-weak); }
.stApp .sc-check-text { display: flex; flex-direction: column; gap: 0; min-width: 0; }
.stApp .sc-check-label {
  font-size: var(--text-base); line-height: 24px; font-weight: 500;
  color: var(--sc-text);
}
.stApp .sc-check-hint {
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-muted);
}
.stApp .sc-check-state {
  margin-left: auto; padding-left: 16px; flex: none; white-space: nowrap;
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  font-variant-numeric: tabular-nums;
}
.stApp .sc-state-pass { color: var(--sc-strong-text); }
.stApp .sc-state-fail { color: var(--sc-weak-text); }
.stApp .sc-state-neutral { color: var(--sc-subtle); }

/* Entropy & guidance */
.stApp .sc-entropy { display: flex; flex-direction: column; gap: 16px; }
.stApp .sc-metric { display: flex; flex-direction: column; gap: 8px; }
.stApp .sc-metric-label {
  margin: 0;
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--sc-muted);
}
.stApp .sc-metric-value { margin: 0; display: flex; align-items: baseline; gap: 8px; }
.stApp .sc-metric-number {
  font-family: var(--sc-mono);
  font-size: var(--text-xl); line-height: 40px; font-weight: 700;
  letter-spacing: -0.02em; color: var(--sc-text);
  font-variant-numeric: tabular-nums;
}
.stApp .sc-metric-number.is-empty { color: var(--sc-subtle); }
.stApp .sc-metric-unit {
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-muted);
}

/* Segmented 4-band entropy gauge with a fluid score indicator */
.stApp .sc-gauge { display: flex; flex-direction: column; gap: 8px; }
.stApp .sc-gauge-track {
  position: relative;
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px;
  height: 8px;
}
.stApp .sc-gauge-seg { display: block; height: 8px; border-radius: 2px; }
.stApp .sc-gauge-seg-weak { background: rgba(248, 81, 73, 0.24); }
.stApp .sc-gauge-seg-fair { background: rgba(245, 158, 11, 0.24); }
.stApp .sc-gauge-seg-strong { background: rgba(34, 211, 238, 0.24); }
.stApp .sc-gauge-seg-vstrong { background: rgba(34, 211, 238, 0.42); }
.stApp .sc-gauge-indicator {
  position: absolute; top: 50%; left: var(--sc-gauge-pos, 0%);
  box-sizing: border-box;
  width: 16px; height: 16px;
  border-radius: 2px;
  background: var(--tone);
  border: 2px solid var(--sc-text);
  transform: translate(-50%, -50%);
  transition:
    left 0.55s cubic-bezier(0.22, 1, 0.36, 1),
    background-color 0.4s ease;
}
.stApp .sc-gauge-scale {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px;
}
.stApp .sc-gauge-step {
  display: flex; flex-direction: column; align-items: center;
  min-width: 0; text-align: center;
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-subtle);
}
.stApp .sc-gauge-range { color: var(--sc-muted); white-space: nowrap; }
.stApp .sc-gauge-step.is-current .sc-gauge-range { color: var(--tone-text); }
.stApp .sc-gauge-step.is-current .sc-gauge-name { color: var(--sc-text); }

/* Recessed disclaimer callout */
.stApp .sc-disclaimer {
  display: flex; align-items: flex-start; gap: 16px;
  margin: 0; padding: 16px;
  background: rgba(255, 255, 255, 0.03);
  border: 1px solid rgba(255, 255, 255, 0.07);
  border-radius: 2px;
}
.stApp .sc-disclaimer > .sc-icon { width: 16px; height: 16px; color: var(--sc-subtle); }
.stApp .sc-disclaimer p {
  margin: 0;
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-muted);
}
.stApp .sc-disclaimer strong { color: var(--sc-text-2); font-weight: 500; }

/* Improvement suggestions — matched to the left card's inner rows */
.stApp .sc-guidance-title {
  margin: auto 0 0;
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  letter-spacing: 0.08em; text-transform: uppercase; color: var(--sc-muted);
}
.stApp .sc-suggestions {
  list-style: none; margin: 0; padding: 0;
  display: flex; flex-direction: column; gap: 16px;
}
.stApp .sc-suggestion-row {
  align-items: flex-start;
  color: var(--sc-text-2);
  font-size: var(--text-base); line-height: 24px; font-weight: 500;
}
.stApp .sc-suggestion-row.is-empty { color: var(--sc-muted); }
.stApp .sc-suggestion-text { flex: 1 1 auto; min-width: 0; }
.stApp .sc-bullet {
  flex: none; width: 24px; height: 24px; display: grid; place-items: center;
  color: var(--tone);
}
.stApp .sc-bullet .sc-icon { width: 16px; height: 16px; }

/* Weak-pattern alert (full-width panel at the foot of the stack) */
.stApp .sc-alert-band {
  display: flex; align-items: flex-start; gap: 16px;
  box-sizing: border-box;
  padding: 16px 24px;
  background: rgba(248, 81, 73, 0.08);
  border: 1px solid rgba(248, 81, 73, 0.28);
  border-radius: 2px;
  animation: fluidReveal 0.5s var(--sc-ease-enter) both;
}
.stApp .sc-alert-icon {
  flex: none; width: 24px; height: 24px; display: grid; place-items: center;
  color: var(--sc-weak);
}
.stApp .sc-alert-icon .sc-icon { width: 16px; height: 16px; }
.stApp .sc-alert-copy { min-width: 0; }
.stApp .sc-alert-title {
  margin: 0;
  font-size: var(--text-base); line-height: 24px; font-weight: 500;
  color: #FFD9D2;
}
.stApp .sc-alert-text {
  margin: 8px 0 0;
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: #E7B9B2; max-width: 76ch;
}

/* ---------- Hero headline (the page's one h1, on the ink ground) ---------- */
.stApp .sc-hero-head { margin: 0; max-width: 72ch; }
.stApp .sc-h1 {
  margin: 0; padding: 0;
  font-family: var(--sc-mono) !important;
  font-size: var(--text-xl); line-height: 40px; font-weight: 700;
  letter-spacing: -0.02em; color: var(--sc-text);
}
.stApp .sc-hero-sub {
  margin: 8px 0 0;
  font-size: var(--text-base); line-height: 24px; font-weight: 500;
  color: var(--sc-text-2); max-width: 68ch;
}

/* ---------- Editorial sections: ground header + card body ---------- */
.stApp .sc-page-head { margin: 0; max-width: 72ch; }
.stApp .sc-page-sub {
  margin: 8px 0 0;
  font-size: var(--text-base); line-height: 24px; font-weight: 500;
  color: var(--sc-muted); max-width: 68ch;
}
.stApp .st-key-strength_section,
.stApp .st-key-practices_section,
.stApp .st-key-faq_section { margin-top: 16px !important; }
.stApp .st-key-strength_section > [data-testid="stVerticalBlock"],
.stApp .st-key-practices_section > [data-testid="stVerticalBlock"],
.stApp .st-key-faq_section > [data-testid="stVerticalBlock"] { gap: 16px !important; }
.stApp .st-key-strength_table,
.stApp .st-key-faq_card {
  width: 100%; flex: 1 1 auto;
  padding: 24px !important;
  gap: 16px !important;
  animation: fluidReveal 0.5s var(--sc-ease-enter) 160ms both;
}

/* ---------- Password Strength Table ---------- */
/* Two-column grid: 8 stacked comparison rows on the left, 4 tier summary
   cards on the right, each card spanning two chart rows. */
.stApp .sc-strength-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 264px;
  grid-auto-rows: minmax(48px, auto);
  gap: 8px 16px;
  align-items: stretch;
}
.stApp .sc-strength-row {
  grid-column: 1;
  display: grid;
  grid-template-columns: minmax(140px, 232px) minmax(0, 1fr) 96px;
  align-items: center;
  gap: 16px;
  padding: 10px 14px;
  border: 1px solid rgba(255, 255, 255, 0.07);
  border-radius: 2px;
  background: rgba(255, 255, 255, 0.03);
}
.stApp .sc-strength-row:hover { background: rgba(255, 255, 255, 0.05); }
.stApp .sc-strength-sample {
  font-family: var(--sc-mono); font-size: var(--text-base); line-height: 24px;
  font-weight: 500; color: var(--sc-text); overflow-wrap: anywhere;
}
.stApp .sc-strength-track {
  position: relative;
  display: block; box-sizing: border-box; height: 12px;
  border-radius: 2px; background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(255, 255, 255, 0.07);
}
.stApp .sc-strength-fill {
  position: relative;
  display: block; height: 100%;
  border-radius: 2px;
  min-width: 2px;
}
/* Crisp vertical bright edge capping the fill at its exact entropy width. */
.stApp .sc-strength-edge {
  position: absolute; top: -3px; bottom: -3px; right: -1px;
  width: 2px; border-radius: 1px;
}
.stApp .sc-strength-bits {
  font-family: var(--sc-mono); font-size: var(--text-base); line-height: 24px;
  font-weight: 600; color: var(--sc-text); font-variant-numeric: tabular-nums;
  text-align: right; white-space: nowrap;
}
.stApp .sc-strength-bits-unit {
  font-family: var(--sc-mono); font-size: var(--text-xs); line-height: 16px;
  font-weight: 500; color: var(--sc-muted);
}
/* Tier gradients — rows are sorted strongest-first, so tier follows position:
   1 blue/cyan, 2 emerald, 3 amber, 4 coral-red. */
.stApp .sc-tier-1 .sc-strength-fill { background: linear-gradient(90deg, #1E3A5F, #38BDF8); }
.stApp .sc-tier-1 .sc-strength-edge { background: #7DD3FC; box-shadow: 0 0 8px rgba(56, 189, 248, 0.55); }
.stApp .sc-tier-2 .sc-strength-fill { background: linear-gradient(90deg, #14532D, #22C55E); }
.stApp .sc-tier-2 .sc-strength-edge { background: #4ADE80; box-shadow: 0 0 8px rgba(34, 197, 94, 0.55); }
.stApp .sc-tier-3 .sc-strength-fill { background: linear-gradient(90deg, #451A03, #F59E0B); }
.stApp .sc-tier-3 .sc-strength-edge { background: #FCD34D; box-shadow: 0 0 8px rgba(245, 158, 11, 0.55); }
.stApp .sc-tier-4 .sc-strength-fill { background: linear-gradient(90deg, #450A0A, #F87171); }
.stApp .sc-tier-4 .sc-strength-edge { background: #FCA5A5; box-shadow: 0 0 8px rgba(248, 113, 113, 0.55); }
/* Right column: four tier summary cards, each spanning two chart rows. */
.stApp .sc-strength-card {
  grid-column: 2;
  display: flex; flex-direction: column; justify-content: center; gap: 8px;
  padding: 12px 16px;
  border: 1px solid rgba(255, 255, 255, 0.07);
  border-radius: 2px;
  background: rgba(255, 255, 255, 0.03);
}
.stApp .sc-strength-card-1 { grid-row: 1 / span 2; }
.stApp .sc-strength-card-2 { grid-row: 3 / span 2; }
.stApp .sc-strength-card-3 { grid-row: 5 / span 2; }
.stApp .sc-strength-card-4 { grid-row: 7 / span 2; }
.stApp .sc-strength-pill {
  align-self: flex-start;
  display: inline-flex; align-items: center;
  padding: 2px 12px;
  border-radius: 999px;
  border: 1px solid;
  font-size: var(--text-xs); line-height: 16px; font-weight: 600;
  letter-spacing: 0.02em; white-space: nowrap;
}
.stApp .sc-strength-range {
  font-family: var(--sc-mono); font-size: var(--text-base); line-height: 24px;
  font-weight: 600; color: var(--sc-text-2); font-variant-numeric: tabular-nums;
}
.stApp .sc-strength-note {
  margin: 0;
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-subtle);
}
.stApp .sc-strength-card-1 .sc-strength-pill {
  color: #7DD3FC; border-color: rgba(56, 189, 248, 0.40);
  background: rgba(56, 189, 248, 0.10);
}
.stApp .sc-strength-card-2 .sc-strength-pill {
  color: #4ADE80; border-color: rgba(34, 197, 94, 0.40);
  background: rgba(34, 197, 94, 0.10);
}
.stApp .sc-strength-card-3 .sc-strength-pill {
  color: #FCD34D; border-color: rgba(245, 158, 11, 0.40);
  background: rgba(245, 158, 11, 0.10);
}
.stApp .sc-strength-card-4 .sc-strength-pill {
  color: #FCA5A5; border-color: rgba(248, 113, 113, 0.40);
  background: rgba(248, 113, 113, 0.10);
}

/* ---------- Best-practice cards ---------- */
.stApp .st-key-practices_grid {
  background: transparent;
  border: 0;
  border-radius: 0;
  padding: 0 !important;
  gap: 0 !important;
  overflow: visible;
}
.stApp .st-key-practices_grid [data-testid="stHorizontalBlock"] {
  display: grid !important;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px !important;
  align-items: stretch;
}
.stApp .st-key-practices_grid [data-testid="stColumn"] {
  width: 100% !important; flex: none !important; min-width: 0 !important;
  display: flex; align-items: stretch; padding: 0 !important;
}
.stApp .st-key-practices_grid [data-testid="stColumn"] > [data-testid="stVerticalBlock"] {
  width: 100%; height: 100%; gap: 0 !important;
}
.stApp .st-key-practices_grid [data-testid="stColumn"] [data-testid="stLayoutWrapper"] {
  flex: 1 1 auto; width: 100%; display: flex; flex-direction: column;
}
.stApp .st-key-practices_grid [data-testid="stColumn"] [data-testid="stLayoutWrapper"] > [data-testid="stVerticalBlock"] {
  flex: 1 1 auto; width: 100%;
}
.stApp .st-key-practice_unique,
.stApp .st-key-practice_random,
.stApp .st-key-practice_long {
  width: 100%; flex: 1 1 auto;
  padding: 24px !important;
  gap: 0 !important;
  animation: fluidReveal 0.5s var(--sc-ease-enter) 160ms both;
}
.stApp .st-key-practice_unique [data-testid="stElementContainer"],
.stApp .st-key-practice_unique [data-testid="stMarkdown"],
.stApp .st-key-practice_unique [data-testid="stMarkdown"] > div,
.stApp .st-key-practice_unique [data-testid="stMarkdownContainer"],
.stApp .st-key-practice_random [data-testid="stElementContainer"],
.stApp .st-key-practice_random [data-testid="stMarkdown"],
.stApp .st-key-practice_random [data-testid="stMarkdown"] > div,
.stApp .st-key-practice_random [data-testid="stMarkdownContainer"],
.stApp .st-key-practice_long [data-testid="stElementContainer"],
.stApp .st-key-practice_long [data-testid="stMarkdown"],
.stApp .st-key-practice_long [data-testid="stMarkdown"] > div,
.stApp .st-key-practice_long [data-testid="stMarkdownContainer"] {
  height: 100%;
}
.stApp .sc-practice { display: flex; flex-direction: column; gap: 16px; height: 100%; }
.stApp .sc-practice-head { display: flex; align-items: center; gap: 16px; }
.stApp .sc-practice-icon {
  width: 32px; height: 32px; flex: none; display: grid; place-items: center;
  border-radius: 2px; background: rgba(34, 211, 238, 0.12);
  border: 1px solid rgba(34, 211, 238, 0.30);
  color: var(--sc-accent-bright);
}
.stApp .sc-practice-icon .sc-icon { width: 16px; height: 16px; }
.stApp .sc-rule-title {
  margin: 0; padding: 0;
  font-family: var(--sc-mono) !important;
  font-size: var(--text-base); line-height: 24px; font-weight: 600;
  letter-spacing: -0.01em; color: var(--sc-text);
}
.stApp .sc-rule-row {
  display: flex; align-items: flex-start; gap: 16px;
  box-sizing: border-box; margin: 0; padding: 16px; border-radius: 2px;
}
.stApp .sc-rule-dont {
  background: rgba(248, 81, 73, 0.08);
  border: 1px solid rgba(248, 81, 73, 0.28);
}
.stApp .sc-rule-do {
  background: rgba(34, 211, 238, 0.08);
  border: 1px solid rgba(34, 211, 238, 0.28);
}
.stApp .sc-rule-glyph { flex: none; width: 24px; height: 24px; display: grid; place-items: center; }
.stApp .sc-rule-dont .sc-rule-glyph { color: var(--sc-weak); }
.stApp .sc-rule-do .sc-rule-glyph { color: var(--sc-strong); }
.stApp .sc-rule-glyph .sc-icon { width: 16px; height: 16px; }
.stApp .sc-rule-text { display: flex; flex-direction: column; gap: 0; min-width: 0; }
.stApp .sc-rule-label {
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  letter-spacing: 0.08em; text-transform: uppercase;
}
.stApp .sc-rule-dont .sc-rule-label { color: var(--sc-weak-text); }
.stApp .sc-rule-do .sc-rule-label { color: var(--sc-strong-text); }
.stApp .sc-rule-copy {
  margin: 8px 0 0;
  font-size: var(--text-base); line-height: 24px; font-weight: 500;
  color: var(--sc-text-2);
}

/* ---------- FAQ accordions ---------- */
.stApp .st-key-faq_card [data-testid="stExpander"] {
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(255, 255, 255, 0.07);
  border-radius: 2px;
  overflow: hidden;
}
.stApp .st-key-faq_card [data-testid="stExpander"] > details {
  background: transparent;
  border: 0;
}
.stApp .st-key-faq_card [data-testid="stExpander"] summary {
  display: flex; align-items: center; gap: 10px;
  padding: 16px;
  cursor: pointer;
  list-style: none;
  font-family: var(--sc-sans) !important;
  font-size: var(--text-base) !important; line-height: 24px !important;
  font-weight: 600 !important;
  color: var(--sc-text) !important;
  transition: background-color var(--sc-out) var(--sc-ease);
}
.stApp .st-key-faq_card [data-testid="stExpander"] summary * {
  font-family: var(--sc-sans) !important;
  font-size: var(--text-base) !important; line-height: 24px !important;
  font-weight: 600 !important;
  color: var(--sc-text) !important;
}
.stApp .st-key-faq_card [data-testid="stExpander"] summary::-webkit-details-marker { display: none; }
.stApp .st-key-faq_card [data-testid="stExpander"] summary:hover { background: rgba(255, 255, 255, 0.03); }
.stApp .st-key-faq_card [data-testid="stExpander"] summary:focus-visible {
  outline: 2px solid var(--sc-accent); outline-offset: -3px;
}
/* Expander chevron: fixed right-arrow glyph with a smooth 90deg open
   rotation. Streamlit swaps the icon ligature when open
   (keyboard_arrow_right → keyboard_arrow_down), so rotating the open-state
   glyph 90deg makes it point left — the reported "<" bug. Two combined
   fixes: (1) the font-family restoration below keeps ligature text from
   rendering as raw characters (the summary * rule must never restyle it);
   (2) the live ligature text is hidden (font-size: 0) and a fixed
   keyboard_arrow_right glyph is drawn via ::before, so the chevron is a
   right arrow in both states and the open rotate(90deg) always ends
   pointing down. Higher specificity + later in source than the global
   rules, so all of this always wins. */
.stApp .st-key-faq_card [data-testid="stExpander"] summary [data-testid="stIconMaterial"],
.stApp .st-key-faq_card [data-testid="stExpander"] summary [data-testid="stExpanderToggleIcon"],
.stApp .st-key-faq_card [data-testid="stExpander"] summary .material-symbols-rounded,
.stApp .st-key-faq_card [data-testid="stExpander"] summary span[class*="material"] {
  font-family: "Material Symbols Rounded", "Material Icons" !important;
  flex: none; color: var(--sc-muted) !important;
  font-size: 0 !important;
  width: 16px; height: 16px; line-height: 16px !important;
  display: inline-flex; align-items: center; justify-content: center;
  transform: rotate(0deg);
  transition: transform 0.2s ease;
}
.stApp .st-key-faq_card [data-testid="stExpander"] summary [data-testid="stIconMaterial"]::before,
.stApp .st-key-faq_card [data-testid="stExpander"] summary [data-testid="stExpanderToggleIcon"]::before,
.stApp .st-key-faq_card [data-testid="stExpander"] summary .material-symbols-rounded::before,
.stApp .st-key-faq_card [data-testid="stExpander"] summary span[class*="material"]::before {
  content: "keyboard_arrow_right";
  font-family: "Material Symbols Rounded", "Material Icons";
  font-size: var(--text-base); line-height: 1;
}
/* Expanded: rotate 90deg clockwise (right → down). The open attribute can
   sit on the wrapper or on the inner <details>, so cover both. */
.stApp .st-key-faq_card [data-testid="stExpander"][open] summary [data-testid="stIconMaterial"],
.stApp .st-key-faq_card [data-testid="stExpander"][open] summary [data-testid="stExpanderToggleIcon"],
.stApp .st-key-faq_card [data-testid="stExpander"][open] summary .material-symbols-rounded,
.stApp .st-key-faq_card [data-testid="stExpander"][open] summary span[class*="material"],
.stApp .st-key-faq_card [data-testid="stExpander"] details[open] summary [data-testid="stIconMaterial"],
.stApp .st-key-faq_card [data-testid="stExpander"] details[open] summary [data-testid="stExpanderToggleIcon"],
.stApp .st-key-faq_card [data-testid="stExpander"] details[open] summary .material-symbols-rounded,
.stApp .st-key-faq_card [data-testid="stExpander"] details[open] summary span[class*="material"] {
  transform: rotate(90deg);
}
.stApp .st-key-faq_card [data-testid="stExpander"] details[open] summary {
  border-bottom: 1px solid rgba(255, 255, 255, 0.07);
}
.stApp .st-key-faq_card [data-testid="stExpanderDetails"] { padding: 16px; }
.stApp .st-key-faq_card [data-testid="stExpanderDetails"] [data-testid="stMarkdownContainer"] {
  margin-bottom: 0 !important;
  font-family: var(--sc-sans) !important;
}
.stApp .st-key-faq_card [data-testid="stExpanderDetails"] p {
  margin: 0;
  font-size: var(--text-base); line-height: 24px; font-weight: 500;
  color: var(--sc-text-2);
}
.stApp .st-key-faq_card code {
  font-family: var(--sc-mono); font-size: var(--text-base); line-height: 24px;
  font-weight: 500; color: var(--sc-text-2);
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(255, 255, 255, 0.07);
  padding: 0 8px; border-radius: 2px;
}

/* ---------- Footer ---------- */
.stApp .sc-footer {
  display: flex; align-items: center; justify-content: center; flex-wrap: wrap;
  gap: 8px 16px;
  padding-top: 24px;
  border-top: 1px dashed rgba(240, 246, 252, 0.22);
  color: var(--sc-subtle);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  text-align: center;
}
.stApp .sc-footer .sc-icon { width: 16px; height: 16px; color: var(--sc-subtle); }
.stApp .sc-code {
  font-family: var(--sc-mono);
  font-size: var(--text-xs); line-height: 16px; font-weight: 500;
  color: var(--sc-text-2);
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(255, 255, 255, 0.07);
  padding: 0 8px;
  border-radius: 2px;
  display: inline-block;
}

/* ---------- Tactile micro-interactions (fine pointers only) ---------- */
@media (hover: hover) and (pointer: fine) {
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"]:hover:not(:focus-within) {
    border-color: rgba(240, 246, 252, 0.16) !important;
  }
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button:hover {
    transform: translateY(-1px);
    background-color: rgba(255, 255, 255, 0.08) !important;
    border-color: rgba(255, 255, 255, 0.14) !important;
    color: var(--sc-text) !important;
    transition-duration: var(--sc-in);
  }
  .stApp .st-key-preset_row button:hover {
    transform: translateY(-1px);
    border-color: rgba(255, 255, 255, 0.16) !important;
    background-color: rgba(255, 255, 255, 0.08) !important;
    color: var(--sc-text) !important;
    transition-duration: var(--sc-in);
  }
}
/* Press sinks 1px and scales down; wins over the hover lift. */
.stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button:active,
.stApp .st-key-preset_row button:active {
  transform: translateY(1px) scale(0.985) !important;
  transition-duration: var(--sc-press) !important;
}

/* ---------- Responsive (8-point spacing preserved) ---------- */
@media (max-width: 860px) {
  .stApp .st-key-breakdown_grid [data-testid="stHorizontalBlock"] {
    grid-template-columns: minmax(0, 1fr);
  }
  .stApp .st-key-practices_grid [data-testid="stHorizontalBlock"] {
    grid-template-columns: minmax(0, 1fr);
  }
  /* Strength table collapses to one column: tier cards stack under the rows. */
  .stApp .sc-strength-grid { grid-template-columns: minmax(0, 1fr); }
  .stApp .sc-strength-card { grid-column: 1; grid-row: auto !important; }
}
@media (max-width: 720px) {
  .block-container, [data-testid="stMainBlockContainer"] { padding: 24px 16px 32px !important; }
  [data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] { gap: 16px !important; }
  .stApp .st-key-workbench { gap: 16px !important; }
  .stApp .sc-topbar { padding-bottom: 24px; gap: 16px; }
  .stApp .st-key-sample_bar { padding: 16px !important; gap: 16px !important; }
  .stApp .st-key-sample_bar > [data-testid="stLayoutWrapper"] {
    flex: 1 1 100% !important; width: 100% !important;
  }
  .stApp .st-key-sample_bar > [data-testid="stElementContainer"]:last-child {
    flex: 1 1 100% !important; margin-left: 0 !important;
  }
  .stApp .sc-demo-note { white-space: normal; align-items: flex-start; }
  .stApp .sc-footer { padding-top: 24px; }
  /* Strength rows stack: label + bits on top, full-width bar underneath. */
  .stApp .sc-strength-row { grid-template-columns: minmax(0, 1fr) auto; }
  .stApp .sc-strength-track { grid-column: 1 / -1; }
}
/* Touch targets: 44px tall on phones and coarse pointers. */
@media (max-width: 720px), (pointer: coarse) {
  .stApp .st-key-preset_row button { height: 44px; min-height: 44px; padding: 0 16px !important; }
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button { height: 44px; }
}
@media (max-width: 560px) {
  .stApp .sc-brand-sep { display: none; }
  .stApp .sc-tagline { flex-basis: 100%; padding-left: 48px; }
  .stApp .sc-privacy-pill { align-items: flex-start; }
}
/* Narrow phones (320–380px): tighten row gaps so check labels wrap only at
   word boundaries, and trim preset padding so the samples sit in a 2x2 grid. */
@media (max-width: 380px) {
  .stApp .sc-check-row, .stApp .sc-suggestion-row { gap: 8px; }
  .stApp .sc-check-state { padding-left: 8px; }
}
@media (max-width: 360px) {
  .stApp .st-key-preset_row button { padding: 0 8px !important; }
}

/* ---------- Reduced motion ---------- */
@media (prefers-reduced-motion: reduce) {
  .stApp .sc-topbar,
  .stApp .st-key-analyzer_card,
  .stApp .st-key-sample_bar,
  .stApp .st-key-breakdown_grid,
  .stApp .st-key-strength_table,
  .stApp .st-key-practice_unique,
  .stApp .st-key-practice_random,
  .stApp .st-key-practice_long,
  .stApp .st-key-faq_card,
  .stApp .sc-alert-band {
    animation: none !important;
  }
  .stApp .st-key-faq_card [data-testid="stExpander"] summary,
  .stApp .st-key-faq_card [data-testid="stExpander"] summary [data-testid="stIconMaterial"] {
    transition: none !important;
  }
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"],
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"]::before,
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button,
  .stApp .st-key-preset_row button,
  .stApp .sc-bar-fill,
  .stApp .sc-gauge-indicator {
    transition: none !important;
  }
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"]:hover,
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button:hover,
  .stApp .st-key-analyzer_card [data-testid="stTextInputRootElement"] button:active,
  .stApp .st-key-preset_row button:hover,
  .stApp .st-key-preset_row button:active {
    transform: none !important;
  }
}
</style>
"""


# ---------------------------------------------------------------------------
# Analyzer bridge (no password rules live in this file)
# ---------------------------------------------------------------------------

def build_report(password):
    """Turn one password into display-ready values using analyzer.py only."""
    classification, _, _ = analyze_password(password)
    length = password_length(password)
    return {
        "classification": classification,
        "entropy_bits": entropy(password),
        "suggestions": get_suggestions(password),
        "weak_pattern": contains_weak_pattern(password),
        "checks": [
            {"passed": length >= 12, "detail": f"{length} chars"},
            {"passed": has_uppercase(password)},
            {"passed": has_lowercase(password)},
            {"passed": has_digit(password)},
            {"passed": has_special_character(password)},
        ],
    }


# ---------------------------------------------------------------------------
# HTML builders (single-line fragments so markdown never reformats them)
# ---------------------------------------------------------------------------

def render_html(markup):
    """Render our own trusted HTML/CSS.

    Uses st.markdown(..., unsafe_allow_html=True) because st.html strips inline
    <svg> icons. The password never enters this markup — only analyzer results.
    """
    st.markdown(markup, unsafe_allow_html=True)


def render_header():
    render_html(
        STYLES
        + '<header class="sc-topbar">'
        '<div class="sc-brand">'
        f'<span class="sc-mark" aria-hidden="true">{svg("shield-check")}</span>'
        '<span class="sc-wordmark">SecureCheck</span>'
        '<span class="sc-brand-sep" aria-hidden="true"></span>'
        '<span class="sc-tagline">Password security analyzer</span>'
        '</div>'
        '<p class="sc-privacy-pill" role="note">'
        f'{svg("lock")}'
        '<span>100% local &amp; in-memory — nothing stored or sent</span>'
        '</p>'
        '</header>'
    )


def render_strength_meter(report):
    """Draw the liquid strength bar and classification pill."""
    if report is None:
        tone, label, level, icon_name = "neutral", "Awaiting input", 0, "minus"
    else:
        style = STATUS_STYLE[report["classification"]]
        tone = style["tone"]
        label = report["classification"]
        level = style["level"]
        icon_name = style["icon"]

    render_html(
        f'<div class="sc-meter sc-tone-{tone}">'
        '<div class="sc-meter-head">'
        '<span class="sc-meter-label">Strength</span>'
        f'<span class="sc-badge sc-badge-{tone}">{svg(icon_name)}<span>{label}</span></span>'
        '</div>'
        '<div class="sc-bar" role="progressbar" aria-label="Password strength" '
        f'aria-valuemin="0" aria-valuemax="3" aria-valuenow="{level}" '
        f'aria-valuetext="{label}">'
        '<span class="sc-bar-fill"></span>'
        '</div>'
        '</div>'
    )


def check_row_html(label, hint, kind, icon_name, state_text):
    return (
        f'<li class="sc-check-row is-{kind}">'
        f'<span class="sc-check-icon">{svg(icon_name)}</span>'
        '<span class="sc-check-text">'
        f'<span class="sc-check-label">{label}</span>'
        f'<span class="sc-check-hint">{hint}</span>'
        '</span>'
        f'<span class="sc-check-state sc-state-{kind}">{state_text}</span>'
        '</li>'
    )


def render_checks_card(report):
    """Left result pane: pass/fail rows."""
    rows = []
    if report is None:
        for label, hint in CHECK_SPECS:
            rows.append(check_row_html(label, hint, "neutral", "minus", "—"))
        count = '<span class="sc-count">5 checks</span>'
    else:
        for (label, hint), check in zip(CHECK_SPECS, report["checks"]):
            passed = check["passed"]
            kind = "pass" if passed else "fail"
            state_text = check.get("detail") or ("Found" if passed else "Missing")
            rows.append(
                check_row_html(label, hint, kind, "check" if passed else "x", state_text)
            )
        met = sum(1 for check in report["checks"] if check["passed"])
        count = f'<span class="sc-count">{met} / 5 met</span>'

    render_html(
        '<div class="sc-card-stack">'
        '<div class="sc-section-head">'
        '<h2 class="sc-h2">Security checks</h2>'
        f'{count}'
        '</div>'
        '<p class="sc-section-sub">What a strong password should include</p>'
        f'<ul class="sc-checks">{"".join(rows)}</ul>'
        '</div>'
    )


def entropy_band(report):
    """Map an entropy score onto the four display bands and marker position."""
    if report is None:
        return {
            "tone": "neutral", "label": "Awaiting input",
            "current": -1, "position": 0.0, "top": False,
        }
    bits = max(0.0, report["entropy_bits"])
    if bits < 40:
        return {
            "tone": "weak", "label": "Weak",
            "current": 0, "position": (bits / 40.0) * 25.0, "top": False,
        }
    if bits < 60:
        return {
            "tone": "medium", "label": "Fair",
            "current": 1, "position": 25.0 + ((bits - 40.0) / 20.0) * 25.0, "top": False,
        }
    if bits < 80:
        return {
            "tone": "strong", "label": "Strong",
            "current": 2, "position": 50.0 + ((bits - 60.0) / 20.0) * 25.0, "top": False,
        }
    return {
        "tone": "strong", "label": "Very Strong",
        "current": 3,
        "position": 75.0 + (min(bits - 80.0, 40.0) / 40.0) * 25.0,
        "top": True,
    }


def render_entropy_gauge(report, number):
    """Slim segmented scale with a fluid marker for the current score."""
    band = entropy_band(report)
    steps = []
    for index, (range_label, name) in enumerate(ENTROPY_SCALE):
        current = " is-current" if index == band["current"] else ""
        steps.append(
            f'<span class="sc-gauge-step{current}">'
            f'<span class="sc-gauge-range">{range_label}</span>'
            f'<span class="sc-gauge-name">{name}</span>'
            '</span>'
        )
    top_class = " is-vstrong" if band["top"] else ""
    aria_label = f"Entropy gauge: {number} bits, {band['label']}"
    return (
        f'<div class="sc-gauge sc-tone-{band["tone"]}{top_class}" '
        f'style="--sc-gauge-pos: {band["position"]:.2f}%;">'
        f'<div class="sc-gauge-track" role="img" aria-label="{aria_label}">'
        '<span class="sc-gauge-seg sc-gauge-seg-weak"></span>'
        '<span class="sc-gauge-seg sc-gauge-seg-fair"></span>'
        '<span class="sc-gauge-seg sc-gauge-seg-strong"></span>'
        '<span class="sc-gauge-seg sc-gauge-seg-vstrong"></span>'
        '<span class="sc-gauge-indicator" aria-hidden="true"></span>'
        '</div>'
        f'<div class="sc-gauge-scale">{"".join(steps)}</div>'
        '</div>'
    )


def render_entropy_card(report):
    """Right result pane: approximate entropy, gauge, disclaimer, suggestions."""
    if report is None:
        tone, number, metric_class = "neutral", "0.00", " is-empty"
        suggestions_html = (
            '<ul class="sc-suggestions">'
            '<li class="sc-suggestion-row is-empty">'
            f'<span class="sc-bullet">{svg("info")}</span>'
            '<span class="sc-suggestion-text">Enter a password or load a sample '
            'to see suggestions.</span>'
            '</li>'
            '</ul>'
        )
    else:
        classification = report["classification"]
        tone = STATUS_STYLE[classification]["tone"]
        number = f"{report['entropy_bits']:.2f}"
        metric_class = ""
        bullet_icon = "check" if classification == "Strong" else "arrow-right"
        items = "".join(
            '<li class="sc-suggestion-row">'
            f'<span class="sc-bullet">{svg(bullet_icon)}</span>'
            f'<span class="sc-suggestion-text">{html.escape(suggestion)}</span>'
            '</li>'
            for suggestion in report["suggestions"]
        )
        suggestions_html = f'<ul class="sc-suggestions">{items}</ul>'

    render_html(
        f'<div class="sc-card-stack sc-tone-{tone}">'
        '<div class="sc-section-head">'
        '<h2 class="sc-h2">Entropy &amp; guidance</h3>'
        '</div>'
        '<p class="sc-section-sub">How unpredictable it is, and how to improve</p>'
        '<div class="sc-entropy">'
        '<div class="sc-metric">'
        '<p class="sc-metric-label">Estimated entropy</p>'
        '<p class="sc-metric-value">'
        f'<span class="sc-metric-number{metric_class}">{number}</span>'
        '<span class="sc-metric-unit">bits</span>'
        '</p>'
        '</div>'
        f'{render_entropy_gauge(report, number)}'
        '</div>'
        '<div class="sc-disclaimer">'
        f'{svg("info")}'
        '<p><strong>Approximation only.</strong> Entropy estimates unpredictability from length '
        'and character variety (L × log₂ N). It cannot tell whether a password is predictable — '
        'a long password built on a common word can still be weak.</p>'
        '</div>'
        '<p class="sc-guidance-title">Improvement suggestions</p>'
        f'{suggestions_html}'
        '</div>'
    )


def render_pattern_alert(report):
    """Full-width warning card shown only when analyzer.py flags a weak pattern."""
    if report is None or not report["weak_pattern"]:
        return
    render_html(
        '<div class="sc-alert-band" role="alert">'
        f'<span class="sc-alert-icon" aria-hidden="true">{svg("alert-triangle")}</span>'
        '<div class="sc-alert-copy">'
        '<p class="sc-alert-title">Common weak pattern detected</p>'
        '<p class="sc-alert-text">This password contains a well-known word or sequence '
        'that attackers try first. Remove it and choose something unique.</p>'
        '</div>'
        '</div>'
    )


def render_hero_head():
    """Page headline: what the tool does and where the analysis runs."""
    render_html(
        '<div class="sc-hero-head">'
        '<h1 class="sc-h1">How strong is your password?</h1>'
        '<p class="sc-hero-sub">Type any password to check it against length, character, '
        'and pattern rules. Every score is computed right here on your machine — '
        'nothing is stored, logged, or sent anywhere.</p>'
        '</div>'
    )


def toggle_strength_mode():
    """Button callback: flip the table between passwords and passphrases.

    Callbacks run before the script reruns, so render_strength_table picks up
    the new mode on the same pass.
    """
    current = st.session_state.get("strength_table_mode", "passwords")
    st.session_state["strength_table_mode"] = (
        "passphrases" if current == "passwords" else "passwords"
    )


def strength_table_rows(samples):
    """Eight comparison rows, sorted strongest-first, one tier per two rows.

    Every value comes from analyzer.py: entropy() is the same L × log₂(N)
    estimate the live check uses, so the table always matches the tool's math.
    """
    scored = sorted(
        ((sample, entropy(sample)) for sample in samples),
        key=lambda item: item[1],
        reverse=True,
    )
    rows = []
    for index, (sample, bits) in enumerate(scored):
        tier = index // 2 + 1
        width = min(100.0, bits / STRENGTH_BAR_MAX_BITS * 100.0)
        rows.append(
            f'<div class="sc-strength-row sc-tier-{tier}">'
            f'<span class="sc-strength-sample">{html.escape(sample)}</span>'
            '<span class="sc-strength-track" role="progressbar" '
            f'aria-label="Approximate entropy of {html.escape(sample)}" '
            f'aria-valuemin="0" aria-valuemax="{STRENGTH_BAR_MAX_BITS:.0f}" '
            f'aria-valuenow="{bits:.1f}" aria-valuetext="{bits:.1f} bits">'
            f'<span class="sc-strength-fill" style="width: {width:.1f}%">'
            '<span class="sc-strength-edge" aria-hidden="true"></span>'
            '</span>'
            '</span>'
            f'<span class="sc-strength-bits">{bits:.1f}'
            '<span class="sc-strength-bits-unit"> bits</span></span>'
            '</div>'
        )
    return "".join(rows)


def strength_tier_cards():
    """Four tier summary cards for the right column of the table."""
    cards = []
    for index, (label, bit_range) in enumerate(STRENGTH_TIERS):
        cards.append(
            f'<div class="sc-strength-card sc-strength-card-{index + 1}">'
            f'<span class="sc-strength-pill">{label}</span>'
            f'<span class="sc-strength-range">{bit_range}</span>'
            '<p class="sc-strength-note">Approximate entropy only — not a '
            'guarantee of crack time.</p>'
            '</div>'
        )
    return "".join(cards)


def render_strength_table():
    """Interactive Password Strength Table: passwords vs. passphrases.

    A toggle button switches the eight fictional examples between two sets;
    the left column shows gradient entropy bars, the right column four tier
    verdict cards. All entropy values are computed live by analyzer.py.
    """
    if "strength_table_mode" not in st.session_state:
        st.session_state["strength_table_mode"] = "passwords"
    mode = st.session_state["strength_table_mode"]
    samples = (
        STRENGTH_TABLE_PASSWORDS
        if mode == "passwords"
        else STRENGTH_TABLE_PASSPHRASES
    )
    toggle_label = (
        "Toggle to passphrases" if mode == "passwords" else "Toggle to passwords"
    )
    mode_copy = (
        "eight fictional passwords, from a weak 4-character string up to a "
        "16-character random one"
        if mode == "passwords"
        else "eight fictional multi-word passphrases, from a single word up "
        "to four random words"
    )
    with st.container(key="strength_section", border=False):
        render_html(
            '<div class="sc-page-head">'
            '<h2 class="sc-h2">Password Strength Table</h2>'
            f'<p class="sc-page-sub">Compare {mode_copy}. Every bar is scored '
            'with the same local formula this tool uses — length × log₂(pool) — '
            'so longer, more varied secrets take exponentially more guesses to '
            'crack.</p>'
            '</div>'
        )
        with st.container(
            key="strength_toggle_row", horizontal=True, gap="small",
            vertical_alignment="center", wrap=True,
        ):
            st.button(
                toggle_label, key="strength_mode_toggle", width="content",
                on_click=toggle_strength_mode,
            )
            render_html(
                f'<p class="sc-toolbar-label">Showing: {mode}</p>'
            )
        with st.container(key="strength_table", border=False):
            render_html(
                '<div class="sc-strength-grid">'
                f'{strength_table_rows(samples)}'
                f'{strength_tier_cards()}'
                '</div>'
            )


def practice_card_html(icon_name, title, dont_text, do_text):
    """One best-practice card: a DON'T row and a DO row."""
    return (
        '<div class="sc-practice">'
        '<div class="sc-practice-head">'
        f'<span class="sc-practice-icon" aria-hidden="true">{svg(icon_name)}</span>'
        f'<h3 class="sc-rule-title">{title}</h3>'
        '</div>'
        '<div class="sc-rule-row sc-rule-dont">'
        f'<span class="sc-rule-glyph" aria-hidden="true">{svg("x")}</span>'
        '<div class="sc-rule-text">'
        '<span class="sc-rule-label">Don\'t</span>'
        f'<p class="sc-rule-copy">{html.escape(dont_text)}</p>'
        '</div>'
        '</div>'
        '<div class="sc-rule-row sc-rule-do">'
        f'<span class="sc-rule-glyph" aria-hidden="true">{svg("check")}</span>'
        '<div class="sc-rule-text">'
        '<span class="sc-rule-label">Do</span>'
        f'<p class="sc-rule-copy">{html.escape(do_text)}</p>'
        '</div>'
        '</div>'
        '</div>'
    )


def render_practices():
    """Three equal-height cards with one DON'T and one DO rule each."""
    with st.container(key="practices_section", border=False):
        render_html(
            '<div class="sc-page-head">'
            '<h2 class="sc-h2">Password security best practices</h2>'
            '<p class="sc-page-sub">Three habits that make passwords hold up against '
            'real attacks.</p>'
            '</div>'
        )
        with st.container(key="practices_grid", border=False):
            columns = st.columns(3, gap="small")
            for column, (key, icon_name, title, dont_text, do_text) in zip(
                columns, PRACTICE_CARDS
            ):
                with column:
                    with st.container(key=key, border=False):
                        render_html(
                            practice_card_html(icon_name, title, dont_text, do_text)
                        )


def render_faq():
    """Interactive accordions: safety, the math, and how attacks work."""
    with st.container(key="faq_section", border=False):
        render_html(
            '<div class="sc-page-head">'
            '<h2 class="sc-h2">Security FAQ</h2>'
            '<p class="sc-page-sub">Straight answers about safety, the math, and how '
            'attacks work.</p>'
            '</div>'
        )
        with st.container(key="faq_card", border=False):
            for question, answer in FAQ_ITEMS:
                with st.expander(question):
                    st.markdown(answer)


def render_footer():
    render_html(
        '<div class="sc-footer">'
        f'{svg("shield-check")}'
        '<span>Every check runs locally in <code class="sc-code">analyzer.py</code> — passwords are '
        'never logged or cached.</span>'
        '</div>'
    )


# ---------------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------------

def load_preset(sample):
    """Button callback: place a fictional demo string into the masked input.

    Callbacks run before the script reruns, so the text input (created later)
    picks up the new value from session state on the same pass.
    """
    st.session_state["password_input"] = sample


def main():
    render_header()

    # The widget's value lives only in this Streamlit session's memory.
    if "password_input" not in st.session_state:
        st.session_state["password_input"] = ""

    with st.container(key="workbench", border=False):
        render_hero_head()

        with st.container(key="analyzer_card", border=False):
            # Masked by default (type="password"); Streamlit renders the accessible
            # Show/Hide toggle inside the field. The value never leaves memory.
            password = st.text_input(
                "Password",
                key="password_input",
                type="password",
                placeholder="Type a password…",
                label_visibility="visible",
                autocomplete="off",
                live=True,
            )
            password = password or ""
            report = build_report(password) if password else None

            render_strength_meter(report)

        with st.container(
            key="sample_bar", horizontal=True, gap="small",
            vertical_alignment="center", wrap=True,
        ):
            render_html('<p class="sc-toolbar-label">Try a sample</p>')
            with st.container(
                key="preset_row", horizontal=True, gap="small",
                vertical_alignment="center", wrap=True,
            ):
                for key, label, sample in DEMO_PRESETS:
                    st.button(
                        label, key=key, width="content",
                        on_click=load_preset, args=(sample,),
                    )
                st.button(
                    "Clear", key="preset_clear", width="content",
                    icon=":material/restart_alt:",
                    on_click=load_preset, args=("",),
                )
            render_html(
                '<p class="sc-demo-note">'
                f'{svg("info")}'
                '<span><strong>Fictional samples</strong> — don\'t enter a real password.</span>'
                '</p>'
            )

        with st.container(key="breakdown_grid", border=False):
            left, right = st.columns(2, gap="small")
            with left:
                with st.container(key="checks_card", border=False):
                    render_checks_card(report)
            with right:
                with st.container(key="entropy_card", border=False):
                    render_entropy_card(report)

        render_pattern_alert(report)

    render_strength_table()
    render_practices()
    render_faq()

    render_footer()


main()
