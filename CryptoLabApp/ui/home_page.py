import tkinter as tk
from theme import *


class HomePage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller

        self._build_ui()

    def _build_ui(self):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 10))

        tk.Label(
            header,
            text="CryptoLab",
            font=FONT_TITLE,
            bg=BG_COLOR,
            fg=TEXT_COLOR
        ).pack(anchor="w")

        tk.Label(
            header,
            text="Learn and experiment with cryptographic algorithms",
            font=FONT_NORMAL,
            bg=BG_COLOR,
            fg=MUTED_TEXT
        ).pack(anchor="w", pady=(5, 0))

        card = tk.Frame(self, bg=CARD_COLOR, bd=0, highlightthickness=0)
        card.pack(fill="both", expand=True, padx=30, pady=20)

        top_buttons = tk.Frame(card, bg=CARD_COLOR)
        top_buttons.pack(pady=(35, 15))

        bottom_buttons = tk.Frame(card, bg=CARD_COLOR)
        bottom_buttons.pack(pady=(0, 25))

        buttons_top = [
            ("Encryption Lab", "EncryptionPage"),
            ("Block Modes", "BlockModesPage"),
            ("Attacks", "AttackPage"),
        ]

        buttons_bottom = [
            ("Stream Cipher", "StreamCipherPage"),
            ("S-AES", "SAESPage"),
            ("Performance", "PerformancePage"),
        ]

        for text, page in buttons_top:
            self._create_nav_button(top_buttons, text, page).pack(side="left", padx=10)

        for text, page in buttons_bottom:
            self._create_nav_button(bottom_buttons, text, page).pack(side="left", padx=10)

        center = tk.Frame(card, bg=CARD_COLOR)
        center.pack(expand=True)

        self._create_nav_button(center, "Educational Animations", "EducationalAnimationsPage").pack(pady=(0, 18))

        tk.Label(
            center,
            text="Welcome to CryptoLab",
            font=FONT_SUBTITLE,
            bg=CARD_COLOR,
            fg=TEXT_COLOR
        ).pack(pady=(10, 10))

        tk.Label(
            center,
            text="Use the modules above to test stream ciphers, S-AES,\nblock cipher modes, and cryptographic attacks.",
            font=FONT_NORMAL,
            bg=CARD_COLOR,
            fg=MUTED_TEXT,
            justify="center"
        ).pack()

    def _create_nav_button(self, parent, text, page_name):
        btn = tk.Button(
            parent,
            text=text,
            font=FONT_BUTTON,
            bg=ACCENT_COLOR,
            fg="black",
            activebackground=ACCENT_HOVER,
            activeforeground="black",
            relief="flat",
            bd=0,
            padx=18,
            pady=12,
            cursor="hand2",
            command=lambda: self.controller.show_page(page_name)
        )
        return btn