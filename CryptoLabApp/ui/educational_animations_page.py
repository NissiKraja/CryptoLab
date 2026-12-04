import os
import sys
import subprocess
import tkinter as tk
from tkinter import messagebox

from theme import *


class EducationalAnimationsPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller
        self._build_ui()

    def _build_ui(self):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 10))

        tk.Label(
            header,
            text="Educational Animations",
            font=FONT_TITLE,
            bg=BG_COLOR,
            fg=TEXT_COLOR
        ).pack(anchor="w")

        tk.Label(
            header,
            text="Open the standalone educational animation windows for S-AES or Stream Cipher.",
            font=FONT_NORMAL,
            bg=BG_COLOR,
            fg=MUTED_TEXT
        ).pack(anchor="w", pady=(5, 0))

        card = tk.Frame(self, bg=CARD_COLOR, bd=0, highlightthickness=0)
        card.pack(fill="both", expand=True, padx=30, pady=20)

        center = tk.Frame(card, bg=CARD_COLOR)
        center.pack(expand=True)

        self._create_action_button(center, "S-AES Animation", self.open_saes_animation).pack(pady=10)
        self._create_action_button(center, "Stream Cipher Animation", self.open_stream_cipher_animation).pack(pady=10)
        self._create_secondary_button(center, "Back to Home", lambda: self.controller.show_page("HomePage")).pack(pady=(20, 0))

    def _animation_path(self, filename):
        return os.path.join(os.path.dirname(os.path.dirname(__file__)), filename)

    def _launch_animation(self, filename):
        file_path = self._animation_path(filename)
        try:
            subprocess.Popen([sys.executable, file_path], cwd=os.path.dirname(file_path))
        except Exception as exc:
            messagebox.showerror("Launch Error", f"Could not open {filename}.\n\n{exc}")

    def open_saes_animation(self):
        self._launch_animation("saes_animation.py")

    def open_stream_cipher_animation(self):
        self._launch_animation("stream_cipher_animation.py")

    def _create_action_button(self, parent, text, command):
        return tk.Button(
            parent,
            text=text,
            font=FONT_BUTTON,
            bg=ACCENT_COLOR,
            fg="black",
            activebackground=ACCENT_HOVER,
            activeforeground="black",
            relief="flat",
            bd=0,
            padx=24,
            pady=14,
            cursor="hand2",
            command=command,
            width=24,
        )

    def _create_secondary_button(self, parent, text, command):
        return tk.Button(
            parent,
            text=text,
            font=FONT_BUTTON,
            bg=ENTRY_BG,
            fg=TEXT_COLOR,
            activebackground=ACCENT_HOVER,
            activeforeground="black",
            relief="flat",
            bd=0,
            padx=20,
            pady=12,
            cursor="hand2",
            command=command,
            width=24,
        )
