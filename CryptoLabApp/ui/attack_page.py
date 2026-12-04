import tkinter as tk
from tkinter import messagebox

from services.crypto_service import CryptoService
from theme import *


class AttackPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller
        self._build_ui()

    def _build_ui(self):
        self._build_header("Meet-in-the-Middle Attack", "HomePage")

        content = tk.Frame(self, bg=CARD_COLOR)
        content.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        form = tk.Frame(content, bg=CARD_COLOR)
        form.pack(fill="x", padx=30, pady=30)

        tk.Label(form, text="Plaintext (16 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=0, column=0, sticky="w", pady=8)
        self.plaintext_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=55)
        self.plaintext_entry.grid(row=0, column=1, sticky="ew", pady=8)
        self.plaintext_entry.insert(0, "1010101010101010")

        tk.Label(form, text="Ciphertext (16 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=1, column=0, sticky="w", pady=8)
        self.ciphertext_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=55)
        self.ciphertext_entry.grid(row=1, column=1, sticky="ew", pady=8)
        self.ciphertext_entry.insert(0, "1100110011001100")

        form.columnconfigure(1, weight=1)

        tk.Label(content, text="Double Encryption:  C = E_k2(E_k1(P))", font=FONT_NORMAL, bg=CARD_COLOR, fg=MUTED_TEXT).pack(anchor="w", padx=30)

        tk.Button(content, text="Search Keys", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.search_action).pack(pady=20)

        out = tk.Frame(content, bg=CARD_COLOR)
        out.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        tk.Label(out, text="Matches Found:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w")
        self.matches_box = tk.Text(out, height=8, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.matches_box.pack(fill="x", pady=(5, 15))

        tk.Label(out, text="Time Complexity:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w")
        self.complexity_box = tk.Text(out, height=4, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.complexity_box.pack(fill="x")

    def search_action(self):
        try:
            result = CryptoService.run_mitm_attack(
                self.plaintext_entry.get().replace(" ", ""),
                self.ciphertext_entry.get().replace(" ", ""),
            )
            self.matches_box.delete("1.0", tk.END)
            self.complexity_box.delete("1.0", tk.END)

            if result.matches:
                for k1, k2 in result.matches[:50]:
                    self.matches_box.insert(tk.END, f"k1 = {k1} | k2 = {k2}\n")
                if len(result.matches) > 50:
                    self.matches_box.insert(tk.END, f"... and {len(result.matches) - 50} more matches\n")
            else:
                self.matches_box.insert(tk.END, "No key pairs found.")

            self.complexity_box.insert(
                tk.END,
                f"Brute Force: {result.brute_force_complexity}\nMITM Attack: {result.mitm_complexity}",
            )
        except Exception as exc:
            messagebox.showerror("Attack error", str(exc))

    def _build_header(self, title, back_page):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 15))
        tk.Button(header, text="← Back", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=14, pady=8, command=lambda: self.controller.show_page(back_page)).pack(side="left")
        tk.Label(header, text=title, font=FONT_TITLE, bg=BG_COLOR, fg=TEXT_COLOR).pack(side="left", padx=20)
