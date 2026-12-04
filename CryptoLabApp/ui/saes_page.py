import tkinter as tk
from tkinter import messagebox

from services.crypto_service import CryptoService
from utils.bit_utils import bits_to_hex
from theme import *


class SAESPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller
        self._build_ui()

    def _build_ui(self):
        self._build_header("Simplified AES (S-AES)", "HomePage")

        content = tk.Frame(self, bg=CARD_COLOR)
        content.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        form = tk.Frame(content, bg=CARD_COLOR)
        form.pack(fill="x", padx=30, pady=30)

        tk.Label(form, text="Plaintext (16 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=0, column=0, sticky="w", pady=8)
        self.plaintext_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.plaintext_entry.grid(row=0, column=1, sticky="ew", pady=8)
        self.plaintext_entry.insert(0, "0110111101101011")

        tk.Label(form, text="Key (16 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=1, column=0, sticky="w", pady=8)
        self.key_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.key_entry.grid(row=1, column=1, sticky="ew", pady=8)
        self.key_entry.insert(0, "1010011100101010")

        form.columnconfigure(1, weight=1)

        buttons = tk.Frame(content, bg=CARD_COLOR)
        buttons.pack(pady=(0, 20))

        tk.Button(buttons, text="Encrypt", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.encrypt_action).pack(side="left", padx=10)
        tk.Button(buttons, text="Show Step by Step", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.show_steps_action).pack(side="left", padx=10)

        output = tk.Frame(content, bg=CARD_COLOR)
        output.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        tk.Label(output, text="Ciphertext:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w")
        self.ciphertext_box = tk.Text(output, height=3, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.ciphertext_box.pack(fill="x", pady=(5, 15))

        tk.Label(output, text="Steps:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w")
        self.steps_box = tk.Text(output, height=12, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.steps_box.pack(fill="both", expand=True, pady=(5, 0))

    def encrypt_action(self):
        try:
            ciphertext_bits, _ = CryptoService.run_saes(self.plaintext_entry.get().replace(" ", ""), self.key_entry.get().replace(" ", ""), with_steps=False)
            self.ciphertext_box.delete("1.0", tk.END)
            self.ciphertext_box.insert(tk.END, f"bits: {ciphertext_bits}\nhex: {bits_to_hex(ciphertext_bits)}")
        except Exception as exc:
            messagebox.showerror("S-AES error", str(exc))

    def show_steps_action(self):
        try:
            ciphertext_bits, steps = CryptoService.run_saes(self.plaintext_entry.get().replace(" ", ""), self.key_entry.get().replace(" ", ""), with_steps=True)
            self.ciphertext_box.delete("1.0", tk.END)
            self.steps_box.delete("1.0", tk.END)
            self.ciphertext_box.insert(tk.END, f"bits: {ciphertext_bits}\nhex: {bits_to_hex(ciphertext_bits)}")
            self.steps_box.insert(tk.END, "Round Keys:\n")
            for idx, key in enumerate(steps.round_keys):
                self.steps_box.insert(tk.END, f"K{idx}: {key}\n")
            self.steps_box.insert(tk.END, "\nDetailed Steps:\n")
            for line in steps.lines:
                self.steps_box.insert(tk.END, line + "\n")
        except Exception as exc:
            messagebox.showerror("S-AES error", str(exc))

    def _build_header(self, title, back_page):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 15))
        tk.Button(header, text="← Back", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=14, pady=8, command=lambda: self.controller.show_page(back_page)).pack(side="left")
        tk.Label(header, text=title, font=FONT_TITLE, bg=BG_COLOR, fg=TEXT_COLOR).pack(side="left", padx=20)
