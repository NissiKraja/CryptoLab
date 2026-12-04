import tkinter as tk
from tkinter import messagebox

from services.crypto_service import CryptoService
from theme import *


class StreamCipherPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller
        self._build_ui()

    def _build_ui(self):
        self._build_header("Stream Cipher Demo", "HomePage")

        content = tk.Frame(self, bg=CARD_COLOR)
        content.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        form = tk.Frame(content, bg=CARD_COLOR)
        form.pack(fill="x", padx=30, pady=30)

        tk.Label(form, text="Plaintext:", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=0, column=0, sticky="w", pady=8)
        self.plaintext_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=55)
        self.plaintext_entry.grid(row=0, column=1, sticky="ew", pady=8)
        self.plaintext_entry.insert(0, "HELLO")

        tk.Label(form, text="Key (8 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=1, column=0, sticky="w", pady=8)
        self.seed_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=55)
        self.seed_entry.grid(row=1, column=1, sticky="ew", pady=8)
        self.seed_entry.insert(0, "10101010")

        tk.Label(form, text="IV (8 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=2, column=0, sticky="w", pady=8)
        self.iv_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=55)
        self.iv_entry.grid(row=2, column=1, sticky="ew", pady=8)
        self.iv_entry.insert(0, "11001110")

        form.columnconfigure(1, weight=1)

        result = tk.Frame(content, bg=CARD_COLOR)
        result.pack(fill="both", expand=True, padx=30, pady=(0, 15))

        tk.Label(result, text="Generated Key Stream:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w")
        self.keystream_box = tk.Text(result, height=3, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.keystream_box.pack(fill="x", pady=(5, 15))

        tk.Label(result, text="Operation: Plaintext ⊕ KeyStream", font=FONT_NORMAL, bg=CARD_COLOR, fg=MUTED_TEXT).pack(anchor="w", pady=(0, 10))

        tk.Label(result, text="Result Ciphertext:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w")
        self.ciphertext_box = tk.Text(result, height=4, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.ciphertext_box.pack(fill="x", pady=(5, 15))

        tk.Button(content, text="Encrypt", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.encrypt_action).pack(pady=(0, 25))

    def encrypt_action(self):
        try:
            result = CryptoService.run_stream_cipher(
                self.plaintext_entry.get(),
                key_bits=self.seed_entry.get().replace(" ", ""),
                iv_bits=self.iv_entry.get().replace(" ", ""),
            )
            self.keystream_box.delete("1.0", tk.END)
            self.ciphertext_box.delete("1.0", tk.END)
            grouped_keystream = " ".join(result.keystream_bits[i:i + 8] for i in range(0, len(result.keystream_bits), 8))
            grouped_cipher = " ".join(result.ciphertext_bits[i:i + 8] for i in range(0, len(result.ciphertext_bits), 8))
            self.keystream_box.insert(tk.END, grouped_keystream)
            self.ciphertext_box.insert(tk.END, f"bits: {grouped_cipher}\nhex: {result.ciphertext_hex}")
        except Exception as exc:
            messagebox.showerror("Stream cipher error", str(exc))

    def _build_header(self, title, back_page):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 15))
        tk.Button(header, text="← Back", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=14, pady=8, command=lambda: self.controller.show_page(back_page)).pack(side="left")
        tk.Label(header, text=title, font=FONT_TITLE, bg=BG_COLOR, fg=TEXT_COLOR).pack(side="left", padx=20)
