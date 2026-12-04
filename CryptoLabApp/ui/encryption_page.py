import tkinter as tk
from tkinter import ttk, messagebox

from services.crypto_service import CryptoService
from theme import *


class EncryptionPage(tk.Frame):
    MODE_VALUES = ["Standalone", "ECB", "CBC", "CTR", "CFB", "OFB", "GCM"]
    STREAM_MODE_VALUES = ["Standalone", "CBC"]
    DEFAULT_IV = "1100101010101010"

    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller
        self._build_ui()

    def _build_ui(self):
        self._build_header("Encryption / Decryption", "HomePage")

        content = tk.Frame(self, bg=CARD_COLOR)
        content.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        form = tk.Frame(content, bg=CARD_COLOR)
        form.pack(fill="x", padx=30, pady=30)

        tk.Label(form, text="Plaintext:", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=0, column=0, sticky="w", pady=8)
        self.plaintext_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.plaintext_entry.grid(row=0, column=1, sticky="ew", pady=8)

        tk.Label(form, text="Key:", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=1, column=0, sticky="w", pady=8)
        self.key_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.key_entry.grid(row=1, column=1, sticky="ew", pady=8)
        self.key_entry.insert(0, "1010011100101010")

        tk.Label(form, text="Algorithm:", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=2, column=0, sticky="w", pady=8)
        self.algorithm_combo = ttk.Combobox(form, values=["Stream Cipher", "S-AES"], state="readonly", width=47)
        self.algorithm_combo.grid(row=2, column=1, sticky="ew", pady=8)
        self.algorithm_combo.current(0)
        self.algorithm_combo.bind("<<ComboboxSelected>>", self._toggle_mode_state)

        tk.Label(form, text="Mode of Operation:", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=3, column=0, sticky="w", pady=8)
        self.mode_combo = ttk.Combobox(form, values=self.MODE_VALUES, state="readonly", width=47)
        self.mode_combo.grid(row=3, column=1, sticky="ew", pady=8)
        self.mode_combo.set("CBC")
        self.mode_combo.bind("<<ComboboxSelected>>", self._toggle_mode_state)

        tk.Label(form, text="IV / Nonce:", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=4, column=0, sticky="w", pady=8)
        self.iv_entry = tk.Entry(form, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.iv_entry.grid(row=4, column=1, sticky="ew", pady=8)
        self.iv_entry.insert(0, self.DEFAULT_IV)

        form.columnconfigure(1, weight=1)
        self._toggle_mode_state()

        buttons = tk.Frame(content, bg=CARD_COLOR)
        buttons.pack(pady=(0, 20))

        tk.Button(buttons, text="Encrypt", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.encrypt_action).pack(side="left", padx=10)
        tk.Button(buttons, text="Decrypt", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.decrypt_action).pack(side="left", padx=10)

        output_frame = tk.Frame(content, bg=CARD_COLOR)
        output_frame.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        tk.Label(output_frame, text="Ciphertext Output:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w", pady=(0, 5))
        self.ciphertext_box = tk.Text(output_frame, height=4, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.ciphertext_box.pack(fill="x", pady=(0, 15))

        tk.Label(output_frame, text="Decrypted Text:", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w", pady=(0, 5))
        self.decrypted_box = tk.Text(output_frame, height=6, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.decrypted_box.pack(fill="x")

    def _toggle_mode_state(self, event=None):
        algorithm = self.algorithm_combo.get().strip()
        # The stream cipher only runs standalone or in CBC; the other modes are S-AES modes.
        allowed_modes = self.STREAM_MODE_VALUES if algorithm == "Stream Cipher" else self.MODE_VALUES
        self.mode_combo.configure(values=allowed_modes)

        mode = self.mode_combo.get().strip()
        if mode not in allowed_modes:
            self.mode_combo.set("CBC")
            mode = "CBC"

        # S-AES standalone encrypts a single block and needs no IV. The stream cipher
        # always needs an IV (its first 8 bits), so the field stays enabled for it.
        if mode == "Standalone" and algorithm == "S-AES":
            self.iv_entry.configure(state="normal")
            self.iv_entry.delete(0, tk.END)
            self.iv_entry.configure(state="disabled")
        else:
            was_disabled = str(self.iv_entry.cget("state")) == "disabled"
            self.iv_entry.configure(state="normal")
            if was_disabled or not self.iv_entry.get().strip():
                self.iv_entry.delete(0, tk.END)
                self.iv_entry.insert(0, self.DEFAULT_IV)

    def encrypt_action(self):
        try:
            result = CryptoService.run_encryption_lab(
                plaintext=self.plaintext_entry.get(),
                key_bits=self.key_entry.get().replace(" ", ""),
                algorithm=self.algorithm_combo.get(),
                mode=self.mode_combo.get(),
                iv_nonce_bits=self.iv_entry.get().replace(" ", ""),
            )
            self.ciphertext_box.delete("1.0", tk.END)
            self.ciphertext_box.insert(tk.END, result.ciphertext_display)
            self.decrypted_box.delete("1.0", tk.END)
        except Exception as exc:
            messagebox.showerror("Encryption error", str(exc))

    def decrypt_action(self):
        try:
            decrypted_text = CryptoService.decrypt_encryption_lab(
                ciphertext_display=self.ciphertext_box.get("1.0", tk.END),
                key_bits=self.key_entry.get().replace(" ", ""),
                algorithm=self.algorithm_combo.get(),
                mode=self.mode_combo.get(),
                iv_nonce_bits=self.iv_entry.get().replace(" ", ""),
            )
            self.decrypted_box.delete("1.0", tk.END)
            self.decrypted_box.insert(tk.END, decrypted_text)
        except Exception as exc:
            messagebox.showerror("Decryption error", str(exc))

    def _build_header(self, title, back_page):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 15))
        tk.Button(header, text="← Back", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=14, pady=8, command=lambda: self.controller.show_page(back_page)).pack(side="left")
        tk.Label(header, text=title, font=FONT_TITLE, bg=BG_COLOR, fg=TEXT_COLOR).pack(side="left", padx=20)
