import tkinter as tk
from tkinter import ttk, messagebox

from services.crypto_service import CryptoService
from theme import *


class BlockModesPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller
        self._build_ui()

    def _build_ui(self):
        self._build_header("Block Cipher Modes Comparison", "HomePage")

        content = tk.Frame(self, bg=CARD_COLOR)
        content.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        top = tk.Frame(content, bg=CARD_COLOR)
        top.pack(fill="x", padx=30, pady=30)

        tk.Label(top, text="Plaintext:", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=0, column=0, sticky="w", pady=8)
        self.plaintext_entry = tk.Entry(top, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.plaintext_entry.grid(row=0, column=1, sticky="ew", pady=8)
        self.plaintext_entry.insert(0, "THIS IS A SECRET MESSAGE")

        tk.Label(top, text="Key (16 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=1, column=0, sticky="w", pady=8)
        self.key_entry = tk.Entry(top, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.key_entry.grid(row=1, column=1, sticky="ew", pady=8)
        self.key_entry.insert(0, "1010011100101010")

        tk.Label(top, text="IV / Nonce (16 bit):", font=FONT_NORMAL, bg=CARD_COLOR, fg=TEXT_COLOR).grid(row=2, column=0, sticky="w", pady=8)
        self.iv_entry = tk.Entry(top, font=FONT_NORMAL, bg=ENTRY_BG, fg=ENTRY_FG, insertbackground="white", width=50)
        self.iv_entry.grid(row=2, column=1, sticky="ew", pady=8)
        self.iv_entry.insert(0, "1100101010101010")

        top.columnconfigure(1, weight=1)

        tk.Button(content, text="Compare Patterns", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.compare_action).pack(pady=(0, 20))

        table_frame = tk.Frame(content, bg=CARD_COLOR)
        table_frame.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        columns = ("mode", "ciphertext")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
        self.tree.heading("mode", text="Mode")
        self.tree.heading("ciphertext", text="Ciphertext")
        self.tree.column("mode", width=120, anchor="center")
        self.tree.column("ciphertext", width=700, anchor="w")
        self.tree.pack(fill="both", expand=True)



    def compare_action(self):
        try:
            for row in self.tree.get_children():
                self.tree.delete(row)
            results = CryptoService.compare_block_modes(
                plaintext=self.plaintext_entry.get(),
                key_bits=self.key_entry.get().replace(" ", ""),
                iv_nonce_bits=self.iv_entry.get().replace(" ", ""),
            )
            for result in results:
                display = result.ciphertext_hex
                if result.tag_hex:
                    display += f" | tag={result.tag_hex}"
                self.tree.insert("", tk.END, values=(result.mode, display))
        except Exception as exc:
            messagebox.showerror("Block modes error", str(exc))

    def _build_header(self, title, back_page):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 15))
        tk.Button(header, text="← Back", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=14, pady=8, command=lambda: self.controller.show_page(back_page)).pack(side="left")
        tk.Label(header, text=title, font=FONT_TITLE, bg=BG_COLOR, fg=TEXT_COLOR).pack(side="left", padx=20)
