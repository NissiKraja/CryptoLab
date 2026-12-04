import time
import tkinter as tk
from tkinter import messagebox

from algorithms.block_modes import BlockModeEngine
from algorithms.saes import SimplifiedAES
from algorithms.stream_cipher import SimplifiedTrivium
from theme import *


class PerformancePage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG_COLOR)
        self.controller = controller
        self._build_ui()

    def _build_ui(self):
        self._build_header("Performance", "HomePage")

        content = tk.Frame(self, bg=CARD_COLOR)
        content.pack(fill="both", expand=True, padx=30, pady=(0, 25))

        tk.Label(content, text="Performance comparison module", font=FONT_SUBTITLE, bg=CARD_COLOR, fg=TEXT_COLOR).pack(anchor="w", padx=30, pady=(30, 10))
        tk.Label(content, text="Runs small educational benchmarks for the implemented algorithms.", font=FONT_NORMAL, bg=CARD_COLOR, fg=MUTED_TEXT, justify="left").pack(anchor="w", padx=30)

        tk.Button(content, text="Run Benchmark", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=18, pady=10, command=self.run_benchmark).pack(anchor="w", padx=30, pady=(20, 10))

        self.output_box = tk.Text(content, height=18, font=FONT_MONO, bg=ENTRY_BG, fg=ENTRY_FG)
        self.output_box.pack(fill="both", expand=True, padx=30, pady=30)

    def run_benchmark(self):
        try:
            self.output_box.delete("1.0", tk.END)

            start = time.perf_counter()
            saes = SimplifiedAES("1010011100101010")
            for _ in range(500):
                saes.encrypt_block("0110111101101011")
            saes_time = time.perf_counter() - start

            start = time.perf_counter()
            sc = SimplifiedTrivium(iv_bits="11001110", key_bits="10101010")
            for _ in range(500):
                sc.encrypt_text("HELLO WORLD")
            stream_time = time.perf_counter() - start

            start = time.perf_counter()
            engine = BlockModeEngine("1010011100101010")
            for _ in range(200):
                engine.compare_all_modes("THIS IS A SECRET MESSAGE", "1100101010101010")
            modes_time = time.perf_counter() - start

            self.output_box.insert(
                tk.END,
                "Educational benchmark results\n"
                f"S-AES (500 encryptions): {saes_time:.6f} seconds\n"
                f"Stream Cipher (500 encryptions): {stream_time:.6f} seconds\n"
                f"All Block Modes (200 comparisons): {modes_time:.6f} seconds\n"
            )
        except Exception as exc:
            messagebox.showerror("Benchmark error", str(exc))

    def _build_header(self, title, back_page):
        header = tk.Frame(self, bg=BG_COLOR)
        header.pack(fill="x", padx=30, pady=(25, 15))
        tk.Button(header, text="← Back", font=FONT_BUTTON, bg=ACCENT_COLOR, fg="black", relief="flat", padx=14, pady=8, command=lambda: self.controller.show_page(back_page)).pack(side="left")
        tk.Label(header, text=title, font=FONT_TITLE, bg=BG_COLOR, fg=TEXT_COLOR).pack(side="left", padx=20)
