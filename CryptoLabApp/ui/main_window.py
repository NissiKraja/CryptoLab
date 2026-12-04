import tkinter as tk
from tkinter import ttk

from theme import *
from ui.home_page import HomePage
from ui.encryption_page import EncryptionPage
from ui.stream_cipher_page import StreamCipherPage
from ui.saes_page import SAESPage
from ui.block_modes_page import BlockModesPage
from ui.attack_page import AttackPage
from ui.performance_page import PerformancePage
from ui.educational_animations_page import EducationalAnimationsPage


class CryptoLabApp(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("CryptoLab")
        self.geometry("1100x700")
        self.minsize(1000, 650)
        self.configure(bg=BG_COLOR)

        self.style = ttk.Style()
        self.style.theme_use("clam")
        self._configure_styles()

        self.container = tk.Frame(self, bg=BG_COLOR)
        self.container.pack(fill="both", expand=True)

        self.frames = {}

        for PageClass in (
            HomePage,
            EncryptionPage,
            StreamCipherPage,
            SAESPage,
            BlockModesPage,
            AttackPage,
            PerformancePage,
            EducationalAnimationsPage,
        ):
            page_name = PageClass.__name__
            frame = PageClass(parent=self.container, controller=self)
            self.frames[page_name] = frame
            frame.grid(row=0, column=0, sticky="nsew")

        self.container.grid_rowconfigure(0, weight=1)
        self.container.grid_columnconfigure(0, weight=1)
        self.show_page("HomePage")

    def _configure_styles(self):
        self.style.configure(
            "TCombobox",
            fieldbackground=ENTRY_BG,
            background=ENTRY_BG,
            foreground=TEXT_COLOR,
            arrowcolor=TEXT_COLOR,
        )

    def show_page(self, page_name):
        frame = self.frames[page_name]
        frame.tkraise()
