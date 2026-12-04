import tkinter as tk
from tkinter import ttk


class SAESAnimationFrame(ttk.Frame):
    """
    Native Tkinter S-AES educational animation for CryptoLab.

    This visual demonstrates a fixed S-AES encryption example step by step
    using a 16-bit plaintext and a 16-bit key.

    It animates the textbook two-round S-AES (Musa, Schaefer and Wedig; also in
    Stallings), not the three-round variant implemented in algorithms/saes.py,
    so its ciphertexts differ from the S-AES page in the main app.
    Known-answer check: plaintext 6F6B with key A73B gives ciphertext 0738.
    """

    SBOX = [9, 4, 10, 11, 13, 1, 8, 5, 6, 2, 0, 3, 12, 14, 15, 7]
    RCON1 = 0x80
    RCON2 = 0x30

    def __init__(self, parent, *args, **kwargs):
        super().__init__(parent, *args, **kwargs)

        self.key_var = tk.StringVar(value="2D3F")
        self.plaintext_var = tk.StringVar(value="6F6B")

        self.timeline = []
        self.current_step = 0
        self.playing = False
        self.after_id = None

        self._build_ui()
        self.rebuild_timeline()
        self.show_step(0)

    # -----------------------------
    # Core S-AES logic
    # -----------------------------
    @staticmethod
    def clean_hex(value: str, fallback: str) -> str:
        cleaned = "".join(ch for ch in value.upper() if ch in "0123456789ABCDEF")[:4]
        return cleaned if cleaned else fallback

    @staticmethod
    def h4(value: int) -> str:
        return f"{value & 0xFFFF:04X}"

    @classmethod
    def sub_nibble(cls, nibble: int) -> int:
        return cls.SBOX[nibble & 0xF]

    @classmethod
    def sub_nibbles(cls, state: int) -> int:
        return (
            (cls.sub_nibble(state >> 12) << 12)
            | (cls.sub_nibble((state >> 8) & 0xF) << 8)
            | (cls.sub_nibble((state >> 4) & 0xF) << 4)
            | cls.sub_nibble(state & 0xF)
        )

    @staticmethod
    def shift_row(state: int) -> int:
        s00 = (state >> 12) & 0xF
        s10 = (state >> 8) & 0xF
        s01 = (state >> 4) & 0xF
        s11 = state & 0xF
        return (s00 << 12) | (s11 << 8) | (s01 << 4) | s10

    @staticmethod
    def gf_mul(a: int, b: int) -> int:
        product = 0
        a &= 0xF
        b &= 0xF
        for _ in range(4):
            if b & 1:
                product ^= a
            high = a & 0x8
            a = (a << 1) & 0xF
            if high:
                a ^= 0x3
            b >>= 1
        return product & 0xF

    @classmethod
    def mix_columns(cls, state: int) -> int:
        s00 = (state >> 12) & 0xF
        s10 = (state >> 8) & 0xF
        s01 = (state >> 4) & 0xF
        s11 = state & 0xF
        return (
            ((s00 ^ cls.gf_mul(4, s10)) << 12)
            | ((cls.gf_mul(4, s00) ^ s10) << 8)
            | ((s01 ^ cls.gf_mul(4, s11)) << 4)
            | (cls.gf_mul(4, s01) ^ s11)
        )

    @classmethod
    def key_expand(cls, key: int):
        w0 = (key >> 8) & 0xFF
        w1 = key & 0xFF

        temp1 = ((cls.sub_nibble(w1 & 0xF) << 4) | cls.sub_nibble((w1 >> 4) & 0xF))
        w2 = w0 ^ cls.RCON1 ^ temp1
        w3 = w2 ^ w1

        temp2 = ((cls.sub_nibble(w3 & 0xF) << 4) | cls.sub_nibble((w3 >> 4) & 0xF))
        w4 = w2 ^ cls.RCON2 ^ temp2
        w5 = w4 ^ w3

        return ((w0 << 8) | w1, (w2 << 8) | w3, (w4 << 8) | w5)

    @classmethod
    def encrypt(cls, plaintext_hex: str, key_hex: str):
        plaintext = int(plaintext_hex, 16)
        key = int(key_hex, 16)

        k0, k1, k2 = cls.key_expand(key)
        s0 = plaintext ^ k0
        sn1 = cls.sub_nibbles(s0)
        sr1 = cls.shift_row(sn1)
        mc1 = cls.mix_columns(sr1)
        s1 = mc1 ^ k1
        sn2 = cls.sub_nibbles(s1)
        sr2 = cls.shift_row(sn2)
        ciphertext = sr2 ^ k2

        return {
            "plaintext": plaintext,
            "key": key,
            "k0": k0,
            "k1": k1,
            "k2": k2,
            "s0": s0,
            "sn1": sn1,
            "sr1": sr1,
            "mc1": mc1,
            "s1": s1,
            "sn2": sn2,
            "sr2": sr2,
            "ciphertext": ciphertext,
        }

    # -----------------------------
    # UI
    # -----------------------------
    def _build_ui(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        title = ttk.Label(self, text="S-AES Encryption Animation (textbook 2-round S-AES)", font=("Segoe UI", 18, "bold"))
        title.grid(row=0, column=0, sticky="w", padx=12, pady=(12, 4))

        top = ttk.Frame(self)
        top.grid(row=1, column=0, sticky="ew", padx=12, pady=6)
        top.columnconfigure(1, weight=1)
        top.columnconfigure(3, weight=1)

        ttk.Label(top, text="Plaintext (hex):").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(top, textvariable=self.plaintext_var, width=16).grid(row=0, column=1, sticky="w", padx=(0, 12))

        ttk.Label(top, text="Key (hex):").grid(row=0, column=2, sticky="w", padx=(0, 6))
        ttk.Entry(top, textvariable=self.key_var, width=16).grid(row=0, column=3, sticky="w")

        button_row = ttk.Frame(top)
        button_row.grid(row=1, column=0, columnspan=4, sticky="w", pady=(10, 0))

        ttk.Button(button_row, text="Apply Input", command=self.apply_inputs).pack(side="left", padx=(0, 6))
        self.play_button = ttk.Button(button_row, text="Play", command=self.toggle_play)
        self.play_button.pack(side="left", padx=6)
        ttk.Button(button_row, text="Next Step", command=self.next_step).pack(side="left", padx=6)
        ttk.Button(button_row, text="Reset", command=self.reset_animation).pack(side="left", padx=6)

        self.progress_label = ttk.Label(top, text="Step 0 / 0")
        self.progress_label.grid(row=2, column=0, columnspan=4, sticky="w", pady=(10, 0))

        content = ttk.Frame(self)
        content.grid(row=2, column=0, sticky="nsew", padx=12, pady=12)
        content.columnconfigure(0, weight=3)
        content.columnconfigure(1, weight=2)
        content.rowconfigure(0, weight=1)

        left = ttk.LabelFrame(content, text="Animation")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        left.columnconfigure(0, weight=1)
        left.rowconfigure(4, weight=1)

        self.stage_title = ttk.Label(left, text="Input", font=("Segoe UI", 14, "bold"))
        self.stage_title.grid(row=0, column=0, sticky="w", padx=10, pady=(10, 4))

        self.stage_subtitle = ttk.Label(left, text="", wraplength=650, justify="left")
        self.stage_subtitle.grid(row=1, column=0, sticky="w", padx=10, pady=(0, 12))

        rows = ttk.Frame(left)
        rows.grid(row=2, column=0, sticky="ew", padx=10, pady=4)
        rows.columnconfigure(1, weight=1)

        ttk.Label(rows, text="Plaintext:").grid(row=0, column=0, sticky="nw", padx=(0, 8), pady=4)
        self.plaintext_bits_label = ttk.Label(rows, text="", font=("Consolas", 14), justify="left")
        self.plaintext_bits_label.grid(row=0, column=1, sticky="w", pady=4)

        ttk.Label(rows, text="Round keys:").grid(row=1, column=0, sticky="nw", padx=(0, 8), pady=4)
        self.round_keys_label = ttk.Label(rows, text="", font=("Consolas", 14), justify="left")
        self.round_keys_label.grid(row=1, column=1, sticky="w", pady=4)

        ttk.Label(rows, text="Current state:").grid(row=2, column=0, sticky="nw", padx=(0, 8), pady=4)
        self.state_label = ttk.Label(rows, text="", font=("Consolas", 16, "bold"), justify="left")
        self.state_label.grid(row=2, column=1, sticky="w", pady=4)

        matrix_box = ttk.LabelFrame(left, text="State matrix (nibbles)")
        matrix_box.grid(row=3, column=0, sticky="ew", padx=10, pady=(12, 8))
        self.matrix_label = ttk.Label(matrix_box, text="", font=("Consolas", 18, "bold"), justify="left")
        self.matrix_label.pack(anchor="w", padx=10, pady=10)

        self.detail_text = tk.Text(left, height=12, wrap="word", font=("Segoe UI", 10))
        self.detail_text.grid(row=4, column=0, sticky="nsew", padx=10, pady=(4, 10))
        self.detail_text.configure(state="disabled")

        right = ttk.LabelFrame(content, text="Timeline")
        right.grid(row=0, column=1, sticky="nsew")
        right.rowconfigure(0, weight=1)
        right.columnconfigure(0, weight=1)

        self.timeline_list = tk.Listbox(right, font=("Segoe UI", 10), activestyle="none")
        self.timeline_list.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        self.timeline_list.bind("<<ListboxSelect>>", self._on_listbox_select)

    # -----------------------------
    # Timeline / animation
    # -----------------------------
    def rebuild_timeline(self):
        plaintext_hex = self.clean_hex(self.plaintext_var.get(), "6F6B")
        key_hex = self.clean_hex(self.key_var.get(), "2D3F")

        self.plaintext_var.set(plaintext_hex)
        self.key_var.set(key_hex)

        result = self.encrypt(plaintext_hex, key_hex)

        timeline = [
            {
                "kind": "intro",
                "title": "Input",
                "subtitle": "The 16-bit plaintext and 16-bit key enter the S-AES encryption process.",
                "data": result,
                "state": result["plaintext"],
                "details": (
                    f"Plaintext = {self.h4(result['plaintext'])}\n"
                    f"Key = {self.h4(result['key'])}\n\n"
                    "S-AES begins by expanding the key and preparing the state matrix."
                ),
            },
            {
                "kind": "keys",
                "title": "Key Schedule",
                "subtitle": "The original key is expanded into three round keys K0, K1, and K2.",
                "data": result,
                "state": result["plaintext"],
                "details": (
                    f"K0 = {self.h4(result['k0'])}\n"
                    f"K1 = {self.h4(result['k1'])}\n"
                    f"K2 = {self.h4(result['k2'])}\n\n"
                    "These keys are used in the initial round, round 1, and final round."
                ),
            },
            {
                "kind": "step",
                "title": "AddRoundKey (Round 0)",
                "subtitle": "The plaintext is XORed with K0 to produce the initial state.",
                "data": result,
                "state": result["s0"],
                "details": (
                    f"{self.h4(result['plaintext'])} XOR {self.h4(result['k0'])} = {self.h4(result['s0'])}\n\n"
                    "This is the pre-round key addition in S-AES."
                ),
            },
            {
                "kind": "step",
                "title": "SubNibbles (Round 1)",
                "subtitle": "Each 4-bit nibble passes through the S-box.",
                "data": result,
                "state": result["sn1"],
                "details": (
                    f"Input state: {self.h4(result['s0'])}\n"
                    f"Output state: {self.h4(result['sn1'])}\n\n"
                    "Each nibble is substituted independently using the S-AES S-box."
                ),
            },
            {
                "kind": "step",
                "title": "ShiftRow (Round 1)",
                "subtitle": "The second row of the 2×2 nibble matrix is rotated.",
                "data": result,
                "state": result["sr1"],
                "details": (
                    f"Input state: {self.h4(result['sn1'])}\n"
                    f"Output state: {self.h4(result['sr1'])}\n\n"
                    "Only the second row shifts in S-AES."
                ),
            },
            {
                "kind": "step",
                "title": "MixColumns (Round 1)",
                "subtitle": "Each column is mixed using arithmetic in GF(2^4).",
                "data": result,
                "state": result["mc1"],
                "details": (
                    f"Input state: {self.h4(result['sr1'])}\n"
                    f"Output state: {self.h4(result['mc1'])}\n\n"
                    "This diffusion step combines values inside each column."
                ),
            },
            {
                "kind": "step",
                "title": "AddRoundKey (Round 1)",
                "subtitle": "The mixed state is XORed with K1.",
                "data": result,
                "state": result["s1"],
                "details": (
                    f"{self.h4(result['mc1'])} XOR {self.h4(result['k1'])} = {self.h4(result['s1'])}\n\n"
                    "This completes round 1."
                ),
            },
            {
                "kind": "step",
                "title": "SubNibbles (Round 2)",
                "subtitle": "The state goes through the S-box again in the final round.",
                "data": result,
                "state": result["sn2"],
                "details": (
                    f"Input state: {self.h4(result['s1'])}\n"
                    f"Output state: {self.h4(result['sn2'])}\n\n"
                    "The final round still starts with substitution."
                ),
            },
            {
                "kind": "step",
                "title": "ShiftRow (Round 2)",
                "subtitle": "The second row shifts again. MixColumns is omitted in the final round.",
                "data": result,
                "state": result["sr2"],
                "details": (
                    f"Input state: {self.h4(result['sn2'])}\n"
                    f"Output state: {self.h4(result['sr2'])}\n\n"
                    "Unlike round 1, the last round does not use MixColumns."
                ),
            },
            {
                "kind": "final",
                "title": "AddRoundKey (Round 2) / Ciphertext",
                "subtitle": "The final state is XORed with K2 to produce the ciphertext.",
                "data": result,
                "state": result["ciphertext"],
                "details": (
                    f"{self.h4(result['sr2'])} XOR {self.h4(result['k2'])} = {self.h4(result['ciphertext'])}\n\n"
                    "This is the final ciphertext produced by S-AES."
                ),
            },
        ]

        self.timeline = timeline
        self.current_step = 0
        self._refresh_timeline_list()

    def _refresh_timeline_list(self):
        self.timeline_list.delete(0, tk.END)
        for item in self.timeline:
            self.timeline_list.insert(tk.END, item["title"])

    def format_matrix(self, state: int) -> str:
        s00 = (state >> 12) & 0xF
        s10 = (state >> 8) & 0xF
        s01 = (state >> 4) & 0xF
        s11 = state & 0xF
        return f"[{s00:X}  {s01:X}]\n[{s10:X}  {s11:X}]"

    def apply_inputs(self):
        self.stop_animation()
        self.rebuild_timeline()
        self.show_step(0)

    def show_step(self, index: int):
        if not self.timeline:
            return

        index = max(0, min(index, len(self.timeline) - 1))
        self.current_step = index
        item = self.timeline[index]
        data = item["data"]
        state = item["state"]

        self.stage_title.config(text=item["title"])
        self.stage_subtitle.config(text=item["subtitle"])
        self.progress_label.config(text=f"Step {index + 1} / {len(self.timeline)}")

        self.plaintext_bits_label.config(text=f"{self.h4(data['plaintext'])}    ({data['plaintext']:016b})")
        self.round_keys_label.config(
            text=(
                f"K0={self.h4(data['k0'])}   "
                f"K1={self.h4(data['k1'])}   "
                f"K2={self.h4(data['k2'])}"
            )
        )
        self.state_label.config(text=f"{self.h4(state)}    ({state:016b})")
        self.matrix_label.config(text=self.format_matrix(state))

        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert("1.0", item["details"])
        self.detail_text.configure(state="disabled")

        self.timeline_list.selection_clear(0, tk.END)
        self.timeline_list.selection_set(index)
        self.timeline_list.activate(index)
        self.timeline_list.see(index)

    def next_step(self):
        if not self.timeline:
            return
        next_index = (self.current_step + 1) % len(self.timeline)
        self.show_step(next_index)

    def reset_animation(self):
        self.stop_animation()
        self.show_step(0)

    def toggle_play(self):
        if self.playing:
            self.stop_animation()
        else:
            self.playing = True
            self.play_button.config(text="Pause")
            self._tick()

    def stop_animation(self):
        self.playing = False
        self.play_button.config(text="Play")
        if self.after_id is not None:
            self.after_cancel(self.after_id)
            self.after_id = None

    def _tick(self):
        if not self.playing:
            return
        if self.current_step >= len(self.timeline) - 1:
            self.stop_animation()
            return
        self.show_step(self.current_step + 1)
        self.after_id = self.after(1800, self._tick)

    def _on_listbox_select(self, event):
        selection = self.timeline_list.curselection()
        if selection:
            self.stop_animation()
            self.show_step(selection[0])


def launch_saes_animation():
    root = tk.Tk()
    root.title("CryptoLab - S-AES Animation")
    root.geometry("1100x700")

    try:
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass

    frame = SAESAnimationFrame(root)
    frame.pack(fill="both", expand=True)

    root.mainloop()


if __name__ == "__main__":
    launch_saes_animation()
