
import tkinter as tk
from tkinter import ttk


class StreamCipherAnimationFrame(ttk.Frame):
    """
    Educational stream cipher animation widget for CryptoLab.

    This is a toy visualization, not a secure production cipher.
    It demonstrates:
    - plaintext bits
    - keystream generation with a small 4-bit LFSR (x^4 + x + 1)
    - XOR per bit
    - final ciphertext
    """

    def __init__(self, parent, *args, **kwargs):
        super().__init__(parent, *args, **kwargs)

        self.plaintext_var = tk.StringVar(value="101101001011")
        self.seed_var = tk.StringVar(value="1101")

        self.timeline = []
        self.current_step = 0
        self.playing = False
        self.after_id = None

        self._build_ui()
        self.rebuild_timeline()
        self.show_step(0)

    # -----------------------------
    # Core cipher logic
    # -----------------------------
    @staticmethod
    def xor_bit(a: str, b: str) -> str:
        return "0" if a == b else "1"

    @staticmethod
    def clean_bits(value: str, fallback: str) -> str:
        cleaned = "".join(ch for ch in value if ch in "01")
        return cleaned if cleaned else fallback

    @staticmethod
    def fix_seed(seed: str) -> str:
        seed = "".join(ch for ch in seed if ch in "01")[:4]
        if not seed:
            seed = "1101"
        while len(seed) < 4:
            seed += seed
        seed = seed[:4]
        # An all-zero register would only ever output zeros (keystream = 0000...).
        if "1" not in seed:
            seed = "1101"
        return seed

    def generate_keystream(self, seed: str, length: int):
        state = seed
        steps = []
        keystream = ""

        for i in range(length):
            output_bit = state[0]
            # Feedback taps 0 and 1 give the recurrence s[n+4] = s[n] XOR s[n+1]
            # (polynomial x^4 + x + 1, primitive), so every non-zero seed cycles through
            # all 15 non-zero states. The earlier taps 0 and 2 repeated after at most 6 bits.
            tap_a = state[0]
            tap_b = state[1]
            feedback = self.xor_bit(tap_a, tap_b)
            next_state = state[1:] + feedback

            keystream += output_bit
            steps.append({
                "index": i,
                "register_before": state,
                "register_after": next_state,
                "output_bit": output_bit,
                "tap_a": tap_a,
                "tap_b": tap_b,
                "feedback": feedback,
                "keystream_so_far": keystream,
            })

            state = next_state

        return keystream, steps

    def encrypt(self, plaintext: str, seed: str):
        keystream, ks_steps = self.generate_keystream(seed, len(plaintext))
        enc_steps = []
        ciphertext = []

        for i, p_bit in enumerate(plaintext):
            k_bit = keystream[i]
            c_bit = self.xor_bit(p_bit, k_bit)
            ciphertext.append(c_bit)

            enc_steps.append({
                "index": i,
                "plaintext_bit": p_bit,
                "keystream_bit": k_bit,
                "ciphertext_bit": c_bit,
            })

        return {
            "plaintext": plaintext,
            "seed": seed,
            "keystream": keystream,
            "ciphertext": "".join(ciphertext),
            "keystream_steps": ks_steps,
            "encryption_steps": enc_steps,
        }

    # -----------------------------
    # UI
    # -----------------------------
    def _build_ui(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        title = ttk.Label(
            self,
            text="Stream Cipher Encryption Animation",
            font=("Segoe UI", 18, "bold")
        )
        title.grid(row=0, column=0, sticky="w", padx=12, pady=(12, 4))

        top = ttk.Frame(self)
        top.grid(row=1, column=0, sticky="ew", padx=12, pady=6)
        top.columnconfigure(1, weight=1)
        top.columnconfigure(3, weight=1)

        ttk.Label(top, text="Plaintext bits:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.plaintext_entry = ttk.Entry(top, textvariable=self.plaintext_var, width=30)
        self.plaintext_entry.grid(row=0, column=1, sticky="ew", padx=(0, 12))

        ttk.Label(top, text="4-bit seed:").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.seed_entry = ttk.Entry(top, textvariable=self.seed_var, width=10)
        self.seed_entry.grid(row=0, column=3, sticky="w")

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

        self.stage_title = ttk.Label(left, text="Input", font=("Segoe UI", 14, "bold"))
        self.stage_title.grid(row=0, column=0, sticky="w", padx=10, pady=(10, 4))

        self.stage_subtitle = ttk.Label(left, text="", wraplength=650, justify="left")
        self.stage_subtitle.grid(row=1, column=0, sticky="w", padx=10, pady=(0, 12))

        rows = ttk.Frame(left)
        rows.grid(row=2, column=0, sticky="ew", padx=10, pady=4)
        rows.columnconfigure(1, weight=1)

        ttk.Label(rows, text="Plaintext:").grid(row=0, column=0, sticky="nw", padx=(0, 8), pady=4)
        self.plaintext_bits_label = ttk.Label(rows, text="", font=("Consolas", 14), wraplength=620, justify="left")
        self.plaintext_bits_label.grid(row=0, column=1, sticky="w", pady=4)

        ttk.Label(rows, text="Keystream:").grid(row=1, column=0, sticky="nw", padx=(0, 8), pady=4)
        self.keystream_bits_label = ttk.Label(rows, text="", font=("Consolas", 14), wraplength=620, justify="left")
        self.keystream_bits_label.grid(row=1, column=1, sticky="w", pady=4)

        ttk.Label(rows, text="Ciphertext:").grid(row=2, column=0, sticky="nw", padx=(0, 8), pady=4)
        self.ciphertext_bits_label = ttk.Label(rows, text="", font=("Consolas", 14), wraplength=620, justify="left")
        self.ciphertext_bits_label.grid(row=2, column=1, sticky="w", pady=4)

        register_box = ttk.LabelFrame(left, text="Shift register")
        register_box.grid(row=3, column=0, sticky="ew", padx=10, pady=(12, 8))
        self.register_label = ttk.Label(register_box, text="", font=("Consolas", 20, "bold"))
        self.register_label.pack(anchor="w", padx=10, pady=10)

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
        plaintext = self.clean_bits(self.plaintext_var.get(), "101101001011")
        seed = self.fix_seed(self.seed_var.get())

        self.plaintext_var.set(plaintext)
        self.seed_var.set(seed)

        result = self.encrypt(plaintext, seed)

        timeline = [
            {
                "kind": "intro",
                "title": "Input",
                "subtitle": "The plaintext enters the stream cipher and the seed initializes the keystream generator.",
                "data": result,
            }
        ]

        for ks_step, enc_step in zip(result["keystream_steps"], result["encryption_steps"]):
            timeline.append({
                "kind": "round",
                "title": f"Bit {enc_step['index'] + 1}",
                "subtitle": "One keystream bit is generated and XORed with one plaintext bit.",
                "data": result,
                "ks_step": ks_step,
                "enc_step": enc_step,
            })

        timeline.append({
            "kind": "final",
            "title": "Ciphertext complete",
            "subtitle": "All plaintext bits have been XORed with the keystream.",
            "data": result,
        })

        self.timeline = timeline
        self.current_step = 0
        self._refresh_timeline_list()

    def _refresh_timeline_list(self):
        self.timeline_list.delete(0, tk.END)
        for item in self.timeline:
            self.timeline_list.insert(tk.END, item["title"])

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

        self.stage_title.config(text=item["title"])
        self.stage_subtitle.config(text=item["subtitle"])
        self.progress_label.config(text=f"Step {index + 1} / {len(self.timeline)}")

        self.plaintext_bits_label.config(text=data["plaintext"])

        if item["kind"] == "intro":
            shown_keystream = ""
            shown_ciphertext = ""
            register = data["seed"]
            details = (
                f"Plaintext: {data['plaintext']}\n"
                f"Initial seed/register: {data['seed']}\n\n"
                "A stream cipher generates a keystream and XORs it with the plaintext.\n"
                "In this visual, a small educational shift register is used so you can see each step clearly."
            )

        elif item["kind"] == "round":
            round_index = item["enc_step"]["index"]
            shown_keystream = data["keystream"][:round_index + 1]
            shown_ciphertext = data["ciphertext"][:round_index + 1]
            register = item["ks_step"]["register_before"]

            details = (
                f"Register before: {item['ks_step']['register_before']}\n"
                f"Output bit: {item['ks_step']['output_bit']}\n"
                f"Feedback: tap0 XOR tap1 = {item['ks_step']['tap_a']} XOR {item['ks_step']['tap_b']} = {item['ks_step']['feedback']}\n"
                f"Register after: {item['ks_step']['register_after']}\n\n"
                f"Plaintext bit[{round_index}] = {item['enc_step']['plaintext_bit']}\n"
                f"Keystream bit[{round_index}] = {item['enc_step']['keystream_bit']}\n"
                f"Ciphertext bit[{round_index}] = {item['enc_step']['plaintext_bit']} XOR {item['enc_step']['keystream_bit']} = {item['enc_step']['ciphertext_bit']}"
            )

        else:
            shown_keystream = data["keystream"]
            shown_ciphertext = data["ciphertext"]
            register = data["keystream_steps"][-1]["register_after"] if data["keystream_steps"] else data["seed"]
            details = (
                f"Plaintext:  {data['plaintext']}\n"
                f"Keystream:  {data['keystream']}\n"
                f"Ciphertext: {data['ciphertext']}\n\n"
                "Encryption rule:\n"
                "ciphertext = plaintext XOR keystream"
            )

        self.keystream_bits_label.config(text=shown_keystream if shown_keystream else "-")
        self.ciphertext_bits_label.config(text=shown_ciphertext if shown_ciphertext else "-")
        self.register_label.config(text="  ".join(register))

        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert("1.0", details)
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


def launch_stream_cipher_animation():
    root = tk.Tk()
    root.title("CryptoLab - Stream Cipher Animation")
    root.geometry("1100x700")

    try:
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass

    frame = StreamCipherAnimationFrame(root)
    frame.pack(fill="both", expand=True)

    root.mainloop()


if __name__ == "__main__":
    launch_stream_cipher_animation()
