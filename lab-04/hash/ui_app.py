import hashlib
import tkinter as tk
from tkinter import scrolledtext
from Crypto.Hash import SHA3_256


def left_rotate(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def md5_custom(message: bytes) -> str:
    """MD5 implementation matching md5_hash.py."""
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    original_length = len(message)
    message += b"\x80"
    while len(message) % 64 != 56:
        message += b"\x00"
    message += original_length.to_bytes(8, "little")

    for i in range(0, len(message), 64):
        block = message[i:i + 64]
        words = [int.from_bytes(block[j:j + 4], "little") for j in range(0, 64, 4)]
        a0, b0, c0, d0 = a, b, c, d

        for j in range(64):
            if j < 16:
                f = (b & c) | ((~b) & d)
                g = j
            elif j < 32:
                f = (d & b) | ((~d) & c)
                g = (5 * j + 1) % 16
            elif j < 48:
                f = b ^ c ^ d
                g = (3 * j + 5) % 16
            else:
                f = c ^ (b | (~d))
                g = (7 * j) % 16

            temp = d
            d = c
            c = b
            b = b + left_rotate((a + f + 0x5A827999 + words[g]) & 0xFFFFFFFF, 3)
            a = temp

        a = (a + a0) & 0xFFFFFFFF
        b = (b + b0) & 0xFFFFFFFF
        c = (c + c0) & 0xFFFFFFFF
        d = (d + d0) & 0xFFFFFFFF

    return "{:08x}{:08x}{:08x}{:08x}".format(a, b, c, d)


ALGORITHMS = {
    "MD5 (Custom)": lambda data: md5_custom(data),
    "MD5 (hashlib)": lambda data: hashlib.md5(data).hexdigest(),
    "SHA-256": lambda data: hashlib.sha256(data).hexdigest(),
    "SHA-3 (256)": lambda data: SHA3_256.new(data).hexdigest(),
    "BLAKE2b (64B)": lambda data: hashlib.blake2b(data, digest_size=64).hexdigest(),
}


class HashApp:
    """Simple Tkinter desktop UI for MD5, SHA-256, SHA-3, and BLAKE2."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Lab 04 - Ex 03: Hash Functions")
        self.root.geometry("640x420")
        self._build_ui()

    def _build_ui(self) -> None:
        input_frame = tk.Frame(self.root, padx=10, pady=10)
        input_frame.pack(fill=tk.X)

        tk.Label(input_frame, text="Input Text:").pack(side=tk.LEFT, padx=(0, 6))
        self.input_entry = tk.Entry(input_frame)
        self.input_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.input_entry.bind("<Return>", lambda _e: self.compute_selected())

        ctrl_frame = tk.Frame(self.root, padx=10)
        ctrl_frame.pack(fill=tk.X)

        self.algo_var = tk.StringVar(value="SHA-256")
        tk.OptionMenu(ctrl_frame, self.algo_var, *ALGORITHMS.keys()).pack(side=tk.LEFT, padx=(0, 8))
        tk.Button(ctrl_frame, text="Compute Selected", command=self.compute_selected, width=16).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(ctrl_frame, text="Compute All", command=self.compute_all, width=14).pack(side=tk.LEFT)

        tk.Label(self.root, text="Hash Output:", anchor="w", padx=10).pack(fill=tk.X, pady=(10, 0))
        self.output_area = scrolledtext.ScrolledText(self.root, wrap=tk.WORD, padx=8, pady=8)
        self.output_area.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4, 10))

    def compute_selected(self) -> None:
        data = self.input_entry.get().encode("utf-8")
        algo = self.algo_var.get()
        digest = ALGORITHMS[algo](data)
        self.output_area.delete("1.0", tk.END)
        self.output_area.insert(tk.END, f"{algo}:\n{digest}\n")

    def compute_all(self) -> None:
        data = self.input_entry.get().encode("utf-8")
        self.output_area.delete("1.0", tk.END)
        for name, fn in ALGORITHMS.items():
            self.output_area.insert(tk.END, f"{name}:\n{fn(data)}\n\n")


if __name__ == "__main__":
    root = tk.Tk()
    HashApp(root)
    root.mainloop()
