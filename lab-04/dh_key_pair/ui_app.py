import os
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh

PEM_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_public_key.pem")


class DhKeyPairApp:
    """Simple Tkinter desktop UI for Diffie-Hellman key exchange."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Lab 04 - Ex 02: Diffie-Hellman Key Exchange")
        self.root.geometry("620x480")

        self._build_ui()

    def _build_ui(self) -> None:
        btn_frame = tk.Frame(self.root, padx=10, pady=10)
        btn_frame.pack(fill=tk.X)

        self.btn_server = tk.Button(
            btn_frame,
            text="1. Server: Generate DH Key",
            command=self.generate_server_key,
            width=26,
        )
        self.btn_server.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_client = tk.Button(
            btn_frame,
            text="2. Client: Derive Shared Secret",
            command=self.derive_client_secret,
            width=28,
        )
        self.btn_client.pack(side=tk.LEFT)

        self.status_var = tk.StringVar(value="Ready")
        tk.Label(self.root, textvariable=self.status_var, anchor="w", padx=10, fg="#333").pack(fill=tk.X)

        tk.Label(self.root, text="Server Public Key (PEM):", anchor="w", padx=10).pack(fill=tk.X, pady=(6, 0))
        self.pub_text = scrolledtext.ScrolledText(self.root, height=9, wrap=tk.WORD, padx=8, pady=6)
        self.pub_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(2, 8))

        tk.Label(self.root, text="Client Derived Shared Secret (Hex):", anchor="w", padx=10).pack(fill=tk.X)
        self.secret_text = scrolledtext.ScrolledText(self.root, height=7, wrap=tk.WORD, padx=8, pady=6)
        self.secret_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(2, 10))

    def generate_server_key(self) -> None:
        self.btn_server.config(state=tk.DISABLED)
        self.status_var.set("Generating 2048-bit DH parameters (please wait a few seconds)...")

        def _worker() -> None:
            try:
                parameters = dh.generate_parameters(generator=2, key_size=2048)
                private_key = parameters.generate_private_key()
                public_key = private_key.public_key()
                pem_bytes = public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                with open(PEM_PATH, "wb") as f:
                    f.write(pem_bytes)
                pem_str = pem_bytes.decode("utf-8")
                self.root.after(0, lambda: self._on_server_done(pem_str))
            except Exception as exc:
                self.root.after(0, lambda: (
                    self.btn_server.config(state=tk.NORMAL),
                    self.status_var.set("Error generating server key"),
                    messagebox.showerror("Server Error", str(exc)),
                ))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_server_done(self, pem_str: str) -> None:
        self.pub_text.delete("1.0", tk.END)
        self.pub_text.insert(tk.END, pem_str)
        self.status_var.set(f"Saved server_public_key.pem")
        self.btn_server.config(state=tk.NORMAL)

    def derive_client_secret(self) -> None:
        if not os.path.exists(PEM_PATH):
            messagebox.showwarning("Missing Key", "Please click '1. Server: Generate DH Key' first.")
            return
        try:
            with open(PEM_PATH, "rb") as f:
                server_public_key = serialization.load_pem_public_key(f.read())

            parameters = server_public_key.parameters()
            client_private_key = parameters.generate_private_key()
            shared_secret = client_private_key.exchange(server_public_key)

            self.secret_text.delete("1.0", tk.END)
            self.secret_text.insert(tk.END, shared_secret.hex())
            self.status_var.set("Client derived Shared Secret successfully!")
        except Exception as exc:
            messagebox.showerror("Client Error", str(exc))


if __name__ == "__main__":
    root = tk.Tk()
    DhKeyPairApp(root)
    root.mainloop()
