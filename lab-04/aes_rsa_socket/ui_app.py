import socket
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def encrypt_message(key: bytes, message: str) -> bytes:
    """Encrypt a UTF-8 string using AES-CBC with a random IV."""
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(message.encode(), AES.block_size))
    return cipher.iv + ciphertext


def decrypt_message(key: bytes, encrypted_message: bytes) -> str:
    """Decrypt an AES-CBC payload (IV + ciphertext) back to a string."""
    iv = encrypted_message[:AES.block_size]
    ciphertext = encrypted_message[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_message = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_message.decode()


class AesRsaChatApp:
    """Simple Tkinter desktop UI for AES + RSA Socket chat."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Lab 04 - Ex 01: AES + RSA Socket Chat")
        self.root.geometry("560x460")

        self.server_socket = None
        self.server_running = False
        self.clients = []

        self.client_socket = None
        self.aes_key = None
        self.connected = False

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _build_ui(self) -> None:
        top_frame = tk.Frame(self.root, padx=10, pady=8)
        top_frame.pack(fill=tk.X)

        self.btn_server = tk.Button(top_frame, text="Start Server", command=self.start_server, width=14)
        self.btn_server.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_connect = tk.Button(top_frame, text="Connect Client", command=self.connect_client, width=14)
        self.btn_connect.pack(side=tk.LEFT, padx=(0, 6))

        self.status_var = tk.StringVar(value="Status: Disconnected")
        tk.Label(top_frame, textvariable=self.status_var, fg="#333").pack(side=tk.LEFT, padx=8)

        bottom_frame = tk.Frame(self.root, padx=10, pady=8)
        bottom_frame.pack(side=tk.BOTTOM, fill=tk.X)

        self.msg_entry = tk.Entry(bottom_frame)
        self.msg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.msg_entry.bind("<Return>", lambda _e: self.send_message())

        self.btn_send = tk.Button(bottom_frame, text="Send", command=self.send_message, width=10)
        self.btn_send.pack(side=tk.RIGHT)

        self.chat_area = scrolledtext.ScrolledText(self.root, height=15, state=tk.DISABLED, wrap=tk.WORD, padx=8, pady=8)
        self.chat_area.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 4))

    def log(self, text: str) -> None:
        def _append() -> None:
            self.chat_area.config(state=tk.NORMAL)
            self.chat_area.insert(tk.END, text + "\n")
            self.chat_area.see(tk.END)
            self.chat_area.config(state=tk.DISABLED)

        self.root.after(0, _append)

    def start_server(self) -> None:
        if self.server_running:
            return
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.bind(("localhost", 12345))
            self.server_socket.listen(5)
        except OSError as exc:
            messagebox.showinfo("Server", f"Could not start server (already running?): {exc}")
            return

        self.server_running = True
        self.btn_server.config(state=tk.DISABLED, text="Server Running")
        self.log("[Server] Listening on localhost:12345...")

        server_key = RSA.generate(2048)

        def _accept_loop() -> None:
            while self.server_running:
                try:
                    sock, addr = self.server_socket.accept()
                except OSError:
                    break
                threading.Thread(
                    target=self._handle_client,
                    args=(sock, addr, server_key),
                    daemon=True,
                ).start()

        threading.Thread(target=_accept_loop, daemon=True).start()

    def _handle_client(self, client_sock: socket.socket, addr, server_key) -> None:
        self.log(f"[Server] Connected with {addr}")
        aes_key = None
        try:
            client_sock.send(server_key.publickey().export_key(format="PEM"))
            client_pub = RSA.import_key(client_sock.recv(2048))
            aes_key = get_random_bytes(16)
            encrypted_aes_key = PKCS1_OAEP.new(client_pub).encrypt(aes_key)
            client_sock.send(encrypted_aes_key)
            self.clients.append((client_sock, aes_key))

            while True:
                data = client_sock.recv(1024)
                if not data:
                    break
                msg = decrypt_message(aes_key, data)
                self.log(f"[Server] From {addr}: {msg}")
                for other_sock, other_key in list(self.clients):
                    if other_sock != client_sock:
                        try:
                            other_sock.send(encrypt_message(other_key, msg))
                        except OSError:
                            pass
                if msg == "exit":
                    break
        except OSError:
            pass
        finally:
            if aes_key is not None and (client_sock, aes_key) in self.clients:
                self.clients.remove((client_sock, aes_key))
            client_sock.close()
            self.log(f"[Server] Connection with {addr} closed")

    def connect_client(self) -> None:
        if self.connected:
            return
        self.btn_connect.config(state=tk.DISABLED)
        self.status_var.set("Status: Connecting...")

        def _connect() -> None:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.connect(("localhost", 12345))
                client_key = RSA.generate(2048)
                _server_pub = RSA.import_key(sock.recv(2048))
                sock.send(client_key.publickey().export_key(format="PEM"))
                encrypted_aes_key = sock.recv(2048)
                aes_key = PKCS1_OAEP.new(client_key).decrypt(encrypted_aes_key)

                self.client_socket = sock
                self.aes_key = aes_key
                self.connected = True
                self.root.after(0, lambda: self.status_var.set("Status: Connected (AES+RSA)"))
                self.log("[Client] Connected and exchanged AES key via RSA.")
                self._receive_loop()
            except Exception as exc:
                self.root.after(0, lambda: (
                    self.btn_connect.config(state=tk.NORMAL),
                    self.status_var.set("Status: Disconnected"),
                    messagebox.showerror("Connection Error", str(exc)),
                ))

        threading.Thread(target=_connect, daemon=True).start()

    def _receive_loop(self) -> None:
        while self.connected:
            try:
                data = self.client_socket.recv(1024)
                if not data:
                    break
                msg = decrypt_message(self.aes_key, data)
                self.log(f"Received: {msg}")
            except OSError:
                break
        self.connected = False
        self.root.after(0, lambda: (
            self.status_var.set("Status: Disconnected"),
            self.btn_connect.config(state=tk.NORMAL),
        ))

    def send_message(self) -> None:
        if not self.connected:
            messagebox.showwarning("Not Connected", "Please connect to the server first.")
            return
        msg = self.msg_entry.get().strip()
        if not msg:
            return
        self.msg_entry.delete(0, tk.END)
        try:
            self.client_socket.send(encrypt_message(self.aes_key, msg))
            self.log(f"Me: {msg}")
            if msg == "exit":
                self.connected = False
                self.client_socket.close()
        except OSError as exc:
            self.log(f"[Error] {exc}")

    def on_close(self) -> None:
        self.server_running = False
        self.connected = False
        if self.client_socket:
            try:
                self.client_socket.close()
            except OSError:
                pass
        if self.server_socket:
            try:
                self.server_socket.close()
            except OSError:
                pass
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    AesRsaChatApp(root)
    root.mainloop()
