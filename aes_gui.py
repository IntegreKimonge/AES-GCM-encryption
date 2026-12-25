"""AES-256-GCM encryption and decryption with a Tkinter interface.

Install once:  pip install cryptography
Run:           python aes_gui.py
"""
import base64
import os
import secrets
import tkinter as tk
from tkinter import messagebox

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MIN_KEY_BYTES = 16        # 128 bits
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
ITERATIONS = 600_000


# ---------- Cryptography ----------

def derive_key(secret_key: str, salt: bytes) -> bytes:
    """Turn the user's secret key into a 256-bit AES key (PBKDF2-SHA256)."""
    if len(secret_key.encode("utf-8")) < MIN_KEY_BYTES:
        raise ValueError("Secret key must be at least 16 characters (128 bits).")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=salt, iterations=ITERATIONS)
    return kdf.derive(secret_key.encode("utf-8"))


def encrypt(plaintext: str, secret_key: str) -> str:
    """Return Base64 text containing salt + nonce + ciphertext + tag."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(secret_key, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(salt + nonce + ciphertext).decode("ascii")


def decrypt(token: str, secret_key: str) -> str:
    """Reverse encrypt(). Raises ValueError if the key or ciphertext is wrong."""
    try:
        data = base64.b64decode("".join(token.split()), validate=True)
    except ValueError:
        raise ValueError("Ciphertext is not valid Base64.")
    if len(data) < SALT_SIZE + NONCE_SIZE + TAG_SIZE:
        raise ValueError("Ciphertext is too short or incomplete.")

    salt = data[:SALT_SIZE]
    nonce = data[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = data[SALT_SIZE + NONCE_SIZE:]
    key = derive_key(secret_key, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")
    except InvalidTag:
        raise ValueError("Decryption failed: wrong key or altered ciphertext.")


# ---------- Graphical interface ----------

class AESApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("AES Encryption and Decryption")
        root.minsize(620, 560)
        root.columnconfigure(0, weight=1)

        self.plain_box = self._text_area(0, "Plaintext message")

        tk.Label(root, text="Secret key (at least 16 characters)").grid(
            row=2, column=0, sticky="w", padx=10, pady=(10, 2))
        key_row = tk.Frame(root)
        key_row.grid(row=3, column=0, sticky="ew", padx=10)
        key_row.columnconfigure(0, weight=1)
        self.key_entry = tk.Entry(key_row, show="*")
        self.key_entry.grid(row=0, column=0, sticky="ew")
        self.show_key = tk.BooleanVar(value=False)
        tk.Checkbutton(key_row, text="Show", variable=self.show_key,
                       command=self.toggle_key).grid(row=0, column=1, padx=5)
        tk.Button(key_row, text="Generate key",
                  command=self.generate_key).grid(row=0, column=2)

        self.cipher_box = self._text_area(4, "Ciphertext (Base64)")
        self.result_box = self._text_area(6, "Decrypted message")
        self.result_box.config(state="disabled")

        buttons = tk.Frame(root)
        buttons.grid(row=8, column=0, pady=10)
        for i, (label, action) in enumerate([
                ("Encrypt", self.on_encrypt),
                ("Decrypt", self.on_decrypt),
                ("Copy ciphertext", self.copy_cipher),
                ("Clear", self.clear)]):
            tk.Button(buttons, text=label, width=15,
                      command=action).grid(row=0, column=i, padx=4)

        self.status = tk.Label(root, text="Ready", anchor="w", relief="sunken")
        self.status.grid(row=9, column=0, sticky="ew")

    def _text_area(self, row: int, title: str) -> tk.Text:
        tk.Label(self.root, text=title).grid(
            row=row, column=0, sticky="w", padx=10, pady=(10, 2))
        box = tk.Text(self.root, height=5, wrap="word")
        box.grid(row=row + 1, column=0, sticky="nsew", padx=10)
        self.root.rowconfigure(row + 1, weight=1)
        return box

    def _set_result(self, text: str):
        self.result_box.config(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.insert("1.0", text)
        self.result_box.config(state="disabled")

    def on_encrypt(self):
        plaintext = self.plain_box.get("1.0", "end-1c")
        if not plaintext:
            messagebox.showwarning("Missing input", "Enter a plaintext message.")
            return
        try:
            token = encrypt(plaintext, self.key_entry.get())
        except ValueError as error:
            messagebox.showerror("Encryption error", str(error))
            return
        self.cipher_box.delete("1.0", "end")
        self.cipher_box.insert("1.0", token)
        self._set_result("")
        self.status.config(text="Message encrypted.")

    def on_decrypt(self):
        token = self.cipher_box.get("1.0", "end-1c").strip()
        if not token:
            messagebox.showwarning("Missing input", "There is no ciphertext.")
            return
        try:
            message = decrypt(token, self.key_entry.get())
        except ValueError as error:
            self._set_result("")
            self.status.config(text="Decryption failed.")
            messagebox.showerror("Decryption error", str(error))
            return
        self._set_result(message)
        self.status.config(text="Message decrypted.")

    def toggle_key(self):
        self.key_entry.config(show="" if self.show_key.get() else "*")

    def generate_key(self):
        self.key_entry.delete(0, "end")
        self.key_entry.insert(0, secrets.token_hex(16))  # 128 random bits
        self.status.config(text="Random key generated. Save it to decrypt later.")

    def copy_cipher(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.cipher_box.get("1.0", "end-1c"))
        self.status.config(text="Ciphertext copied.")

    def clear(self):
        self.plain_box.delete("1.0", "end")
        self.cipher_box.delete("1.0", "end")
        self.key_entry.delete(0, "end")
        self._set_result("")
        self.status.config(text="Ready")


if __name__ == "__main__":
    window = tk.Tk()
    AESApp(window)
    window.mainloop()
