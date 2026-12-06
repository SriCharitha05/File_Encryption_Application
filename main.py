"""
File Encryption Application
A desktop file encryption tool using PBKDF2-HMAC-SHA256 and Fernet.

Run with: python main.py
Install dependency: pip install -r requirements.txt
"""

from pathlib import Path
import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

APP_TITLE = "File Encryption Application"
MAGIC = b"FEA1"
SALT_LENGTH = 16
ITERATIONS = 600_000
MIN_PASSWORD_LENGTH = 8


class EncryptionError(Exception):
    """Raised when an encrypted file cannot be processed."""


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from a password and random salt."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must contain at least {MIN_PASSWORD_LENGTH} characters."
        )
    if len(salt) != SALT_LENGTH:
        raise ValueError("Invalid salt.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    import base64
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    """Encrypt bytes and prepend a version marker and per-file salt."""
    salt = os.urandom(SALT_LENGTH)
    key = derive_key(password, salt)
    token = Fernet(key).encrypt(data)
    return MAGIC + salt + token


def decrypt_bytes(payload: bytes, password: str) -> bytes:
    """Validate the file format, derive its key, and decrypt its contents."""
    if not payload.startswith(MAGIC) or len(payload) <= len(MAGIC) + SALT_LENGTH:
        raise EncryptionError("This is not a supported encrypted file.")
    salt_start = len(MAGIC)
    salt = payload[salt_start:salt_start + SALT_LENGTH]
    token = payload[salt_start + SALT_LENGTH:]
    try:
        return Fernet(derive_key(password, salt)).decrypt(token)
    except InvalidToken as exc:
        raise EncryptionError(
            "Incorrect password or the encrypted file has been changed."
        ) from exc


def write_new_file(path: str, data: bytes) -> None:
    """Create output without ever overwriting an existing file."""
    target = Path(path)
    try:
        with target.open("xb") as file:
            file.write(data)
    except FileExistsError:
        raise FileExistsError(
            "A file with that name already exists. Choose another output name."
        )


def encrypt_file(source: str, destination: str, password: str) -> None:
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if source_path == destination_path:
        raise ValueError("Input and output files must be different.")
    data = source_path.read_bytes()
    encrypted = encrypt_bytes(data, password)
    write_new_file(str(destination_path), encrypted)


def decrypt_file(source: str, destination: str, password: str) -> None:
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if source_path == destination_path:
        raise ValueError("Input and output files must be different.")
    payload = source_path.read_bytes()
    decrypted = decrypt_bytes(payload, password)
    write_new_file(str(destination_path), decrypted)


class FileEncryptionApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("690x540")
        self.root.minsize(620, 500)
        self.root.configure(bg="#f3f6fb")

        self.password_var = tk.StringVar()
        self.show_password_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready — choose an operation to begin.")

        self._build_ui()

    def _build_ui(self):
        header = tk.Frame(self.root, bg="#17365d", padx=28, pady=24)
        header.pack(fill="x")
        tk.Label(
            header, text="FILE ENCRYPTION", bg="#17365d", fg="white",
            font=("Arial", 22, "bold")
        ).pack(anchor="w")
        tk.Label(
            header, text="Protect your files with password-based encryption",
            bg="#17365d", fg="#dce8f7", font=("Arial", 10)
        ).pack(anchor="w", pady=(5, 0))

        body = tk.Frame(self.root, bg="#f3f6fb", padx=32, pady=24)
        body.pack(fill="both", expand=True)

        tk.Label(
            body, text="1. Enter your password", bg="#f3f6fb", fg="#20334d",
            font=("Arial", 12, "bold")
        ).pack(anchor="w")
        tk.Label(
            body, text="Use at least 8 characters. The same password is needed to decrypt.",
            bg="#f3f6fb", fg="#5c6b7d", font=("Arial", 9)
        ).pack(anchor="w", pady=(4, 9))

        self.password_entry = tk.Entry(
            body, textvariable=self.password_var, show="•",
            font=("Arial", 12), relief="solid", bd=1
        )
        self.password_entry.pack(fill="x", ipady=9)
        tk.Checkbutton(
            body, text="Show password", variable=self.show_password_var,
            command=self._toggle_password, bg="#f3f6fb",
            activebackground="#f3f6fb", font=("Arial", 9)
        ).pack(anchor="w", pady=(5, 18))

        tk.Label(
            body, text="2. Choose an operation", bg="#f3f6fb", fg="#20334d",
            font=("Arial", 12, "bold")
        ).pack(anchor="w", pady=(0, 10))

        actions = tk.Frame(body, bg="#f3f6fb")
        actions.pack(fill="x")
        self._action_button(actions, "ENCRYPT FILE", "#218653",
                            self.encrypt_action).pack(side="left", expand=True, fill="x", padx=(0, 7))
        self._action_button(actions, "DECRYPT FILE", "#2867a5",
                            self.decrypt_action).pack(side="left", expand=True, fill="x", padx=(7, 0))

        info = tk.LabelFrame(
            body, text=" Security information ", bg="#f3f6fb",
            fg="#20334d", font=("Arial", 10, "bold"), padx=12, pady=9
        )
        info.pack(fill="x", pady=22)
        notes = (
            "• A unique random salt is created for every encrypted file.\n"
            "• PBKDF2-HMAC-SHA256 derives the encryption key from your password.\n"
            "• Fernet provides authenticated encryption; wrong passwords are rejected.\n"
            "• Your password is not saved. Keep it safe — it cannot be recovered."
        )
        tk.Label(
            info, text=notes, justify="left", bg="#f3f6fb",
            fg="#536273", font=("Arial", 9), anchor="w"
        ).pack(anchor="w")

        status = tk.Label(
            self.root, textvariable=self.status_var, anchor="w",
            bg="#e4ebf4", fg="#34465d", padx=18, pady=11,
            font=("Arial", 9)
        )
        status.pack(fill="x", side="bottom")

    @staticmethod
    def _action_button(parent, text, color, command):
        return tk.Button(
            parent, text=text, command=command, bg=color, fg="white",
            activebackground=color, activeforeground="white",
            font=("Arial", 11, "bold"), relief="flat", cursor="hand2",
            padx=12, pady=14
        )

    def _toggle_password(self):
        self.password_entry.config(show="" if self.show_password_var.get() else "•")

    def _get_password(self):
        password = self.password_var.get()
        if len(password) < MIN_PASSWORD_LENGTH:
            messagebox.showwarning(
                "Password required",
                f"Please enter a password with at least {MIN_PASSWORD_LENGTH} characters."
            )
            self.password_entry.focus_set()
            return None
        return password

    def encrypt_action(self):
        password = self._get_password()
        if password is None:
            return
        source = filedialog.askopenfilename(title="Select a file to encrypt")
        if not source:
            self.status_var.set("Encryption cancelled.")
            return
        suggested = Path(source).name + ".encrypted"
        destination = filedialog.asksaveasfilename(
            title="Save encrypted file", initialfile=suggested,
            defaultextension=".encrypted",
            filetypes=[("Encrypted files", "*.encrypted"), ("All files", "*.*")]
        )
        if not destination:
            self.status_var.set("Encryption cancelled.")
            return
        try:
            encrypt_file(source, destination, password)
            self.status_var.set("Encryption completed successfully.")
            messagebox.showinfo(
                "Encryption successful",
                f"Your file was encrypted successfully.\n\nSaved to:\n{destination}\n\n"
                "Keep your password safe; it is required for decryption."
            )
        except (OSError, ValueError, EncryptionError) as exc:
            self.status_var.set("Encryption failed.")
            messagebox.showerror("Encryption error", str(exc))
        finally:
            self.password_var.set("")

    def decrypt_action(self):
        password = self._get_password()
        if password is None:
            return
        source = filedialog.askopenfilename(
            title="Select an encrypted file",
            filetypes=[("Encrypted files", "*.encrypted"), ("All files", "*.*")]
        )
        if not source:
            self.status_var.set("Decryption cancelled.")
            return
        source_name = Path(source).name
        suggested = source_name[:-10] if source_name.endswith(".encrypted") else source_name + ".decrypted"
        destination = filedialog.asksaveasfilename(
            title="Save decrypted file", initialfile=suggested,
            filetypes=[("All files", "*.*")]
        )
        if not destination:
            self.status_var.set("Decryption cancelled.")
            return
        try:
            decrypt_file(source, destination, password)
            self.status_var.set("Decryption completed successfully.")
            messagebox.showinfo(
                "Decryption successful",
                f"Your original file was recovered.\n\nSaved to:\n{destination}"
            )
        except (OSError, ValueError, EncryptionError) as exc:
            self.status_var.set("Decryption failed.")
            messagebox.showerror("Decryption error", str(exc))
        finally:
            self.password_var.set("")


def main():
    root = tk.Tk()
    FileEncryptionApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
