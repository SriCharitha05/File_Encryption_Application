
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.fernet import Fernet, InvalidToken


# -------------------------------
# APPLICATION WINDOW
# -------------------------------

root = tk.Tk()
root.title("File Encryption Application")
root.geometry("600x480")
root.resizable(False, False)

root.configure(bg="#edf2f7")


# -------------------------------
# HELPER FUNCTIONS
# -------------------------------

def select_key_file():
    """Allow the user to select an existing key file."""

    return filedialog.askopenfilename(
        title="Select Encryption Key",
        filetypes=[("Key Files", "*.key"), ("All Files", "*.*")]
    )


def select_input_file(title):
    """Allow the user to select a file."""

    return filedialog.askopenfilename(title=title)


def select_output_file(title, filename):
    """Allow the user to choose where to save the output."""

    return filedialog.asksaveasfilename(
        title=title,
        initialfile=filename,
        defaultextension="",
        filetypes=[("All Files", "*.*")]
    )


def validate_output(input_path, output_path):
    """Prevent overwriting the input or an existing file."""

    input_file = Path(input_path).resolve()
    output_file = Path(output_path).resolve()

    if input_file == output_file:
        raise ValueError("Input and output files cannot be the same.")

    if output_file.exists():
        raise FileExistsError(
            "A file already exists at this location. "
            "Choose a different output filename."
        )


def update_status(message):
    status_label.config(text="Status: " + message)


# -------------------------------
# KEY GENERATION
# -------------------------------

def generate_key():

    key_path = filedialog.asksaveasfilename(
        title="Save Secret Key",
        initialfile="secret.key",
        defaultextension=".key",
        filetypes=[("Key Files", "*.key")]
    )

    if not key_path:
        update_status("Key generation cancelled.")
        return

    try:
        key_file = Path(key_path)

        if key_file.exists():
            messagebox.showerror(
                "File Already Exists",
                "Choose a new filename. Existing keys will not be replaced."
            )
            return

        # Generate a secure Fernet key
        key = Fernet.generate_key()

        # Save the key separately
        key_file.write_bytes(key)

        messagebox.showinfo(
            "Success",
            "Secret key generated successfully!\n\n"
            "Keep this key safe. You need it to decrypt your files."
        )

        update_status("Secret key generated successfully.")

    except OSError as error:
        messagebox.showerror("File Error", str(error))
        update_status("Key generation failed.")


# -------------------------------
# FILE ENCRYPTION
# -------------------------------

def encrypt_file():

    input_path = select_input_file("Select File to Encrypt")

    if not input_path:
        update_status("Encryption cancelled.")
        return

    key_path = select_key_file()

    if not key_path:
        update_status("Key selection cancelled.")
        return

    original_name = Path(input_path).name

    output_path = select_output_file(
        "Save Encrypted File",
        original_name + ".encrypted"
    )

    if not output_path:
        update_status("Encryption cancelled.")
        return

    try:
        validate_output(input_path, output_path)

        # Read the secret key
        key = Path(key_path).read_bytes()

        # Create Fernet encryption object
        cipher = Fernet(key)

        # Read original file in binary mode
        file_data = Path(input_path).read_bytes()

        # Encrypt the file contents
        encrypted_data = cipher.encrypt(file_data)

        # Save encrypted data
        Path(output_path).write_bytes(encrypted_data)

        messagebox.showinfo(
            "Encryption Successful",
            "Your file has been encrypted successfully!\n\n"
            f"Encrypted file:\n{output_path}"
        )

        update_status("File encrypted successfully.")

    except Exception as error:
        messagebox.showerror(
            "Encryption Error",
            f"Unable to encrypt the file.\n\n{error}"
        )
        update_status("Encryption failed.")


# -------------------------------
# FILE DECRYPTION
# -------------------------------

def decrypt_file():

    input_path = select_input_file("Select Encrypted File")

    if not input_path:
        update_status("Decryption cancelled.")
        return

    key_path = select_key_file()

    if not key_path:
        update_status("Key selection cancelled.")
        return

    encrypted_name = Path(input_path).name

    if encrypted_name.endswith(".encrypted"):
        output_name = encrypted_name[:-10]
    else:
        output_name = encrypted_name + ".decrypted"

    output_path = select_output_file(
        "Save Decrypted File",
        output_name
    )

    if not output_path:
        update_status("Decryption cancelled.")
        return

    try:
        validate_output(input_path, output_path)

        # Read the secret key
        key = Path(key_path).read_bytes()

        # Create Fernet decryption object
        cipher = Fernet(key)

        # Read encrypted file
        encrypted_data = Path(input_path).read_bytes()

        # Decrypt the file
        decrypted_data = cipher.decrypt(encrypted_data)

        # Save recovered original data
        Path(output_path).write_bytes(decrypted_data)

        messagebox.showinfo(
            "Decryption Successful",
            "Your file has been decrypted successfully!\n\n"
            f"Recovered file:\n{output_path}"
        )

        update_status("File decrypted successfully.")

    except InvalidToken:
        messagebox.showerror(
            "Decryption Failed",
            "The key is incorrect or the encrypted file "
            "has been modified."
        )
        update_status("Invalid key or damaged encrypted file.")

    except Exception as error:
        messagebox.showerror(
            "Decryption Error",
            f"Unable to decrypt the file.\n\n{error}"
        )
        update_status("Decryption failed.")


# -------------------------------
# USER INTERFACE
# -------------------------------

heading = tk.Label(
    root,
    text="FILE ENCRYPTION APPLICATION",
    font=("Arial", 19, "bold"),
    bg="#edf2f7",
    fg="#17365d"
)
heading.pack(pady=25)


description = tk.Label(
    root,
    text="Secure your files using Fernet Encryption",
    font=("Arial", 11),
    bg="#edf2f7",
    fg="#444444"
)
description.pack(pady=5)


# Generate Key Button
key_button = tk.Button(
    root,
    text="GENERATE KEY",
    font=("Arial", 12, "bold"),
    width=25,
    height=2,
    bg="#2874a6",
    fg="white",
    command=generate_key
)
key_button.pack(pady=12)


# Encrypt File Button
encrypt_button = tk.Button(
    root,
    text="ENCRYPT FILE",
    font=("Arial", 12, "bold"),
    width=25,
    height=2,
    bg="#239b56",
    fg="white",
    command=encrypt_file
)
encrypt_button.pack(pady=12)


# Decrypt File Button
decrypt_button = tk.Button(
    root,
    text="DECRYPT FILE",
    font=("Arial", 12, "bold"),
    width=25,
    height=2,
    bg="#884ea0",
    fg="white",
    command=decrypt_file
)
decrypt_button.pack(pady=12)


# Status Display
status_label = tk.Label(
    root,
    text="Status: Ready",
    font=("Arial", 10, "bold"),
    bg="#edf2f7",
    fg="#17365d"
)
status_label.pack(pady=20)


# Key Safety Reminder
reminder = tk.Label(
    root,
    text="Important: Keep your secret key safe and separate.",
    font=("Arial", 9),
    bg="#edf2f7",
    fg="#c0392b"
)
reminder.pack(pady=5)


# Run Application
root.mainloop()
