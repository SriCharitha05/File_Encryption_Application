File Encryption Application
A Python desktop application for encrypting and decrypting local files with a password.
Features
Simple Tkinter graphical interface
Password-based key derivation using PBKDF2-HMAC-SHA256
A fresh random salt for every encrypted file
Fernet authenticated encryption
Detects incorrect passwords and modified/corrupted encrypted files
Prevents overwriting existing output files
Password is not stored by the application
Requirements
Python 3.9 or later
Tkinter (usually included with standard Python installations)
`cryptography`
Setup in Thonny
Open Thonny.
Select Tools → Manage packages.
Search for `cryptography` and install it.
Open `main.py`.
Press Run.
Alternatively, install from a terminal:
```bash
python -m pip install -r requirements.txt
python main.py
```
How to use
Enter a password containing at least 8 characters.
Click ENCRYPT FILE, select the original file, and choose where to save the encrypted output.
To recover it, enter the exact same password, click DECRYPT FILE, select the `.encrypted` file, and choose an output location.
Important
The application does not save or recover passwords. If the password is lost, the encrypted file cannot be decrypted.
Keep a backup of important original files and remember your password.
This version reads the selected file into memory before encryption/decryption, so very large files may require substantial RAM.
Do not edit or rename the encrypted file's contents.
Project structure
```text
File_Encryption_Application/
├── main.py
├── requirements.txt
├── README.md
├── .gitignore
└── tests/
    └── test_encryption.py
```
Security design
A random 16-byte salt is generated for each file. PBKDF2-HMAC-SHA256 derives a 32-byte key using 600,000 iterations. The key is encoded in the format required by Fernet. The encrypted file format is:
`FEA1 | 16-byte salt | Fernet token`
Fernet provides confidentiality and integrity/authentication. A wrong password or modified token is rejected.
Disclaimer
This is an educational project. Test with copies of files first and maintain backups.
