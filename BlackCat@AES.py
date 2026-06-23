import os
import sys
import secrets
from pathlib import Path
from getpass import getpass

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
except ImportError:
    print("❌ 'cryptography' library is required!")
    print("Install it with: pip install cryptography")
    sys.exit(1)

SALT_SIZE = 32
NONCE_SIZE = 12
KEY_SIZE = 32
ITERATIONS = 100_000
CHUNK_SIZE = 64 * 1024 * 1024

class FileEncryptor:
    
    def __init__(self):
        self.backend = default_backend()
    
    def derive_key(self, password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_SIZE,
            salt=salt,
            iterations=ITERATIONS,
            backend=self.backend
        )
        return kdf.derive(password.encode('utf-8'))
    
    def encrypt_file(self, file_path, password):
        file_size = os.path.getsize(file_path)
        salt = secrets.token_bytes(SALT_SIZE)
        key = self.derive_key(password, salt)
        aesgcm = AESGCM(key)
        
        encrypted_path = file_path + '.encrypted'
        
        with open(file_path, 'rb') as fin, open(encrypted_path, 'wb') as fout:
            fout.write(salt)
            fout.write(file_size.to_bytes(8, 'big'))
            
            chunk_index = 0
            while True:
                chunk = fin.read(CHUNK_SIZE)
                if not chunk:
                    break
                
                nonce = chunk_index.to_bytes(8, 'big') + secrets.token_bytes(4)
                encrypted_chunk = aesgcm.encrypt(nonce, chunk, None)
                
                fout.write(len(encrypted_chunk).to_bytes(4, 'big'))
                fout.write(nonce)
                fout.write(encrypted_chunk)
                
                chunk_index += 1
                progress = min(100, int((fin.tell() / file_size) * 100))
                print(f"\r⏳ Encrypting... {progress}%", end='', flush=True)
            
            print("\r✅ Encryption completed!   ")
        
        return encrypted_path
    
    def decrypt_file(self, file_path, password):
        with open(file_path, 'rb') as fin:
            salt = fin.read(SALT_SIZE)
            original_size = int.from_bytes(fin.read(8), 'big')
            
            key = self.derive_key(password, salt)
            aesgcm = AESGCM(key)
            
            if file_path.endswith('.encrypted'):
                decrypted_path = file_path[:-10]
            else:
                decrypted_path = file_path + '.decrypted'
            
            decrypted_path = self._get_unique_filename(decrypted_path)
            
            with open(decrypted_path, 'wb') as fout:
                total_written = 0
                
                while total_written < original_size:
                    chunk_size_data = fin.read(4)
                    if not chunk_size_data:
                        break
                    
                    chunk_size = int.from_bytes(chunk_size_data, 'big')
                    nonce = fin.read(NONCE_SIZE)
                    encrypted_chunk = fin.read(chunk_size)
                    
                    if not encrypted_chunk:
                        break
                    
                    try:
                        decrypted_chunk = aesgcm.decrypt(nonce, encrypted_chunk, None)
                        fout.write(decrypted_chunk)
                        total_written += len(decrypted_chunk)
                        
                        progress = min(100, int((total_written / original_size) * 100))
                        print(f"\r⏳ Decrypting... {progress}%", end='', flush=True)
                    except Exception:
                        raise ValueError("Wrong password or corrupted file")
                
                print("\r✅ Decryption completed!   ")
        
        return decrypted_path
    
    def _get_unique_filename(self, filepath):
        if not os.path.exists(filepath):
            return filepath
        
        path = Path(filepath)
        counter = 1
        
        while True:
            new_name = f"{path.stem}_{counter}{path.suffix}"
            new_path = str(path.parent / new_name)
            if not os.path.exists(new_path):
                return new_path
            counter += 1

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_banner():
    print("""
╔══════════════════════════════════════════════════════════╗
║                 🔒 Keep Data Safe 🔒                     ║
║         AES-256-GCM | PBKDF2 | T.me/BlackCat_TM          ║
╚══════════════════════════════════════════════════════════╝
    """)


def get_file_path():
    while True:
        file_path = input("📁 Enter file path: ").strip()
        file_path = file_path.strip('"\'')
        
        if not file_path:
            print("❌ File path cannot be empty!")
            continue
        
        if not os.path.exists(file_path):
            print(f"❌ File not found: {file_path}")
            continue
        
        if not os.path.isfile(file_path):
            print(f"❌ Not a file: {file_path}")
            continue
        
        file_size = os.path.getsize(file_path)
        print(f"✅ File found: {file_path}")
        
        if file_size >= 1024 * 1024 * 1024:
            print(f"   Size: {file_size / (1024**3):.2f} GB")
        elif file_size >= 1024 * 1024:
            print(f"   Size: {file_size / (1024**2):.2f} MB")
        elif file_size >= 1024:
            print(f"   Size: {file_size / 1024:.2f} KB")
        else:
            print(f"   Size: {file_size} bytes")
        
        return file_path

def get_password(confirm=True):
    while True:
        print("\n🔑 Password Requirements:")
        print("   • Minimum 8 characters")
        print("   • Mix of uppercase, lowercase, numbers, symbols recommended")
        
        password = getpass("Enter password: ").strip()
        
        if not password:
            print("❌ Password cannot be empty!")
            continue
        
        if len(password) < 8:
            print("⚠️  Warning: Password is less than 8 characters")
            proceed = input("Use anyway? (y/n): ").lower()
            if proceed != 'y':
                continue
        
        if confirm:
            password_confirm = getpass("Confirm password: ").strip()
            if password != password_confirm:
                print("❌ Passwords do not match!")
                continue
        
        return password

def get_action():
    print("\n📋 Available Actions:")
    print("  1. 🔒 Encrypt a file")
    print("  2. 🔓 Decrypt a file")
    print("  3. ❌ Exit")
    
    while True:
        choice = input("\nSelect action (1-3): ").strip()
        
        if choice == '1':
            return 'encrypt'
        elif choice == '2':
            return 'decrypt'
        elif choice == '3':
            return 'exit'
        else:
            print("❌ Invalid choice! Please select 1, 2, or 3")

def confirm_overwrite(file_path):
    if os.path.exists(file_path):
        print(f"\n⚠️  File already exists: {file_path}")
        file_size = os.path.getsize(file_path)
        if file_size >= 1024 * 1024 * 1024:
            print(f"   Size: {file_size / (1024**3):.2f} GB")
        elif file_size >= 1024 * 1024:
            print(f"   Size: {file_size / (1024**2):.2f} MB")
        else:
            print(f"   Size: {file_size / 1024:.1f} KB")
        confirm = input("Overwrite? (y/n): ").lower()
        return confirm == 'y'
    return True

def main():
    encryptor = FileEncryptor()
    
    while True:
        clear_screen()
        print_banner()
        
        action = get_action()
        
        if action == 'exit':
            print("\n👋 T.me/BlackCat_TM")
            print("🔐 Remember: Keep your passwords safe and secure!\n")
            break
        
        elif action == 'encrypt':
            print("\n" + "="*50)
            print("🔒 FILE ENCRYPTION")
            print("="*50)
            
            try:
                file_path = get_file_path()
                
                if file_path.endswith('.encrypted'):
                    print("⚠️  This file appears to be already encrypted")
                    proceed = input("Encrypt anyway? (y/n): ").lower()
                    if proceed != 'y':
                        continue
                
                password = get_password(confirm=True)
                
                print(f"\n📋 Summary:")
                print(f"   File: {file_path}")
                print(f"   Output: {file_path}.encrypted")
                print(f"   Algorithm: AES-256-GCM")
                print(f"   Chunk Size: {CHUNK_SIZE // (1024*1024)} MB")
                
                confirm = input("\nProceed with encryption? (y/n): ").lower()
                if confirm != 'y':
                    print("❌ Encryption cancelled")
                    continue
                
                output_path = file_path + '.encrypted'
                if not confirm_overwrite(output_path):
                    print("❌ Encryption cancelled")
                    continue
                
                print()
                encrypted_path = encryptor.encrypt_file(file_path, password)
                
                print(f"\n✅ Encryption successful!")
                print(f"📄 Encrypted file: {encrypted_path}")
                print(f"🔐 Keep your password safe - without it, the file cannot be recovered!")
                
            except Exception as e:
                print(f"\n❌ Error: {str(e)}")
            
            input("\nPress Enter to continue...")
        
        elif action == 'decrypt':
            print("\n" + "="*50)
            print("🔓 FILE DECRYPTION")
            print("="*50)
            
            try:
                file_path = get_file_path()
                password = get_password(confirm=False)
                
                print(f"\n📋 Summary:")
                print(f"   File: {file_path}")
                
                if file_path.endswith('.encrypted'):
                    output_path = file_path[:-10]
                else:
                    output_path = file_path + '.decrypted'
                
                print(f"   Output: {output_path}")
                
                confirm = input("\nProceed with decryption? (y/n): ").lower()
                if confirm != 'y':
                    print("❌ Decryption cancelled")
                    continue
                
                print()
                decrypted_path = encryptor.decrypt_file(file_path, password)
                
                print(f"\n✅ Decryption successful!")
                print(f"📄 Decrypted file: {decrypted_path}")
                
            except ValueError as e:
                print(f"\n❌ {str(e)}")
                print("💡 Check your password or ensure the file isn't corrupted")
            except Exception as e:
                print(f"\n❌ Error: {str(e)}")
            
            input("\nPress Enter to continue...")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Program interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Unexpected error: {str(e)}")
        sys.exit(1)
