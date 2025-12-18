"""AES Encryption Task Module (Task 5).

This module provides a command-line interface and programmatic wrapper
for performing AES encryption and decryption operations.

Typical usage:
    solve_task5(input_path="data/plaintext.txt", output_path="data/ciphertext.txt")
"""

import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.modern import AESCipher


def solve_task5(
    input_path: str = None,
    output_path: str = None,
    key: str = "MY_SECRET_AES_KY",
    mode: str = "OFB",
    iv: str = "INIT_VECTOR_AES_"
) -> None:
    """Encrypt plaintext using AES and save to file.

    Reads plaintext from input file, encrypts it using AES with the specified
    key and mode, and writes the hex-encoded ciphertext to output file.

    Args:
        input_path (str, optional): Path to plaintext input file.
                                   Defaults to data/input_task5.txt
        output_path (str, optional): Path to ciphertext output file.
                                    Defaults to data/output_task5.txt
        key (str, optional): AES encryption key. Defaults to "MY_SECRET_AES_KY"
        mode (str, optional): Block cipher mode (ECB, CBC, OFB, CFB).
                             Defaults to "OFB"
        iv (str, optional): Initialization vector for modes requiring IV.
                           Defaults to "INIT_VECTOR_AES_"

    Returns:
        None

    Raises:
        FileNotFoundError: If input file cannot be found.
        Exception: If encryption fails.
    """
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # Set default paths
    if input_path is None:
        input_path = os.path.join(base_dir, "data", "input_task5.txt")
    if output_path is None:
        output_path = os.path.join(base_dir, "data", "output_task5.txt")

    # Ensure output directory exists
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    # Create sample input file if it doesn't exist
    if not os.path.exists(input_path):
        os.makedirs(os.path.dirname(input_path), exist_ok=True)
        with open(input_path, "w", encoding="utf-8") as f:
            f.write("Advanced Encryption Standard (AES) - Task 5 Demo")

    print(f"\n{'='*50}")
    print("TASK 5: AES CIPHER ENCRYPTION & DECRYPTION")
    print(f"{'='*50}")

    # Read plaintext
    try:
        with open(input_path, "r", encoding="utf-8") as f:
            plaintext = f.read()
        print(f"\n[+] Plaintext: {plaintext[:50]}..." if len(plaintext) > 50 else f"\n[+] Plaintext: {plaintext}")
    except Exception as e:
        print(f"[-] Error reading input file: {e}")
        return

    # Encrypt
    print("\n[*] Encrypting with AES...")
    try:
        ciphertext_hex = AESCipher.encrypt(plaintext, key, mode, iv)
        print(f"[+] Ciphertext (Hex): {ciphertext_hex[:80]}..." if len(ciphertext_hex) > 80 else f"[+] Ciphertext (Hex): {ciphertext_hex}")

        # Save to output file
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(ciphertext_hex)
        print(f"[+] Ciphertext saved to: {output_path}")

    except Exception as e:
        print(f"[-] Encryption Error: {e}")
        return

    # Decrypt for verification
    print("\n[*] Decrypting for verification...")
    try:
        decrypted_text = AESCipher.decrypt(ciphertext_hex, key, mode, iv)
        print(f"[+] Decrypted: {decrypted_text[:50]}..." if len(decrypted_text) > 50 else f"[+] Decrypted: {decrypted_text}")

        # Verify match
        if decrypted_text == plaintext:
            print("[✓] Verification PASSED: Decrypted matches original plaintext")
        else:
            print("[✗] Verification FAILED: Mismatch detected")

    except Exception as e:
        print(f"[-] Decryption Error: {e}")

    print(f"\n{'='*50}\n")


if __name__ == "__main__":
    solve_task5()
