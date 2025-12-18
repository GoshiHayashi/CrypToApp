import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.modern import DESCipher

def solve_task4(input_path=None, output_path=None):
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    
    if input_path is None:
        input_path = os.path.join(base_dir, "test", "des", "input.txt")
    if output_path is None:
        output_path = os.path.join(base_dir, "test", "des", "output.txt")
        
    os.makedirs(os.path.dirname(input_path), exist_ok=True)
    
    # Tạo dữ liệu mẫu nếu file chưa tồn tại
    if not os.path.exists(input_path):
        with open(input_path, "w", encoding="utf-8") as f:
            f.write("Computer Security Lab 06 - DES Implementation Test")

    # Cấu hình Demo
    KEY = "SECRET_K"  
    MODE = 'CBC'      
    IV = "INIT_VEC"   

    print(f"\n{'='*10} TASK 4: DES CIPHER {'='*10}")
    
    # Đọc Input
    try:
        with open(input_path, "r", encoding="utf-8") as f:
            plaintext = f.read()
    except Exception as e:
        print(f"Error reading input: {e}")
        return

    # Mã hóa
    print(">>> Encrypting...")
    try:
        # [FIX] Gọi đúng hàm của lớp DESCipher
        ciphertext_hex = DESCipher.encrypt(plaintext, KEY, MODE, IV)
        print(f"[*] Ciphertext (Hex): {ciphertext_hex}")
        
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(ciphertext_hex)
        print(f"[*] Saved to: {output_path}")
        
    except Exception as e:
        print(f"Encryption Error: {e}")
        return

    # Giải mã kiểm chứng
    print(">>> Decrypting verification...")
    try:
        # [FIX] Gọi đúng hàm của lớp DESCipher
        decrypted_text = DESCipher.decrypt(ciphertext_hex, KEY, MODE, IV)
        print(f"[*] Decrypted: {decrypted_text}")
    except Exception as e:
        print(f"Decryption Error: {e}")

    print("="*40 + "\n")

if __name__ == "__main__":
    solve_task4()