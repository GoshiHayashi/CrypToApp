import sys
import os
import string
from collections import Counter

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def load_english_freq():
    """
    Hàm đọc bảng tần suất từ file data/english_freq.txt
    """
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    file_path = os.path.join(base_dir, "data", "english_freq.txt")
    
    freqs = {}
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                if ':' in line:
                    char, val = line.strip().split(':')
                    freqs[char.upper()] = float(val)
    except FileNotFoundError:
        print(f"[WARNING] Missing {file_path}. Using hardcoded defaults.")
        freqs = {
            'A': 0.08167, 'B': 0.01492, 'C': 0.02782, 'D': 0.04253, 'E': 0.12702,
            'F': 0.02228, 'G': 0.02015, 'H': 0.06094, 'I': 0.06966, 'J': 0.00153,
            'K': 0.00772, 'L': 0.04025, 'M': 0.02406, 'N': 0.06749, 'O': 0.07507,
            'P': 0.01929, 'Q': 0.00095, 'R': 0.05987, 'S': 0.06327, 'T': 0.09056,
            'U': 0.02758, 'V': 0.00978, 'W': 0.02360, 'X': 0.00150, 'Y': 0.01974,
            'Z': 0.00074
        }
    return freqs

def get_ic(text):
    N = len(text)
    if N <= 1: return 0
    counts = Counter(text)
    sum_fi = sum(n*(n-1) for n in counts.values())
    return sum_fi / (N*(N-1))

def decrypt_vigenere_text(ciphertext, key):
    plaintext = []
    
    key_indices = [ord(k.upper()) - ord('A') for k in key]
    key_len = len(key)
    key_idx = 0
    
    for char in ciphertext:
        if 'A' <= char <= 'Z':
            shift = key_indices[key_idx % key_len]
            plaintext.append(chr((ord(char) - ord('A') - shift) % 26 + ord('A')))
            key_idx += 1
        elif 'a' <= char <= 'z':
            shift = key_indices[key_idx % key_len]
            plaintext.append(chr((ord(char) - ord('a') - shift) % 26 + ord('a')))
            key_idx += 1
        else:
            plaintext.append(char)
            
    return "".join(plaintext)

def solve_task3(input_path=None, output_path=None):
    """
    Giải quyết Task 3: Vigenère Cipher Cracker.
    """
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    
    # --- CẤU HÌNH ĐƯỜNG DẪN MẶC ĐỊNH (TEST/VIGENERE) ---
    if input_path is None:
        input_path = os.path.join(base_dir, "test", "vigenere", "input.txt")
    
    if output_path is None:
        output_path = os.path.join(base_dir, "test", "vigenere", "output.txt")

    # Tự động tạo thư mục output nếu chưa có (để tránh lỗi FileNotFoundError)
    output_dir = os.path.dirname(output_path)
    if output_dir and not os.path.exists(output_dir):
        try:
            os.makedirs(output_dir, exist_ok=True)
            print(f"[*] Created directory: {output_dir}")
        except OSError:
            pass 

    # --- KIỂM TRA FILE INPUT ---
    if not os.path.exists(input_path):
        error_msg = f"Error: Input file not found at {input_path}"
        print(error_msg)
        return error_msg

    # Load dữ liệu tần suất
    english_freq = load_english_freq()

    # --- ĐỌC VÀ HIỂN THỊ INPUT ---
    try:
        with open(input_path, 'r', encoding='utf-8') as f:
            ciphertext = f.read()
        
        print(f"\n{'='*10} INPUT CONTENT ({os.path.basename(input_path)}) {'='*10}")
        print(ciphertext[:500] + ("..." if len(ciphertext) > 500 else ""))
        print("="*40 + "\n")
        
    except Exception as e:
        return f"Error reading file: {str(e)}"

    print(f"[*] Status: Analyzing ciphertext ({len(ciphertext)} chars)...")
    print(f"[*] Output will be saved to: {output_path}")

    # Lọc chỉ lấy chữ cái viết hoa để phân tích toán học (bỏ qua số, dấu câu)
    clean_cipher = "".join([c.upper() for c in ciphertext if c.isalpha()])

    if not clean_cipher:
        return "Error: File input does not contain any alphabetic characters."

    # --- BƯỚC 1: TÌM ĐỘ DÀI KHÓA ---
    print("[*] Step 1: Estimating Key Length using Index of Coincidence (IC)...")
    
    best_len = 0
    best_avg_ic = 0
    
    # Thử độ dài khóa từ 1 đến 20
    for length in range(1, 21): 
        avg_ic = 0
        # Chia ciphertext thành các cột (Caesar subsets)
        for i in range(length):
            substring = clean_cipher[i::length]
            avg_ic += get_ic(substring)
        
        avg_ic /= length
        
        # IC tiếng Anh ~ 0.065. Chọn giá trị gần nhất
        if abs(avg_ic - 0.065) < abs(best_avg_ic - 0.065):
            best_avg_ic = avg_ic
            best_len = length
            
    print(f"   > Estimated Key Length: {best_len} (Avg IC: {best_avg_ic:.4f})")

    # --- BƯỚC 2: TÌM KHÓA ---
    print("[*] Step 2: Cracking Key using Frequency Analysis...")
    
    key = ""
    for i in range(best_len):
        # Lấy cột thứ i
        substring = clean_cipher[i::best_len]
        
        best_shift = 0
        min_diff = float('inf')
        
        # Thử dịch chuyển (Caesar shift) để khớp tần suất chuẩn
        for k in range(26):
            # Giả sử shift k
            shifted_sub = "".join([chr((ord(c) - 65 - k) % 26 + 65) for c in substring])
            counts = Counter(shifted_sub)
            total = len(shifted_sub)
            
            # Tính độ lệch (Difference)
            diff = 0
            for char, freq in english_freq.items():
                observed = counts.get(char, 0) / total
                diff += abs(observed - freq)
            
            if diff < min_diff:
                min_diff = diff
                best_shift = k
        
        key += chr(best_shift + 65)

    print(f"   > Found Key: {key}")

    # --- BƯỚC 3: GIẢI MÃ & GHI FILE (DECRYPT & SAVE) ---
    print("[*] Step 3: Decrypting full text...")
    
    plaintext = decrypt_vigenere_text(ciphertext, key)

    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(f"Key Found: {key}\n")
            f.write("-" * 50 + "\n")
            f.write(plaintext)
        print(f"[*] Success! Result saved to: {output_path}")
    except Exception as e:
        return f"Error writing output: {str(e)}"
    
    # --- HIỂN THỊ KẾT QUẢ ---
    result_msg = (
        f"--- TASK 3 RESULT ---\n"
        f"Estimated Key Length: {best_len}\n"
        f"Key Found: {key}\n"
        f"Plaintext (Preview): {plaintext[:100]}...\n"
        f"Full result saved to: {output_path}"
    )
    print(result_msg)
    print("="*40)
    
    return result_msg

if __name__ == "__main__":
    solve_task3()