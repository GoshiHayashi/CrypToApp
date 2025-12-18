import sys
import os
import random
import string
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.analysis import NgramScore

# Bảng chữ cái tiếng Anh (chỉ chữ thường)
ALPHABET = list(string.ascii_lowercase)

def decrypt(ciphertext, key_mapping):

    key_str = "".join(key_mapping)
    
    trans_table = str.maketrans(string.ascii_lowercase, key_str)

    return ciphertext.translate(trans_table)

def solve_task2(input_path=None, output_path=None):
    """
    Giải quyết Task 2: Mono-alphabetic Substitution Cipher.
    Sử dụng thuật toán Hill Climbing với hàm đánh giá Quadgram.
    """
    
    # --- CẤU HÌNH ĐƯỜNG DẪN ---
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    
    if input_path is None:
        input_path = os.path.join(base_dir, "test/mono", "input.txt")
    
    if output_path is None:
        output_path = os.path.join(base_dir, "test/mono", "output.txt")

    ngram_path = os.path.join(base_dir, "data", "english_quadgrams.txt")

    # --- KIỂM TRA FILE (FILE CHECKS) ---
    if not os.path.exists(ngram_path):
        error_msg = f"Error: Missing resource file '{ngram_path}'. Please download 'english_quadgrams.txt' to data folder."
        print(error_msg)
        return error_msg

    if not os.path.exists(input_path):
        error_msg = f"Error: Input file not found at {input_path}"
        print(error_msg)
        return error_msg

    # --- ĐỌC VÀ HIỂN THỊ INPUT ---
    try:
        fitness = NgramScore(ngram_path)
        
        with open(input_path, 'r', encoding='utf-8') as f:
            ciphertext = f.read()

        print(f"\n{'='*10} INPUT CONTENT ({os.path.basename(input_path)}) {'='*10}")
        print(ciphertext[:500] + ("..." if len(ciphertext) > 500 else ""))
        print("="*40 + "\n")
        
        # CẢNH BÁO: Vì thuật toán chỉ giải mã chữ thường, nếu input toàn chữ hoa thì sẽ không chạy được
        if ciphertext.isupper():
            print("[WARNING] Input contains mostly UPPERCASE letters.")
            print("          Logic is set to ONLY decrypt lowercase.")
            print("          Result might not change! Consider converting input to lowercase.")
            print("-" * 50)

    except Exception as e:
        return f"Error initializing: {str(e)}"

    print(f"[*] Status: Running Hill Climbing algorithm on {len(ciphertext)} characters...")
    print(f"[*] Max Iterations: 10,000 (Please wait...)")

    # --- THUẬT TOÁN HILL CLIMBING (CORE LOGIC) ---
    
    # 1. Khởi tạo khóa ngẫu nhiên ban đầu
    parent_key = list(ALPHABET)
    random.shuffle(parent_key)
    
    # Tính điểm cho khóa cha
    decrypted = decrypt(ciphertext, parent_key)
    parent_score = fitness.score(decrypted)
    
    counter = 0
    start_time = time.time()
    
    # Vòng lặp tối ưu hóa
    while True:
        counter += 1
        
        # 2. Tạo khóa con bằng cách tráo đổi 2 ký tự
        a = random.randint(0, 25)
        b = random.randint(0, 25)
        child_key = parent_key[:]
        child_key[a], child_key[b] = child_key[b], child_key[a] # Swap
        
        # 3. Đánh giá khóa con
        decrypted = decrypt(ciphertext, child_key)
        child_score = fitness.score(decrypted)
        
        # 4. Chọn lọc tự nhiên: Nếu con tốt hơn cha, giữ lại con
        if child_score > parent_score:
            parent_score = child_score
            parent_key = child_key[:]
            print(f"   > Improved at iter {counter}: Score {parent_score:.2f}")
        
        # Điều kiện dừng
        if counter >= 10000: 
            break

    # --- XỬ LÝ KẾT QUẢ CUỐI CÙNG ---
    mapping_str = ""
    for i, char in enumerate(ALPHABET):
        mapping_str += f"{char}->{parent_key[i]}, "
    
    final_plaintext = decrypt(ciphertext, parent_key)
    elapsed_time = time.time() - start_time

    # --- GHI FILE OUTPUT (SAVE FILE) ---
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(f"Log-Likelihood Score: {parent_score:.2f}\n")
            f.write(f"Mapping: {mapping_str}\n")
            f.write("-" * 50 + "\n")
            f.write(final_plaintext)
    except Exception as e:
        return f"Error writing output: {str(e)}"

    # --- HIỂN THỊ KẾT QUẢ CONSOLE (DISPLAY RESULT) ---
    result_msg = (
        f"--- TASK 2 RESULT ---\n"
        f"Final Score: {parent_score:.2f}\n"
        f"Iterations: {counter}\n"
        f"Time elapsed: {elapsed_time:.2f}s\n"
        f"Mapping: {mapping_str[:50]}...\n"
        f"Plaintext (Preview): {final_plaintext[:100]}...\n"
        f"Full result saved to: {output_path}"
    )
    print(result_msg)
    print("="*40)
    
    return result_msg

if __name__ == "__main__":
    solve_task2()