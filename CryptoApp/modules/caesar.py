import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.classical import ClassicalCipher

def load_common_words():

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    file_path = os.path.join(base_dir, "data", "common_words.txt")
    
    common_words = set()
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
            words = content.lower().split()
            common_words.update(words)
    except FileNotFoundError:
        common_words = {'the', 'be', 'to', 'of', 'and', 'a', 'in', 'that', 'have', 'i'}
    return common_words

def score_text(text, common_words_set):
    score = 0
    words = text.lower().split()
    
    for word in words:
        clean_word = "".join(filter(str.isalpha, word))
        if clean_word in common_words_set:
            score += 1
    return score

def solve_task1(input_path=None, output_path=None):

    # --- CẤU HÌNH ĐƯỜNG DẪN MẶC ĐỊNH ---
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    
    if input_path is None:
        input_path = os.path.join(base_dir, "test/caesar", "input.txt")
    if output_path is None:
        output_path = os.path.join(base_dir, "test/caesar", "output.txt")

    # --- KIỂM TRA FILE ---
    if not os.path.exists(input_path):
        error_msg = f"Error: Input file not found at {input_path}"
        print(error_msg)
        return error_msg

    # --- ĐỌC VÀ HIỂN THỊ INPUT ---
    try:
        with open(input_path, "r", encoding="utf-8") as f:
            ciphertext = f.read()
        
        print(f"\n{'='*10} INPUT CONTENT ({os.path.basename(input_path)}) {'='*10}")
        print(ciphertext[:500] + ("..." if len(ciphertext) > 500 else ""))
        print("="*40 + "\n")
        
    except Exception as e:
        return f"Error reading file: {str(e)}"

    print(f"[*] Status: Brute-forcing all 26 keys...")
    
    # --- LOGIC ---
    common_words = load_common_words()

    best_k = -1
    best_score = -1
    best_plaintext = ""

    print(f"{'Key':<5} | {'Score':<6} | {'Preview (First 60 chars)'}")
    print("-" * 80)

    for k in range(26):
        decoded = ClassicalCipher.caesar_decrypt_text(ciphertext, k)
        
        score = score_text(decoded, common_words)

        preview_text = decoded[:60].replace('\n', ' ').replace('\r', '')
        print(f"{k:<5} | {score:<6} | {preview_text}...")

        if score > best_score:
            best_score = score
            best_k = k
            best_plaintext = decoded

    print("-" * 80 + "\n")

    # --- LƯU KẾT QUẢ RA FILE OUTPUT ---
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(f"Key: {best_k}\n")
            f.write(best_plaintext)
    except Exception as e:
        return f"Error writing output: {str(e)}"

    # --- HIỂN THỊ KẾT QUẢ ---
    result_msg = (
        f"--- TASK 1 RESULT ---\n"
        f"Best Key Found: {best_k}\n"
        f"Confidence Score: {best_score}\n"
        f"Plaintext (Preview): {best_plaintext[:100]}...\n"
        f"Full result saved to: {output_path}"
    )
    print(result_msg)
    print("="*40)

    return result_msg

if __name__ == "__main__":
    solve_task1()