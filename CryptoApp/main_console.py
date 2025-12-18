import sys
import os

# --- CẤU HÌNH ĐƯỜNG DẪN IMPORT ---
# Thêm thư mục hiện tại vào sys.path để Python nhìn thấy 'modules' và 'core'
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    # --- CẬP NHẬT IMPORT TỪ THƯ MỤC 'modules' ---
    from modules.caesar import solve_task1
    from modules.mono import solve_task2
    from modules.vigenere import solve_task3
    from modules.des import solve_task4
    from modules.aes import solve_task5
    
    MODULES_LOADED = True
except ImportError as e:
    MODULES_LOADED = False
    print(f"\n[LỖI IMPORT]: Không tìm thấy module. Chi tiết lỗi:\n{e}")
    print("\n[HƯỚNG DẪN]: Vui lòng kiểm tra lại cấu trúc thư mục:")
    print("  - Thư mục 'modules/' phải chứa các file: caesar.py, mono.py, vigenere.py, des.py, aes.py")
    input("\nNhấn Enter để thoát...")
    sys.exit(1)

def clear_screen():
    """Hàm xóa màn hình console cho gọn"""
    os.system('cls' if os.name == 'nt' else 'clear')

def main_menu():
    while True:
        clear_screen()
        print("=========================================")
        print("   LAB 06: ENCRYPTION ALGORITHMS (CLI)   ")
        print("=========================================")
        print("--- CLASSICAL CRYPTANALYSIS ---")
        print("1. [cite_start]Task 1: Caesar Cipher (Brute-force)")     # [cite: 27]
        print("2. Task 2: Mono-alphabetic Substitution")    # [cite: 40]
        print("3. Task 3: Vigenère Cipher (Cracker)")       # [cite: 55]
        print("\n--- MODERN CIPHERS ---")
        print("4. Task 4: DES Demo (ECB/CBC)")              # [cite: 73]
        print("5. Task 5: AES Demo (OFB)")                  # [cite: 98]
        print("-----------------------------------------")
        print("0. Exit")
        print("=========================================")
        
        choice = input("Select an option: ")
        
        if choice == '1':
            print("\n>>> Running Task 1: Caesar Cipher...")
            solve_task1() 
            input("\n[Enter] to return to menu...")
            
        elif choice == '2':
            print("\n>>> Running Task 2: Mono-alphabetic Cipher...")
            solve_task2() 
            input("\n[Enter] to return to menu...")
            
        elif choice == '3':
            print("\n>>> Running Task 3: Vigenère Cipher...")
            solve_task3() 
            input("\n[Enter] to return to menu...")

        elif choice == '4':
            print("\n>>> Running Task 4: DES Encryption...")
            solve_task4() 
            input("\n[Enter] to return to menu...")

        elif choice == '5':
            print("\n>>> Running Task 5: AES Encryption...")
            solve_task5() 
            input("\n[Enter] to return to menu...")
            
        elif choice == '0':
            print("Goodbye!")
            break
        else:
            input("Invalid selection! Press Enter to try again.")

if __name__ == "__main__":
    if MODULES_LOADED:
        main_menu()