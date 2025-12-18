import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os
import sys

# --- CẤU HÌNH ĐƯỜNG DẪN ---
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# --- IMPORT MODULES ---
try:
    from modules.caesar import solve_task1
    from modules.mono import solve_task2
    from modules.vigenere import solve_task3
    from core.modern import DESCipher, AESCipher
    MODULES_LOADED = True
except ImportError as e:
    MODULES_LOADED = False
    print(f"Warning: Lỗi Import ({e}). Vui lòng kiểm tra lại cấu trúc thư mục.")

class CryptoApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Lab 06 - Encryption Tool - GUI")
        
        # 1. Cấu hình cửa sổ chính (Tăng kích thước)
        self.set_window_center(900, 750)
        self.root.resizable(True, True)

        # Style chung (Windows 10/11 look)
        style = ttk.Style()
        if 'vista' in style.theme_names():
            style.theme_use('vista')
        else:
            style.theme_use('clam')

        # 2. Tạo Tab Control
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill='both', expand=True, padx=10, pady=10)

        # === TAB 1: CLASSICAL ===
        self.tab_classical = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_classical, text='  Classical Cryptanalysis  ')
        self.setup_classical_tab()

        # === TAB 2: MODERN ===
        self.tab_modern = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_modern, text='  Modern Cipher')
        self.setup_modern_tab()

        # Status Bar
        self.status_var = tk.StringVar(value="Ready")
        self.status_bar = ttk.Label(root, textvariable=self.status_var, relief=tk.SUNKEN, anchor='w', padding=(5, 2))
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    def set_window_center(self, w, h):
        screen_ws = self.root.winfo_screenwidth()
        screen_hs = self.root.winfo_screenheight()
        x = int((screen_ws / 2) - (w / 2))
        y = int((screen_hs / 2) - (h / 2))
        self.root.geometry(f'{w}x{h}+{x}+{y}')

    # ==========================================
    # TAB 1: CLASSICAL CRYPTANALYSIS
    # ==========================================
    def setup_classical_tab(self):
        frame = self.tab_classical

        # --- PANEL 1: CẤU HÌNH INPUT ---
        input_frame = ttk.LabelFrame(frame, text=" Input Configuration ", padding=(15, 10))
        input_frame.pack(fill='x', padx=15, pady=15)

        # Chọn Task
        ttk.Label(input_frame, text="Select Task:", font=('Segoe UI', 10)).grid(row=0, column=0, sticky='w', pady=5)
        self.task_var = tk.StringVar()
        self.combo_task = ttk.Combobox(input_frame, textvariable=self.task_var, state="readonly", width=40, font=('Segoe UI', 10))
        self.combo_task['values'] = (
            "Task 1: Caesar Cipher",
            "Task 2: Mono-alphabetic Substitution",
            "Task 3: Vigenère Cipher"
        )
        self.combo_task.current(0)
        self.combo_task.grid(row=0, column=1, padx=15, pady=5, sticky='w')

        # Chọn File
        ttk.Label(input_frame, text="Input File:", font=('Segoe UI', 10)).grid(row=1, column=0, sticky='w', pady=5)
        self.file_path_var = tk.StringVar()
        entry_file = ttk.Entry(input_frame, textvariable=self.file_path_var, width=50, font=('Segoe UI', 10))
        entry_file.grid(row=1, column=1, padx=15, pady=5)

        btn_browse = ttk.Button(input_frame, text="Browse...", command=self.browse_file)
        btn_browse.grid(row=1, column=2, padx=5, pady=5)

        # --- PANEL 2: NÚT CHẠY ---
        action_frame = ttk.Frame(frame)
        action_frame.pack(fill='x', padx=15, pady=5)
        
        btn_run = ttk.Button(action_frame, text="RUN ANALYSIS", command=self.run_classical_task)
        btn_run.pack(fill='x', ipady=8) 

        # --- PANEL 3: KẾT QUẢ ---
        result_frame = ttk.LabelFrame(frame, text=" Analysis Output ", padding=(10, 10))
        result_frame.pack(fill='both', expand=True, padx=15, pady=15)

        self.txt_classical_log = tk.Text(result_frame, height=15, font=('Consolas', 10), bg="#f8f9fa")
        self.txt_classical_log.pack(side='left', fill='both', expand=True)
        
        scrollbar = ttk.Scrollbar(result_frame, command=self.txt_classical_log.yview)
        scrollbar.pack(side='right', fill='y')
        self.txt_classical_log['yscrollcommand'] = scrollbar.set

    # ==========================================
    # TAB 2: MODERN CIPHER (ENCRYPT & DECRYPT)
    # ==========================================
    def setup_modern_tab(self):
        frame = self.tab_modern

        # --- PANEL 1: SETTINGS ---
        settings_frame = ttk.LabelFrame(frame, text=" Algorithm Settings ", padding=(15, 10))
        settings_frame.pack(fill='x', padx=15, pady=15)

        # Cột 1: Thuật toán & Mode
        ttk.Label(settings_frame, text="Algorithm:", font=('Segoe UI', 9, 'bold')).grid(row=0, column=0, sticky='w', pady=5)
        self.algo_var = tk.StringVar(value="AES")
        algo_frame = ttk.Frame(settings_frame)
        algo_frame.grid(row=0, column=1, sticky='w', padx=10)
        ttk.Radiobutton(algo_frame, text="DES", variable=self.algo_var, value="DES", command=self.on_algo_changed).pack(side='left', padx=5)
        ttk.Radiobutton(algo_frame, text="AES", variable=self.algo_var, value="AES", command=self.on_algo_changed).pack(side='left', padx=5)

        ttk.Label(settings_frame, text="Mode:", font=('Segoe UI', 9, 'bold')).grid(row=0, column=2, sticky='w', padx=(20, 5))
        self.mode_var = tk.StringVar()
        self.combo_mode = ttk.Combobox(settings_frame, textvariable=self.mode_var, state="readonly", width=12)
        self.update_mode_options()
        self.combo_mode.grid(row=0, column=3, sticky='w')

        ttk.Separator(settings_frame, orient='horizontal').grid(row=1, column=0, columnspan=4, sticky='ew', pady=10)

        # Cột 2: Key & IV
        ttk.Label(settings_frame, text="Secret Key:", font=('Segoe UI', 9, 'bold')).grid(row=2, column=0, sticky='w', pady=5)
        self.entry_key = ttk.Entry(settings_frame, width=40, font=('Consolas', 10))
        self.entry_key.grid(row=2, column=1, columnspan=3, sticky='w', padx=10)
        self.entry_key.insert(0, "MY_SECRET_KEY_12") # Default placeholder

        ttk.Label(settings_frame, text="IV (Optional):", font=('Segoe UI', 9, 'bold')).grid(row=4, column=0, sticky='w', pady=5)
        self.entry_iv = ttk.Entry(settings_frame, width=40, font=('Consolas', 10))
        self.entry_iv.grid(row=4, column=1, columnspan=3, sticky='w', padx=10)

        # --- PANEL 2: INPUT & ACTIONS ---
        io_frame = ttk.Frame(frame)
        io_frame.pack(fill='both', expand=True, padx=15)

        # Input Box
        ttk.Label(io_frame, text="INPUT TEXT (Plaintext or Hex Ciphertext):", font=('Segoe UI', 9, 'bold')).pack(anchor='w', pady=(5,0))
        self.txt_modern_input = tk.Text(io_frame, height=5, font=('Consolas', 10))
        self.txt_modern_input.pack(fill='x', pady=5)

        # Buttons
        btn_frame = ttk.Frame(io_frame)
        btn_frame.pack(pady=10)
        
        btn_enc = ttk.Button(btn_frame, text="ENCRYPT", command=self.do_encrypt)
        btn_enc.pack(side="left", padx=20, ipadx=10)
        
        btn_dec = ttk.Button(btn_frame, text="DECRYPT", command=self.do_decrypt)
        btn_dec.pack(side="left", padx=20, ipadx=10)

        # Output Box
        ttk.Label(io_frame, text="OUTPUT RESULT (Hex / Text):", font=('Segoe UI', 9, 'bold')).pack(anchor='w', pady=(5,0))
        self.txt_modern_output = tk.Text(io_frame, height=5, font=('Consolas', 10), bg="#e8f4ff") 
        self.txt_modern_output.pack(fill='x', pady=5)

    # ==========================================
    # LOGIC FUNCTIONS
    # ==========================================
    def on_algo_changed(self):
        """Cập nhật Mode options khi Algorithm thay đổi"""
        self.update_mode_options()
    
    def update_mode_options(self):
        """Cập nhật danh sách Mode dựa trên Algorithm được chọn"""
        algo = self.algo_var.get()
        if algo == "DES":
            self.combo_mode['values'] = ('ECB', 'CBC')
        else:  # AES
            self.combo_mode['values'] = ('ECB', 'OFB')
        self.combo_mode.current(0)  # Chọn option đầu tiên

    def browse_file(self):
        # Mở thư mục gốc thay vì data/ để dễ tìm
        filename = filedialog.askopenfilename(initialdir=os.getcwd(), title="Select Input File", 
                                              filetypes=(("Text files", "*.txt"), ("All files", "*.*")))
        if filename:
            self.file_path_var.set(filename)

    def run_classical_task(self):
        if not MODULES_LOADED:
            messagebox.showerror("Lỗi", "Không tìm thấy modules logic trong thư mục 'modules/'.")
            return
        task = self.task_var.get()
        filepath = self.file_path_var.get()
        
        if not filepath or not os.path.exists(filepath):
            messagebox.showerror("Lỗi", f"File không tồn tại: {filepath}")
            return
        
        self.status_var.set("Processing...")
        self.root.update()
        
        try:
            # Tạo tên file output tự động
            output_file = filepath.replace(".txt", "_output.txt")
            result_text = ""
            
            # [LOGIC] Gọi hàm xử lý tương ứng
            if "Task 1" in task: result_text = solve_task1(filepath, output_file)
            elif "Task 2" in task: result_text = solve_task2(filepath, output_file)
            elif "Task 3" in task: result_text = solve_task3(filepath, output_file)

            # Hiển thị kết quả lên Text Box
            self.txt_classical_log.delete("1.0", tk.END)
            self.txt_classical_log.insert(tk.END, f"{result_text}\n{'='*60}\n\n")
            
            # Đọc file output vừa tạo để hiển thị chi tiết
            if os.path.exists(output_file):
                self.txt_classical_log.insert(tk.END, f"--- FILE CONTENT: {os.path.basename(output_file)} ---\n")
                with open(output_file, 'r', encoding='utf-8') as f:
                    self.txt_classical_log.insert(tk.END, f.read())
            
            self.status_var.set("Completed successfully.")
            
        except Exception as e:
            messagebox.showerror("Runtime Error", str(e))
            self.status_var.set("Error occurred.")

    def get_modern_params(self):
        algo = self.algo_var.get()
        mode = self.mode_var.get()
        key = self.entry_key.get().strip()
        iv_input = self.entry_iv.get().strip()
        text = self.txt_modern_input.get("1.0", tk.END).strip()
        iv = iv_input if iv_input else None
        return algo, mode, key, iv, text

    def do_encrypt(self):
        if not MODULES_LOADED: return
        algo, mode, key, iv, plaintext = self.get_modern_params()
        if not plaintext or not key:
            messagebox.showwarning("Missing Info", "Vui lòng nhập Plaintext và Key!")
            return
        try:
            # Gọi hàm Encrypt từ core.modern
            if algo == "DES":
                res_hex = DESCipher.encrypt(plaintext, key, mode, iv)
            else:
                res_hex = AESCipher.encrypt(plaintext, key, mode, iv)
                
            self.txt_modern_output.delete("1.0", tk.END)
            self.txt_modern_output.insert(tk.END, res_hex)
            self.status_var.set(f"Encrypted ({algo}-{mode})")
        except Exception as e:
            messagebox.showerror("Encryption Error", str(e))

    def do_decrypt(self):
        if not MODULES_LOADED: return
        algo, mode, key, iv, ciphertext_hex = self.get_modern_params()
        if not ciphertext_hex or not key:
            messagebox.showwarning("Missing Info", "Vui lòng nhập Ciphertext (Hex) và Key!")
            return
        try:
            # Gọi hàm Decrypt từ core.modern
            if algo == "DES":
                plaintext = DESCipher.decrypt(ciphertext_hex, key, mode, iv)
            else:
                plaintext = AESCipher.decrypt(ciphertext_hex, key, mode, iv)
                
            self.txt_modern_output.delete("1.0", tk.END)
            self.txt_modern_output.insert(tk.END, plaintext)
            self.status_var.set(f"Decrypted ({algo}-{mode})")
        except Exception as e:
            messagebox.showerror("Decryption Error", f"Failed. Details: {str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = CryptoApp(root)
    root.mainloop()