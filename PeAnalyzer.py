import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox
import pefile
import time
import os
import sys

# --- PHẦN XỬ LÝ BACKEND ---
class PEAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("PE Header Analyzer Tool - Malware Analysis Project")
        self.root.geometry("900x700")
        
        # --- PHẦN GIAO DIỆN GUI ---
        frame_top = tk.Frame(self.root, pady=10)
        frame_top.pack(side=tk.TOP, fill=tk.X)
        
        btn_open = tk.Button(frame_top, text="Open PE File (.exe/.dll)", command=self.open_file, 
                             bg="#007ACC", fg="white", font=("Arial", 11, "bold"), padx=15)
        btn_open.pack(side=tk.LEFT, padx=20)
        
        self.lbl_filepath = tk.Label(frame_top, text="No file selected", fg="red")
        self.lbl_filepath.pack(side=tk.LEFT, padx=10)

        self.txt_result = scrolledtext.ScrolledText(self.root, width=100, height=40, font=("Consolas", 10))
        self.txt_result.pack(padx=10, pady=10, fill=tk.BOTH, expand=True)
        
        self.log("Welcome! Ready to analyze PE files...")

    def log(self, text):
        self.txt_result.insert(tk.END, text + "\n")
        self.txt_result.see(tk.END)

    def clear_log(self):
        self.txt_result.delete('1.0', tk.END)

    def open_file(self):
        file_path = filedialog.askopenfilename(
            title="Select File",
            filetypes=[("PE Files", "*.exe *.dll *.sys"), ("All Files", "*.*")]
        )
        if file_path:
            self.lbl_filepath.config(text=file_path, fg="green")
            self.analyze_pe(file_path)

    def analyze_pe(self, file_path):
        self.clear_log()
        self.log(f"[*] ANALYZING FILE: {os.path.basename(file_path)}")
        self.log("=" * 60)
        
        try:
            pe = pefile.PE(file_path)
            
            # 1. DOS HEADER
            self.log("[+] DOS HEADER")
            self.log(f"    Magic: {hex(pe.DOS_HEADER.e_magic)} (MZ Signature)")
            self.log(f"    Address of PE Header: {hex(pe.DOS_HEADER.e_lfanew)}")
            self.log("-" * 60)

            # 2. FILE HEADER
            self.log("[+] FILE HEADER")
            machine = "x86 (32-bit)" if pe.FILE_HEADER.Machine == 0x14c else "x64 (64-bit)" if pe.FILE_HEADER.Machine == 0x8664 else "Unknown"
            self.log(f"    Architecture: {machine}")
            self.log(f"    Number of Sections: {pe.FILE_HEADER.NumberOfSections}")
            
            try:
                ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(pe.FILE_HEADER.TimeDateStamp))
            except:
                ts = "Invalid Time"
            self.log(f"    Compile Time: {ts}")
            self.log("-" * 60)

            # 3. OPTIONAL HEADER
            self.log("[+] OPTIONAL HEADER")
            self.log(f"    Entry Point: {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}")
            self.log(f"    Image Base: {hex(pe.OPTIONAL_HEADER.ImageBase)}")
            subsys = "GUI" if pe.OPTIONAL_HEADER.Subsystem == 2 else "Console"
            self.log(f"    Subsystem: {subsys}")
            self.log("-" * 60)

            # 4. SECTIONS
            self.log("[+] SECTION TABLE")
            self.log(f"{'Name':<10} {'Virtual Addr':<15} {'Raw Size':<10}")
            for section in pe.sections:
                try:
                    name = section.Name.decode('utf-8', 'ignore').strip('\x00')
                except:
                    name = str(section.Name)
                self.log(f"{name:<10} {hex(section.VirtualAddress):<15} {hex(section.SizeOfRawData):<10}")
            
            self.log("=" * 60)
            self.log("Analysis Completed Successfully.")

        except Exception as e:
            self.log(f"ERROR: {str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = PEAnalyzerApp(root)
    root.mainloop()