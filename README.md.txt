# PE Header Analyzer Tool 🛡️

Project môn học: **Phân tích mã độc (Malware Analysis)**.
Chương trình hỗ trợ phân tích cấu trúc tĩnh của tập tin thực thi (PE Files) trên Windows.

## 👥 Thành viên nhóm
1. [LÊ ĐẠI VĂN HÀO] - [23020007]
2. [ĐÔC HỮU NGUYÊN] - [20122016]

## 🚀 Tính năng
- Đọc thông tin **DOS Header** (Magic number).
- Phân tích **File Header** (Kiến trúc máy, ngày giờ biên dịch).
- Trích xuất **Optional Header** (Entry Point, Image Base).
- Liệt kê danh sách **Sections** (.text, .data, .rsrc...).
- Giao diện đồ họa (GUI) dễ sử dụng.

## 🛠️ Cài đặt & Chạy
1. Cài đặt Python.
2. Cài thư viện yêu cầu:
   ```bash
   pip install -r requirements.txt