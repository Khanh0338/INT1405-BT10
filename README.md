# Bài tập 10: Secure Group Multicast & ABAC Policy Simulator

## A. Thông tin chung

- **Trường:** Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh
- **Khoa:** Công nghệ Thông tin 2
- **Môn học phần:** INT1405 - Hệ thống Phân tán
- **Mã sinh viên:** N23DCCN097
- **Họ và tên:** Dương Quốc Khánh
- **Email trường:** n23dccn097@student.ptithcm.edu.vn

## B. Mô tả bài tập

Bài tập cuối **bài giảng 10** (nhóm bài tính điểm giữa kỳ).

**Ngôn ngữ / công nghệ yêu cầu:** Python, Java, or Go (Sockets + AES-GCM)

**Yêu cầu:** Key Controller managing LKH binary tree across 8 multicast clients (O(log N) Join/Leave), AES-256-GCM, and ABAC engine.

**Sản phẩm cần nộp:** Key Server & client code, forward/backward secrecy verification trace, design report.

**Tiêu chí chấm:**

- LKH Binary Tree & Rekeying Logic (35%): Implements O(log N) Join (Forward Secrecy) and Leave (Backward Secrecy) rekeying.
- AES Multicast Encryption & Decryption (30%): Encrypts multicast payloads using AES-256-GCM with active root group key.
- ABAC Policy Engine Evaluation (25%): Enforces Subject, Action, and Time attributes before dispatching messages.
- Code Structure & Design Report (10%): Clean socket/tree implementation and verification checklist report.

Thiết kế và giải thích chi tiết: [BAO_CAO.md](BAO_CAO.md)

## Cài đặt và chạy

Cần Python 3.10 trở lên.

```bash
pip install -r requirements.txt
python main.py
```

Chương trình không cần dữ liệu đầu vào; dữ liệu mẫu được tạo sẵn trong mã. Kết quả mẫu: [output.log](output.log).

## Ảnh chụp màn hình

![Kết quả ](images/ket-qua.png)
