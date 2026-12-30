# Lab 10: Secure Group Multicast (LKH) + ABAC

## Đề (slide 36-40)
Cây khoá LKH, AES-256-GCM, chính sách ABAC, log số thông điệp rekey O(log N), qua TCP.

## Chạy
`pip install -r requirements.txt` rồi `python main.py`

## Thiết kế
- Cây heap: gốc = 1 (khoá nhóm), lá 8..15 = thành viên 1..8.
- Join: đổi khoá trên đường lá-gốc; mỗi khoá mới mã hoá bằng khoá cũ của cùng nút (3 khối multicast) và unicast cho người mới.
- Leave: đổi khoá trên đường đi; mã hoá bằng khoá của từng con còn thành viên (2h-1 = 5 khối).
- ABAC: ALLOW nếu Role = Publisher, Action = multicast, 08:00 <= giờ <= 18:00. Giờ truyền vào để kiểm thử.
- Mọi bản tin được gửi cả cho người đã rời, để chứng minh họ không giải mã được.

## Hai chỗ khác slide mẫu (nên hỏi lại giảng viên)
1. Slide ghi người **rời** nhóm là "Backward Secrecy". Theo định nghĩa thường dùng: người rời không đọc được tin
   mới là **forward secrecy**; người mới không đọc được tin cũ là **backward secrecy**.
2. Slide ghi 6 khối (d·h = 2·3). Ở nút cha của lá bị xoá chỉ còn một con, nên thực tế là 5 = 2h-1.

## Giới hạn
Khoá riêng của thành viên coi như đã phân phối trước; bản tin rekey chưa ký số; quyết định ABAC dựa trên thuộc tính
server được cấp, chưa xác thực danh tính người gửi.
