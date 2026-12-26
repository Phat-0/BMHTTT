# BMHTT — CCTV-RISK

Khảo sát và so sánh phương pháp ưu tiên xử lý lỗ hổng camera IoT. Bài báo cáo cuối kỳ môn An toàn và bảo mật hệ thống thông tin.

## Chức năng

- Kiểm tra camera ONVIFSim cục bộ, quản lý hồ sơ và tra cứu thông tin CVE ứng viên.
- Thống kê và tra cứu danh mục NVD (DS01), CISA CSAF (DS02), VARIoT (DS03).
- So sánh năm phương pháp xếp hạng: CVSS, EPSS, KEV, CVSS × EPSS và thứ tự KEV → EPSS → CVSS (M05, tên M05-B trong mã nguồn).
- Phân tích Top-K, Jaccard, Spearman và độ lệch thứ hạng.

## Môi trường và khởi chạy

Windows, Python, Streamlit. Tại thư mục dự án:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app_current.py --server.address 127.0.0.1 --server.port 8514
```

Mở http://127.0.0.1:8514/ sau khi chuẩn bị các đầu vào bên dưới.

## Dữ liệu và cấu hình cục bộ cần chuẩn bị

Kho công khai chứa mã nguồn, thống kê tổng hợp và chỉ mục; không chứa mật khẩu, thông tin định danh camera, môi trường ảo, bộ cài hay dữ liệu nguồn chưa xác nhận quyền tái phân phối. Bản clone không chạy đầy đủ nếu chưa bổ sung các tệp sau từ snapshot nghiên cứu được phép sử dụng:

| Đường dẫn | Nội dung |
| --- | --- |
| results/study_v3/DS01.csv | Tập NVD camera đã tuyển chọn |
| data/raw/epss/epss_scores-current.csv.gz | Snapshot EPSS |
| data/raw/kev/known_exploited_vulnerabilities.json | Snapshot KEV |
| data/raw/variot/checkpoint.json và page_*.json | Các trang VARIoT tương ứng checkpoint |
| ~/Downloads/CSAF-develop/CSAF-develop/csaf_files/ | CSAF và các tệp kiểm SHA512 |
| cameras/baseline_6_cameras.json | Cấu hình ONVIFSim riêng, có tài khoản cục bộ |
| results/scans/camera_inventory.json | Danh sách camera mô phỏng |
| tools/pyav/ | PyAV tương thích Python dùng để đọc video |

Camera_console.py hiện gọi Python của Codex tại `~/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe` cho phép đo video. Khi chuyển máy phải cài PyAV phù hợp và cấu hình lại đường dẫn interpreter nếu cần. Không đăng tải cấu hình camera thật hoặc mật khẩu. Chỉ sử dụng ONVIFSim trên loopback.

Nguồn: https://nvd.nist.gov/ ; https://github.com/cisagov/CSAF ; https://www.variotdbs.pl/ ; https://www.first.org/epss/ ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog .

Cập nhật thống kê sau khi đã chuẩn bị đầy đủ dữ liệu, từ thư mục dự án:

```powershell
.\.venv\Scripts\python.exe scripts/catalog_metrics.py DS01 DS02 DS03
.\.venv\Scripts\python.exe scripts/build_catalog_ids.py
```

## Kết quả và giới hạn

Snapshot nghiên cứu ngày 26/12/2026: 507 lượt CVE ứng viên theo nguồn, 446 lượt đủ chỉ số để xếp hạng. DS03 chỉ thu thập một phần. M05 chưa được chứng minh vượt trội EPSS. Đây là hệ thống tra cứu ứng viên và so sánh thứ hạng, không xác nhận lỗ hổng trên thiết bị vật lý. Không sử dụng kết quả kiểm thử phần mềm như độ chính xác phát hiện CVE.
