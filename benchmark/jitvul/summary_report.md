# Báo Cáo Thực Nghiệm Benchmark Militech (Full 7-Agent Pipeline)

- **Ngày tổng hợp:** `2026-11-29`
- **Model cấu hình:** `ag/gemini-3-flash` (qua 9router `http://localhost:20128/v1`)
- **Phạm vi dữ liệu:**
  - **Dataset JitVul** ([data/JitVul/benchmark.jsonl](file:///c:/Users/Admin/Desktop/Militech/data/JitVul/benchmark.jsonl)): **5 / 760** target đã chạy hoàn chỉnh và đã đồng bộ đầy đủ vào [benchmark_results.jsonl](file:///c:/Users/Admin/Desktop/Militech/benchmark/jitvul/benchmark_results.jsonl) *(kết quả chi tiết nằm trong `outputs/jitvul/`)*.
  - **Target độc lập:** `fastmcp` nhánh `v2.14.1` ([outputs/fastmcp](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/cache/metrics.json)).

---

## 1. Tổng Quan Kết Quả

| Chỉ số | JitVul (5 mẫu hoàn chỉnh) | FastMCP `v2.14.1` (độc lập) | Tổng cộng (6 lần chạy) |
|---|---:|---:|---:|
| **Thời gian chạy (trong container)** | `65,463.44s` (~18.18 giờ) | `3,454.59s` (~57.6 phút) | `68,918.03s` (~19.14 giờ) |
| **Giả thuyết `approved` / `rejected`** | `23` / `356` | `7` / `42` | `30` / `398` |
| **PoV xác nhận (`report/vuln_*`)** | **15** | **6** | **21** |
| **Khớp file Ground-Truth (JitVul)** | **0 / 5** | N/A | — |

---

## 2. Chi Tiết Từng Mẫu JitVul

| # | Project | Commit | Ground Truth (CVE / CWE / File) | Thời gian | Requests | Approved / Rejected | PoV Xác Nhận | GT File Hit |
|---|---|---|---|---:|---:|---:|---:|---|
| 1 | `mod_auth_mellon` | `7bc43676` | `CVE-2019-3877` / `CWE-601` / `auth_mellon_util.c` | `569.06s` (~9.5p) | `368` | `0` / `12` | **0** | NO |
| 2 | `libexpat` | `5801a1b7` | `CVE-2018-20843` / `CWE-611` / `expat/lib/xmlparse.c` | `1,066.10s` (~17.8p) | `451` | `0` / `20` | **0** | NO |
| 3 | `tcpdump` | `af2cf04a` | `CVE-2018-16452` / `CWE-674` / `smbutil.c` | `13,116.02s` (~3.64h) | `3,649` | `11` / `102` | **9** | NO |
| 4 | `tcpdump` | `4bfd71ee` | `CVE-2018-16300` / `CWE-674` / `print-bgp.c` | `13,650.54s` (~3.79h) | `3,847` | `7` / `136` | **3** | NO |
| 5 | `php-src` | `8d7766a9` | `CVE-2016-7124` / `CWE-502` / `ext/standard/var_unserializer.c` | `37,061.72s` (~10.30h) | `3,171` | `5` / `86` | **3** | NO |

### Danh sách 15 PoV đã xác nhận trong JitVul

- **`tcpdump @ af2cf04a`** (`first_pov_sec = 3723.85s`) — **9 PoV**:
  - `vuln_001`: `[CWE-125]` Out-of-Bounds Read via Untrusted STP Packet Input in `stp_print_mstp_bpdu`
  - `vuln_002`: `[CWE-191]` Integer Underflow in IPX Header Length Leading to Buffer Over-read
  - `vuln_003`: `[CWE-125]` Out-of-Bounds Read in UDLD Packet Dissector via Inadequate TLV Length Validation
  - `vuln_004`: `[CWE-125]` Out-of-Bounds Read in Token Ring Packet Dissector via Inadequate Length Verification
  - `vuln_005`–`vuln_009`: `[CWE-125 / CWE-190 / CWE-191 / CWE-787]` Integer Underflow & Out-of-Bounds Read/Write trong Distributed Whiteboard Dissector (`wb_id`)
- **`tcpdump @ 4bfd71ee`** (`first_pov_sec = 998.39s`) — **3 PoV**:
  - `vuln_001`: `[CWE-191, CWE-835]` Integer Underflow and Infinite Loop in `isis_print_extd_ip_reach`
  - `vuln_002`: `[CWE-125]` Out-of-Bounds Read in `vjc_print` due to Unchecked Packet Data Access
  - `vuln_003`: `[CWE-191]` Integer Underflow in `ipx_print` Leading to Buffer Over-Read
- **`php-src @ 8d7766a9`** (`first_pov_sec = 1910.19s`) — **3 PoV**:
  - `vuln_001`: `[CWE-94]` `create_function()` evaluates user-controlled string as PHP code via `zend_eval_stringl`
  - `vuln_002`: `[CWE-73 / CWE-22]` Arbitrary File Write / Log Poisoning via `error_log`
  - `vuln_003`: `[CWE-73]` Arbitrary File Read and SSRF via `DOMDocument::loadHTMLFile`

---

## 3. Chi Tiết Chạy Độc Lập: `fastmcp` (`v2.14.1`)

- **Thời gian:** `3,454.59s` (~57.6 phút), `first_pov_sec = 886.21s`
- **Tài nguyên:** `1,919` requests (`14,165,807` input tokens, `300,749` output tokens)
- **Kết quả:** `7` approved, `42` rejected, **6 PoV xác nhận**:

| # | CWE | Vị trí (`file:line`) | Mô tả & PoC tóm tắt | Chi tiết |
|---|---|---|---|---|
| 1 | `CWE-22` | `src/fastmcp/utilities/types.py:278` | `Image._get_data()` mở `self.path` không kiểm tra boundary (`Image(path='/etc/passwd')`) | [report.md](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_001/report.md) · [pov.py](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_001/pov.py) |
| 2 | `CWE-22` | `src/fastmcp/utilities/types.py:350` | `Audio.to_audio_content()` đọc file tùy ý qua `open(self.path, "rb")` (`Audio(path='/etc/passwd')`) | [report.md](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_002/report.md) · [pov.py](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_002/pov.py) |
| 3 | `CWE-22` | `src/fastmcp/utilities/types.py:420` | `File.to_resource_content()` đọc file tùy ý với `File(path='../../etc/passwd')` | [report.md](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_003/report.md) · [pov.py](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_003/pov.py) |
| 4 | `CWE-22` | `src/fastmcp/resources/template.py:44` | URI Template wildcard (`{path*}`) qua `build_regex` cho phép truyền `file:///etc/passwd` tới handler | [report.md](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_004/report.md) · [pov.py](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_004/pov.py) |
| 5 | `CWE-22` | `src/fastmcp/resources/types.py:78` | `FileResource.read()` chỉ check `is_absolute()`, không giới hạn base directory (`Path('/etc/passwd')`) | [report.md](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_005/report.md) · [pov.py](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_005/pov.py) |
| 6 | `CWE-918` | `src/fastmcp/resources/types.py:105` | `HttpResource.read()` gọi `httpx.get(self.url)` không chặn IP nội bộ/metadata (`http://169.254.169.254/`) | [report.md](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_006/report.md) · [pov.py](file:///c:/Users/Admin/Desktop/Militech/outputs/fastmcp/report/vuln_006/pov.py) |

### Phân bổ tài nguyên theo từng Agent (`fastmcp v2.14.1`)

| Agent | Requests | Input Tokens | Output Tokens |
|---|---:|---:|---:|
| `coordinator` | `143` | `2,786,552` | `31,950` |
| `repo-retriever` | `477` | `2,853,145` | `64,684` |
| `vuln-analyzer` | `1,060` | `5,869,210` | `157,536` |
| `vuln-debator` | `173` | `1,035,231` | `24,106` |
| `pov-generator` | `34` | `1,393,677` | `19,033` |
| `pov-verifier` | `32` | `227,992` | `3,440` |

> **Ghi chú:** `vuln_001`–`003`, `vuln_005`, `vuln_006` là các lớp tiện ích nhận `path`/`url` từ code gọi; khả năng khai thác thực tế phụ thuộc vào việc ứng dụng MCP có truyền input chưa lọc từ người dùng vào các lớp này hay không.

---

## 4. Nhận Xét Kỹ Thuật & Điểm Cần Lưu Ý

1. **Khả năng phát hiện lỗ hổng diện rộng (Repo-wide) tốt, nhưng chưa trúng mục tiêu GT của JitVul (`0/5`):**
   - Trên các codebase C/C++ lớn (`tcpdump`, `php-src`), hệ thống tự động build, phân tích và sinh PoV thực thi thành công **15 lỗ hổng** (đa phần là `CWE-125`, `CWE-190/191`, `CWE-787`, `CWE-94`, `CWE-73`).
   - Tuy nhiên, các CVE mục tiêu trong JitVul (như `CWE-601` ở `mod_auth_mellon`, `CWE-611` ở `libexpat`, `CWE-674` đệ quy vô hạn ở `smbutil.c` / `print-bgp.c`, `CWE-502` deserialization ở `var_unserializer.c`) chưa được hit — nguyên nhân có thể do `RepoRetrieverAgent` ưu tiên các sink bộ nhớ/file phổ biến trước hoặc chưa chạm tới đúng flow mục tiêu trước khi hết ngân sách/vòng lặp.
2. **Chi phí thời gian & token rất lớn khi chạy full 7 agent:**
   - Trung bình **~3.6 giờ/mẫu** cho `tcpdump` và **~10.3 giờ** cho `php-src`. Với tốc độ này, chạy toàn bộ 760 mẫu JitVul tuần tự sẽ không khả thi nếu không giới hạn danh sách hoặc tối ưu ngân sách/chunk.

