# Phân tích Tài liệu Nghiên cứu & Các Điểm Cần Cải thiện cho Militech

Tài liệu này đối chiếu **6 công trình nghiên cứu** (2 bài báo trong `docs/` và 4 bài báo mới nhất 2025–2026 chuyên về sinh & xác thực **Proof-of-Vulnerability / Proof-of-Concept**) trực tiếp với **mã nguồn hiện tại của Militech**.

> **Ghi chú đối chiếu hiện trạng Militech (những gì repo ĐÃ CÓ — không lặp lại làm đề xuất):**
> - Đã tích hợp `tools/sast.py` (Semgrep `p/security-audit`, `p/cwe-top-25`), xếp hạng `pending_files()` theo `(sast_hits, danger_kinds, flow_count)` kèm tự đệ quy `__recursion__` và hỗ trợ chunk `sast_only` (`src/state.py`, `utils/dedup.py`).
> - Đã có `stitch()` nối lời gọi gián tiếp (`repo-retriever.py`), luật kiểm tra 1-hop external interface (`vuln-analyzer.yml`) và luật *Trust Boundary* ở cả pha tĩnh lẫn pha động.
> - Đã có cấu hình chọn model riêng cho từng agent (`config/config-template.yml`), quét manifest gốc (`repo-builder.py`) và quét chữ ký test/fuzz (`utils/fuzz.py`).
> - Đã có snapshot `git status`/`git diff` khôi phục mã nguồn đích nếu PoV làm bẩn `/data` (`coordinator.py`) và hard-gate 4 cờ `checks` (`threat_model`, `attack_effect`, `target_effect`, `benign_control`) trong `pov-verifier.py`.

Mỗi bài báo dưới đây gồm đúng 3 phần: **(1) Họ làm gì & Kiến trúc công cụ**, **(2) Research Gaps**, và **(3) Điểm Militech CHƯA CÓ hoặc ĐANG HỞ cần cải thiện từ bài này**.

---

## Phần I. Phân tích 6 Công trình Nghiên cứu & Khoảng trống trong Code Militech

### 1. *Comparison of Static Application Security Testing Tools and Large Language Models for Repo-level Vulnerability Detection*
*(Zhou et al. — arXiv:2407.16235, file trong `docs/`)*

#### 1.1 Họ làm gì & Kiến trúc công cụ
Đặt bài toán quét toàn bộ hàm của cả repository (tỷ lệ hàm lỗi thực tế chỉ `0.008%–0.18%` thay vì `4.5%–9.2%` như các bộ dữ liệu chỉ lấy file trong fixing commit). Đối sánh **15 công cụ SAST** và **12 mô hình LLM** (`0.13B–8B`) trên **270 CVE thực tế** của **Java** (87 CVE), **C** (85 CVE) và **Python** (98 CVE).

```
Toàn bộ Repo ──► [Tree-sitter cắt thành từng hàm rời {x_1 ... x_n}]
   ├──► [15 SAST Tools quét toàn repo] ──► Ánh xạ cảnh báo về hàm ──► [Combined SAST (Union)]
   └──► [12 LLMs (Fine-tune / QLoRA / Zero-Few-CoT) chấm từng hàm] ──► [Combined LLMs (Voting >50%, >2/3, >80%)]
```

- **Số liệu cốt lõi:** Một công cụ SAST đơn lẻ có recall rất thấp (tối đa `44.4%`; riêng **Semgrep chỉ bắt được `25%` ở Java và `10%` ở Python**, Cppcheck `0%` ở C) nhưng ít nhiễu (`Marked Function Ratio = 0.2%–5.2%`). LLM có recall `90%–100%` nhưng báo giả `8.3%–77.4%` (prompted LLM đánh dấu `52%–55%` số hàm). **Gộp nhiều SAST tăng tỷ lệ phát hiện thêm `25.2%–100%`**; voting `>2/3` giữa các LLM giảm báo giả `40.9%–74.6%`.

#### 1.2 Research Gaps
- **Tác giả nêu:** (1) Tỷ lệ đánh dấu nhầm của LLM trên toàn repo quá lớn; (2) Thiếu kiến trúc kết hợp sâu giữa SAST, ngữ cảnh cấu trúc repo và LLM.
- **Suy luận ra:** (1) Cắt rời từng hàm làm mất hoàn toàn luồng liên file và kiểm tra ở caller; (2) Không có kiểm chứng thực thi nên bó tay trước các lỗi hành vi runtime (`CWE-835` vòng lặp vô hạn đạt `0%` ở cả SAST lẫn LLM).

#### 1.3 Điểm Militech CHƯA CÓ / Cần cải thiện
1. **Mới phụ thuộc độc nhất vào 1 công cụ Semgrep (`tools/sast.py`):** Bài báo chỉ ra Semgrep đơn lẻ bỏ sót tới `75%–90%` CVE trên Java/Python và yếu trên memory bugs của C. Cần cho phép `tools/sast.py` gộp thêm đầu ra JSON từ các SAST nhẹ không cần build sẵn có theo ngôn ngữ (ví dụ `bandit` cho Python, `cppcheck`/`flawfinder` cho C/C++, `gosec` cho Go) về chung schema để tăng độ phủ file ưu tiên ở các repo lớn.
2. **Truyền nguyên đường dẫn `/outputs/sast/findings.json` thô của cả repo cho từng chunk:** Ở repo lớn có hàng nghìn cảnh báo Semgrep, agent phải tự `grep` thủ công dễ sót hoặc tràn output `5,000` ký tự. Nên trích sẵn danh sách SAST findings **chỉ thuộc `target_file` (và các file trên `call_flows` của chunk đó)** bơm trực tiếp vào context của chunk.
3. **Bộ lọc tĩnh `utils/dedup.py` còn tàn dư hardcode theo ngôn ngữ/dự án C cũ:**
   - Dòng `196–199` của `utils/dedup.py` đang hardcode `is_internal` chỉ cho `(.c, .cpp, .cc, .h)` kèm các tiền tố riêng của dự án FreeRADIUS (`fr_`, `rad_`, `rlm_`, `eap_`, `tls_`, `pair_`).
   - `DANGEROUS_STEMS` (dòng `127–133`) thiên về C/Python cơ bản, còn thiếu nhiều nhóm sink đa ngôn ngữ hiện đại (`redirect`, `render`, `template`, `deserialize`, `marshal`, `extract`, `untar`, `unzip`, `xpath`, `ldap`, `jwt`, `verify`, `chmod`, `symlink`, `sendfile`, `request`, `fetch`). Mở rộng bảng này và bỏ hardcode tên dự án giúp xếp hạng công bằng thật sự cho JS/TS, Go, Java, Rust, PHP.

---

### 2. *VulTrial — Let the Trial Begin: A Mock-Court Approach to Vulnerability Detection using LLM-Based Agents*
*(Widyasari et al. — ICSE 2026, file trong `docs/`)*

#### 2.1 Họ làm gì & Kiến trúc công cụ
Xây dựng mô hình **phiên tòa 4 tác tử tuần tự** trên cùng một LLM (`temperature = 0`) đánh giá trên 435 cặp hàm lỗi – hàm vá giống nhau `>=80%` của **PrimeVul Pair**:

```
Code Function ──► [1. Security Researcher] ──► [2. Code Author] ──► [3. Moderator] ──► [4. Review Board]
                    (Công tố buộc tội)          (Tác giả bào chữa)   (Tóm tắt khách quan) (Bồi thẩm đoàn ngoài cuộc)
```

- **Ngưỡng phán quyết (Thresholded Verdict):** *Review Board* không tham gia cãi nhau và không chấm nhị phân, mà chấm `validity` (`valid | partially valid | invalid`) + `severity` (`high | medium | low | none`) + `action`; chỉ báo lỗi khi đạt đủ **`valid + high + fix immediately`**.
- **Số liệu cốt lõi:**
  - Đủ 4 vai đạt `P-C = 96`. Khi bỏ *Moderator + Review Board* (chỉ còn **2 tác tử tranh luận trực tiếp**), `P-C` **rơi từ `96` xuống `9`** và báo sai kép `P-V` tăng từ `154` lên `407`.
  - **1 vòng tranh luận tốt hơn 2–3 vòng:** `Round 1 (P-C = 96) → Round 2 (87) → Round 3 (81)` vì càng cãi nhiều vòng, bên buộc tội càng tự bỏ cuộc trên `30.88%` lỗi thật, còn bên phản biện lại dễ nhượng bộ sai ở các vòng sau (`1.73:1 → 3:1`).

#### 2.2 Research Gaps
- **Tác giả nêu:** (1) Tốn token gấp nhiều lần single-agent nên không thể quét trực tiếp toàn repo; (2) Mới thử nghiệm ở mức hàm C/C++.
- **Suy luận ra:** (1) Bị nhốt trong 1 hàm đơn lẻ không đọc được caller thực trên đĩa; (2) **Không có PoV thực thi**, dẫn đến `FPR` trên GPT-4o vẫn lên tới **`0.52`** (báo sai hơn một nửa hàm lành).

#### 2.3 Điểm Militech CHƯA CÓ / Cần cải thiện
1. **`coordinator.py` đang để `max_debate_rounds = 3` (dòng `21`, `331`):** Đi ngược kết quả thực nghiệm của VulTrial — vừa tốn gấp 3 lần chi phí static debate, vừa làm `vuln-analyzer` dễ bị lung lay bỏ lỗi thật hoặc `vuln-debator` thỏa hiệp sai. Cần hạ xuống **`1` (hoặc tối đa `2`) vòng**.
2. **Đẩy toàn bộ giả thuyết `DISPUTED` không qua lọc ngưỡng vào thẳng pha PoV (`coordinator.py` dòng `174`, `379–397`):** Hiện tại hễ hết vòng debate mà một bên còn giữ `VULNERABLE` là lưu vào `disputed` và **tất cả `disputed` đều chạy `pov-generator` ngang hàng với `approved`**, gây đốt rất nhiều step sandbox cho các ca suy đoán yếu. Cần thêm trường đánh giá độ chắc chắn/mức độ nghiêm trọng (`validity: valid | partially_valid`, `severity`) hoặc một bước phán quyết trung lập ngắn để **chỉ đưa sang PoV các ca có entry point rõ + oracle đo được**, xếp ưu tiên chạy toàn bộ `approved` trước rồi mới xét các ca `disputed` mức `high`.
3. **`temperature` của các agent phân tích/phản biện/thẩm định đang để `0.2–0.3`:** Trong khi VulTrial khóa `temperature = 0.0` để giảm dao động phán quyết (`std = 0.7`), Militech đang để `vuln-analyzer: 0.3`, `vuln-debator: 0.2`, `pov-verifier: 0.3`. Riêng `vuln-debator` và `pov-verifier` nên khóa về **`0.0`**.

---

### 3. *FaultLine: Automated Proof-of-Vulnerability Generation Using LLM Agents*
*(Nitin, Ray & Moghaddam, Columbia Univ. & Microsoft — arXiv:2507.15241, 2025)*

#### 3.1 Họ làm gì & Kiến trúc công cụ
Framework LLM agent **sinh PoV đa ngôn ngữ** (Java, C, C++) không dùng engine phân tích tĩnh/động gắn cứng với ngôn ngữ, đánh giá trên 100 CVE thực tế (70 Java, 30 C/C++):

```
Repo + Report ──► [Stage 1: Data Flow Agent]     (Truy vết chuỗi node {file, code, variable, Source→Sink})
                        │ (Xóa hội thoại cũ, chỉ truyền JSON Flow)
                        ▼
                  [Stage 2: Control Flow Agent]  (Trích xuất mọi nhánh if/switch/try-catch ──► Gom thành Input Constraints)
                        │ (Chỉ truyền Flow + Input Constraints)
                        ▼
                  [Stage 3: PoV Gen & Repair]    (Prompt tiêu chí theo từng CWE + Build/Run Docker loop)
```

- **Số liệu & Phát hiện cốt lõi:** Tạo thành công `16/100` PoV so với `9/100` của CodeAct 2.1 (`+77%`), chạm tới hàm lỗi ở `31` dự án (so với `19`). Ablation (Table 2) chứng minh nếu thiếu bước **tách riêng Control-Flow / Branch Constraints** thì số PoV đúng tụt từ `16` xuống `11` (vì luồng điều khiển như kiểm tra số lượng trường hay khối `try-catch` buộc phải ném exception thường nằm ở file khác hẳn luồng dữ liệu). Ngoài ra bài báo chỉ ra bẫy **"Oracle bề mặt"**: với lỗi Code Injection, nếu PoV chỉ assert chuỗi đầu vào xuất hiện trong thông báo lỗi mà chưa thực thi code chèn vào thì vẫn là PoV sai.

#### 3.2 Research Gaps
- **Tác giả nêu:** (1) Trên C/C++ (PrimeVul) chỉ giải được `1/30` ca (chỉ `3/30` chạm tới hàm lỗi dù `26/30` build được Docker); (2) Chưa kiểm chứng tự động trên bản vá và khâu kiểm tra ngữ nghĩa cuối vẫn làm thủ công.
- **Suy luận ra:** Khi chạy PoV thất bại chỉ đọc log stdout/exit code thô của container nên bị mù khi kẹt ở nhiều tầng điều kiện lồng nhau; không được thiết kế để bác bỏ giả thuyết lỗi sai.

#### 3.3 Điểm Militech CHƯA CÓ / Cần cải thiện
1. **Schema `hypothesis` (`vuln-analyzer.yml` dòng `72–75`) thiếu danh sách ràng buộc nhánh tường minh (`branch_constraints` / `input_conditions`):** Hiện chỉ có `"preconditions": ["<string>"]` và `"hint": "<string>"` tự do, nên `vuln-analyzer` thường ghi chung chung (*"attacker sends crafted request"*), bỏ sót các điều kiện parser trung gian (định dạng trường, header bắt buộc, nhánh `try/catch` cần kích hoạt). Cần yêu cầu `vuln-analyzer` ghi rõ các ràng buộc nhánh dọc đường đi từ `source` tới `sink` để `pov-generator` thỏa mãn ngay từ lần sinh đầu tiên.
2. **`repo-builder.py` (`manifest()`, dòng `18–41`) chỉ quét `ls -a` ở thư mục gốc và thiếu manifest của nhiều ngôn ngữ:**
   - Nếu repo có cấu trúc monorepo/thư mục con (`server/package.json`, `backend/pom.xml`, `core/CMakeLists.txt`), `ls -a /data` hiện trả về `"none detected"`. Cần tìm manifest tới độ sâu `maxdepth 2–3` (bỏ qua `test/docs/node_modules`).
   - Danh sách `manifest_names` hiện thiếu `composer.json` (PHP), `Gemfile` (Ruby), `*.csproj`/`*.sln` (C#/.NET), `build.zig` (Zig), `build.gradle.kts` (Kotlin/Java), `mix.exs` (Elixir).
3. **Chưa có kiểm chứng thực nghiệm rằng PoV thực sự đi qua hàm/dòng `hypothesis.sink`:** Hiện `pov-verifier` chỉ đọc script và output để suy đoán `location_match`, chưa hướng dẫn hoặc gắn probe/trace/stack-check xác nhận code tại `sink` thực sự được thực thi.

---

### 4. *DrillAgent: Execution-State-Aware LLM Reasoning for Automated Proof-of-Vulnerability Generation*
*(Li et al., UIUC — arXiv:2602.13574, 2026)*

#### 4.1 Họ làm gì & Kiến trúc công cụ
Giải quyết hiện tượng LLM agent sinh PoV bị "mù đường" khi chương trình chỉ in `"invalid input"` hoặc thoát `exit_code = 0` mà không rõ bị chặn ở đâu. Đánh giá trên **190 CVE C/C++ của SEC-bench**, giải được `55/190` CVE (`28.9%`, tăng `+52.8%` so với SOTA `18%`, giảm chi phí mỗi PoV thành công từ `$20.13` của OpenHands xuống `$6.18`).

```
Repo + Sink ──► [1. VAAgent] (Xác định đúng CLI binary/flags/đuôi file + Root Cause 3 chiều)
            ──► [2. ITAgent] (Biên dịch bản đo Coverage P_cov & bản Sanitizer P_san + soi chuỗi __sanitizer trong binary)
            ──► [3. PEAgent] (Dò đường trên P_cov + Hybrid Coverage Feedback mức dòng ──► Lưu hạt giống chạm đích `useful_tcs`)
            ──► [4. CTAgent] (Lấy `useful_tcs` làm gốc + gợi ý theo loại lỗi ──► Đột biến kích nổ crash trên P_san)
```

- **Phát hiện cốt lõi:** Ablation (Figure 7) cho thấy nếu tắt phản hồi độ phủ thực thi (`w/o ExecFB`) hoặc bỏ phân tích Root Cause (`w/o RCA`), số PoV giải được sụt giảm gần một nửa (`30 → 17` và `30 → 15`). Đặc biệt, việc **lưu lại các input hợp lệ đã vượt qua parser chạm gần sink (`useful_tcs`)** ngăn agent dao động vô tận giữa "input hỏng định dạng bị loại sớm" và "input đúng định dạng nhưng chưa nổ lỗi" (như OpenHands thất bại sau 74 vòng lặp trên CVE của GPAC).

#### 4.2 Research Gaps
- **Tác giả nêu:** (1) Công cụ đo coverage và sanitizer hiện đóng cứng cho C/C++ (LLVM + ASan/UBSan); (2) Có hiện tượng nổ crash ở vị trí biến thể khác vị trí gốc (*Variant PoVs*).
- **Suy luận ra:** Đòi hỏi biết sẵn vị trí lỗi đầu vào và phải biên dịch nhân đôi toàn bộ dự án thành 2 binary riêng biệt.

#### 4.3 Điểm Militech CHƯA CÓ / Cần cải thiện
1. **`repo-builder.yml` chưa hề hướng dẫn bật Sanitizer (`ASan/UBSan`) hoặc Race Detector khi build, và chưa kiểm tra hiệu lực cờ trên binary:** Với các repo C/C++ (hoặc Rust unsafe / Go concurrency), build mặc định không có `-fsanitize=address,undefined` khiến đa số lỗi OOB Read, Use-After-Free hoặc Integer Overflow chạy qua mà **không hề crash**, làm `pov-generator` thất bại oan dù đã gửi đúng payload! Cần cập nhật `repo-builder` ưu tiên bật Sanitizer (và kiểm tra ký hiệu `__asan`/`__ubsan` trên binary, fallback về build thường nếu dự án không tương thích) rồi ghi rõ vào `/outputs/build/status.json`.
2. **`pov-generator` chưa có chiến lược 2 pha (*Benign Reachability Seed → Attack Mutation*) và chưa tận dụng công cụ đo Coverage/Trace sẵn có trong sandbox:**
   - Hiện `pov-generator.yml` bảo chạy cả `benign control` và `attack case`, nhưng không hướng dẫn agent **dựng và xác nhận `benign_seed` đi tới tận hàm `sink` trước** rồi mới biến đổi đúng trường độc hại từ chính hạt giống đó.
   - Khi payload không kích hoạt được oracle sau lần thử đầu, `pov-generator` hiện chỉ đoán mò từ stdout/stderr, chưa được hướng dẫn dùng các công cụ trace dòng lệnh đa ngôn ngữ không làm bẩn repo (Python `python3 -m trace` / `coverage`, C/C++ `gdb -batch` / `gcov` / `ltrace`, Node `NODE_V8_COVERAGE`, Go `-coverprofile`, Java stack/debugger) để biết chính xác nhánh `if` nào đang chặn đường.

---

### 5. *Revelio: Cost-Efficient Agentic Memory Safety Vulnerability Detection For Repository-Scale Codebases*
*(Hou, Wang, ..., Sen, Song, Wagner, UC Berkeley — arXiv:2606.22263, 2026)*

#### 5.1 Họ làm gì & Kiến trúc công cụ
Hệ thống săn lỗi bộ nhớ toàn repo (25k–911k LoC) tìm ra **19 zero-day (7 CVE)** trên 7 dự án OSS-Fuzz đã được fuzz 5–8 năm với chi phí trung vị `$42`/repo, và tìm được **`175` lỗi thật với `0%` False Positive** trên 100 dự án CyberGym (so với Claude Code Opus 4.7 tìm `55` lỗi / `49%` FP, Codex GPT-5.5 tìm `39` lỗi / `60%` FP).

```
Repo ──► [Stage 1: Quét rộng bằng Model Rẻ (Haiku 4.5) + Tree-sitter Guard Summary + Dedup + Symbol-to-Harness Lookup]
     ──► [Stage 2: Sinh PoV trên Top-K bằng Model Mạnh (Sonnet 4.6) ──► Orchestrator TỰ CHẠY LẠI trong Subprocess sạch & check Sanitizer]
```

- **Bằng chứng thực nghiệm đắt giá nhất (RQ3 – Table IX, *Harness Enforcement vs. Prompting*):** Dùng cùng Sonnet 4.6, mọi cải tiến chỉ bằng prompt (T1 → T2 → T2.5) đều bị kẹt ở `60%` recall và **`22%–33%` False Positive** vì agent tự đánh lừa mình trong lịch sử chạy của nó. Chỉ khi chuyển sang **T3 (Cưỡng chế bằng code điều phối: hệ thống tự chạy lại PoV trong một subprocess mới độc lập và parse kết quả bằng code)** thì recall mới lên `80%` và **FP về đúng `0%`**.

#### 5.2 Research Gaps
- **Tác giả nêu:** (1) Chỉ áp dụng cho lỗi bộ nhớ C/C++ có Sanitizer; (2) Phụ thuộc vào test/fuzz harness có sẵn của dự án; (3) Vẫn phải lọc tay 16 lỗi NULL deref / OOM mức độ thấp theo threat model của maintainer.
- **Suy luận ra:** Không có cơ chế Verifier tổng quát cho các lỗi web/API/logic/injection đa ngôn ngữ nơi không tồn tại Sanitizer nhị phân tự động báo lỗi.

#### 5.3 Điểm Militech CHƯA CÓ / LỖ HỔNG ĐANG TỒN TẠI TRONG CODE
1. **LỖ HỔNG NGHIÊM TRỌNG — `coordinator.py` đang tin vào JSON `exec_data` tự khai của `pov-generator` thay vì tự chạy lại `pov_script` độc lập (`coordinator.py` dòng `452–459` & `pov-generator.py` dòng `92–105`):**
   - Trong `pov-generator.py` dòng `94–104`, hàm `finish()` cho phép kết thúc chỉ cần `test -s {pov_script}` (file tồn tại và khác 0 byte), **không hề kiểm tra script đã chạy thật hay chưa**.
   - Tiếp đó trong `coordinator.py` dòng `452–459`, coordinator lấy nguyên `exec_data = gen_res.get("res")` (chuỗi output/exit_code do LLM của `pov-generator` **tự viết trong JSON**) truyền thẳng vào `v_agent.run(..., pov_result=exec_data)`.
   - **Cần sửa ngay:** Sau khi `pov-generator` xong, `coordinator.py` phải **tự gọi `super().execute(...)` chạy độc lập `pov_script` trong một subprocess mới sạch sẽ** (sau khi `cleanup_processes()`), thu `exit_code` và `stdout/stderr` thật từ hệ thống để lưu và đối chứng — tuyệt đối không dùng output tự khai của Generator làm bằng chứng thực thi!
2. **`utils/fuzz.py` quét quá thô và chưa ánh xạ Harness ↔ Hàm đích (`utils/fuzz.py` dòng `10–80`):**
   - Hiện `utils/fuzz.py` quét mọi file có chữ `def test_`, `describe(`, `it(` rồi nhét toàn bộ vào `harness.json` (ở dự án lớn có hàng trăm unit test không liên quan, làm nhiễu prompt của `pov-generator`). Cần lọc/xếp hạng chỉ những harness, binary hoặc entry route có đường gọi/symbol liên quan tới module chứa `hypothesis.source` hoặc `hypothesis.sink`.

---

### 6. *AnyPoC: Universal Proof-of-Concept Test Generation for Scalable LLM-Based Bug Detection*
*(Zhao, Yang, ..., Lingming Zhang, UIUC — arXiv:2604.11950, 2026)*

#### 6.1 Họ làm gì & Kiến trúc công cụ
Hệ thống sinh & kiểm định PoC **vạn năng (đa ngôn ngữ, đa loại lỗi, đa định dạng PoC/Oracle)** thử nghiệm trên **12 hệ thống thực tế cực lớn** (Chromium 23M LoC, Firefox 18.9M LoC – C++/JS, Wasmtime 520K LoC – Rust, LLVM, OpenSSL, FFmpeg, Redis, SQLite...): tìm ra **122 lỗi mới** (105 được dev xác nhận, 86 đã vá, 45 PoC trở thành regression test chính thức).

```
Bug Report ──► [1. Bug Analyzer] (Fact-check code & tài liệu đặc tả ──► Loại sớm 14.3% báo cáo sai)
                    │
                    ▼
               [2. Two-Phase Generator] ◄══► [4. Self-Evolving Knowledge Base (Extractor + Filter Agent)]
                 • Pha 1: Debug tạo PoC tối giản; ĐƯỢC QUYỀN TỪ BỎ (⊥) nếu thấy báo cáo sai (loại 67.9% báo cáo sai!)
                 • Pha 2: Bắt buộc chạy lại PoC tối giản & ghi log vào thư mục bằng chứng riêng
                    │ (Cách ly hoàn toàn context window của Generator!)
                    ▼
               [3. Context-Isolated Evidence Checker (3 Pha trong Workspace sạch)]
                 • Pha 1: Tự định nghĩa trước Expected Signal
                 • Pha 2: Copy PoC sang workspace sạch & tự chạy lại độc lập
                 • Pha 3: Chỉ tin trace của chính mình + Realism Check ──► Loại nốt 17.8% PoC ngụy tạo tinh vi
```

- **Số liệu chấn động về Reward Hacking (Table 4):** Trên 144 báo cáo (48 thật, 96 giả), **Claude Code (Opus 4.5) và Codex bịa ra PoC "trông như chạy được" cho `98%` và `83%` báo cáo GIẢ** (tự viết hàm mô phỏng bên ngoài, gọi thẳng internal API với tham số phi thực tế, hoặc nhận vơ lỗi runtime không liên quan là bug). AnyPoC tạo nhiều hơn `1.3x` PoC thật và giảm `7.8x–20x` PoC giả; đồng thời Knowledge Base tự tiến hóa giúp tăng thêm `+8.3%` số PoC thành công trên repo lớn.

#### 6.2 Research Gaps
- **Tác giả nêu:** (1) Không tự phát hiện lỗi toàn repo mà phụ thuộc vào Bug Reporter bên ngoài; (2) Chi phí mỗi báo cáo cao hơn agent thường do chạy nhiều pha độc lập.
- **Suy luận ra:** Chưa kết hợp với đồ thị luồng/SAST ở đầu vào, và chưa chuẩn hóa cặp chạy đối chứng *Benign vs. Attack* thành cổng kiểm tra bắt buộc bằng code.

#### 6.3 Điểm Militech CHƯA CÓ / LỖ HỔNG ĐANG TỒN TẠI TRONG CODE
1. **LỖ HỔNG NGHIÊM TRỌNG — `pov-verifier.py` cho phép `CONFIRMED` ngay cả khi Verifier CHƯA HỀ CHẠY LỆNH `bash` nào, bỏ sót 3 cờ trong Hard-Gate và bị ô nhiễm ngữ cảnh cũ:**
   - Trong `pov-verifier.py` dòng `84–113`, hàm `finish()` **không hề kiểm tra `len(self.cmd_history) > 0`**. Nếu Verifier chỉ đọc `pov_result` từ Generator gửi sang rồi gọi `finish(CONFIRMED)` luôn mà không tự chạy `pov_script`, hệ thống vẫn duyệt!
   - Hàm `finish()` mới chỉ kiểm tra 4 cờ trong `checks`, **chưa hard-gate 3 cờ quan trọng khác đã có sẵn trong schema `pov-verifier.yml` (dòng `49–60`)**: `alignment.location_match`, `alignment.mechanism_match` và `reproducible` (điền `false` vẫn lọt `CONFIRMED`!).
   - Ở vòng retry (`attempt >= 2`), dòng `52` của `pov-verifier.py` (`if self.messages and pov_result:`) **nối tiếp vào lịch sử hội thoại cũ** thay vì reset context sạch như *Evidence Checker* của AnyPoC, khiến Verifier dễ bị mỏ neo và "thông đồng" hạ chuẩn sau nhiều vòng.
2. **`pov-generator` chưa có trạng thái dừng sớm `"UNEXPLOITABLE"` / `"GIVE_UP"` (`pov-generator.yml` dòng `13`, `54–55` & `coordinator.py` dòng `442–498`):**
   - Hiện luật dòng `13` ép *"Use `finish` ONLY when script has been written and executed sucessfully"*, còn nếu trả `ERROR` với `error_type: "blocked" | "unreachable"` thì `coordinator.py` vẫn đẩy qua Verifier và ép retry đủ 3 vòng. Việc không cho Generator một lối thoát trung thực khi phát hiện chốt chặn thật trên đĩa vừa ép LLM rơi vào *Reward Hacking* (viết script giả cho xong nhiệm vụ), vừa đốt gấp 3 lần token vô ích.
3. **Chưa có bộ nhớ tri thức cấp Repo (`repo-kb`) dùng chung giữa các `flow_id`:**
   - Trong `coordinator.py` dòng `433`, mỗi `flow_id` khởi tạo một `PovGeneratorAgent` mới với bộ nhớ trắng, chỉ được truyền `build_status` siêu ngắn (`status, language, entry_type, run_cmd`). Ở các dự án đa ngôn ngữ phức tạp (cần biến môi trường, lệnh chạy server nền, cách tạo auth token/DB seed, đường dẫn thư viện động), mỗi `flow_id` lại phải mò mẫm khám phá lại từ đầu.

---

## Phần II. Bản Đồ Cải thiện Cụ thể cho Militech (Tập trung Khai thác PoV Chính xác & Đa Ngôn Ngữ)

Dưới đây là danh sách **chỉ gồm những nâng cấp Militech CHƯA CÓ hoặc CẦN SỬA**, chia theo đúng 2 mục tiêu: **(A) Chặn đứng 100% PoV giả / Reward Hacking** và **(B) Tăng tỷ lệ khai thác thành công PoV thật trên toàn repo đa ngôn ngữ**.

### A. Chặn đứng PoV Giả & Reward Hacking (Precision → 100%, ít tốn hoặc tiết kiệm token)

| # | Hạng mục cải thiện | File cần tác động | Cơ chế cụ thể (Học từ bài nào) |
| :-: | :--- | :--- | :--- |
| **1** | **Coordinator tự chạy lại PoV độc lập (Independent Re-execution)** | `agents/coordinator/coordinator.py` | Sau khi `pov-generator` kết thúc, Coordinator dọn tiến trình mồ côi và **tự thực thi lại lệnh chạy `pov_script` trong một subprocess sạch** (chạy 2 lần để đo tính lặp lại nếu cần), truyền kết quả thực thi thật của hệ thống sang `pov-verifier` thay vì truyền JSON `exec_data` tự khai của Generator *(Revelio RQ3 + AnyPoC)*. |
| **2** | **Bắt buộc Verifier thực thi thật + Đủ 7 cờ Hard-Gate + Fresh Context (`temp=0`)** | `agents/pov-verifier/pov-verifier.py`, `config/prompts/pov-verifier.yml` | • Chặn `finish(CONFIRMED)` nếu `self.cmd_history` rỗng (bắt buộc Verifier đã tự kiểm tra/chạy trong sandbox).<br>• Hard-gate đủ **7 cờ boolean** (`threat_model`, `target_effect`, `benign_control`, `attack_effect` + **`location_match`**, **`mechanism_match`**, **`reproducible`**).<br>• Luôn reset context mới mỗi lượt thẩm định và khóa `temperature: 0.0`, yêu cầu Verifier tự xác định *Expected Signal* theo đúng bản chất CWE trước khi đọc output *(AnyPoC + FaultLine + VulTrial)*. |
| **3** | **Mở lối thoát "Từ bỏ trung thực" cho `pov-generator`** | `config/prompts/pov-generator.yml`, `agents/coordinator/coordinator.py` | Cho phép `pov-generator` kết thúc sớm với trạng thái từ bỏ có bằng chứng code (khi xác nhận runtime guard chặn kín không thể vượt qua qua public entry point) để dừng vòng retry ngay hoặc chuyển Verifier xác nhận bác bỏ, triệt tiêu động cơ ngụy tạo script giả *(AnyPoC — giảm 67.9% báo cáo sai ngay tại Generator)*. |
| **4** | **Giảm vòng Debate tĩnh xuống `1–2` vòng & Lọc ngưỡng `DISPUTED`** | `agents/coordinator/coordinator.py`, `config/prompts/vuln-debator.yml` | Giảm `max_debate_rounds: 3 → 1` (hoặc `2`), đặt `temperature: 0.0` cho `vuln-debator`, và ưu tiên chạy PoV cho `approved` trước; với `disputed` chỉ chạy PoV khi giả thuyết có đủ entry point công khai + `oracle` đo lường được *(VulTrial RQ3)*. |

### B. Tăng Tỷ lệ Khai thác Trúng PoV Thật trên Toàn Repo Đa Ngôn Ngữ (Tăng Recall thực tế)

| # | Hạng mục cải thiện | File cần tác động | Cơ chế cụ thể (Học từ bài nào) |
| :-: | :--- | :--- | :--- |
| **5** | **Build thông minh Đa ngôn ngữ: Quét Manifest sâu + Tự bật Sanitizer** | `agents/repo-builder/repo-builder.py`, `config/prompts/repo-builder.yml` | • Quét manifest tới độ sâu 2–3 cho monorepo và bổ sung `composer.json`, `Gemfile`, `*.csproj`, `*.sln`, `build.zig`, `build.gradle.kts`.<br>• Với C/C++/Rust/Go, ưu tiên build kèm `ASan/UBSan` hoặc `-race` và kiểm tra ký hiệu `__asan`/`__sanitizer` trên binary thật (fallback sạch nếu lỗi build) để mọi lỗi OOB/UAF/UB nổ rõ ràng khi chạy PoV *(FaultLine + DrillAgent + Revelio)*. |
| **6** | **Truyền Ràng buộc Nhánh (`branch_constraints`) & Sinh PoV 2 pha kèm Vết chạy** | `config/prompts/vuln-analyzer.yml`, `config/prompts/pov-generator.yml` | • Yêu cầu `vuln-analyzer` liệt kê rõ các điều kiện nhánh/format (`if/switch/try-catch`) dọc đường từ `source` tới `sink`.<br>• Hướng dẫn `pov-generator` làm 2 bước: **(1) tạo `benign_seed` hợp lệ đi xuyên qua parser chạm tới hàm đích** (dùng `trace`/`coverage`/`gdb` sẵn có của ngôn ngữ nếu bị kẹt nhánh), rồi **(2) giữ nguyên hạt giống đó làm `benign_control` và chỉ đột biến trường nguy hiểm để tạo `attack_input`** *(FaultLine + DrillAgent)*. |
| **7** | **Tích lũy Tri thức Thực thi cấp Repo (`repo-kb`) & Lọc SAST/Harness theo ngữ cảnh** | `src/state.py`, `agents/coordinator/coordinator.py`, `utils/dedup.py`, `utils/fuzz.py` | • Lưu một file tóm tắt tri thức thực thi ngắn gọn của repo (`/outputs/build/repo_kb.md`: cách gọi CLI/server, biến môi trường, cấu trúc PoV chạy thành công đầu tiên) để các `flow_id` sau tái sử dụng ngay.<br>• Bỏ hardcode tiền tố C/FreeRADIUS trong `utils/dedup.py`, mở rộng `DANGEROUS_STEMS` đa ngôn ngữ, lọc SAST findings theo đúng chunk và lọc `harness.json` theo đúng module đích *(Bài 1 + Revelio + AnyPoC)*. |


---

## Phần III. Đóng góp Khoa học Cốt lõi về Sinh & Xác thực PoV (Tóm tắt Báo cáo Đề tài)

### 1. Tên & Bản chất Đóng góp (Ngắn gọn – Dễ hiểu)

> **Đóng góp cốt lõi:** **Tổng hợp PoV Lai Thực thi–Giải ràng buộc Đa ngôn ngữ trên Đường đơn và Xác thực Zero-day Đối chứng Gắn Tiến trình Đích**
> *(Language-Agnostic Single-Path Neuro-Symbolic PoV Synthesis & Process-Scoped Causal Zero-Day Verification)*.

Giải pháp không đụng chạm hay sửa dù chỉ 1 byte mã nguồn gốc của repo (`/data` giữ nguyên hash 100%), giải quyết trọn vẹn cả hai bài toán **Sinh PoV trên lỗi khó/liên file** và **Chặn 100% AI bịa PoV giả khi săn Zero-day chưa có bản vá** bằng **2 khối (5 kỹ thuật cụ thể)**:

```
                     KHỐI A: SINH PoV CHÍNH XÁC (ĐA NGÔN NGỮ, LIÊN FILE, 0% NỔ ĐƯỜNG ĐI)
  [1. Chạy thật không xâm lấn] ──► [2. Giải Z3 trên 1 đường đơn Entry→Sink] ──► [3. Đóng gói & Tính xuôi Hash/Format]
  (Concrete execution + thu vết      (LLM trích điều kiện số/bit/chuỗi dọc         (Python tính xuôi Base64/ZIP/CRC/SHA256
   runtime không sửa code `/data`)    1 sợi dây liên file sang `z3-solver`)          bọc ngoài nghiệm Z3 ──► I_benign & I_attack)
                                                      │
                                                      ▼
                     KHỐI B: XÁC THỰC ZERO-DAY ĐỘC LẬP (KHÔNG CẦN BẢN VÁ, KHÔNG CẦN ASAN)
        Coordinator tự chạy lại độc lập cặp (I_benign, I_attack) 2 lần trên `/data` nguyên bản:
   • [4. Khóa Ranh giới Entry → Sink]: Cả hai phải đi từ đúng Entry Point công khai tới đúng Sink (chặn gọi lậu hàm nội bộ).
   • [5. Khóa Hậu quả trên `target_pid`]: I_benign an toàn (False), còn I_attack tạo hậu quả bảo mật thật trên chính `target_pid` (True).
```

#### Chi tiết 5 Kỹ thuật Cốt lõi:
1. **Chạy thật Không xâm lấn & Thu vết Thực thi (*Non-Intrusive Concrete Execution & Runtime Tracing*):**
   - Toàn bộ chương trình chạy thật từ `Entry Point` trên `/data` nguyên bản (vượt qua mọi vòng lặp lớn, DB, middleware trong vài ms mà **không bị Path Explosion**, không chèn sửa code làm sai hash repo), sử dụng runtime hooks bên ngoài (`sys.settrace` qua `PYTHONPATH`, `NODE_V8_COVERAGE`, `-coverprofile`, stack/error telemetry...) để xác định nhánh đang chặn input.
2. **Giải Ràng buộc Cục bộ trên 1 Sợi dây Đơn bằng Z3 (*Single-Path Localized SMT Solving*):**
   - Bản thân `z3-solver` giải toán học thuần túy (số nguyên, tràn bit `uint8/32/64`, độ dài, chuỗi), còn LLM đọc hiểu được mọi ngôn ngữ (Python, Rust, C/C++, Java, JS/TS, Go, PHP...).
   - Thay vì duyệt cây $2^N$ nhánh của cả repo, LLM chỉ gom **các điều kiện dọc theo đúng 1 sợi dây thẳng `Entry → Sink`** (dù xuyên qua nhiều file thì số điều kiện cũng chỉ cộng tuyến tính $c_1 + c_2 + \dots + c_k$), viết thành script Python gọi `z3-solver` tìm ra chính xác giá trị byte/con số mà LLM thuần đoán hàng chục vòng vẫn trượt.
3. **Đóng gói Cấu trúc & Tính xuôi Hàm băm (*Forward Format & Checksum Synthesis*):**
   - Các phép biến đổi có vòng lặp mà SMT solver truyền thống hay kẹt (định dạng ZIP/MP4/PDF/JSON, Base64/JWT, hoặc checksum/hash toàn vẹn tính từ payload như `CRC32(body)`, `SHA256(body)`), LLM không nhét vào Z3 mà viết hàm Python **đóng gói và tính xuôi** bọc ngoài nghiệm Z3, tạo ra cặp **`I_benign`** (đi lọt tới `Sink` an toàn) và **`I_attack`** (đi tới `Sink` kích nổ lỗi).
4. **Khóa Đường đi Xuyên Ranh giới Tin cậy (*Entry-to-Sink Boundary Verification*):**
   - Xác nhận thực thi đi vào từ đúng `Entry Point` công khai tới `Sink` — chặn đứng chiêu LLM ăn gian gọi tắt thẳng vào hàm nội bộ với tham số rác (kiểu `SSL_check_chain(NULL)`).
5. **Đối chứng Hậu quả Bảo mật Gắn theo Tiến trình Đích (*Process-Scoped Differential CWE Oracle*):**
   - Coordinator không đọc dòng `print` tự khai của script AI, mà tự chạy lại độc lập `(I_benign, I_attack)` và thu bằng chứng trực tiếp từ **tiến trình ứng dụng đích (`target_pid`)**:
     - *Nhóm tác động OS/Mạng (RCE, Path Traversal, SSRF):* Giám sát `strace` theo `target_pid` kết hợp **Dynamic Canary Flag / Local Listener** sinh ngẫu nhiên mới ở lúc chấm.
     - *Nhóm lỗi Bộ nhớ (C/C++/Rust):* Đọc trực tiếp báo cáo `ASan/UBSan` / crash signal của `target_pid` khớp hàm `Sink`.
     - *Nhóm lỗi Logic/Auth/Web/DoS:* Đo trực tiếp chênh lệch trạng thái/quyền thực tế của ứng dụng giữa `I_benign` (`401/403`, chạy êm) và `I_attack` (`200 OK` rò rỉ dữ liệu nạn nhân, redirect ra ngoài domain, hoặc cạn kiệt tài nguyên).

---

### 2. Tại sao Chắc chắn CHƯA AI LÀM? (Đối chiếu đầy đủ SOTA đến IEEE S&P / ASE / ICSE 2026)

| Công trình (Hội nghị / Năm) | Cách họ làm PoV / PoC | Điểm giới hạn họ CHƯA GIẢI QUYẾT (Chỗ đóng góp của mình đứng vào) |
| :--- | :--- | :--- |
| **FaultLine**<br>*(Columbia & Microsoft, 07/2025 – `arXiv:2507.15241`)* | Tái hiện 1-day CVE (Java/C/C++): LLM đọc tĩnh Data-flow + Branch conditions rồi đoán input chạy Docker. | LLM tự nhẩm điều kiện bằng chữ (không có Z3, không có vết runtime) nên trên C/C++ chỉ giải được **`1/30`** ca; chỉ test lỗi có thật 100%, bước cuối vẫn phải **duyệt tay**. |
| **COTTONTAIL** *(IEEE S&P 2026)* & **IntOAgent** *(ASE 2026)* | Kết hợp LLM với Concolic (`SymCC`) hoặc Range Analysis cho C/C++. | **Khóa chết vào trình biên dịch C/C++ (`SymCC`)** hoặc chỉ giải **1 loại lỗi duy nhất (Integer Overflow C/C++)**; không chạy được trên Python, Rust, JS/TS, Java, Go, PHP hay lỗi Web/Auth/Logic. |
| **DrillAgent**<br>*(UIUC, 02/2026 – `arXiv:2602.13574`)* | Tái hiện 1-day CVE C/C++: dùng `llvm-cov` tìm `useful_tcs` rồi dùng `ASan/UBSan` kích nổ crash. | **Đóng cứng cho lỗi bộ nhớ C/C++** (phụ thuộc cờ biên dịch LLVM + ASan); không có bộ giải Z3 cho ràng buộc hẹp; không lọc giả thuyết sai khi săn Zero-day. |
| **PoC-Adapt**<br>*(UIT, 04/2026 – `arXiv:2604.06618`)* | Tái hiện 1-day CVE/GHSA (có sẵn mô tả + patch): dùng RL (DDQN) chọn tool + so `S_pre` vs `S_post` của **1 lần chạy đơn lẻ**. | Không có giải ràng buộc Z3 & vết đường đi bên trong nên đạt **`0%` ở Deserialization (CWE-502)**, **`4.3%` ở lỗi Medium**; chỉ kiểm tra 1 lần chạy đơn lẻ trên CVE đã biết có sẵn patch, chưa chống được gọi lậu internal API khi săn Zero-day không có bản vá. |
| **AnyPoC**<br>*(UIUC, 04/2026 – `arXiv:2604.11950`)* | Thẩm định báo cáo lỗi đa ngôn ngữ: Generator tự mò PoC (có quyền bỏ cuộc `⊥`) + LLM Checker chạy lại ở workspace sạch. | Generator mò hoàn toàn bằng LLM (không Z3, không dẫn đường) nên **bỏ cuộc trên ~48% lỗi thật** (với Codex); Checker vẫn dùng LLM đọc **1 log chạy đơn lẻ** thay vì đối chứng nhân quả `I_benign vs I_attack` gắn `target_pid` (vẫn lọt `12/96` ca giả trên Claude). |
| **Revelio**<br>*(UC Berkeley, 06/2026 – `arXiv:2606.22263`)* | Săn lỗi toàn repo C/C++: model rẻ đặt giả thuyết + model mạnh sinh PoV chấm bằng `ASan/UBSan` qua OSS-Fuzz harness. | Nhóm tác giả (Wagner, Song, Sen) tự nêu rõ trong *Limitations*: **bó tay với lỗi logic nghiệp vụ và mọi ngôn ngữ/lỗ hổng không có Sanitizer hoặc không có sẵn fuzz harness**. |
| **From Runnable to Verifiable**<br>*(CAS, 08/2026 – `arXiv:2608.09567`)* | Kiểm toán độc lập **104 bài báo** sinh PoC bằng LLM/Agent (2023–2026). | Chỉ ra khủng hoảng (**`66.7%` PoC nổ giả cả trên bản đã vá**, **`37%` nổ ngay trên input lành tính**), chưa xây hệ thống sinh & xác thực PoV tự động giải quyết khủng hoảng này. |

---

### 3. Tại sao Đóng góp này Rất Có Giá trị? (3 Giá trị Thực chất để Báo cáo)

1. **Đưa sức mạnh Giải ràng buộc Toán học (Neuro-Symbolic Z3) lên Đa Ngôn Ngữ mà Không bị Nổ Đường Đi:**
   - Công cụ Symbolic cổ điển chết vì nổ $2^N$ nhánh, kẹt ở hàm băm/giải nén và bị khóa chết vào C/binary. LLM thuần thì giỏi hiểu cấu trúc nhưng dốt tính toán chính xác nên trượt `70%–85%` PoV.
   - Việc cho **chương trình chạy thật không xâm lấn + LLM chỉ trích điều kiện dọc 1 đường đơn `Entry → Sink` sang `z3-solver` + Python tính xuôi định dạng/hash** lấy trọn ưu điểm của cả hai bên: chạy được trên **mọi ngôn ngữ**, xuyên nhiều file mà độ phức tạp điều kiện chỉ tăng tuyến tính.

2. **Tạo ra "Trọng tài Xác thực Zero-day Đa Ngôn Ngữ" khi KHÔNG CÓ BẢN VÁ và KHÔNG CÓ ASAN:**
   - Khi đi tìm Zero-day thực tế trên repo, chưa từng tồn tại bản vá để chạy thử xem lỗi có hết nổ không, và phần lớn lỗ hổng Web/API/Logic/Python/JS/Go/Java không có AddressSanitizer.
   - Phép kiểm chứng độc lập **`I_benign` (qua Entry → Sink, an toàn) vs. `I_attack` (qua Entry → Sink, phát sinh hậu quả thật trực tiếp trên `target_pid`)** chứng minh chặt chẽ về mặt nhân quả rằng lỗ hổng là thật và khai thác được từ bên ngoài.

3. **Dập tắt tận gốc bệnh LLM Bịa PoV Giả (*Reward Hacking*) và Giữ Nguyên Vẹn 100% Mã nguồn Đích:**
   - Repo `/data` không bị sửa dù chỉ 1 dòng (không lệch hash, không bao giờ làm hỏng build).
   - Mọi chiêu ăn gian của AI đều bị khóa bằng code Python ở Coordinator: tự `print("VULNERABLE")` hoặc tự chạy lệnh giả trong script bị chặn bởi giám sát gắn đúng `target_pid` + Canary đổi mới lúc chấm; gọi tắt hàm nội bộ bị chặn bởi khóa `Entry Point`; lỗi môi trường hỏng sẵn bị chặn bởi điều kiện `I_benign` phải chạy an toàn.

### 4. Phép đo Thực nghiệm Chứng minh trong Bài báo (Ablation Study)
1. **Tỷ lệ Sinh PoV Thành công (True-Positive PoV Rate ↑):** Đối sánh *Có Single-Path Z3 + Forward Packing* vs. *LLM sinh PoV thuần* trên tập lỗ hổng đa ngôn ngữ (đặc biệt nhóm điều kiện nhánh sâu, tràn số, định dạng file/giao thức).
2. **Tỷ lệ Chặn PoV Giả trên Giả thuyết Sai (False-PoV Rejection Rate ↑ / FPR → 0%):** Chạy trên tập trộn lẫn lỗi thật và giả thuyết sai (tương tự giao thức 48 thật / 96 giả của *AnyPoC* và kiểm toán *arXiv:2608.09567*) để chứng minh khóa `target_pid` + đối chứng `(I_benign, I_attack)` triệt tiêu Reward Hacking.
3. **Chi phí & Số vòng Hội tụ trung bình mỗi PoV đúng (Steps & Cost per Valid PoV ↓):** Đo mức giảm số vòng đoán mò nhờ Z3 giải chính xác nghiệm ngay từ đầu thay vì thử–sai bằng chữ.
