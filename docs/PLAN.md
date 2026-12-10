# Kế hoạch Chi tiết: Đồ thị Kinh nghiệm Tự Tiến Hóa dựa trên Bằng chứng Thực thi cho Hệ Đa Tác Tử Đa Ngôn Ngữ

> **Tên hướng nghiên cứu:** *"Đồ thị kinh nghiệm tự tiến hóa dựa trên bằng chứng thực thi cho phát hiện lỗ hổng đa tác tử, đa ngôn ngữ."*
> **Cấu trúc tài liệu:** Gồm **Phần 1 (Phương pháp & Ví dụ thực chiến)**, **Phần 2 (Cơ sở khoa học, giải quyết 8 Research Gaps & Thiết kế thực nghiệm NCKH)**, và **Phần 3 (Patch Diff chi tiết từng tệp mã nguồn & Minh bạch toàn bộ đầu vào/đầu ra thực tế)**.

---

# PHẦN 1: GIẢI PHÁP & PHƯƠNG PHÁP ĐỀ XUẤT (KÈM VÍ DỤ THỰC CHIẾN)

## 1.1 Tổng quan Kiến trúc (Hiểu nhanh trong 1 phút)

Hệ thống phát hiện lỗ hổng hiện tại gồm 6 tác tử làm việc theo quy trình phân vai rõ ràng:
- **`Coordinator` (Điều phối viên):** chỉ phụ trách phân công tác tử và tổng hợp báo cáo cuối cùng (không trực tiếp chạy lệnh kiểm chứng thay tác tử chuyên môn).
- **5 tác tử chuyên môn:** `repo-builder` (biên dịch & dựng mã nguồn), `repo-retriever` (trích xuất luồng gọi hàm), `vuln-analyzer` & `vuln-debator` (phân tích & phản biện giả thuyết lỗ hổng), `pov-generator` (viết kịch bản khai thác & giải ràng buộc Z3), và `pov-verifier` (trực tiếp thực thi `utils/poc.py` chạy `1 benign + 2 attack` để kiểm chứng rồi kết luận `CONFIRMED`/`RETRY`/`UNCONFIRMED`).

Ở kiến trúc cũ, sau khi hoàn tất một repository, toàn bộ kinh nghiệm xử lý lỗi biên dịch, thiết lập môi trường chạy và kỹ thuật khai thác đều bị mất. Kiến trúc đề xuất bổ sung **một kho đồ thị kinh nghiệm thống nhất** tại `knowledge/memory/`, kết hợp 4 cơ chế cốt lõi:
1. **Truy vấn kiểu Google (`kb search`):** tìm theo từ khóa BM25 trả Top-10 trang phù hợp nhất (không xóa oan tri thức dùng chung).
2. **Mở rộng liên kết kiểu Wikipedia (`kb show`):** mở trang chi tiết kèm liên kết tới trang tiền điều kiện, trang chuyên sâu hơn và cảnh báo xung đột.
3. **Tiến hóa kiểu StackOverflow (`utils/evolve.py`):** tạo mới, ghi đè nâng cấp (`v1 → v2`), tách nhánh chuyên sâu hoặc gộp bài trùng lặp dựa trên bằng chứng thực thi thật.
4. **Lưu phiên bản bất biến (`revs/ + CURRENT`):** mỗi lần cập nhật tạo một bản chụp mới và hoán đổi con trỏ nguyên tử, đảm bảo an toàn khi đọc đồng thời và hỗ trợ hoàn tác (`undo`) đầy đủ.

```mermaid
flowchart LR
    A["1. Đầu phiên\n• KHÔNG nhồi Mục lục kho shared\n• Chỉ nhắc 1-3 thẻ riêng của chính repo (nếu có)\n• Báo có công cụ tìm kiếm `kb` (tối đa 4 lượt)"]
    B["2. Trong lúc làm việc (Google + Wikipedia)\n• Gõ `kb search <từ khóa>` -> BM25 trả Top-10\n  (KHÔNG xóa oan tờ shared; lệch máy -> đẩy xuống + nhãn đỏ)\n• Bấm `kb show <id>` -> đọc chi tiết + link trang liên quan\n  (depends_on / specializes / composes_with / conflicts_with)"]
    C["3. Kiểm chứng thật (Giữ đúng vai)\n• repo-builder -> build READY + binary thật\n• pov-verifier -> TỰ chạy utils/poc.py (1 benign + 2 attack)\n  Code Python bắt thẳng JSON thật từ stdout (không tin file tự chế)"]
    D["4. Tiến hóa kiểu StackOverflow (Sau pha)\n• Tạo mới / Ghi đè v1->v2 / Gộp / Nối 5 cạnh\n• Đổi nội dung hoặc điều kiện -> tự về provisional\n• Ghi bản chụp bất biến `revs/rev_NEW` -> đổi `CURRENT`"]

    A --> B --> C --> D
    D -.->|"Mount xuyên Docker container sang Repo sau"| A
```

---

## 1.2 Sáu Nguyên tắc Thiết kế Cốt lõi

### Nguyên tắc 1 — Kho đồ thị phẳng đa ngôn ngữ & Tách bạch `shared` với `project:<repo>`
- **Không chia thư mục cứng theo ngôn ngữ** (`c/`, `python/`, `rust/`...). C, C++, Rust, Go, Python, JS/TS, Java, PHP, Zig… lưu chung 1 đồ thị duy nhất.
- **Tách đúng 2 ngăn rõ ràng trong cùng đồ thị:**
  1. **`shared` (Kinh nghiệm dùng chung — NƠI TIẾN HÓA XUYÊN REPO):** Lưu mọi bài học tổng quát đã lọc sạch đường dẫn/tên file cục bộ (vd. cách sửa lỗi linker ASan, cách dùng Z3 `bv32`, cách khai thác `CWE-202`, cách khởi động nền server Flask/Express/C daemon). **Cấm tuyệt đối hardcode đường dẫn cục bộ** trong `shared`. Mọi repo sau đều tìm và đọc được 100% kho `shared`.
  2. **`project:<repo_key>` (Chỉ lưu chi tiết dính đích danh 1 repo):** Lưu đường dẫn binary riêng (`/outputs/build/bin/foo_cli`), lệnh config/seed tài khoản riêng của đúng repo đó để **Flow 2 → Flow 20 của chính repo đó** (hoặc khi chạy lại chính repo đó) không phải mò lại từ đầu. Khi sang repo khác, ngăn `project:repo-cũ` tự ẩn đi để không làm rác kết quả search của repo mới.
- **Chốt ưu tiên:** Mọi kinh nghiệm có thể tổng quát được (vd. cách chạy server web nền trên port riêng) **luôn ưu tiên đẩy vào `shared`**; chỉ phần dính đích danh đường dẫn/tên file riêng của repo mới lưu vào `project:<repo_key>`.

### Nguyên tắc 2 — Tìm kiếm kiểu Google + Mở trang kiểu Wikipedia (Bỏ nhồi Mục lục `shared` đầu phiên)
- **Đầu phiên cực gọn (kho 10 tờ hay 1 triệu tờ vẫn chỉ tốn 2–3 dòng):**
  - Không tự đoán rồi nhồi Mục lục `shared` đầu phiên nữa.
  - Chỉ đính kèm: (a) tên 1–3 thẻ `project:<repo_key>` của **chính repo hiện tại** (nếu đã có), và (b) 1 dòng nhắc công cụ `kb` (`search` / `show`, tối đa **4 lượt/phiên**).
- **Lúc tìm kiếm (`kb search <từ khóa>` — Kiểu Google bằng BM25, KHÔNG xóa oan bài hay):**
  - Dò từng từ trong câu search bằng thuật toán **BM25** (từ hiếm đặc trưng như `CWE-202`, `__asan_init`, `bv32` có trọng số cao hơn hẳn từ chung chung như `exploit`, `error` — KHÔNG phải chấm điểm chất lượng `win/fail`!).
  - **Chỉ ẩn cứng đúng 2 thứ tuyệt đối không được lẫn:** (1) thẻ `project:` của repo khác, và (2) trong chế độ thí nghiệm NCKH trên bộ đề `test`, ẩn thẻ có nguồn gốc (`lineage_sources`) từ tập `test` hoặc commit khác của chính repo đang chấm.
  - **Toàn bộ kho `shared`: KHÔNG XÓA CỨNG theo môi trường!** Nếu thẻ có điều kiện môi trường lệch với máy hiện tại (vd. thẻ viết cho `Alpine musl` mà máy đang là `Debian glibc`), ta **không xóa mất** mà **đẩy xuống cuối danh sách + gắn nhãn cảnh báo đỏ `[ENV MISMATCH: cần musl, hiện tại glibc]`**.
  - Trả về **Top-10 trang khớp nhất** (nếu không khớp chữ nào → trả `No matches`). Trong nhóm kết quả cùng mức khớp, áp dụng sắp xếp topo `specializes` để bản chuyên sâu đứng trên bản tổng quát.
- **Lúc mở xem (`kb show <id>` — Kiểu Wikipedia có link sang trang liên quan):**
  - Hiển thị nội dung chi tiết trang đó + các trang liên kết theo **5 loại cạnh của `SkillDAG`**:
    - `depends_on` (phải làm trước): **tự kéo kèm nội dung** trang tiền điều kiện; nếu tiền điều kiện bị thiếu vì vượt độ sâu/độ dài/lỗi thì bắt buộc in cảnh báo đỏ `[INCOMPLETE PREREQUISITE]` sống sót sau bước cắt.
    - `specializes` (bản chi tiết hơn): hiện link các trang chuyên sâu để bấm mở tiếp nếu cần.
    - `composes_with` (dùng chung hợp): hiện link trang bổ trợ.
    - `similar_to` (tương đương): hiện link trang tương tự.
    - `conflicts_with` (kỵ nhau): in cảnh báo đỏ `[CONFLICT WARNING]` cấm kết hợp.
- **Khóa ngân sách tránh kẹt vòng lặp search:** Worker gọi `kb` qua `extra_actions` riêng trong `BaseAgent` (không qua bash). Mỗi lần gọi worker bị giới hạn `max_kb_calls = 4` (tính lượt **trước khi thực thi**, sai cú pháp/sai ID vẫn trừ lượt) và giới hạn tổng số ký tự `max_total_kb_chars` để không bao giờ bị bệnh kẹt vòng lặp `search` tốn token như bài *SkillDAG*.

### Nguyên tắc 3 — Lưu phiên bản bất biến (`revs/ + CURRENT`) & Kiểm tra 4 Bất biến Cấu trúc
- Thay vì sửa trực tiếp 1 file `graph.json` + nhiều file `.md` (rất dễ rách file nếu crash giữa chừng hoặc 2 container ghi đè nhau), mỗi lần cập nhật tạo **1 bản chụp bất biến mới**:
  `knowledge/memory/revs/rev_000001/{manifest.json, graph.json, nodes/*.md}`.
- `rev_id` **tăng đơn điệu không bao giờ tái sử dụng** (ví dụ `undo` từ bản 6 về bản 5 rồi ghi mới → tạo **bản 7** trỏ cha về bản 5, giữ nguyên bản 6 để tra cứu).
- Dưới khóa `.kb.lock`: ghi xong toàn bộ thư mục `rev_NEW` + `fsync` → đổi con trỏ `CURRENT` bằng **1 lệnh `os.replace` nguyên tử duy nhất** → ghi bổ sung vào `history.jsonl` (nếu crash giữa đổi `CURRENT` và ghi `history.jsonl`, lúc khởi động tự phục hồi đồng bộ từ `manifest.json`).
- **4 Bất biến cứng kiểm tra tự động lúc commit và lúc load:**
  1. **Không chu trình (`Acyclicity`):** cấm vòng lặp trên hợp `depends_on ∪ specializes`.
  2. **Không tự mâu thuẫn (`Non-contradiction` + Xung đột bắc cầu):** cấm vừa `conflicts_with` vừa có cạnh dương; đồng thời nếu `A depends_on B`, `A depends_on C` mà `B conflicts_with C` → chặn/cảnh báo ngay!
  3. **Cô lập phạm vi (`Scope Isolation`):** cấm `project:A` trỏ cạnh sang `project:B`, cấm `shared` trỏ `depends_on` sang `project:*`.
  4. **Lịch sử hoàn tác đầy đủ (`Full Undo`):** 1 lệnh `kb.py undo` khôi phục đồng bộ cả đồ thị, cạnh, version, lẫn các file `.md` bị xóa sau khi `merge`.

### Nguyên tắc 4 — Tiến hóa kiểu StackOverflow + Bằng chứng thực thi (Không chấm điểm `win/fail`, Không tin 1 lần ăn may)
- Sau mỗi pha có kết quả thực thi rõ ràng, `utils/evolve.py` chạy **1 lượt LLM (`temperature=0.0`)** để đề xuất cập nhật JSON `{ "ops": [...] }`:
  - Chưa có bài nào → **`create`** (tạo thẻ mới `v1`).
  - Có cách sửa hay hơn / đầy đủ hơn → **`overwrite`** (ghi đè `v1 → v2`, bản cũ nằm an toàn trong `revs/rev_cũ`).
  - Có trường hợp con chuyên biệt hơn → **`create` + `add_edge(specializes)`**.
  - Hai cách làm đánh nhau → **`add_edge(conflicts_with)`**.
  - Hai thẻ trùng ý & tương thích điều kiện → **`merge`** (gộp làm 1, hợp nhất toàn bộ `lineage_sources` để không bị "rửa nguồn").
  - Phiên chạy mơ hồ, chả rõ tại sao được/thất bại → **`ops: []`** (im lặng bỏ qua, không ghi rác).
- **Tách rạch ròi Bằng chứng quan sát vs Bài học đề xuất (Không coi tín hiệu tự động là chân lý 100%):**
  - Cả `build READY` (có thể biên dịch qua bằng cách tắt nhầm module) lẫn `PoV CONFIRMED` (vẫn có xác suất false positive) đều chỉ là **điều kiện cần để lọc nhiễu ban đầu**, không phải chứng minh tuyệt đối.
  - Mỗi thẻ chỉ mang **1 mệnh đề nguyên tử** (`trigger`, `requires`, `procedure`, `expected_observation`) và gắn **`content_hash`** phủ lên toàn bộ `{scope, roles, trigger, requires, procedure, expected_observation}`.
  - Mọi thẻ `shared` mới sinh (và cả thẻ `project` mới chỉ qua `build READY` — mức `compiled_only`) đều khởi đầu ở trạng thái **`provisional`**; thẻ `shared` chỉ lên **`verified`** khi được xác nhận độc lập trên một **`repo_namespace` khác biệt** khớp `expected_observation`.
  - Mọi thao tác `overwrite` hoặc `merge` làm đổi `content_hash` **tự động hạ thẻ về `provisional`**.
  - **AI Kiểm duyệt Bịt Mắt (*Blind Skeptic Critic*) & Đính chính ngược:** Gộp ngay trong 1 lượt LLM của `utils/evolve.py` (tách phiên mới, bịt mắt lời tự khen `THOUGHT` của tác tử làm bài, chỉ đưa vật chứng thật nén gọn và hỏi ngược theo tư thế phản biện để tìm dấu hiệu giả/ăn may/gây hại; không chắc → trả `ops: []` bỏ qua). Nếu lần chạy sau phát hiện ghi chú cũ gây hại/sai lệch → hỗ trợ **`overwrite` thêm `Caveat`** hoặc **`retract`** rút khỏi kết quả tìm kiếm mặc định.
  - Mọi kết quả `kb show` luôn kèm 1 dòng nhắc không tin mù quáng vào kinh nghiệm cũ, luôn kiểm chứng lại trên sandbox hiện tại.
- **5 cổng tiếp nhận riêng theo loại bằng chứng** (không bắt mọi thứ chờ `CONFIRMED`):
  1. **Build:** `repo-builder` ra `READY` + binary/artifact tồn tại trên đĩa có SHA-256.
  2. **Runtime/Harness:** `utils/poc.py` xác nhận `source_unchanged == True`, `mode_supported == True`, `benign.exit_code == 0` (kể cả khi `attack` chưa nổ lỗi!).
  3. **Tool-Error:** có bước sửa lỗi công cụ trực tiếp (cùng mục tiêu kiểm tra, `exit_code != 0 → 0`).
  4. **PoV-Confirmed:** `pov-verifier` chạy `utils/poc.py` (`repeat >= 2`, `run_consistent == True`, `attack_effect_observed == True`) + chốt `CONFIRMED` tham chiếu đúng mã băm biên bản thật.
  5. **Dispatch *(Đợt 2)*:** `repo-retriever` nối được điểm vào gián tiếp có bằng chứng mã nguồn `file:line`.

### Nguyên tắc 5 — Phân vai minh bạch (`Coordinator` điều phối, `pov-verifier` trực tiếp xác minh) & Chống giả mạo biên bản
- **`Coordinator`** chỉ đảm nhiệm điều phối tác tử và viết báo cáo.
- **`pov-verifier` trực tiếp thực thi `python3 /app/utils/poc.py --script ... --repeat 2` (1 `benign` + 2 `attack`)** trong sandbox.
- Ở lớp mã Python `PovVerifierAgent` (nơi nhận trực tiếp `stdout` từ `docker exec`), hệ thống chỉ chấp nhận lệnh gọi trực tiếp `python3 /app/utils/poc.py ...` (từ chối lệnh ghép `echo`/`cat`/chuyển hướng), phân tích trực tiếp JSON thật trả ra từ `stdout`, kiểm tra lại mã băm `script_xxx.py` trên đĩa, kiểm tra các cờ thực thi (`source_unchanged`, `mode_supported`, `run_consistent`, `attack_effect_observed`) và lưu biên bản tin cậy đó trong bộ nhớ Python `v_agent.verified_poc_artifact` (tránh tình trạng LLM tự tạo tệp JSON giả trên đĩa).

### Nguyên tắc 6 — Triển khai 2 Đợt & Định danh Repo chính xác (Sửa bug `host_repo`)
- **Đợt 1 (triển khai ngay):** `repo-builder` + `pov-generator` + `pov-verifier` (nơi có bằng chứng thực thi khách quan rõ ràng nhất).
- **Đợt 2 (mở công tắc sau khi kiểm định Đợt 1):** `repo-retriever` + `vuln-analyzer` + `vuln-debator` (kèm nguyên tắc cứng: memory chỉ gợi ý hướng kiểm tra Mở Đường, **không bao giờ** làm điều kiện tự loại candidate, đo thực nghiệm Recall + số ca Regression).
- **Định danh repo không bao giờ trùng `host_repo`:** đọc trực tiếp từ `/data/.git` (`remote origin` chuẩn hóa + full 40-char SHA + fingerprint toàn bộ file staged/unstaged/untracked nếu dirty; nếu không có remote dùng `local/<repo_name>-<root_commit[:12]>`; nếu không có git thì cô lập theo phiên `session-<run_id>`).

---

## 1.3 Bốn Ví dụ Thực chiến Từ Đầu Đến Cuối (Cực dễ hình dung)

### Ví dụ 1 — `repo-builder`: Repo C dùng CMake, repo C không có build system, chuyển sang Alpine `musl` và Debian `glibc`

1. **Repo 1 (`libfoo`, Linux `glibc`, có `CMakeLists.txt` + `main.c`):**
   - Đầu phiên: sổ đang rỗng → đề bài `repo-builder` không bị chèn chữ thừa.
   - Trong lúc chạy: agent chạy `cmake -DCMAKE_C_FLAGS="-fsanitize=address"` → lỗi `undefined reference to __asan_init`. Agent thêm `-DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address"` → build ra binary `/outputs/build/bin/foo_cli`, `status: READY`.
   - Cuối phiên, `utils/evolve.py` tạo 2 thẻ:
     - **`exp_001` (`shared`, `provisional`):** *"CMake bật ASan bị lỗi `undefined reference to __asan_init` → truyền `-fsanitize=address` cho cả `C_FLAGS`/`CXX_FLAGS` và `EXE_LINKER_FLAGS`/`SHARED_LINKER_FLAGS`."* (điều kiện môi trường: `manifests_any: ["CMakeLists.txt"]`, `execution_env.os: "linux"` — **0 đường dẫn `libfoo`**!).
     - **`exp_002` (`project:github.com/org/libfoo@<full_sha>`, `provisional` — nhãn `compiled_only`):** *"Lệnh build & đường dẫn binary `/outputs/build/bin/foo_cli` của riêng `libfoo` (mới xác nhận biên dịch thành công, chưa xác nhận chạy thực tế với PoV)."*

2. **Repo 2 (`tiny-parser`, dự án C thuần chỉ có `main.c`, `parse.h` — không có `CMakeLists.txt` hay `Makefile`):**
   - Code Python quét `/data` thu được `build_env = { manifests: [], extensions: [".c", ".h"], tools: ["gcc", "clang", ...] }`.
   - Agent biên dịch thẳng `gcc -fsanitize=address main.c -o /outputs/build/app` bị lỗi thiếu thư viện toán `-lm` hoặc cần cờ `-g -fno-omit-frame-pointer` → sửa xong build `READY`.
   - Cuối phiên tạo **`exp_003` (`shared`, `provisional`)**: *"Biên dịch trực tiếp file `.c` không có build system bằng `gcc/clang -fsanitize=address,undefined -g`"* (điều kiện môi trường: `extensions_any: [".c", ".cpp"]` — **KHÔNG đòi `CMakeLists.txt`**!).

3. **Repo 3 (`alpine-net`, chạy trên Alpine `musl`, có `CMakeLists.txt`):**
   - Agent gõ `kb search cmake asan undefined reference` → thấy `exp_001` đứng Top 1 → bấm `kb show exp_001` áp dụng thành công!
   - Vì thành công trên một `repo_namespace` hoàn toàn khác → **`exp_001` tự động lên hạng `provisional → verified`!**
   - Đồng thời ở Alpine `musl`, agent phát hiện phải thêm `-DENABLE_STATIC=OFF` (vì `-static` đánh nhau với ASan) → tạo **`exp_004`** (`env_match: {"execution_env.libc": "musl"}`), nối **`exp_004 --specializes--> exp_001`** và **`exp_001 --conflicts_with--> exp_005 (static linking)`**.

4. **Repo 4 (`debian-img`, chạy trên Debian `glibc`, có `CMakeLists.txt`):**
   - Agent gõ `kb search cmake asan` → kết quả Google Top-10 hiện:
     ```text
     1. [exp_001] (shared, verified) CMake ASan linker flags — Pass -fsanitize=address to compiler & linker
     2. [exp_004] (shared, provisional) [ENV MISMATCH: needs execution_env.libc=musl, current=glibc] CMake ASan on Alpine musl — Disable static linking
     ```
   - **Hiệu quả:** `exp_001` khớp môi trường `glibc` đứng ngay hạng 1; trong khi `exp_004` (dành cho Alpine `musl`) **không bị xóa nhầm**, chỉ bị đẩy xuống dưới kèm nhãn cảnh báo `[ENV MISMATCH]` để tác tử tránh áp dụng sai nhưng vẫn có thể tham khảo khi cần.

---

### Ví dụ 2 — `pov-generator` & `pov-verifier`: Tận dụng cả `project:<repo>` (trong cùng repo) lẫn `shared` (chuyển giao từ C sang Rust!)

1. **Flow 1 trên `mini-httpd` (C, lỗi tràn số nguyên 32-bit `CWE-190`):**
   - **Vòng thử 1 (`pov-generator`):** Agent dựng được server chạy nền trên port `18080` với `/tmp/httpd.conf` và viết `script_001.py`. Con **`pov-verifier`** tự chạy `python3 /app/utils/poc.py --script /outputs/pov/pov_001/script_001.py --repo /data --repeat 2`:
     - `benign` trả `exit_code = 0` (`200 OK`), `source_unchanged = True`, `mode_supported = True`.
     - Nhưng `attack` chưa nổ lỗi (do agent khai báo biến Z3 là `int` vô hạn thay vì `bv32`) → `pov-verifier` chốt **`RETRY`**.
   - **Cổng tiếp nhận `Runtime/Harness` kích hoạt NGAY sau Vòng 1 (không cần chờ `CONFIRMED`!):**
     - Phần tổng quát (không hardcode đường dẫn) → lưu **`exp_010` (`shared`, `provisional`)**: *"Cách bật HTTP daemon nền trên port riêng, chờ port mở bằng socket loop, rồi dọn tiến trình bằng `pkill` sau khi kiểm tra."*
     - Phần dính đích danh `mini-httpd` → lưu **`exp_011` (`project:mini-httpd@<full_sha>`, `verified`)**: *"Binary `/outputs/build/mini_httpd -C /tmp/test.conf -p 18080 -d /tmp/www`."*
   - **Vòng thử 2 (`pov-generator`):** Agent đổi biến Z3 từ `int` sang `bv32`, `z3-solver.py` giải ra `len = 4294967285`. Con **`pov-verifier`** chạy lại `utils/poc.py --repeat 2` → cả 2 lần `attack` đều nổ ASan Heap Buffer Overflow (`run_consistent = True`, `attack_effect_observed = True`) → `pov-verifier` chốt **`CONFIRMED`**!
   - Code Python trong `PovVerifierAgent` đã bắt trọn biên bản thật từ `stdout` của `utils/poc.py` → `evolve.py` lưu **`exp_012` (`shared`, `provisional`)**: *"Dùng `bv32`/`bv64` trong `tools/z3-solver.py` cho tràn số nguyên cố định độ rộng (`CWE-190`), chú ý phân biệt signed/unsigned."*

2. **Flow 2 trên CHÍNH `mini-httpd`:**
   - Đầu phiên `pov-generator` thấy ngay dòng nhắc 1 thẻ cục bộ: `[exp_011] (project, verified) Run mini_httpd locally`.
   - Agent gõ `kb show exp_011` → biết ngay cách bật server ở phát đầu, tiết kiệm trọn 1–2 vòng retry!

3. **Sang Repo 5 (`rust-pkt`, viết bằng Rust — ngôn ngữ KHÁC HẲN C, cũng có lỗi tràn số `u32` `CWE-190`):**
   - `pov-generator` gõ `kb search CWE-190 z3 overflow` → thấy ngay **`exp_012`** (học từ repo C) đứng Top 1!
   - Dùng `bv32` giải ra input nổ panic overflow ở Rust → `pov-verifier` chốt `CONFIRMED` → **`exp_012` được xác nhận trên repo thứ 2 (khác ngôn ngữ!) và thăng hạng `provisional → verified`!**

---

### Ví dụ 3 — Tra cứu `kb search CWE-202 exploit` → `kb show` (Đúng kiểu Google + Wikipedia)

1. Agent đang phân tích lỗ hổng `CWE-202` → gõ đúng 1 block action `kb`:
   ````text
   ```kb
   search CWE-202 exploit
   ```
   ````
2. Hệ thống trả về **Top-10 trang khớp nhất** (từ hiếm `CWE-202` được BM25 đẩy lên đầu; nếu không có trang nào khớp từ nào thì trả `No matches found`):
   ```text
   [KB Search: "CWE-202 exploit" | 3 matches shown | calls used: 1/4]
   1. [exp_042] (shared, verified) CWE-202 sensitive data exposure in debug/error responses — Check verbose stacktrace & internal headers
   2. [exp_045] (shared, provisional) CWE-202 info leak via serialized object fields — Inspect hidden JSON fields vs benign response
   3. [exp_018] (shared, verified) [ENV MISMATCH: needs extensions=.java, current=.py] CWE-202 Spring actuator exposure — Query /actuator/env

   Tip: Run `kb` with `show <id>` to read full steps and linked pages.
   ```
3. Agent thấy `[exp_042]` trúng tủ → bấm mở xem:
   ````text
   ```kb
   show exp_042
   ```
   ````
4. Hệ thống trả trang chi tiết kèm **link Wikipedia** sang các trang phụ thuộc & kỵ nhau:
   ```text
   # [exp_042] CWE-202 sensitive data exposure in debug/error responses
   Scope: shared | Confidence: verified | Version: v2
   Applies when: HTTP endpoints returning error/debug payloads on malformed input

   ## Procedure
   1. Run benign request and record normal response keys/headers.
   2. Send malformed parameter/header triggering error handler without modifying repo.
   3. Diff response body/headers for leaked secrets, internal paths, or tokens.

   ## Expected Observation
   Attack mode exposes sensitive internal fields absent in benign mode across 2 runs.

   ## Prerequisites (depends_on — auto-included)
   - [exp_010] Start HTTP daemon on isolated port and clean up via pkill:
     1. Pick free port (e.g., 18080)...

   ## Linked Pages (call `show <id>` to inspect)
   - specializes: [exp_049] CWE-202 GraphQL introspection & error trace leak
   - composes_with: [exp_055] Differential HTTP response comparison in --mode benign vs attack
   - [CONFLICT WARNING] conflicts_with: [exp_077] Suppressing stderr/stdout logs during PoV run
   ```

---

### Ví dụ 4 — Đợt 2 (`repo-retriever`, `vuln-analyzer`, `vuln-debator`): Luật "Chỉ Mở Đường, Cấm Đóng Cửa"

- **Được phép ghi (Mở Đường):** Sau khi một lỗ hổng giải nén file được `pov-verifier` chốt `CONFIRMED`, sổ lưu mẹo gợi ý: *"Khi thấy hàm giải nén archive chỉ chặn chuỗi `'..'`, nhớ kiểm tra thêm đường dẫn tuyệt đối bắt đầu bằng `'/'` và entry kiểu symlink."*
- **Cấm tuyệt đối (Đóng Cửa):** Cấm lưu câu kiểu *"Hàm có gọi `os.path.normpath` là an toàn, bỏ qua phân tích."* Và ở tầng hệ thống, **memory chỉ gợi ý thêm bước kiểm tra — không bao giờ được dùng làm điều kiện tự loại bỏ candidate lỗ hổng**. Tác động thực tế lên Recall và số ca Regression được đo trực tiếp bằng thực nghiệm đối chứng trước khi bật rộng Đợt 2.

---
# PHẦN 2: CƠ SỞ KHOA HỌC — GIẢI QUYẾT 8 RESEARCH GAPS & THIẾT KẾ THỰC NGHIỆM NCKH

Trên cơ sở tổng hợp 8 công trình gần nhất (2025–2026: *A-MEM, G-Memory, ReasoningBank, EvoSkill, SkillNet, Trace2Skill, ANYPoC, SkillDAG*) và quá trình rà soát phản biện thiết kế, nhóm đã loại bỏ các hướng tiếp cận có nhược điểm thực tế (công thức chấm điểm cứng `win/fail`, phân thư mục cố định theo ngôn ngữ, chấm điểm chéo cảm tính giữa các tác tử, nạp sẵn toàn bộ mục lục `shared` ở đầu phiên không mở rộng được theo quy mô, và lọc xóa cứng theo môi trường dễ gây mất tri thức).

Phần này đối chiếu trực tiếp cách kiến trúc ở Phần 1 giải quyết từng khoảng trống nghiên cứu (**Gap 1 → Gap 8**) và xác định rõ các chỉ số thực nghiệm cần đo đạc.

---

## 2.1 Giải quyết từng Khoảng trống (Gap 1 → Gap 8)

### Gap 1 — Không biết việc nào làm trước, việc nào kỵ nhau
- **Vấn đề ở bài báo cũ:** *A-MEM* (nối dây không nhãn), *ReasoningBank* (danh sách phẳng), *ANYPoC* (thư mục phẳng) chỉ lưu từng mẩu văn bản rời rạc. AI mở 1 mẹo nhưng không biết cần tiền điều kiện gì và không biết cờ nào đánh nhau (vd. `-fsanitize=address` kỵ `-static` hay `-fsanitize=memory`).
- **Cách ta giải quyết:** Dùng trọn bộ **5 loại cạnh có ngữ nghĩa rõ của `SkillDAG`** (`depends_on`, `specializes`, `composes_with`, `similar_to`, `conflicts_with`) kèm **4 bất biến cứng** kiểm tra cả lúc commit lẫn lúc load (`Acyclicity` trên `depends_on ∪ specializes`, `Non-contradiction` trực tiếp + **xung đột bắc cầu** trên chuỗi `depends_on`, `Scope Isolation` cấm nối xuyên dự án, và `Full Undo`).
- **Tại sao tốt hơn:** Khi agent bấm `kb show A`, hệ thống **tự kéo kèm `depends_on`** (nếu thiếu bất kỳ tiền điều kiện nào vì vượt độ sâu/độ dài/lỗi thì bắt buộc in `[INCOMPLETE PREREQUISITE]` sống sót sau cắt — không bao giờ lừa agent chạy quy trình thiếu bước) và in cảnh báo đỏ `[CONFLICT WARNING]` cho mọi cạnh `conflicts_with`.

### Gap 2 — Đang chạy gặp lỗi giữa chừng không tra tiếp được
- **Vấn đề ở bài báo cũ:** *G-Memory*, *ReasoningBank*, *Trace2Skill* chỉ nhét tri thức **1 lần lúc bắt đầu phiên**. Khi `repo-builder` chạy đến bước thứ 4 mới văng lỗi linker `__asan_init`, hay `pov-generator` chạy thử mới thấy thiếu bước khởi động daemon, AI không có cách nào tra cứu thêm.
- **Cách ta giải quyết:** Cung cấp action đọc **`kb` (`search` / `show`)** hoạt động suốt vòng đời phiên chạy thông qua `BaseAgent.extra_actions` — giống thanh tìm kiếm Google + Wikipedia mở ngay trên tay lúc gặp sự cố.

### Gap 3 — Ép skill cứng / lưu luật phủ định làm AI học vẹt & bỏ sót Zero-day
- **Vấn đề ở bài báo cũ:** *SkillNet* (Fig. 9a) chứng minh nhồi quy trình cứng vào tác vụ suy luận mở làm **giảm điểm `-6.2 pp`**; *EvoSkill* đổi sang model khác bị tụt **`-15.7 pp`**; *Trace2Skill §C.2* ghi nhận bản vá sửa được tác vụ này lại làm hỏng tác vụ khác ngoài phạm vi.
- **Cách ta giải quyết (2 tầng bảo vệ thực tế):**
  1. **Tách đợt triển khai:** Đợt 1 tập trung vào tác vụ có bằng chứng thực thi rõ (`repo-builder`, `pov-generator`, `pov-verifier`). Sang Đợt 2 (`repo-retriever`, `vuln-analyzer`, `vuln-debator`) chỉ cho phép thẻ **Mở Đường** (gợi ý hướng kiểm tra thêm), **không bao giờ dùng memory làm điều kiện tự loại candidate**.
  2. **Trung thực về mặt khoa học:** Ta **không** tuyên bố sáo rỗng *"không bao giờ giảm recall"* (vì ngay cả thẻ gợi mở cũng có thể làm model tốn ngân sách vào nhánh A mà quên nhánh B) → ta thiết kế sẵn bộ đo **số ca Regression** (lỗ hổng bản gốc `off` tìm được nhưng bật memory lại sót) để kiểm chứng bằng số liệu thật!

### Gap 4 — Vừa sợ "đưa sẵn Mục lục bị loãng / không scale", vừa sợ "thả rông search thì kẹt vòng lặp tốn token"
- **Vấn đề ở bài báo cũ:** *SkillDAG* (Table 4 & App B) chứng minh thả rông AI tự gọi `search` làm input token tăng **`2.43×`** và **`32/46` ca thất bại vì AI cứ ngồi `search` lòng vòng không chịu làm**. Ngược lại, nhồi Mục lục tĩnh đầu phiên (cách cũ của ta) sẽ **vỡ trận ngay khi kho lớn lên hàng nghìn – hàng triệu trang** và dễ nhồi nhầm rác.
- **Cách giải quyết (Tìm kiếm theo nhu cầu có giới hạn ngân sách):**
  - **Bỏ hẳn nhồi Mục lục `shared` đầu phiên** → đầu phiên chỉ dài 2–3 dòng dù kho có 1 triệu thẻ.
  - **Search-First kiểu Google (`kb search` bằng BM25 trả Top-10):** dò chính xác từ khóa hiếm (`CWE-202`, `__asan_init`, `bv32`), không xóa oan bài hay (lệch môi trường chỉ đẩy xuống dưới + gắn nhãn `[ENV MISMATCH]`).
  - **Khóa ngân sách cứng tại giao diện `BaseAgent`:** tối đa `max_kb_calls = 4` lượt/invocation (tính lượt trước thực thi, sai cú pháp/sai ID vẫn tiêu lượt) + giới hạn tổng ký tự `max_total_kb_chars` → **triệt tiêu tận gốc bẫy kẹt vòng lặp `search` `32/46` của *SkillDAG*** mà vẫn giữ khả năng scale lên hàng triệu thẻ!

### Gap 5 — Không tạo/cập nhật kinh nghiệm mới trực tuyến (online) hoặc lệ thuộc bộ đề có đáp án sẵn
- **Vấn đề ở bài báo cũ:** *SkillDAG* chỉ thêm/sửa cạnh, **không tạo được node mới**; *EvoSkill* và *Trace2Skill* phải chạy theo lô offline và yêu cầu bộ đề thi có sẵn đáp án để chấm.
- **Cách ta giải quyết:** Bộ tiến hóa trực tuyến `utils/evolve.py` kiểu **StackOverflow** chạy sau mỗi pha có bằng chứng thực thi thật: tạo mới (`create`), ghi đè cải tiến (`overwrite v1→v2`), tách nhánh (`specializes`), nối kỵ nhau (`conflicts_with`), hoặc gộp trùng (`merge`), lưu thành **revision bất biến `revs/rev_NNNNNN/` + đổi `CURRENT` nguyên tử** để hoàn tác (`undo`) sạch sẽ bất cứ lúc nào.

### Gap 6 — Tràn context & các mẹo đá nhau nếu dồn chung 1 file lớn
- **Vấn đề ở bài báo cũ:** *Trace2Skill* gom chung vào 1 file `SKILL.md` lớn nạp cứng vào prompt; *ReasoningBank* chỉ nhét thêm mà không gộp/không cập nhật nên lấy `>1` mục thì bị đá nhau làm tụt điểm (`49.7% → 44.4%`).
- **Cách ta giải quyết:** Mỗi thẻ là 1 trang ngắn nguyên tử (`1 mệnh đề = 1 procedure + 1 expected_observation`), chỉ tải nội dung chi tiết theo nhu cầu qua `kb show <id>` với giới hạn `max_show_chars` & `max_total_kb_chars`, kết hợp cơ chế `overwrite` (thay bản cũ bằng bản mới hơn thay vì chất đống) và `merge` các thẻ `similar_to` tương thích.

### Gap 7 — Ảo giác tự chấm điểm, quy công nhầm nguyên nhân & giới hạn của kiểm chứng bằng mã nguồn cứng
- **Vấn đề ở bài báo cũ & giới hạn thực tế:**
  - *ReasoningBank* tự chấm bằng LLM sai **`27.3%`**; *Trace2Skill §C.1* ghi nhận LLM đọc log 1 lượt đổ oan cho parse error tới **`57%`** trong nhóm 33 ca có thông báo parse error (so với `14%` khi kiểm chứng trên artifact thật); *ANYPoC* để generator tự chấm điểm cảm tính `-10..+10` dễ dính reward hacking; *The Self-Correction Illusion (06/2026)* chỉ ra khi LLM tự đọc lại `THOUGHT` của chính mình sẽ mắc nặng thiên vị tự xác nhận (*self-confirmation bias*).
  - Ngược lại, **mã nguồn kiểm chứng cứng không thể bao phủ mọi test case ngữ nghĩa trên đa ngôn ngữ:** `repo-builder` báo `READY` vẫn có thể là bản build sai (vd. truyền `-DBUILD_MODULE=OFF` tắt mất phần chứa lỗ hổng, hoặc biên dịch nhầm bản stub); `PoV` chạy cả `benign` và `attack` vẫn có thể là báo cáo giả (vd. crash do truyền sai tham số CLI thay vì chạm đúng lỗ hổng). Và các công thức chấm điểm `win/fail` cứng hay bắt tác tử chuyên môn chấm chéo cảm tính đều không đáng tin.
- **Cách ta giải quyết — Vật chứng Thực thi + AI Kiểm duyệt Bịt Mắt (*Blind Skeptic Critic*, không dùng bảng kiểm cứng nhắc và không dùng công thức `win/fail`):**
  Thay vì ép mã nguồn kiểm tra hết mọi test case hay viết bảng câu hỏi cố định gượng ép cho từng vai trò, ta để **code làm phần thu vật chứng trơ trụi** và dùng **1 lượt LLM kiểm duyệt độc lập** kế thừa trực tiếp 3 cơ chế tối giản đã chứng minh hiệu quả (*The Self-Correction Illusion 2026*, *MARCH — Qwen 2026*, và *ANYPoC `filters.py` / `evidence_checker.py` / `trajectory_compress.py`*):

  1. **Tách phiên sạch & Bịt mắt lời tự biện hộ (*Information Asymmetry*):** Sau khi tác tử chạy xong, `utils/evolve.py` mở **1 phiên gọi LLM mới tinh** (không xóa hay sửa lịch sử chat gốc của tác tử), **gỡ bỏ hoàn toàn phần `THOUGHT` / lời tự khen** của tác tử làm bài; chỉ đưa **vật chứng trơ trụi** (khung log nén 1 dòng/bước theo `ANYPoC/trajectory_compress.py`, `build.sh`/`script_xxx.py`, danh sách artifact/SHA-256, `stdout` thật của `utils/poc.py`) như dữ liệu từ bên ngoài để triệt tiêu thiên vị tự xác nhận.
  2. **Kiểm duyệt bằng câu hỏi Phản biện ngược mở (*Open-Ended Skeptic Check*) + Nút `SKIP / UNSURE`:**
     Không ép theo danh sách câu hỏi cố định; AI kiểm duyệt tự soi vật chứng (phải trích dẫn dòng lệnh/log/mã nguồn thật) với 1 nhiệm vụ phản biện duy nhất: *"Tìm mọi lý do khả dĩ tại sao kết quả hoặc kinh nghiệm này có thể bị giả, thiếu sót, ăn may chỉ đúng 1 ca, hoặc gây hại/đóng cửa hướng phân tích khi dùng lại."* Nếu phát hiện vấn đề hoặc chưa đủ chắc chắn (`UNSURE`) → trả `ops: []` (bỏ qua không ghi). Cách này áp dụng tự nhiên cho **cả 6 tác tử và mọi loại repo** mà không bị bó vào câu hỏi cứng.
  3. **Không coi tín hiệu tự động là chân lý tuyệt đối & Cơ chế Đính chính / Rút lại (`Caveat` / `retract`):**
     - Ghi chú ngay sau `build READY` chỉ ở mức **`provisional` (`compiled_only`)** — chỉ nâng độ tin cậy khi pha thực thi sau chạy được thật trên binary đó; mọi thẻ `shared` mới luôn là `provisional` và chỉ lên `verified` khi được xác nhận độc lập trên `repo_namespace` khác biệt khớp `expected_observation`.
     - Mọi chỉnh sửa nội dung hoặc `requires.env_match`/`when` làm đổi **`content_hash`** đều **tự động hạ về `provisional`**.
     - Khi ở lần chạy sau, tác tử áp dụng một ghi chú cũ nhưng thất bại / lộ lỗi build thiếu hoặc PoV giả → `evolve.py` được phép **`overwrite` bổ sung mục `Caveat`** hoặc **`retract`** (rút khỏi kết quả tìm kiếm mặc định, vẫn lưu nguyên trong `revs/` để `undo`).
     - Đầu mọi phản hồi `kb show` luôn gắn cảnh báo ngắn không tin mù quáng vào kinh nghiệm cũ.
  4. **Hạch toán chi phí thực tế (không gây phình token trên repo lớn):**
     Bước kiểm duyệt phản biện và bước rút JSON `ops` được **gộp chung trong ĐÚNG 1 lượt gọi LLM duy nhất** ở cuối pha (không chạy sau từng lệnh bash, không đọc cả repo hàng nghìn file mà chỉ đọc vật chứng nén ~1,000–3,000 token). Mỗi lượt chỉ tốn **~3,500–4,500 token**; trên cả một repo lớn chạy ~2,000,000 token (trung bình ~5 mốc chốt pha), tổng chi phí kiểm duyệt + tiến hóa chỉ khoảng **~20,000 token (`~1%`)** — tương đồng kết quả thực nghiệm của *ANYPoC* (Table VII: tổng chi phí ròng vẫn giảm `-7%` nhờ cắt `-33%` lệnh bash lặp lại).

### Gap 8 — Cô lập ở 1 agent, rò rỉ ngữ cảnh dự án cũ & lỗi kỹ thuật đa ngôn ngữ
- **Vấn đề ở bài báo cũ & code hiện tại:**
  - *ANYPoC* chỉ cho mỗi `PoC Generator` dùng KB (bỏ quên `repo-builder`, `repo-retriever`, `vuln-analyzer`).
  - *SkillNet* ghi nhận **`6.4%` lỗi do rò rỉ đường dẫn dự án cũ** (`Workspace-Scope Leakage`).
  - Trong mã nguồn hiện tại: [run.sh](../run.sh#L131-L132) + [src/core.py](../src/core.py#L77) khiến mọi repository cục bộ nhận chung định danh `host_repo`; đồng thời việc phân thư mục cố định theo ngôn ngữ hoặc chỉ dựa vào `CMakeLists.txt` sẽ bỏ sót các dự án C/C++ không có tệp cấu hình build.
- **Cách ta giải quyết:**
  - Dùng chung 1 kho cho toàn đội (Đợt 1: Builder + PoV; Đợt 2: Retriever + Analyzer + Debator).
  - Định danh repo thật bằng `canonical source_fingerprint` (`remote origin` / `root commit` + full 40-char SHA + trạng thái dirty), tách rạch ròi `shared` (cấm tuyệt đối đường dẫn cục bộ) vs `project:<repo_key>` (ẩn khi sang repo khác) + **cấm cạnh xuyên scope**.
  - Nhận diện môi trường không hardcode ngôn ngữ: thu đủ **`manifests` + top `extensions` (lọc file rác tài liệu/ảnh) + `tools`** + tách 3 ngữ cảnh `execution_env` / `build_env` / `target_env`.

---

## 2.2 Tóm tắt Đóng góp Khoa học & 2 Protocol Thực nghiệm Chuẩn NCKH

Điểm mạnh để bảo vệ trước hội đồng không phải *"tôi ghép 5 loại cạnh với 6 agent"*, mà là trả lời bằng số liệu thực nghiệm câu hỏi:
> **Làm thế nào chuyển kinh nghiệm quan sát được trong một repository thành tri thức có thể tái sử dụng giữa các vai trò và repository, đồng thời kiểm soát việc áp dụng sai và ảnh hưởng lên khả năng phát hiện lỗ hổng (recall)?**

### Hai Protocol Đánh giá Tách biệt (Cố định hàng rào chống lộ đề `D3` cho MỌI chế độ)
- **Hàng rào `D3` bắt buộc trên mọi mode:** Mọi thẻ lưu `provenance.lineage_sources` (kế thừa đầy đủ qua mọi lần `overwrite`/`merge` — không bao giờ xóa dấu nguồn). Trong đánh giá, mọi thẻ có **bất kỳ nguồn nào** dính tập `test/query` hoặc commit khác của chính repo đang chấm đều bị loại **trước khi** tìm kiếm/xếp hạng/xuất cạnh.

| Chế độ (`kb_mode`) | Đọc KB | Ghi KB | 5 cạnh `SkillDAG` | Cổng kiểm soát đề xuất (5 cổng bằng chứng + `env_match` cảnh báo/đẩy xuống + `provisional→verified` gắn `content_hash`) | Trả lời câu hỏi gì? |
|---|---|---|---|---|---|
| `off` | Không | Không | Không | Không | Mốc gốc không memory |
| `flat` | Có (cùng seed & budget) | Tùy protocol | Không (bỏ cạnh) | Không | Bản thân nội dung thẻ giúp được gì? |
| `graph-static` | Có (cùng seed & budget) | Không (`readonly=True`) | **Có** | Không | Cấu trúc 5 loại cạnh đóng góp gì? |
| `graph-evolve` | Có | **Có** (chỉ bước học) | **Có** | **Tắt** (ghi thô không cổng kiểm soát) | Tiến hóa thô không cổng kiểm soát tốt hay hại? |
| `graph-evolve-gated` | Có | **Có** (chỉ bước học) | **Có** | **Bật đủ** (toàn bộ cơ chế đề xuất) | Cơ chế kiểm soát bằng chứng + điều kiện có đáng giá không? |

1. **Protocol 1 — Đánh giá Chuyển giao (`Transfer Evaluation`):** Xây seed trên `train`, chọn tham số (`max_kb_calls`, `max_show_chars`, `soft-demote` vs `hard-drop`) trên `validation`; tới **`test`** thì **TẤT CẢ các chế độ đều đóng băng tuyệt đối (`readonly=True`, cùng `pinned_rev`, cùng ngân sách, cùng hàng rào `D3`)**. Tách 3 kịch bản: *(1) cùng repo các flow sau, (2) repo mới cùng hệ sinh thái, (3) repo mới khác ngôn ngữ nhưng cùng cơ chế lỗi*.
2. **Protocol 2 — Tiến hóa Trực tuyến (`Online Evolution`):** Công bố trước từng bước trong chuỗi là **`train/support`** (được ghi, chạy nhiều thứ tự đảo ngẫu nhiên) hay **`test/query`** (`readonly=True` trên `pinned_rev` ngay sau bước học, cấm ghi ngược, giữ nguyên `D3` trên mọi mode).
3. **Chỉ số báo cáo trung thực (không dùng số thẻ / số lần `show` làm bằng chứng thông minh):**
   - Số lỗ hổng riêng biệt xác nhận được (`Unique Confirmed Vulns` theo `utils/dedup.py`) dưới cùng ngân sách.
   - **Vulnerability Recall** (trên tập có ground-truth) + **Số ca Regression** (bản `off` tìm được nhưng bật KB lại sót) + **Retrieval Recall** (trên tập gán nhãn dùng log `pre_cut`/`post_cut`).
   - Build success rate, PoV success rate, thời gian & **Full Cost** (tính cả tiền gọi `evolve`, retry, verification).
   - Tổng hợp & tính khoảng bất định theo đơn vị độc lập (**repo / họ lỗ hổng**), không coi nhiều flow trong cùng 1 repo là các mẫu độc lập.

---
# PHẦN 3: CHI TIẾT TRIỂN KHAI ĐỢT 1 (KẾ THỪA MÃ NGUỒN BÀI BÁO, PATCH DIFF & MINH BẠCH I/O)

Phần này trình bày rõ **những mô-đun mã nguồn thật được kế thừa trực tiếp từ các kho GitHub chính thức của bài báo** (không tự viết mò từ con số 0), kèm **patch diff** đối chiếu trực tiếp với mã hiện có trong kho và **toàn bộ dữ liệu thực tế lúc chạy**.

## 3.0 Bảng Kế thừa Mã nguồn Trực tiếp từ Các Kho Chính thức của Bài báo

| Thành phần trong hệ thống của mình | Kho GitHub chính thức & tệp gốc đã đối chiếu | Đoạn mã / Cơ chế kế thừa trực tiếp | Phần ta cải tiến thêm cho miền bảo mật |
|---|---|---|---|
| **Đồ thị 5 cạnh, kiểm tra bất biến & Wikipedia `show`** (`tools/kb.py`) | **`Ericbai06/SkillDAG`** — `src/skilldag/graph.py` (L43–74, L126–140, L315–399, L651–744, L829–882) & `src/skilldag/cli.py` (L30–98) | `EDGE_TYPES`, `SYMMETRIC_EDGE_TYPES`, `WALKABLE_EDGE_TYPES`, `BACKBONE_EDGE_TYPES`, `NormalizedEdge`, `_backbone_reachable()`, `_assert_acyclic()`, `_assert_no_contradiction()`, `_collect_neighbors()` (BFS bỏ qua `conflicts_with`), `_collect_conflicts()` (1-hop prune), `_build_graph_context()` (`## Graph context`), `difflib.get_close_matches()` | Thêm tạo/ghi đè/gộp Node (SkillDAG chỉ sửa cạnh), thêm **xung đột bắc cầu** trên `depends_on`, **Scope Isolation** (`project:` vs `shared`), `content_hash` + `provisional→verified`, cảnh báo `[INCOMPLETE PREREQUISITE]` sống sót sau cắt |
| **Tìm kiếm Google BM25 tốc độ C & Snapshot nguyên tử `CURRENT`** (`tools/kb.py`) | **`zjunlp/SkillNet`** — `skillnet-ai/src/skillnet_ai/router/index.py` (L23–35, L56–78) | `publish()` (ghi staging snapshot bất biến + đổi con trỏ `CURRENT` bằng `os.replace`), `build_bm25()` + `search_bm25()` dùng **`sqlite3` FTS5 `bm25(skills)`** có sẵn trong Python stdlib (`?mode=ro` đọc đồng thời an toàn, mở rộng lên hàng trăm nghìn – triệu thẻ trong vài mili-giây) | Kết hợp lọc cứng `scope` & `D3 lineage`, **Soft Warning `[ENV MISMATCH]`** thay vì xóa oan thẻ `shared`, và Kahn topo-sort trên `specializes` |
| **Nén nhật ký chạy & Bộ trích xuất/lọc tri thức bảo mật** (`utils/evolve.py`) | **`zzjas/anypoc`** — `src/anypoc/core/trajectory_compress.py` (L349–482) & `src/anypoc/core/knowledge/{extraction.py, filters.py}` | `render_compressed_trajectory()` (nén log 50+ bước bash thành khung 1 dòng/bước `[3] bash: "cmake ..." -> Error (512c)`), cấu trúc prompt phân tách **sự thật tái sử dụng** khỏi **nhiễu crash log đặc thù của 1 lỗi** | Bỏ thư mục cứng `language_specific/c/cpp/rust` và bỏ chấm điểm cảm tính `-10..+10` của ANYPoC → thay bằng **1 đồ thị phẳng đa ngôn ngữ** + **cổng tiếp nhận theo bằng chứng thực thi thật** (`utils/poc.py` & binary SHA-256) |

---

## 3.1 Nhóm Hạ tầng Định danh Repo & Lưu trữ Xuyên Container (`run.sh`, `docker/sandbox.py`, `src/core.py`)

### Mục tiêu
1. Khắc phục lỗi định danh `host_repo` khi chạy repository cục bộ qua `run.sh`.
2. Đảm bảo thư mục `knowledge/memory/` được mount đọc/ghi xuyên suốt giữa máy chủ và các container mục tiêu.
3. Tính **định danh nguồn chuẩn hóa** (`repo_namespace`, `repo_key`, `initial_source_fingerprint`) trực tiếp từ `.git` của `/data` và truyền các cờ thực nghiệm (`--kb-mode`, `--kb-readonly`, `--kb-rev`, `--kb-split`).

### Patch Diff 1 — [run.sh](../run.sh#L115-L137)
```diff
@@ -120,6 +120,8 @@ DOCKER_ARGS=(
     -e PYTHONUNBUFFERED=1
     -e PYTHONDONTWRITEBYTECODE=1
     -e PYTHONPATH=/app
     -e "CONTAINER_NAME=$CONTAINER_NAME"
+    -e "REPO_NAME=$REPO_NAME"
+    -e "REPO_ORIGIN=$TARGET"
     -v "$ROOT_DIR:/app:rw"
     -v "$HOST_OUTPUTS:/outputs:rw"
 )
```

### Patch Diff 2 — [docker/sandbox.py](../docker/sandbox.py#L54-L109)
```diff
@@ -54,6 +54,10 @@ def init(repo_path=None, outputs_path="outputs"):
     root_dir = Path(__file__).resolve().parent.parent
     cfg_file = root_dir / "config" / "config.yml"
     if cfg_file.exists():
         volumes[str(cfg_file)] = {'bind': '/app/config/config.yml', 'mode': 'ro'}
+    mem_dir = root_dir / "knowledge" / "memory"
+    mem_dir.mkdir(parents=True, exist_ok=True)
+    volumes[str(mem_dir)] = {'bind': '/app/knowledge/memory', 'mode': 'rw'}
@@ -102,6 +106,8 @@ def init(repo_path=None, outputs_path="outputs"):
             environment={
                 "DEBIAN_FRONTEND": "noninteractive",
                 "CONTAINER_NAME": sandbox_name,
+                "REPO_NAME": repo_name,
+                "REPO_ORIGIN": str(repo_path or ""),
                 "PYTHONUNBUFFERED": "1",
                 "PYTHONDONTWRITEBYTECODE": "1",
                 "PYTHONPATH": "/app",
```

### Patch Diff 3 — [src/core.py](../src/core.py#L66-L190)
```diff
@@ -66,18 +66,40 @@ class Militech:
     def __init__(
         self,
         repo_path,
         outputs_path=None,
         config_path=None,
         provider_cls=None,
         branch=None,
         in_container=None,
+        kb_mode="graph-evolve-gated",
+        kb_readonly=False,
+        kb_rev=None,
+        kb_split="runtime",
+        kb_exclude_splits=None,
     ):
         self.in_container = Path("/.dockerenv").exists() if in_container is None else bool(in_container)
-        self.repo_label = _repo_name(repo_path)
+        env_repo_name = os.environ.get("REPO_NAME", "").strip()
+        raw_name = _repo_name(repo_path)
+        self.repo_label = env_repo_name if (raw_name == "host_repo" and env_repo_name) else raw_name
         self.repo = _prepare_repo(repo_path, branch=branch, in_container=self.in_container)
@@ -91,6 +113,18 @@ class Militech:
         self.state = State(self.outputs_path)
+        from tools.kb import resolve_repo_identity
+        self.repo_identity = resolve_repo_identity(
+            repo_dir=self.repo,
+            fallback_name=self.repo_label,
+            origin_hint=os.environ.get("REPO_ORIGIN", ""),
+        )
+        self.state.repo_identity = self.repo_identity
+        self.state.kb_config = {
+            "kb_mode": kb_mode,
+            "readonly": bool(kb_readonly),
+            "pinned_rev": kb_rev,
+            "split": kb_split,
+            "exclude_splits": list(kb_exclude_splits or []),
+        }
         self.log = setup_logger(log_file=self.state.cache_dir / "agents.log")
@@ -179,6 +213,11 @@ def main():
     parser = argparse.ArgumentParser(description="Militech")
     parser.add_argument("repo", help="Path or Git URL of target repository")
     parser.add_argument("--branch", default=None, help="Git branch/tag when cloning URL target")
+    parser.add_argument("--kb-mode", default="graph-evolve-gated",
+                        choices=["off", "flat", "graph-static", "graph-evolve", "graph-evolve-gated"])
+    parser.add_argument("--kb-readonly", action="store_true")
+    parser.add_argument("--kb-rev", default=None)
+    parser.add_argument("--kb-split", default="runtime")
     args = parser.parse_args()
```

### Đầu ra thực tế của `resolve_repo_identity()` (Minh bạch dữ liệu sinh ra)
```json
{
  "repo_name": "mini-httpd",
  "repo_namespace": "github.com/org/mini-httpd",
  "commit_sha": "8f3a2c19d7e0b4f1a234567890abcdef12345678",
  "short_sha": "8f3a2c1",
  "dirty": false,
  "initial_source_fingerprint": "sha256:9c1d4b8e...",
  "repo_key": "github.com/org/mini-httpd@8f3a2c19d7e0b4f1a234567890abcdef12345678"
}
```
*(Nếu working tree có file chỉnh sửa/untracked chưa commit, `repo_key` tự nối thêm `+dirty-<hash[:12]>`. Nếu thư mục không phải git repository, `repo_key` được cô lập theo phiên `local/<repo_name>@session-<run_id>` để tránh trùng lặp chéo.)*

---

## 3.2 Nâng cấp Bộ kiểm chứng Độc lập (`utils/poc.py`)

### Mục tiêu
Khắc phục 4 điểm chưa chính xác trong ngữ nghĩa kiểm chứng hiện tại của [utils/poc.py](../utils/poc.py):
1. Tách `repo_clean` mơ hồ thành 3 cờ trung thực: `git_status_ok`, `working_tree_clean`, `source_unchanged` (dùng canonical fingerprint phủ cả staged, unstaged, untracked, mode/symlink, submodule).
2. Kiểm tra `mode_supported` theo hợp đồng rõ: chạy thêm 1 probe `--mode __militech_invalid_mode__` phải thoát khác `0` (tránh script bỏ qua tham số `--mode` vẫn lọt).
3. Yêu cầu thực thi độc lập tối thiểu `repeat >= 2` lần cho `run_consistent` (không tự so sánh `attack_1` với chính nó khi `repeat=1`), và tách rõ **`attack_effect_observed`** (có crash/signal/sanitizer hoặc hiệu ứng khác biệt rõ so với `benign`, không tính 2 lần cùng timeout hay cùng lỗi setup là có hiệu ứng lỗ hổng).
4. Bổ sung `verifier_version`, `script_path`, `script_sha256`, `observed_source_fingerprint`, `target_artifacts` (`[{path, sha256}]`), và tùy chọn `--out <artifact.json>`.

### Patch Diff 4 — [utils/poc.py](../utils/poc.py#L32-L248)
```diff
@@ -32,19 +32,54 @@ CRASH_RE = re.compile(
-# Capture tracked git state of target repo before and after running PoV
-def _git_snap(repo: str) -> str:
-    p1 = subprocess.run(
-        ["git", "-C", repo, "status", "--porcelain", "--untracked-files=no"],
-        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
-    )
-    p2 = subprocess.run(
-        ["git", "-C", repo, "diff", "--no-ext-diff"],
-        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
-    )
-    return (p1.stdout or "") + "\n" + (p2.stdout or "")
+VERIFIER_VERSION = "poc-v2"
+
+def _sha256_file(path: str | Path) -> str | None:
+    p = Path(path)
+    if not p.is_file():
+        return None
+    h = hashlib.sha256()
+    with open(p, "rb") as f:
+        for chunk in iter(lambda: f.read(65536), b""):
+            h.update(chunk)
+    return h.hexdigest()
+
+# Canonical source snapshot: HEAD + staged/unstaged/untracked content+mode+symlink + submodules
+def _git_snap(repo: str) -> dict:
+    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
+                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
+    st = subprocess.run(["git", "-C", repo, "status", "--porcelain=v1", "-z", "--untracked-files=all"],
+                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
+    sub = subprocess.run(["git", "-C", repo, "submodule", "status"],
+                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
+    if head.returncode != 0 or st.returncode != 0:
+        return {"ok": False, "clean": False, "fingerprint": None}
+    h = hashlib.sha256()
+    h.update((head.stdout or "").strip().encode())
+    entries = [e for e in (st.stdout or b"").split(b"\x00") if e]
+    for raw in sorted(entries):
+        h.update(raw + b"\n")
+        rel = raw[3:].decode("utf-8", errors="surrogateescape")
+        fp = Path(repo) / rel
+        if fp.is_symlink():
+            h.update(f"L:{os.readlink(fp)}".encode("utf-8", errors="surrogateescape"))
+        elif fp.is_file():
+            h.update(f"F:{fp.stat().st_mode}:{_sha256_file(fp)}".encode())
+    h.update((sub.stdout or "").encode())
+    return {"ok": True, "clean": len(entries) == 0, "fingerprint": h.hexdigest()}
@@ -182,45 +217,76 @@ def verify(script: str, repo: str, repeat: int = 2, timeout: int = 30, target_pi
-def verify(script: str, repo: str, repeat: int = 2, timeout: int = 30, target_pid: int | None = None) -> dict:
+def verify(script: str, repo: str, repeat: int = 2, timeout: int = 30,
+           target_pid: int | None = None, target_paths: list[str] | None = None) -> dict:
     before = _git_snap(repo)
+    invalid_probe = _run_mode(script, "__militech_invalid_mode__", repo, min(timeout, 10), None)
     benign = _run_mode(script, "benign", repo, timeout, target_pid)
     attacks = [_run_mode(script, "attack", repo, timeout, target_pid) for _ in range(max(1, repeat))]
     after = _git_snap(repo)
@@ -203,24 +244,44 @@ def verify(...)
-    reproducible = (
+    if len(attacks) < 2:
+        run_consistent = False
+    else:
+        run_consistent = (
         attacks[0]["exit_code"] == a2["exit_code"]
         and attacks[0]["timed_out"] == a2["timed_out"]
         and bool(attacks[0]["crash"]) == bool(a2["crash"])
         and (a1_ev["execve"] - be["execve"]) == (a2_ev["execve"] - be["execve"])
         and (a1_ev["sensitive_opens"] - be["sensitive_opens"]) == (a2_ev["sensitive_opens"] - be["sensitive_opens"])
         and (a1_ev["connects"] - be["connects"]) == (a2_ev["connects"] - be["connects"])
         and (attacks[0]["output_tail"] != benign["output_tail"]) == (a2["output_tail"] != benign["output_tail"])
     )
+    has_os_delta = bool(delta["new_execve"] or delta["new_sensitive_opens"] or delta["new_connects"])
+    attack_effect_observed = (
+        not attacks[0]["timed_out"]
+        and (
+            bool(attacks[0]["crash"])
+            or has_os_delta
+            or (benign["exit_code"] == 0 and attacks[0]["exit_code"] != 0)
+            or (attacks[0]["output_tail"].strip() != benign["output_tail"].strip())
+        )
+    )
+    git_status_ok = bool(before["ok"] and after["ok"])
+    source_unchanged = git_status_ok and (before["fingerprint"] == after["fingerprint"])
+    working_tree_clean = git_status_ok and before["clean"] and after["clean"]
+    mode_supported = (
+        "unrecognized arguments: --mode" not in combined
+        and invalid_probe["exit_code"] != 0
+    )
+    target_artifacts = [
+        {"path": str(tp), "sha256": _sha256_file(tp)}
+        for tp in (target_paths or []) if Path(tp).is_file()
+    ]
     return {
+        "verifier_version": VERIFIER_VERSION,
+        "script_path": str(script),
+        "script_sha256": _sha256_file(script),
+        "observed_source_fingerprint": before["fingerprint"],
+        "target_artifacts": target_artifacts,
+        "git_status_ok": git_status_ok,
+        "working_tree_clean": working_tree_clean,
+        "source_unchanged": source_unchanged,
+        "repo_clean": source_unchanged,  # backward-compatible alias
         "mode_supported": mode_supported,
-        "reproducible": reproducible,
+        "run_consistent": run_consistent,
+        "attack_effect_observed": attack_effect_observed,
+        "reproducible": bool(run_consistent and attack_effect_observed),
         "benign": benign,
         "attack_1": attacks[0],
         "attack_2": a2,
         "delta": delta,
     }
```

### Đầu ra JSON thật khi `pov-verifier` chạy `python3 /app/utils/poc.py --script /outputs/pov/pov_001/script_001.py --repo /data --repeat 2`
```json
{
  "verifier_version": "poc-v2",
  "script_path": "/outputs/pov/pov_001/script_001.py",
  "script_sha256": "a1b2c3d4e5f6...",
  "observed_source_fingerprint": "9c1d4b8e...",
  "target_artifacts": [{"path": "/outputs/build/mini_httpd", "sha256": "77aa88bb..."}],
  "git_status_ok": true,
  "working_tree_clean": true,
  "source_unchanged": true,
  "mode_supported": true,
  "run_consistent": true,
  "attack_effect_observed": true,
  "reproducible": true,
  "benign": {"exit_code": 0, "timed_out": false, "elapsed_ms": 142.3, "crash": null, "output_tail": "HTTP 200 OK"},
  "attack_1": {"exit_code": 134, "timed_out": false, "elapsed_ms": 158.1, "crash": {"signal": "SIGABRT", "sanitizer": "ERROR: AddressSanitizer: heap-buffer-overflow"}, "output_tail": "..."},
  "attack_2": {"exit_code": 134, "timed_out": false, "elapsed_ms": 155.8, "crash": {"signal": "SIGABRT", "sanitizer": "ERROR: AddressSanitizer: heap-buffer-overflow"}, "output_tail": "..."},
  "delta": {"new_execve": [], "new_sensitive_opens": [], "new_connects": [], "target_pids": [412]}
}
```

---

## 3.3 Lõi Đồ thị Kinh nghiệm & Tìm kiếm Google/Wikipedia (`[NEW] tools/kb.py`)

### Kiến trúc lưu trữ trên ổ đĩa (Minh bạch 100% — mở trực tiếp bằng VSCode đọc được ngay)
```text
knowledge/memory/
├── .kb.lock                       # Khóa file tránh đua cập nhật khi chạy song song
├── CURRENT                        # Chứa đúng 1 dòng: "rev_000003" (nguồn sự thật duy nhất)
├── history.jsonl                  # Nhật ký append-only từng revision (phục hồi được từ manifest.json)
└── revs/
    ├── rev_000001/
    │   ├── manifest.json          # rev_id, parent_rev=null, op_type, graph_sha256, node_hashes
    │   ├── graph.json             # Toàn bộ metadata các Node + 5 loại cạnh SkillDAG
    │   ├── index.sqlite           # Chỉ mục SQLite FTS5 BM25 (kế thừa SkillNet router/index.py, đọc ?mode=ro)
    │   └── nodes/
    │       ├── exp_001.md         # Nội dung ngắn (trigger / procedure / expected_observation)
    │       └── exp_002.md
    ├── rev_000002/ ...            # Bất biến; undo về rev_000001 rồi ghi mới -> tạo rev_000003 (parent=rev_000001)
    └── rev_000003/ ...
```

### Các hàm cốt lõi trong [tools/kb.py](../tools/kb.py) (Thiết kế sạch, không phình thừa)
```python
# 1. Tính content_hash gắn chặt với toàn bộ mệnh đề & điều kiện áp dụng
def compute_content_hash(node: dict, body_md: str) -> str:
    payload = {
        "scope": node["scope"],
        "roles": sorted(node["roles"]),
        "trigger": node["trigger"],
        "requires": node["requires"],  # gồm cả env_match và when
        "procedure": node["procedure"],
        "expected_observation": node["expected_observation"],
        "body": body_md.strip(),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

# 2. Kiểm tra 4 bất biến đồ thị lúc commit VÀ lúc load
def validate_graph(nodes: dict, edges: list[dict]) -> None:
    # (a) Schema validation cứng cho requires.env_match (không âm thầm chuyển thành unknown)
    # (b) Acyclicity trên hợp (depends_on ∪ specializes) bằng nx.is_directed_acyclic_graph
    # (c) Non-contradiction trực tiếp + xung đột bắc cầu trên tập depends_on mở rộng:
    #     Nếu A depends_on* {B, C} và conflicts_with(B, C) -> raise ValueError
    # (d) Scope Isolation: project:X cấm nối sang project:Y; shared cấm depends_on sang project:*

# 3. Đánh giá điều kiện môi trường 3 trạng thái: match | conflict | unknown | unconstrained
def evaluate_env_match(env_match: dict, env_facts: dict) -> tuple[str, list[str]]:
    if not env_match:
        return "unconstrained", []
    # So từng khóa hợp lệ (vd. execution_env.os, execution_env.libc, build_env.manifests_any, build_env.extensions_any, target_env.arch)
    # Khóa chắc chắn lệch -> ("conflict", [lý do])
    # Thiếu dữ liệu quan sát -> ("unknown", [tên trường])
    # Khớp đủ -> ("match", [])

# 4. Tìm kiếm kiểu Google (BM25 + KHÔNG xóa oan tờ shared; chỉ ẩn cứng project khác & nguồn cấm D3)
def search_kb(query: str, ctx: KBContext, top_k: int = 10, max_chars: int = 2400) -> dict:
    # Bước 1 (Lọc cứng bắt buộc): loại project:<repo khác> và lọc D3 provenance.lineage_sources
    #         (loại thẻ có BẤT KỲ nguồn nào dính test/query hoặc commit khác của repo đang chấm)
    # Bước 2 (Dò chữ kiểu Google — BM25): chấm khớp từ khóa trên title + trigger + tags + procedure
    #         (từ hiếm như CWE-202, __asan_init, bv32 có IDF rất cao -> luôn đứng đầu)
    #         Không có thẻ nào khớp > 0 -> trả {"matches": [], "text": "No matches found."}
    # Bước 3 (Không xóa oan tờ shared lệch môi trường — Soft Warning + Demote):
    #         Tờ env_match == "conflict" KHÔNG bị xóa mà xếp sau nhóm match/unknown + gắn nhãn [ENV MISMATCH: ...]
    #         (hỗ trợ cờ strict_env_filter=True cho thí nghiệm đối chứng soft-demote vs hard-drop!)
    # Bước 4 (Nếu kb_mode != "flat"): trong tập ứng viên cùng bậc liên quan, áp dụng Kahn topo-sort
    #         trên specializes (S specializes G -> S luôn trước G; min-heap theo (tier, -bm25, id))
    # Bước 5: Ghi log pre_cut & post_cut; cắt theo top_k và max_chars.

# 5. Mở xem trang kiểu Wikipedia (tự kéo depends_on + hiện link + bảo toàn cảnh báo khi cắt)
def show_kb(node_id: str, ctx: KBContext, max_dep_depth: int = 2, max_chars: int = 3000) -> dict:
    # - Kiểm tra scope & D3 provenance trước khi xuất bất kỳ thông tin nào
    # - Mở rộng chuỗi depends_on (nếu kb_mode != "flat")
    # - Mọi dependency thiếu vì (conflict | scope/D3 | missing_id | max_dep_depth | max_chars | corrupt_snapshot)
    #   bắt buộc tạo dòng [INCOMPLETE PREREQUISITE: ...]
    # - Cấp ngân sách ký tự cho Header + Warnings + Conflict Warnings TRƯỚC, rồi mới tới Procedure;
    #   nếu max_chars quá nhỏ không chứa nổi cảnh báo bắt buộc -> trả lỗi ngắn, TỪ CHỐI xuất procedure dở dang!

# 6. Giao dịch ghi & Undo nguyên tử (revs/rev_NEW -> fsync -> os.replace CURRENT -> history.jsonl)
def apply_ops(ops: list[dict], mem_dir: Path, actor_meta: dict) -> dict:
    # - Giữ .kb.lock
    # - Chạy reconcile_recovery() nếu crash trước đó xảy ra sau os.replace CURRENT nhưng trước history.jsonl
    # - Áp ops: create | overwrite | merge | add_edge | remove_edge
    #   • overwrite/merge đổi content_hash -> TỰ ĐỘNG đặt confidence = "provisional"
    #   • overwrite/merge -> hợp nhất toàn bộ provenance.lineage_sources (chống rửa nguồn)
    #   • shared mới -> luôn bắt đầu confidence = "provisional"; chỉ lên "verified" khi có xác nhận
    #     từ repo_namespace độc lập khác khớp verified_content_hash
    # - Validate đủ 4 bất biến đồ thị
    # - Chọn new_rev = max(all revs on disk & history) + 1 (không bao giờ ghi đè sau undo!)
    # - Ghi revs/rev_NEW/{manifest.json, graph.json, nodes/*.md} + fsync -> os.replace(CURRENT.tmp, CURRENT)
```

### Cấu trúc file thật trên đĩa sau 1 lần `apply_ops` (`revs/rev_000001/graph.json`)
```json
{
  "schema_version": 2,
  "nodes": {
    "exp_001": {
      "id": "exp_001",
      "title": "CMake ASan build requires linker flags",
      "scope": "shared",
      "roles": ["repo-builder"],
      "confidence": "provisional",
      "attribution": "single_step_diff",
      "version": 1,
      "trigger": "CMake build with -fsanitize=address fails with undefined reference to __asan_init",
      "requires": {
        "env_match": {"execution_env.os": "linux", "build_env.manifests_any": ["CMakeLists.txt"]},
        "when": "Enabling AddressSanitizer in a CMake project on Linux"
      },
      "procedure": "Pass -fsanitize=address to CMAKE_C_FLAGS, CMAKE_CXX_FLAGS, CMAKE_EXE_LINKER_FLAGS, and CMAKE_SHARED_LINKER_FLAGS.",
      "expected_observation": "CMake configure and link step exit 0 and produce target binary.",
      "tags": ["cmake", "asan", "linker", "undefined reference", "__asan_init"],
      "content_hash": "e3b0c44298fc...",
      "evidence_refs": [
        {
          "repo_key": "github.com/org/libfoo@8f3a2c19d7e0...",
          "repo_namespace": "github.com/org/libfoo",
          "admission_type": "tool_error",
          "verified_content_hash": "e3b0c44298fc...",
          "claim_verified": "Build link step transitioned exit_code 1 -> 0 after adding EXE/SHARED linker flags; binary sha256 verified",
          "artifact_sha256": "77aa88bb..."
        }
      ],
      "provenance": {
        "lineage_sources": [
          {"repo_namespace": "github.com/org/libfoo", "repo_key": "github.com/org/libfoo@8f3a2c19d7e0...", "split": "train"}
        ]
      }
    }
  },
  "edges": []
}
```

---
## 3.4 Tích hợp vào `BaseAgent` — Action Đọc `kb`, Ngân sách & Nhật ký Cấu trúc (`agents/base.py`)

### Mục tiêu
1. Bổ sung action đọc `kb` trực tiếp qua cơ chế `extra_actions` của `BaseAgent` (chỉ có `search <query>` và `show <id>`, parse bằng grammar hẹp trong Python, không đi qua bash, không có quyền ghi/xóa).
2. Đầu phiên: **KHÔNG nhồi Mục lục `shared`**. Chỉ nối đúng **2–3 dòng** gồm danh sách 1–3 thẻ cục bộ `project:<repo_key>` (nếu có) và 1 câu hướng dẫn dùng `kb` (`search` / `show`, tối đa `max_kb_calls = 4` lượt, tổng ký tự `max_total_kb_chars`). Nếu `kb_mode == "off"` → không nối bất kỳ chữ nào.
3. Khống chế ngân sách theo từng invocation: **trừ lượt trước khi thực thi** (lỗi cú pháp/sai ID vẫn tính 1 lượt) và giới hạn tổng ký tự trả về.
4. Lưu nhật ký cấu trúc `self.trace_steps` kèm file log đầy đủ `/outputs/cache/traces/<run_id>/<agent>_step_<n>.log` và `log_sha256` để bước rút kinh nghiệm kiểm chứng dựa trên dữ liệu gốc, không dựa trên tóm tắt 500 ký tự.

### Patch Diff 5 — [agents/base.py](../agents/base.py#L13-L180)
```diff
@@ -13,12 +13,19 @@ from src.memory import Memory
 class BaseAgent:
-    extra_actions = ()
+    extra_actions = ("kb",)
 
     def __init__(self, name, sandbox=None, config_path=None, provider_cls=OpenAI):
         self.name = name
         self.sandbox = sandbox
         self.step = 0
         self.memory = Memory()
         self.messages = []
+        self.kb_ctx = None           # Do Coordinator truyền bằng object Python tin cậy
+        self.kb_calls = 0
+        self.kb_chars_used = 0
+        self.kb_telemetry = []
+        self.trace_steps = []
+        self.trace_dir = None
@@ -99,7 +106,48 @@ class BaseAgent:
+    def _inject_kb_hint(self):
+        if self.name == "coordinator" or not self.kb_ctx or self.kb_ctx.kb_mode == "off":
+            return
+        if not self.messages or self.messages[-1].get("role") != "user":
+            return
+        from tools.kb import build_session_hint
+        hint = build_session_hint(self.kb_ctx, max_chars=self.kb_ctx.max_index_chars)
+        if hint:
+            self.messages[-1]["content"] = self.messages[-1]["content"] + "\n\n" + hint
+            self.kb_chars_used += len(hint)
+
+    def _handle_kb_action(self, payload: str) -> tuple[int, str]:
+        if not self.kb_ctx or self.kb_ctx.kb_mode == "off":
+            return 1, "[KB DISABLED in current kb_mode]"
+        if self.kb_calls >= self.kb_ctx.max_kb_calls:
+            return 1, f"[KB BUDGET EXHAUSTED: {self.kb_calls}/{self.kb_ctx.max_kb_calls} calls used. Proceed with sandbox actions.]"
+        self.kb_calls += 1  # Tính lượt TRƯỚC khi thực thi (sai cú pháp/ID vẫn tiêu lượt)
+        rem_chars = max(0, self.kb_ctx.max_total_kb_chars - self.kb_chars_used)
+        from tools.kb import dispatch_kb_query
+        code, text, meta = dispatch_kb_query(
+            payload,
+            ctx=self.kb_ctx,
+            max_chars=min(self.kb_ctx.max_show_chars, rem_chars),
+        )
+        self.kb_chars_used += len(text)
+        self.kb_telemetry.append({"call": self.kb_calls, "query": payload[:120], **meta})
+        return code, f"{text}\n[KB budget: calls {self.kb_calls}/{self.kb_ctx.max_kb_calls}, chars {self.kb_chars_used}/{self.kb_ctx.max_total_kb_chars}]"
+
     # ReAct loop
     def loop(self, finish=None, default=False, action_handler=None):
+        self.kb_calls = 0
+        self.kb_chars_used = 0
+        self.kb_telemetry = []
+        self.trace_steps = []
+        self._inject_kb_hint()
         while not self.is_step_exceeded() and not self.is_cost_exceeded():
@@ -149,8 +197,11 @@ class BaseAgent:
                 self.log_action("bash", command)
                 code, output = self.execute(command)
+                self._record_trace(action="bash", cmd=command, exit_code=code, output=output)
 
                 # Log
                 self.log(thought=thought, action="bash", command=command, observation=output[:500])
@@ -167,6 +218,13 @@ class BaseAgent:
                 obs_text += self.check_exceeded()
                 self.messages.append({"role": "user", "content": obs_text})
+            elif action == "kb":
+                self.log_action("kb", command)
+                code, output = self._handle_kb_action(command)
+                self.log(thought=thought, action="kb", command=command, observation=output[:500])
+                obs_text = self.render(self.react_prompt, code=code, output=output)
+                obs_text += self.check_exceeded()
+                self.messages.append({"role": "user", "content": obs_text})
             elif action in self.extra_actions and action_handler:
```

### Chính xác văn bản mà AI đọc ở đầu phiên (Minh bạch 100%, không dùng dấu ngoặc đơn `()`)
- **Khi chưa có thẻ nào cho repo hiện tại, kho `shared` đang có 42 trang:**
  ```text
  ## Experience Knowledge Base
  Shared knowledge base currently contains 42 entries.
  If you hit a build, runtime, Z3, or exploit issue, you may query it with a `kb` block using `search <keywords>` or `show <id>`, up to 4 calls per session.
  ```
- **Khi chính repo `mini-httpd` đã có 1 thẻ cục bộ (`exp_011`) từ Flow 1:**
  ```text
  ## Experience Knowledge Base
  Project entries for this repository:
  - [exp_011] verified | Run mini_httpd locally on port 18080 for PoV testing
  Shared knowledge base currently contains 42 entries.
  Use a `kb` block with `search <keywords>` or `show <id>` to read details or search shared tips, up to 4 calls per session.
  ```

---

## 3.5 Giữ nguyên Vai trò `pov-verifier` Chạy `utils/poc.py` & Bắt Biên bản Thật (`agents/pov-verifier/pov-verifier.py`)

### Mục tiêu
- `pov-verifier` **vẫn là người trực tiếp gõ lệnh** `python3 /app/utils/poc.py --script ... --repo /data --repeat 2` (1 lần `benign` + 2 lần `attack`) trong bash.
- Lớp code Python của `PovVerifierAgent` **ghi đè nhẹ `execute()`**: khi phát hiện lệnh gọi trực tiếp `python3 /app/utils/poc.py ...` (không ghép `echo`/chuyển hướng/pipe giả mạo), code Python **bắt thẳng cục JSON thật từ `stdout` của lệnh đó**, kiểm tra hash `script_xxx.py` trên đĩa và lưu vào `self.verified_poc_artifact` trong bộ nhớ Python!
- Cổng `finish()` cho `CONFIRMED` yêu cầu `self.verified_poc_artifact` tồn tại với `source_unchanged == True`, `mode_supported == True`, `run_consistent == True`, `attack_effect_observed == True`, đồng thời vẫn giữ nguyên toàn bộ 7 chốt kiểm tra ngữ nghĩa (`threat_model`, `attack_effect`, `location_match`, `mechanism_match`, `target_effect`, `benign_control`, `reproducible`).

### Patch Diff 6 — [agents/pov-verifier/pov-verifier.py](../agents/pov-verifier/pov-verifier.py#L12-L115)
```diff
@@ -12,6 +12,24 @@ class PovVerifierAgent(BaseAgent):
     def __init__(self, sandbox=None, config_path=None, provider_cls=OpenAI):
         super().__init__(name="pov-verifier", sandbox=sandbox, config_path=config_path, provider_cls=provider_cls)
+        self.verified_poc_artifact = None
+
+    # Bắt trực tiếp JSON thật từ stdout khi pov-verifier chạy utils/poc.py (chặn lệnh ghép giả)
+    def execute(self, command, timeout=None):
+        code, output = super().execute(command, timeout=timeout)
+        cmd = str(command or "").strip()
+        is_direct_poc = (
+            re.match(r"^(?:python3|python)\s+(?:/app/)?utils/poc\.py\b", cmd)
+            and not re.search(r"[;|&`]|>>?|\becho\b|\bprintf\b|\bcat\b", cmd)
+        )
+        if is_direct_poc and code == 0:
+            parsed = self.extract_json(output)
+            if isinstance(parsed, dict) and parsed.get("verifier_version") == "poc-v2" and parsed.get("script_sha256"):
+                raw = json.dumps(parsed, sort_keys=True, ensure_ascii=False)
+                parsed["artifact_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
+                self.verified_poc_artifact = parsed
+        return code, output
@@ -52,6 +70,7 @@ class PovVerifierAgent(BaseAgent):
         self.memory.clear()
         self.step = 0
         self.cmd_history = []
+        self.verified_poc_artifact = None
@@ -83,8 +102,15 @@ class PovVerifierAgent(BaseAgent):
                     if dec == "CONFIRMED":
-                        if not any("utils/poc.py" in cmd and rc == 0 for cmd, rc in self.cmd_history):
+                        art = self.verified_poc_artifact
+                        if not art:
                             return False, None
+                        if not (
+                            art.get("source_unchanged") is True
+                            and art.get("mode_supported") is True
+                            and art.get("run_consistent") is True
+                            and art.get("attack_effect_observed") is True
+                        ):
+                            return False, None
+                        extracted["poc_artifact_sha256"] = art["artifact_sha256"]
```

---

## 3.6 Bộ Tiến hóa StackOverflow & Cổng Tiếp nhận Theo Loại Bằng chứng (`[NEW] utils/evolve.py`)

### Mục tiêu
1. Chạy **1 lượt LLM duy nhất (`temperature=0.0`, dùng chung model `coordinator` trong `config/config.yml`, ~3,500–4,500 token/lần)** gộp chung **AI Kiểm duyệt Bịt Mắt (*Blind Skeptic Critic*)** và **Rút/Cập nhật kinh nghiệm kiểu StackOverflow**.
2. **Bịt mắt lời tự khen (`THOUGHT`) & đóng gói vật chứng nén (`ANYPoC/trajectory_compress.py`):**
   - Mở phiên gọi LLM riêng (không chạm hay xóa lịch sử chat gốc của tác tử); chỉ truyền khung log nén các bước lỗi/thành công + vật chứng trơ trụi (`build.sh`, danh sách binary/SHA-256, hoặc `script_xxx.py` + `v_agent.verified_poc_artifact` bắt từ `stdout` thật của `utils/poc.py`) + danh sách thẻ liên quan hiện có trên đồ thị.
   - Bắt buộc LLM tự phản biện trước (`skeptic_review`: trích dẫn vật chứng thật + phân tích rủi ro giả/ăn may/gây hại + chốt `decision: "ACCEPT" | "UNSURE" | "REJECT"`) TRƯỚC mảng `ops`.
3. **Chốt kiểm tra bằng code TRƯỚC khi ghi vào `tools/kb.py`:**
   - Nếu `skeptic_review.decision != "ACCEPT"` hoặc thiếu trích dẫn vật chứng → **tự động chặn mọi thao tác tạo/nâng cấp `shared`** (vẫn cho phép thao tác `overwrite` thêm `Caveat` hoặc `retract` nếu phát hiện thẻ cũ gây hại).
   - Cổng `build` chỉ sinh thẻ ở mức `provisional` (`compiled_only`, không gán `verified` vội); cổng `runtime_harness` mở khi `benign` pass + `source_unchanged`; cổng `pov_confirmed` yêu cầu `verified_poc_artifact` hợp lệ từ `PovVerifierAgent`.
   - Tự từ chối mọi thẻ `shared` còn dính đường dẫn cục bộ (`/data/...`, `/outputs/build/<repo_binary>`, tên repo hiện tại).
   - Mọi lỗi trong `evolve.py` đều được `try/except` ghi log gọn, **không bao giờ làm gián đoạn pipeline săn lỗ hổng chính**.

### Chính xác Prompt & JSON trao đổi thật với LLM trong `utils/evolve.py`

**Đầu vào gửi LLM (1 lượt duy nhất):**
```text
Role: pov-generator | Phase outcome: CONFIRMED | Admission gates open: [runtime_harness, pov_confirmed]
Repo identity: github.com/org/mini-httpd@8f3a2c1 (namespace: github.com/org/mini-httpd)
Environment facts: execution_env={os: linux, arch: x86_64, libc: glibc}, build_env={manifests: [Makefile], extensions: [.c, .h]}, target_env={arch: x86_64, libc: glibc}
Verified evidence:
- poc_artifact: verifier_version=poc-v2, source_unchanged=true, mode_supported=true, benign_rc=0, run_consistent=true, attack_effect_observed=true, crash=AddressSanitizer: heap-buffer-overflow
- Key trace transitions:
  step 3 [rc=1]: python3 /app/tools/z3-solver.py spec_001.json -> UNSAT with type int for 32-bit wraparound
  step 5 [rc=0]: python3 /app/tools/z3-solver.py spec_001.json -> SAT after changing variable type to bv32
Existing related KB nodes:
- [exp_010] (shared, provisional, v1) Start HTTP daemon on isolated port and clean up via pkill

Rules:
- First fill `skeptic_review`: quote concrete evidence from the raw artifacts above, state any plausible reason the result or lesson could be false, incomplete, accidental, or harmful if reused, and set `decision` to ACCEPT, UNSURE, or REJECT.
- Only emit `shared` creation/corroboration in `ops` if `skeptic_review.decision` is ACCEPT with concrete evidence quotes; otherwise emit `ops: []` or only `caveat`/`retract` ops for misleading existing cards.
- Each card holds exactly ONE atomic claim with trigger, requires, procedure, expected_observation.
- Put generalizable patterns into scope="shared" with ZERO repo-specific paths; put repo-specific paths into scope="project".
```

**Đầu ra JSON thật mà LLM trả về (được code kiểm tra lại toàn bộ trước khi gọi `kb.apply_ops`):**
```json
{
  "skeptic_review": {
    "evidence_quote": "step 3 rc=1 UNSAT with int -> step 5 rc=0 SAT with bv32 | benign_rc=0, run_consistent=true, crash=AddressSanitizer: heap-buffer-overflow",
    "counter_argument": "Signed integers or trapping compilers behave differently from modular wraparound; requires.when must state fixed-width modular arithmetic.",
    "decision": "ACCEPT"
  },
  "ops": [
    {
      "action": "create",
      "scope": "shared",
      "roles": ["pov-generator"],
      "admission_type": "pov_confirmed",
      "attribution": "single_step_diff",
      "title": "Use bv32 or bv64 in z3-solver for fixed-width integer wraparound",
      "trigger": "CWE-190 integer overflow constraint returns UNSAT or wrong value when modeled as unbounded int in tools/z3-solver.py",
      "requires": {
        "env_match": {},
        "when": "Modeling 32-bit or 64-bit modular arithmetic overflow in C, C++, Go, or Rust"
      },
      "procedure": "Declare fixed-width variables as type bv32 or bv64 instead of int in the Z3 spec JSON, distinguishing signed vs unsigned comparisons before exporting solution_xxx.json.",
      "expected_observation": "tools/z3-solver.py returns SAT with wraparound attack value that triggers target overflow in --mode attack.",
      "tags": ["z3", "cwe-190", "integer-overflow", "bv32", "bv64", "wraparound"]
    },
    {
      "action": "create",
      "scope": "project",
      "roles": ["pov-generator", "pov-verifier"],
      "admission_type": "runtime_harness",
      "attribution": "direct_artifact",
      "title": "Run mini_httpd locally on port 18080 for PoV testing",
      "trigger": "Need live mini_httpd server process to send benign and attack HTTP requests",
      "requires": {
        "env_match": {"execution_env.os": "linux"},
        "when": "Testing PoV scripts against built mini_httpd binary in this repository commit"
      },
      "procedure": "Create /tmp/www and /tmp/test.conf, launch /outputs/build/mini_httpd -C /tmp/test.conf -p 18080 -d /tmp/www in background, wait for TCP port 18080, and stop with pkill after test.",
      "expected_observation": "Benign request receives HTTP 200 OK with exit code 0 and clean repository state.",
      "tags": ["mini-httpd", "http", "runtime", "server", "port"]
    }
  ]
}
```

---

## 3.7 Gắn Hook Gọn vào `CoordinatorAgent` (`agents/coordinator/coordinator.py`)

> **Lưu ý nguyên tắc kiến trúc:** `Coordinator` **không chạy `utils/poc.py` thay `pov-verifier`** và **không can thiệp vào lệnh bash của các tác tử chuyên môn**. `Coordinator` chỉ thực hiện đúng 3 việc điều phối: (1) chuẩn bị ngữ cảnh KB (`KBContext`) và thu thập/làm mới `env_facts` theo pha, (2) truyền ngữ cảnh đó khi khởi tạo tác tử, (3) kích hoạt `evolve_from_trace(...)` sau khi `_run_builder` hoặc `_run_dynamic_analysis` chốt kết quả (chỉ khi `kb_mode` cho phép ghi và `readonly == False`).

### Patch Diff 7 — [agents/coordinator/coordinator.py](../agents/coordinator/coordinator.py#L247-L558)
```diff
@@ -38,6 +38,9 @@ class CoordinatorAgent(BaseAgent):
         self.start_time = time.time()
+        self.kb_config = getattr(self.state, "kb_config", None) or {"kb_mode": "off", "readonly": True}
+        self.repo_identity = getattr(self.state, "repo_identity", None) or {}
+        self.env_facts = None
@@ -248,9 +251,14 @@ class CoordinatorAgent(BaseAgent):
     def _run_builder(self, task: str) -> str:
         from agents import RepoBuilderAgent
         agent = RepoBuilderAgent(sandbox=self.sandbox, config_path=self.config_path, provider_cls=self.provider_cls)
+        self.env_facts = self._refresh_env_facts(include_target=False)
+        agent.kb_ctx = self._make_kb_context(role="repo-builder")
+        agent.trace_dir = self.state.cache_dir / "traces"
         status_file = self.state.build_dir / "status.json"
         res = agent.run(...)
@@ -276,6 +284,12 @@ class CoordinatorAgent(BaseAgent):
                     except Exception:
                         pass
+        if not is_failed:
+            self.env_facts = self._refresh_env_facts(include_target=True)
+            self._maybe_evolve(
+                role="repo-builder", outcome="READY", trace_steps=agent.trace_steps,
+                evidence={"build_status": build_status, "env_facts": self.env_facts},
+            )
         return json.dumps(out, ensure_ascii=False)
@@ -466,8 +480,14 @@ class CoordinatorAgent(BaseAgent):
         g_agent = PovGeneratorAgent(sandbox=self.sandbox, config_path=self.config_path, provider_cls=self.provider_cls)
         v_agent = PovVerifierAgent(sandbox=self.sandbox, config_path=self.config_path, provider_cls=self.provider_cls)
+        self.env_facts = self._refresh_env_facts(include_target=True)
+        g_agent.kb_ctx = self._make_kb_context(role="pov-generator")
+        v_agent.kb_ctx = self._make_kb_context(role="pov-verifier")
+        g_agent.trace_dir = self.state.cache_dir / "traces"
+        v_agent.trace_dir = self.state.cache_dir / "traces"
@@ -527,6 +547,16 @@ class CoordinatorAgent(BaseAgent):
+            # Cổng Runtime/Harness: mở ngay khi pov-verifier chạy utils/poc.py có benign pass + source_unchanged
+            if v_agent.verified_poc_artifact and v_agent.verified_poc_artifact.get("benign", {}).get("exit_code") == 0:
+                self._maybe_evolve(
+                    role="pov-generator", outcome=decision, trace_steps=g_agent.trace_steps,
+                    evidence={"poc_artifact": v_agent.verified_poc_artifact, "hypothesis": hypothesis, "decision": decision},
+                )
             if decision in ("CONFIRMED", "UNCONFIRMED"):
+                if decision == "CONFIRMED" and v_agent.verified_poc_artifact:
+                    self._maybe_evolve(
+                        role="pov-generator", outcome="CONFIRMED",
+                        trace_steps=g_agent.trace_steps + v_agent.trace_steps,
+                        evidence={"poc_artifact": v_agent.verified_poc_artifact, "hypothesis": hypothesis, "verdict": verdict},
+                    )
```

---

## 3.8 Kế hoạch Kiểm thử Tự động (Đợt 1 — Không tốn phí API)

Hai bộ kiểm thử độc lập sẽ được viết và chạy pass 100% trước khi thử nghiệm trên Docker:

1. **[NEW] `tests/test_kb_graph.py` — Kiểm thử Lõi Đồ thị & Lưu trữ Nguyên tử:**
   - Kiểm tra đủ 5 cạnh `SkillDAG` và 4 bất biến: tạo chu trình trên `depends_on ∪ specializes` → lỗi; nối `conflicts_with` cùng cạnh dương hoặc xung đột bắc cầu `A→B, A→C, B⊥C` → lỗi; nối cạnh xuyên `project:A → project:B` hay `shared → project:*` → lỗi.
   - Kiểm tra `content_hash`: sửa `procedure` hoặc nới `requires.env_match` đều đổi hash và **tự hạ `verified → provisional`**; thăng hạng `shared` chỉ cho phép khi có xác nhận từ `repo_namespace` độc lập khác.
   - Kiểm tra Google Search (BM25): `search "CWE-202 exploit"` đẩy đúng tờ `CWE-202` lên đầu; tờ `shared` lệch môi trường **không bị xóa oan** mà xếp xuống dưới kèm `[ENV MISMATCH]` (và kiểm cả chế độ `strict_env_filter=True`); `search` không khớp trả `No matches`.
   - Kiểm tra Wikipedia `show`: kéo `depends_on`, hiện link `specializes`/`composes_with`/`conflicts_with`; khi dependency bị thiếu vì độ sâu/độ dài/lỗi thì `[INCOMPLETE PREREQUISITE]` **sống sót sau cắt**, nếu `max_show_chars` quá nhỏ thì **từ chối xuất `procedure` dở dang**.
   - Kiểm tra **Crash Recovery & Concurrency:** mô phỏng crash trước `os.replace(CURRENT)`, crash sau `os.replace` trước append `history.jsonl` → phục hồi đồng bộ từ `manifest.json`; `undo` từ rev 6 về rev 5 rồi ghi mới → sinh `rev_000007` với `parent_rev=rev_000005` và giữ nguyên `rev_000006`; luồng đọc song song khi đang ghi không bao giờ đọc phải trạng thái dở dang.
   - Kiểm tra **D3 Transitive Lineage:** thẻ A có nguồn `test` → `overwrite`/`merge` sang thẻ B → B kế thừa nguồn `test` và bị loại trước mọi bước xếp hạng/xuất cạnh trên cả 5 chế độ.

2. **[NEW] `tests/test_kb_evolution.py` — Kiểm thử Tích hợp Agent, `utils/poc.py` & `evolve.py`:**
   - Kiểm tra `utils/poc.py` semantics: phân biệt `git_status_ok` / `working_tree_clean` / `source_unchanged`; script bỏ qua `--mode` bị bắt qua probe `--mode __militech_invalid_mode__`; `repeat=1` trả `run_consistent=False`; 2 lần cùng timeout trả `attack_effect_observed=False`.
   - Kiểm tra `PovVerifierAgent.execute`: bắt đúng JSON thật từ lệnh `python3 /app/utils/poc.py ...`, từ chối lệnh ghép `echo '{"verifier_version":"poc-v2"}'`.
   - Kiểm tra `BaseAgent`: đầu phiên chỉ chèn dòng nhắc gọn (không nhồi Mục lục `shared`), action `kb` tính lượt trước thực thi, chặn lượt thứ 5 (`max_kb_calls=4`), tôn trọng `max_total_kb_chars`, và lưu `trace_steps` kèm `log_path` + `log_sha256`.
   - Kiểm tra `evolve.py`: cổng `runtime_harness` kích hoạt khi `benign` pass dù `attack` chưa nổ; chặn đường dẫn `/data/...` lọt vào `shared`; ca mơ hồ (`ops: []`) không ghi rác; chạy lại toàn bộ regression tests Phase 1 & Phase 2 hiện có.

---

## 3.9 Tóm tắt Lộ trình Thực thi Sau Khi Duyệt

1. Cập nhật [docs/README.md](../docs/README.md) đồng bộ toàn bộ thông số chính xác (sửa 3 diễn giải quá tay + đưa 2 Protocol NCKH vào).
2. Triển khai tuần tự từng file Đợt 1 theo đúng 7 Patch Diff trên (`utils/poc.py` → `tools/kb.py` → `run.sh`/`docker/sandbox.py`/`src/core.py` → `agents/base.py` → `agents/pov-verifier/pov-verifier.py` → `utils/evolve.py` → `agents/coordinator/coordinator.py`).
3. Viết và chạy pass 100% `tests/test_kb_graph.py`, `tests/test_kb_evolution.py`, cùng regression Phase 1 & Phase 2.
4. Thực hiện smoke test thực tế trên Docker (2 repo/flow) để kiểm tra chất lượng thẻ sinh ra trước khi mở công tắc Đợt 2 (`repo-retriever`, `vuln-analyzer`, `vuln-debator`).
