# Nghiên cứu Sơ đồ Tri thức Tự tiến hóa & Chưng cất Log Thành Kinh nghiệm cho Hệ Đa Tác tử (2025–2026)

Tài liệu này tổng hợp và phân tích chuyên sâu **8 công trình SOTA mới nhất (2025–2026)** (toàn bộ PDF đã tải về trong thư mục `docs/`) theo hai trụ cột cốt lõi:
1. **Nhóm 1 — Sơ đồ Tri thức & Ký ức Đồ thị Tự tiến hóa (Graph-Based Agentic Memory & Skill Graphs):** *A-MEM*, *G-Memory*, *SkillNet*, *SkillDAG*.
2. **Nhóm 2 — Chưng cất Log Thành công/Thất bại thành Kinh nghiệm & Skill Tái sử dụng (Trajectory Distillation & Self-Evolving Skills):** *ReasoningBank*, *EvoSkill*, *Trace2Skill*, *ANYPoC*.

Từ các phát hiện định lượng và khoảng trống nghiên cứu của 8 công trình này, **Phần III** đề xuất một kiến trúc gọn, **đa ngôn ngữ hoàn toàn** ("nhạc nào cũng nhảy", không chia thư mục cứng theo ngôn ngữ), **đứng trực tiếp trên 5 loại cạnh của `SkillDAG`** kết hợp cơ chế **Ghi đè / Tách nhánh kiểu StackOverflow** và **Luật "Chỉ Mở Đường, Cấm Đóng Cửa" — Không Chấm Điểm Bằng Code**, giúp hệ đa tác tử săn lỗ hổng (`repo-builder`, `repo-retriever`, `vuln-analyzer`, `vuln-debator`, `pov-generator`, `pov-verifier`) **càng chạy nhiều càng khôn hơn mà không làm bỏ sót Zero-day**.

---

## Phần I. Phân tích Chi tiết 8 Công trình Nghiên cứu (2025–2026)

### 1. *A-MEM: Agentic Memory for LLM Agents*
*(Xu et al., Rutgers Univ. & AIOS Foundation — `arXiv:2502.12110v11`, 10/2025 | [PDF](./A-MEM%20-%20Agentic%20Memory%20for%20LLM%20Agents%20%282502.12110%29.pdf))*

#### 1.1 Họ làm gì & Kiến trúc
Thay vì lưu log phẳng hoặc RAG cố định, **A-MEM** mô phỏng phương pháp **Zettelkasten** để agent tự tổ chức mạng lưới ký ức động $M = \{m_1, \dots, m_N\}$:

```
Tương tác mới (c_n, t_n)
   ──► [1. Note Construction]: LLM sinh atomic note m_n = {c_n, t_n, Keywords K_n, Tags G_n, Context X_n, Embedding e_n}
   ──► [2. Link Generation]:   Tìm top-k láng giềng gần nhất (cosine trên e_n) ──► LLM quyết định nối cạnh L_n
   ──► [3. Memory Evolution]:  Với mỗi láng giềng m_j cũ, LLM xét lại và CẬP NHẬT NGƯỢC (context, tags, keywords) -> m_j*
```

- Embedding gộp toàn bộ ngữ cảnh: $e_i = f_{\text{enc}}(\text{concat}(c_i, K_i, G_i, X_i))$ dùng `all-minilm-l6-v2`.
- Mỗi node có thể thuộc nhiều "hộp khái niệm" (conceptual boxes) qua tập liên kết `L_i` (không có nhãn cạnh).

#### 1.2 Số liệu Thực nghiệm & Ablation Cốt lõi
- **LoCoMo (Table 1 — F1 trên 6 backbone):**
  - *GPT-4o-mini:* A-MEM đạt hạng trung bình **1.2** (vs `2.4` của LoCoMo/MemGPT); Temporal F1 **`45.85`** (vs MemGPT `25.52`, LoCoMo `18.41`), Multi-Hop **`27.02`**, Single-Hop **`44.65`**, nhưng thua LoCoMo ở Adversarial (`50.03` vs `69.23`).
  - *Model mở cỡ nhỏ (Qwen2.5-1.5B/3B, Llama-3.2-1B/3B):* A-MEM đạt **Rank 1.0 tuyệt đối trên cả 5 hạng mục** (vd. Qwen2.5-1.5B Temporal `24.32` vs MemoryBank `4.46`).
- **Hiệu năng token & mở rộng (Table 1, Table 4):** Chỉ dùng **`1,200–2,520` token/truy vấn** (giảm **`85%–93%`** so với `~16,910` của LoCoMo/MemGPT), chi phí `< \$0.0003`/thao tác ký ức; truy xuất vector đạt **`3.70 µs`** ở quy mô **1 triệu node** (1.46 GB RAM).
- **Ablation (Table 3, GPT-4o-mini F1):**
  - Bỏ *Memory Evolution* (`w/o ME`): Temporal tụt **`-14.61`** (`45.85 → 31.24`), Multi-Hop tụt **`-5.67`**.
  - Bỏ cả *Link Generation + Evolution* (`w/o LG & ME`): Single-Hop sập **`-31.37`**, Adversarial sập **`-34.71`**, Multi-Hop sập **`-17.37`**.
- **Tham số $k$ (Sec 4.5, Table 8):** Tăng quá `k=40` bắt đầu bão hòa/giảm (Adversarial `50.03 → 47.76` ở `k=50`).

#### 1.3 Research Gaps & Giới hạn
- **Tác giả nêu (Sec 6):** Chất lượng liên kết phụ thuộc mạnh vào năng lực LLM nền; mới chỉ hỗ trợ văn bản thuần.
- **Lỗ hổng khi áp vào hệ đa tác tử bảo mật:**
  1. **Cạnh không có kiểu (untyped links):** Không phân biệt được *phụ thuộc tiên quyết* (`depends_on`), *xung đột* (`conflicts_with`) hay *khắc phục lỗi* (`solved_by`).
  2. **Rủi ro làm hỏng ký ức cũ khi tiến hóa ngược:** Cho LLM tự do viết đè `context`/`tags` của node cũ mà không có kiểm chứng thực thi hoặc log rollback dễ làm sai lệch cờ biên dịch / bằng chứng lỗi thật.
  3. **Không có khái niệm vai trò đa tác tử & tín hiệu OS thật** (`exit_code`, stack trace, verdict).

#### 1.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **Cấu trúc Atomic Node đa diện** (`raw_evidence + timestamp + keywords + tags + 1-sentence summary -> embedding`): giúp tìm kiếm ký ức chính xác hơn hẳn embedding log thô.
- **Tiến hóa ngược có kiểm soát:** Khi phát hiện nguyên nhân gốc mới (vd. `pov-verifier` bác bỏ giả thuyết), cập nhật ngữ cảnh các node liên quan — nhưng **giữ bất biến phần bằng chứng gốc** và có log rollback.

---

### 2. *G-Memory: Tracing Hierarchical Memory for Multi-Agent Systems*
*(Zhang et al., NUS, Tongji, UCLA, NTU — `arXiv:2506.07398v2`, 06/2025 | [PDF](./G-Memory%20-%20Tracing%20Hierarchical%20Memory%20for%20Multi-Agent%20Systems%20%282506.07398%29.pdf))*

#### 2.1 Họ làm gì & Kiến trúc
Thiết kế riêng cho **Hệ Đa Tác tử (MAS)** theo lý thuyết ký ức tổ chức, tổ chức bộ nhớ thành **Đồ thị Phân cấp 3 Tầng** gắn được vào mọi framework MAS (AutoGen, DyLAN, MacNet):

```
[Tầng 3: Insight Graph G_insight]     Node: (bài học tổng quát κ_k, tập query hỗ trợ Ω_k); siêu cạnh (ι_m, ι_n, q_j)
           ▲ (Duyệt ngược lên lấy bài học cấp cao)
           │
[Tầng 2: Query Graph G_query]         Node: (nhiệm vụ Q_i, trạng thái Ψ_i ∈ {Resolved, Failed}, đồ thị tương tác)
           │ (Mở rộng 1-hop láng giềng ──► LLM lọc top-M & rút gọn nhiễu)
           ▼ (Duyệt xuôi xuống lấy vết tương tác chi tiết)
[Tầng 1: Interaction Graph G_inter]   Node: (tác tử nói A_i, thông điệp m_i); cạnh có hướng truyền tin/gợi ý
           │
           ▼ [Role-Conditioned Projection Φ(I_S, G_inter; Role_i, Q)] ──► Giao góc nhìn riêng cho từng Agent!
```

- **Truy xuất 2 chiều:** Embed query (`all-MiniLM-L6-v2`) lấy top-$k$ ($k \in \{1, 2\}$) trên `G_query` → mở rộng đúng **1-hop** → đi **lên** `G_insight` gom bài học tổng quát và đi **xuôi** `G_inter` qua bộ lọc **Graph Sparsifier `S_LLM`** (xóa các bước no-op vô ích, cấm bịa bước không có trong log) → chiếu qua hàm $\Phi$ để **cắt may riêng theo vai trò `Role_i`** của từng agent.
- **Chưng cất đối chứng:** Kết hợp 2 chế độ trích bài học: (a) **so sánh trực tiếp ca thất bại vs ca thành công** (`learn_lessons_compare`) và (b) **gom mẫu từ nhiều ca thành công** (`all_succ`), kèm bước `merge_rules` gộp luật trùng lặp.

#### 2.2 Số liệu Thực nghiệm & Ablation Cốt lõi
- **5 benchmark (ALFWorld, SciWorld, PDDL, HotpotQA, FEVER) × 3 MAS × 3 LLM (Tables 1–3):**
  - *Qwen-2.5-14B (Table 3):* AutoGen đạt avg **`61.54`** (`+10.71` so với No-mem `50.83`; HotpotQA **`+10.12%`**, SciWorld **`+13.78%`**); MacNet đạt **`+20.89%`** trên ALFWorld (`58.21 → 79.10`).
  - *GPT-4o-mini (Table 1):* AutoGen **`57.18`** (`+8.91`), DyLAN **`50.88`** (`+7.76`), MacNet **`51.95`** (`+9.94`).
  - **Cảnh báo bộ nhớ ngây thơ làm hại MAS:** Trên DyLAN (GPT-4o-mini), ChatDev-M làm **giảm `-4.89%`**; trên AutoGen+PDDL (Qwen-7B), Voyager làm **giảm `-4.17%`**.
- **Chi phí token (Sec 5.3):** Trên PDDL+AutoGen, G-Memory tăng `+10.32%` với `+1.4M` token, hiệu quả hơn hẳn MetaGPT-M (`+4.07%` nhưng tốn `+2.2M` token).
- **Ablation 2 tầng (Fig. 4c, Qwen-2.5-14B trên PDDL/FEVER):**
  - Bỏ *Insight Graph* (chỉ giữ tương tác chi tiết): giảm **`-4.47%`** (AutoGen) / **`-3.82%`** (DyLAN).
  - Bỏ *Interaction Graph* (chỉ giữ bài học tổng quát): giảm **`-3.95%`** (AutoGen) / **`-3.39%`** (DyLAN).
  - *Phát hiện quan trọng:* Bài toán quy trình (PDDL) cần vết tương tác chi tiết nhiều hơn, còn bài toán tri thức (FEVER) cần bài học tổng quát nhiều hơn → **phải có cả 2 tầng!**
- **Độ nhạy tham số (Fig. 4a–b):** Mở rộng **1-hop** là tối ưu (2-hop làm PDDL tụt `55.24 → 49.79`); **`k ∈ {1, 2}`** tối ưu (`k=5` làm ALFWorld tụt **`-7.71%`**).

#### 2.3 Research Gaps & Giới hạn
- **Tác giả nêu (Sec 6):** Mới đánh giá 3 miền; cảnh báo LLM bị lỗi có thể khuếch đại suy luận sai qua ký ức nếu thiếu kiểm định liên tục.
- **Lỗ hổng với hệ bảo mật của mình:**
  1. **Chỉ đẩy ký ức 1 lần lúc bắt đầu (`onset-only`):** Không hỗ trợ truy vấn động giữa chừng khi `repo-builder` đột ngột đụng lỗi linker hoặc `pov-generator` gặp lỗi biên dịch mới.
  2. **Nguy cơ đầu độc tập hỗ trợ $\Omega_k$:** Công thức Eq. 11 cộng cả query thất bại (`Failed`) vào $\Omega_k$ của insight đã dùng mà không có suy giảm trọng số tin cậy.
  3. **Trạng thái nhị phân toàn phiên $\Psi$:** Chưa tách kết quả theo từng giai đoạn (vd. `repo-builder` thành công ASan nhưng `pov-generator` thất bại).

#### 2.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **Phân cấp 3 tầng** (*Bài học tổng quát ↔ Nhiệm vụ/Bối cảnh ↔ Vết lệnh đã rút gọn no-op*) với **giới hạn cứng 1-hop và $k$ nhỏ (`1–3`)**.
- **Chiếu ký ức theo vai trò $\Phi(\cdot; \text{Role}_i)$:** `repo-builder` chỉ thấy kinh nghiệm build/sanitizer, `vuln-analyzer` chỉ thấy cảnh báo chống FP, `pov-generator` chỉ thấy mẹo kích hoạt/Z3.
- **Bộ lọc rút gọn log cấm bịa (`S_LLM`)** + **chưng cất đối chứng Thất bại vs Thành công**.

---

### 3. *ReasoningBank: Scaling Agent Self-Evolving with Reasoning Memory*
*(Ouyang et al., Google Cloud AI Research & UIUC — `arXiv:2509.25140v2`, 03/2026 | [PDF](./ReasoningBank%20-%20Scaling%20Agent%20Self-Evolving%20with%20Reasoning%20Memory%20%282509.25140%29.pdf))*

#### 3.1 Họ làm gì & Kiến trúc
Tập trung giải bài toán **học trực tuyến lúc test (streaming test-time learning)** không có nhãn đáp án, và chứng minh **học từ cả thất bại lẫn thành công** kết hợp **MaTTS (Memory-aware Test-Time Scaling)** tạo vòng lặp cộng hưởng hai chiều:

```
Truy vấn mới q ──► [Embed query -> Top-k=1 cosine] ──► Bơm memory {title, description, content}
                         (Yêu cầu agent tự biện luận xem mục ký ức có áp dụng được không trước khi hành động)
                                                           │
                                                           ▼ [Agent chạy ReAct / hoặc MaTTS chạy k nhánh song song]
[Kho ReasoningBank JSON] ◄── [Chưng cất 2 nhánh (≤3 mục/log, cấm ghi tên web/chuỗi cụ thể)]
                                • Nhánh Thành công: rút chiến lược tổng quát đã kiểm chứng
                                • Nhánh Thất bại:   rút bẫy phản thực tế & hàng rào phòng tránh (guardrails)
                                • MaTTS Song song:  đưa CẢ k nhánh vào 1 prompt tự đối chiếu (self-contrast) tìm điểm khác biệt nhân quả!
```

#### 3.2 Số liệu Thực nghiệm & Ablation Cốt lõi
- **WebArena (Table 1, 684 tác vụ):**
  - *Gemini-2.5-flash:* No Memory `40.5%` (`9.7` bước) → AWM `44.1%` → **ReasoningBank `48.8%`** (`+8.3 pp`, `8.3` bước) → **+MaTTS (`k=5`) `51.8%`** (`7.9` bước).
  - *Gemini-2.5-pro:* `46.7% → 53.9% → 56.3%` (`8.8 → 7.1` bước).
  - *Claude-3.7-sonnet:* `41.7% → 46.3% → 48.8%`.
- **SWE-Bench-Verified (Table 2, 500 tác vụ coding bash-only — rất gần miền của mình!):**
  - *Gemini-2.5-flash:* `34.2% (30.3 bước)` → **`38.8% (27.5 bước)`** (`+4.6 pp`, `-2.8` bước).
  - *Gemini-2.5-pro:* `54.0% (21.1 bước)` → **`57.4% (19.8 bước)`** (`+3.4 pp`, `-1.3` bước). *(Lưu ý: AWM không chạy nổi trên SWE-Bench vì bash tự do không có workflow cố định!)*
- **Ablation — Thành công đơn thuần vs Thành công + Thất bại (Fig. 7, WebArena-Shopping):**
  - AWM khi thêm log thất bại bị **tụt hiệu năng** (`44.4% → 42.2%`).
  - **ReasoningBank tăng thêm `+3.2 pp`** (`46.5% → 49.7%`, so với No-Memory `39.0%`).
- **Ablation — Sụp đổ khi tăng `k` ở truy xuất phẳng (Fig. 13):** `k=1` đạt đỉnh **`49.7%`**, nhưng `k=2` tụt `46.0%`, `k=3` tụt `45.5%`, **`k=4` tụt xuống `44.4%`** do nhiễu & mâu thuẫn giữa các mục nhớ!
- **Chi phí rất thấp (Table 5):** Tổng token/tác vụ chỉ tăng **`+4.3%`** (`50,847 → 53,055` token) đổi lấy **`+20.5%`** tỷ lệ thành công tương đối.
- **Độ chính xác LLM-as-a-Judge (Fig. 8):** Judge chỉ đúng **`72.7%`** (nếu có ground-truth 100%, SR tăng thêm lên **`52.4%`** so với `49.7%`).

#### 3.3 Research Gaps & Giới hạn
- **Tác giả nêu (App D–E):** Lưu trữ chỉ **append-only** (không gộp, không cập nhật, không quên/cắt tỉa); truy xuất cosine phẳng; phụ thuộc LLM-as-a-Judge (`72.7%` accuracy).
- **Lỗ hổng với hệ bảo mật của mình:** Không có đồ thị phân tầng hay phân vai; khi số repo tăng, kho append-only sẽ phình to và gây xung đột (`k>1` đã giảm SR ngay!). Ngoài ra hệ thống của mình **đã có ground-truth thực thi thật** (`exit_code`, `z3`, `utils/poc.py`), không cần chịu nhiễu `27.3%` của LLM-as-a-Judge!

#### 3.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **Chưng cất 2 nhánh đối xứng** (*Thành công → chiến lược*, *Thất bại → hàng rào phòng tránh*), giới hạn chặt `≤3` mục/lượt và luật **khử từ vựng đặc thù** (cấm hardcode tên dự án/biến cục bộ vào luật chung).
- **Tự đối chiếu song song kiểu MaTTS:** Khi `pov-generator` chạy thử 2–3 attempt (hoặc `repo-builder` thử nhiều lệnh build thất bại rồi mới có 1 lệnh thắng), đưa **cả vết thất bại lẫn vết thành công vào chung 1 lần chưng cất** để tách đúng nguyên nhân nhân quả.
- **Luật tự biện luận trước khi dùng ký ức:** Nhắc agent tự đánh giá nhanh mục nhớ truy xuất có khớp bối cảnh hiện tại hay không rồi mới làm theo.

---

### 4. *EvoSkill: Automated Skill Discovery for Multi-Agent Systems*
*(Alzubi et al., Sentient Labs & Virginia Tech — COLM 2026, `arXiv:2603.02766v2`, 12/2026 | [PDF](./EvoSkill%20-%20Automated%20Skill%20Discovery%20for%20Multi-Agent%20Systems%20%282603.02766%29.pdf))*

#### 4.1 Họ làm gì & Kiến trúc
Đóng gói kinh nghiệm thành **thư mục Skill có thể thực thi** (3 lớp *progressive disclosure*: YAML frontmatter → `SKILL.md` → `scripts/*.py` chạy ngoài ngữ cảnh) và tiến hóa trên **cây nhánh Git có biên giới Pareto (`K=3`)**:

```
[1. Executor Agent A] chạy batch bài tập ──► Gom các ca THẤT BẠI (score < τ)
   ──► [2. Skill Proposer P]: Đọc log lỗi + kho skill hiện tại + LỊCH SỬ BỊ LOẠI (H)
                              ──► Đề xuất {action: create | edit, target_skill, justification}
   ──► [3. Skill Generator S]: Viết & kiểm thử thư mục skills/<name>/ trên 1 Git branch mới
   ──► [4. Validation Gate]: Chấm trên tập kiểm định V ──► Chỉ giữ vào Frontier (K=3) nếu điểm > min(Frontier);
                              nếu trượt -> XÓA branch nhưng GHI LẠI LÝ DO VÀO LỊCH SỬ H!
```

#### 4.2 Số liệu Thực nghiệm & Ablation Cốt lõi
- **Claude Executors (Fig. 1, §3.2):**
  - *SealQA (Sonnet 4.5):* `24.1% → 39.8%` (**`+15.7 pp`**).
  - *OfficeQA (Opus 4.6):* `62.5% → 73.9%` (**`+11.4 pp`**).
- **So sánh Tiến hóa Skill vs Tiến hóa System Prompt (Table 3, 3 lần chạy, Opus 4.6):**
  - *OfficeQA:* Base `61.5±1.0` → System Prompt `62.7±0.7` → **EvoSkill `71.2±2.5` (`+9.7 pp`)**.
  - *SealQA:* Base `25.8±0.8` → System Prompt `26.4±1.4` → **EvoSkill `38.9±0.5` (`+13.1 pp`)**.
- **Chuyển giao Zero-shot (§3.6):** Skill `search-persistence-protocol` học trên SealQA đem nguyên sang BrowseComp tăng **`+5.3 pp`** (`43.5% → 48.8%`).
- **Gộp kho Skill giữa nhiều lần chạy (Table 2, OfficeQA):** Học 10% tập train tăng `+5.2 pp`, nhưng **gộp các skill tốt nhất từ nhiều lần chạy độc lập** lên tới **`+7.5 pp`** (`60.6% → 68.1%`).
- **CẢNH BÁO CHÍ MẠNG — Sụt giảm chéo Model (Table 1 & Table 5):**
  - Gemini Flash-Lite tụt **`-4.9 pp`** trên LiveCodeBench (`73.3 → 68.4`).
  - Skill tiến hóa trên Kimi K2.5 đem sang chạy trên Claude Sonnet 4.5 làm **sập từ `24.1%` xuống `8.4%` (`-15.7 pp`!)** vì skill bị overfit theo thói quen của model sinh ra nó.

#### 4.3 Research Gaps & Giới hạn
- **Tác giả nêu (§6):** Phần lớn mới chạy 1 lần do tốn chi phí; hiệu quả không đều giữa các model và dễ suy giảm khi đổi executor.
- **Lỗ hổng với hệ bảo mật của mình:**
  1. **Bắt buộc có tập kiểm định ngoại tuyến có nhãn (`V`)** để chấm từng đề xuất → bất khả thi khi săn Zero-day trực tuyến trên repo mới chưa từng có đáp án.
  2. **Chỉ học từ thất bại** → bỏ phí toàn bộ chuỗi build/khai thác thành công ngay lượt đầu.
  3. **Tuần tự chậm** (bị Trace2Skill vượt xa về cả tốc độ lẫn độ chính xác ở Fig. 7) và phụ thuộc model thầy cực mạnh (Opus 4.6).

#### 4.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **Lịch sử đề xuất bị loại (`Rejection History H`):** Lưu lại những luật/cách sửa đã từng thất bại hoặc bị loại để hệ thống **không bao giờ đề xuất lặp lại vết xe đổ**.
- **Kỷ luật `Edit-before-Create` + quản lý phiên bản/rollback sạch** (tránh đẻ hàng trăm file/node trùng lặp).
- **Tách kịch bản thực thi (`scripts/`) ra khỏi văn bản hướng dẫn** để tiết kiệm context window.

---

### 5. *SkillNet: Create, Evaluate, and Connect AI Skills*
*(Liang et al., Zhejiang Univ., Alibaba, NUS, NTU — `arXiv:2603.04448v3`, 08/2026 | [PDF](./SkillNet%20-%20Create%20Evaluate%20and%20Connect%20AI%20Skills%20%282603.04448%29.pdf))*

#### 5.1 Họ làm gì & Kiến trúc
Xây dựng hạ tầng tri thức quy mô lớn (**500,000+ skill đã lọc**) tổ chức theo **Ontology 3 lớp** + bộ đánh giá 5 chiều + bộ định tuyến **SkillNet-Fabric**:

```
[Ontology 3 Lớp]: (1) Taxonomy (10 danh mục + tags)
                  (2) Typed Skill Relation Graph: depend_on | compose_with | belong_to | similar_to
                  (3) Skill Packages (SKILL.md + scripts + Skill Contract gắn số dòng nguồn)

[SkillNet-Fabric Route-Time (2 Pha)]:
  Pha 1 (Localization): Hybrid BM25 + BGE-M3 (RRF) ──► Mở rộng đồ thị tối đa depth 2 ──► Chiếu ra Task-Specific Wiki W_q
  Pha 2 (Exploration):  Explorer LLM đọc Index ──► Contract Cards ──► Chỉ mở full source của ≤K skill cần thiết
```

- **Đánh giá 5 chiều (Sec 3.4):** `Safety`, `Completeness`, `Executability` (chạy thử trong sandbox thật), `Maintainability`, `Cost-awareness` — kiểm định với 3 tiến sĩ CS đạt **`MAE < 0.03`**, **`QWK > 0.90`**.
- **SkillNet-Gym (App C.1):** Trích cặp `pre-scenario` / `post-scenario` của từng skill rồi ghép nối `post → pre` thành cạnh `compose_with` có hướng.

#### 5.2 Số liệu Thực nghiệm & Ablation Cốt lõi
- **ALFWorld / WebShop / ScienceWorld (Table 1, 4 LLMs):** Tăng **`+40%` phần thưởng trung bình**, giảm **`-30%` số bước** so với ReAct (vd. Gemini 2.5 Pro ALFWorld `60.0 → 91.4`, WebShop `31.7 → 53.0`; DeepSeek V3.2 ALFWorld `66.4 → 80.6`).
- **SkillNet-Fabric (Tables 5–7):**
  - *SkillRouter Hard (79,141 skills):* Recall@10 **`74.80%`** / FullCoverage **`60.00%`** (vs BM25 `30.00%` / `20.00%`).
  - *SkillsBench (87 tasks):* GPT-5.6 Terra đạt **`66.67%`** (vượt cả Golden skills `60.66%` và No-skill `46.26%`).
  - **Ablation thành phần Wiki (Table 7, Bradley–Terry score, Full = `65.51`):**
    - Bỏ *Graph Expansion*: **`-11.36`** (`54.15`)
    - Bỏ *Relation Evidence*: **`-12.46`** (`53.05`)
    - Bỏ *Contract Cards*: **`-15.71`** (`49.80`)
    - Bỏ *Complete Sources*: **`-17.39`** (`48.12`)
- **PHÁT HIỆN ĐẮT GIÁ NHẤT — Phân loại Lỗi khi Skill LÀM HẠI Agent (Sec 5.9, Fig. 8–9):**
  - **59.6% Thiên lệch Tri thức (*Knowledge Bias*):** sai tham số (`21.3%`), chỉ nhầm công cụ (`19.1%`), chọn sai input (`8.5%`), **rò rỉ đường dẫn workspace cũ (`6.4%`)**, cạn ngân sách (`4.3%`).
  - **40.4% Ghi đè Chỉ dẫn (*Instruction Override*):** trôi định dạng output (`25.5%`), bỏ sót tiền xử lý (`12.8%`), mang nhầm template cũ (`2.1%`).
  - **Phân hóa theo miền (Fig. 9a):** Miền có quy trình rõ tăng vọt (`+50.0 pp` Geospatial, `+33.3 pp` Info Extraction), **nhưng miền suy luận mở bị GIẢM điểm** (Academic Research **`-6.2 pp`**, Business Compliance **`-4.2 pp`**)!

#### 5.3 Research Gaps & Giới hạn
- **Tác giả nêu (Sec 10):** Đánh giá `Safety` chưa chặn được 100% skill bị đầu độc/đối kháng; kho skill thiếu tri thức chuyên biệt nội bộ.
- **Lỗ hổng với hệ bảo mật của mình:** Đồ thị **tĩnh ngoại tuyến** (không tự cập nhật từ lỗi chạy bash trực tiếp và thiếu cạnh `conflicts_with`); chi phí routing Explorer rất nặng (`27.8K` đến `200K–800K` token/task trên kho lớn); và **nhồi skill quy trình cứng vào `vuln-analyzer` (suy luận mở) có nguy cơ làm giảm độ chính xác y như Fig. 9a!**

#### 5.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **Hybrid BM25 + Dense (RRF):** Cực kỳ quan trọng cho bảo mật vì **BM25 bắt chính xác mã lỗi compiler, tên cờ `-fsanitize=address`, tên hàm, mã CWE** mà embedding vector hay làm nhòe.
- **Contract Card gọn + Lazy Load** (`Capability`, `When to use`, `Inputs`, `Outputs`) thay vì nạp toàn bộ văn bản (chứng minh trị giá `+15.71` điểm BT ở Table 7).
- **Chặn rò rỉ đường dẫn (`Workspace-Scope Leakage`) & trôi schema (`Output-Format Drift`)** + tách rõ: chỉ đưa quy trình cho tác vụ thủ tục (`repo-builder`, `pov-generator`), còn `vuln-analyzer` chỉ nhận **cảnh báo chống FP** chứ không ép khuôn cứng.

---

### 6. *Trace2Skill: Distill Trajectory-Local Lessons into Transferable Agent Skills*
*(Ni et al., ETH Zürich, PKU & Alibaba Qwen — `arXiv:2603.25158v5`, 06/2026 | [PDF](./Trace2Skill%20-%20Distill%20Trajectory-Local%20Lessons%20into%20Transferable%20Agent%20Skills%20%282603.25158%29.pdf))*

#### 6.1 Họ làm gì & Kiến trúc
Giải quyết tận gốc bệnh **lệch theo thứ tự chạy (order-dependent overfitting)** và **chẩn đoán sai nguyên nhân lỗi** của các hệ tiến hóa tuần tự bằng quy trình 3 pha song song:

```
Pha 1 (Rollout song song): Chạy agent thu tập log T = T+ (thành công) ∪ T- (thất bại) kèm file kết quả sinh ra
Pha 2 (Phân tích Bất đối xứng song song, tới W=128 luồng):
   • Error Analyst A- (CHẠY VÒNG LẶP REACT CÓ TOOL!): Đọc log + kiểm tra file thật + PHẢI THỬ SỬA TỐI THIỂU
     để kiểm chứng đúng nguyên nhân gốc (không chứng minh được nguyên nhân -> LOẠI BỎ!) -> xuất patch P-
   • Success Analyst A+ (1 lượt Thinking): Rút mẫu thành công tổng quát -> xuất patch P+
Pha 3 (Gộp cây phân cấp, B_merge=32):
   • Gộp theo 6 luật + Prevalent Pattern Bias: mẫu lặp lại ở nhiều patch -> thăng hạng thành SoP cốt lõi (SKILL.md);
     ngách hiếm -> chuyển sang file phụ trợ (references/*.md) kèm liên kết nguyên tử + kiểm tra diff tự động!
```

#### 6.2 Số liệu Thực nghiệm & Ablation Cốt lõi
- **SpreadsheetBench + OOD Table QA (Table 1):**
  - *Deepening (+Combined, 122B):* tăng **`+9.65`** điểm trung bình so với skill `xlsx` do kỹ sư Anthropic viết tay (Vrf `48.33% → 69.83%`, **`+21.50 pp`**).
  - *Chuyển giao chéo kích thước model:* Skill do model nhỏ **`Qwen3.5-35B`** tự rút từ log của nó đem sang cho model lớn **`Qwen3.5-122B`** tăng tới **`+57.65 pp`** trên WikiTQ!
  - *Chuyển giao chéo họ model (Fig. 3):* Giúp **GPT-5.5-high** nhảy từ `32.5%` (No Skill) / `52.0%` (Human) lên **`83.5%`**, **Gemma-4-31B** từ `41.2%` lên **`60.5%`**.
- **ĐỐI ĐẦU TRỰC TIẾP VỚI CÁC ĐỐI THỦ (Tables 4–5, Fig. 7):**
  - *Song song vs Tuần tự (Table 4):* Gộp song song đạt **`65.83%`** trong **`~3 phút`** vs sửa tuần tự `Seq-B=1` chỉ **`61.83%`** mà tốn **`~60 phút` (chậm hơn 20×!)**.
  - *Vs ReasoningBank trên CÙNG tập log (Table 5):* Trace2Skill `+Combined` đạt **`69.83%`** vs ReasoningBank **`56.00%`** (`+13.83 pp`!).
  - *Vs EvoSkill & Anthropic `skill-creator` (Fig. 7, Table 14):* Trace2Skill **`69.8%`** vs EvoSkill React `59.5%` / EvoSkill Claude Code `33.5%` / `skill-creator` (Opus 4.6) `23.33%` (thậm chí làm tụt so với gốc `29.00%`!).
- **BẰNG CHỨNG VỀ PHÂN TÍCH LOG LỖI (§C.1, Fig. 4, Table 12):**
  - Kiểm toán 33 ca lỗi có thông báo parse error: LLM đọc log 1 lượt (`+Error LLM`) **quy lỗi nhầm cho parse error tới `57%`** trong nhóm ca này, trong khi **Agentic Error Analyst `A^-` (có tool kiểm tra artifact thật)** giảm tỷ lệ quy lỗi parse error xuống **`14%`** — kéo điểm ID Vrf từ `27.17%` lên **`49.00%`** (`+21.83 pp`)! *(Lưu ý: `57%` vs `14%` là tỷ lệ quy lỗi cho parse error trong nhóm 33 ca có thông báo parse error, không phải tỷ lệ sai chung của mọi lần đọc log.)*

#### 6.3 Research Gaps & Giới hạn
- **Tác giả nêu (p. 9):** Gộp mặc định áp dụng mọi patch chưa có bộ lọc tổ hợp tối ưu (Bayesian Optimization giúp tăng thêm `+4.0 pp` nhưng quá đắt để chạy thực tế).
- **Lỗ hổng với hệ bảo mật của mình:** Chưng cất **theo lô ngoại tuyến (offline batch)** và cần đáp án chuẩn để `A^-` xác minh bản sửa; kết quả chỉ là **1 thư mục `SKILL.md` nguyên khối nạp cứng vào system prompt** — không mở rộng được cho hàng chục ngôn ngữ, build system và nhiều vai trò agent khác nhau.

#### 6.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **Phân tích lỗi có kiểm chứng (`Execution-Grounded Error Analysis`):** Không dựa vào 1 lượt LLM đọc log suông không kiểm tra vật chứng; đối chiếu trên artifact/lệnh thực thi thật và tách phiên kiểm duyệt phản biện.
- **Thiên vị mẫu lặp lại (*Prevalent Pattern Bias*) + Gộp phân cấp định kỳ:** Kinh nghiệm xuất hiện độc lập trên nhiều repo khác nhau mới được thăng hạng thành luật cốt lõi; kinh nghiệm chỉ xuất hiện 1 lần ở 1 repo giữ ở mức phụ trợ cục bộ.

---

### 7. *ANYPoC — Self-Evolving Knowledge Base (§IV-D)*
*(Zhao et al., UIUC — `arXiv:2604.11950v2`, 07/2026 | [PDF](./AnyPoC%20-%20Universal%20Proof-of-Concept%20Test%20Generation%20for%20Scalable%20LLM-Based%20Bug%20Detection%20%282604.11950%29.pdf))*

#### 7.1 Họ làm gì & Kiến trúc (§IV-D, Fig. 6)
Công trình **duy nhất trong 8 bài áp dụng trực tiếp Kho Tri thức Tự tiến hóa cho Agent Bảo mật / Build & PoC** trên 12 hệ thống cực lớn (Chromium 23M LoC, Firefox 18.9M LoC, LLVM, OpenSSL, Redis, SQLite…):

```
[Kho KB dạng thư mục Markdown]:
  ├── Shared/command_line_tools/        (Dùng chung mọi repo: gdb, addr2line, sanitizer...)
  └── Project/<repo>/
        ├── build/                      (Cờ build, debug build, sanitizer)
        ├── internal_tools/             (Headless runner, daemon...)
        ├── test_frameworks/            (Mochitest, pytest, fuzz harness...)
        ├── code/                       (Cấu trúc code cốt lõi hay tái sử dụng)
        └── poc_formats/                (Định dạng PoC hợp lệ của dự án)

Mỗi file .md có 4 thuộc tính: {Nội dung, Keywords, Điểm hữu ích [-10..+10] (lưu đủ lịch sử), Version}

[Vòng tiến hóa trực tuyến]:
  PoC Generator (nhận KB Snapshot top-rated -> đọc theo nhu cầu -> bắt buộc chấm điểm rate_knowledge)
     ──► Sau MỌI lượt (cả thành công lẫn thất bại):
  [Knowledge Extractor] (nhận mục lục index ngắn của log + tool đọc từng bước theo nhu cầu)
     ──► Đề xuất tạo mới / cập nhật version
  [Knowledge Filter] (kiểm 2 tiêu chí: Tính tái sử dụng & Đúng danh mục; sai -> trả feedback sửa hoặc hủy!)
```

#### 7.2 Số liệu Thực nghiệm & Ablation Cốt lõi (Table VII & §V-D — 96 báo cáo lỗi thật)
- **Tăng PoC thành công:** `w/o KB: 56` → **`w/ KB: 65 (+16%↑)`**; số ca giải độc quyền tăng **4 lần** (`3 → 12`).
- **Giảm chi phí ròng (đã tính cả phí chạy Extractor + Filter!):** `\$5.02` → **`\$4.67 (-7%↓)`**.
- **Hiệu quả sử dụng công cụ (trên 53 ca cùng giải được):**
  - Tổng Tool Calls: `55.2 → 44.1` (**`-20%`**)
  - Số lệnh `bash`: `32.7 → 21.9` (**`-33%`**)
  - Đọc lặp lại cùng file: `3.6 → 1.8` (**`-49%`**)
- **Động lực tự tiến hóa:** Tích lũy `340` mục tri thức, được truy cập `808` lượt (`2.4` mục/PoV), điểm trung vị `7.0/10`; qua **`135` lần tự cập nhật version**, **mỗi lần cập nhật làm điểm hữu ích trung bình tăng thêm `+0.30`**. Top-5 mục được dùng nhiều nhất đều xoay quanh **cài sanitizer, công cụ debug và test framework**.

#### 7.3 Research Gaps & Giới hạn
- **Tác giả nêu (§VI):** Ablation KB chỉ đo trên 96 ca dương tính (tắt Analyzer), chưa đo tác động của KB lên việc lọc báo cáo sai.
- **Lỗ hổng với hệ của mình:**
  1. **KB bị cô lập chỉ cho `PoC Generator`:** `repo-builder`, `vuln-analyzer` và `pov-verifier` không đọc/ghi KB → mất hẳn luồng học chéo giữa các pha.
  2. **Không gắn điểm đánh giá với phán quyết độc lập của `Evidence Checker`:** Nếu Generator bịa PoC giả (reward hacking), nó vẫn có thể tự chấm điểm cao cho mẹo sai và Extractor vẫn nạp mẹo đó vào KB!
  3. **Cấu trúc thư mục phẳng không có đồ thị quan hệ & tự cắt tỉa:** Không biểu diễn được `depends_on` / `conflicts_with` giữa cờ build – sanitizer – harness và không có cơ chế tự loại bỏ mục bị đánh giá âm lâu ngày.

#### 7.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **Phân vùng 2 tầng *Shared (liên repo)* vs *Project (nội bộ repo)*** và 5–6 danh mục đúng miền bảo mật (`build`, `cli_tools`, `harness`, `code_invariants`, `poc_formats`).
- **Đọc log lười theo chỉ mục (*Index-Based Lazy Trajectory Inspection*):** Chỉ đưa mục lục bước chạy gọn cho Extractor kèm tool đọc sâu bước lỗi khi cần — xử lý mượt phiên 50+ bước bash mà không tràn context.
- **Cổng lọc nạp (*Filter Gate*)** + **cập nhật version tại chỗ** (chứng minh nâng chất lượng `+0.30`/version), nhưng thay điểm tự chấm cảm tính bằng **kết quả kiểm chứng độc lập của `pov-verifier` / `repo-builder`**.

---

### 8. *SkillDAG: Self-Evolving Typed Skill Graphs for LLM Skill Selection at Scale*
*(Bai et al., Fudan Univ., NUS & A*STAR — `arXiv:2606.03056v5`, 11/2026 | [PDF](./SkillDAG%20-%20Self-Evolving%20Typed%20Skill%20Graphs%20for%20LLM%20Skill%20Selection%20at%20Scale%20%282606.03056%29.pdf))*

#### 8.1 Họ làm gì & Kiến trúc
Thay vì giấu đồ thị trong bộ truy xuất đóng hộp, **SkillDAG** phơi bày **Đồ thị Skill có Kiểu cạnh `G=(V, E, τ)`** trực tiếp thành giao diện truy vấn 3 kênh & cập nhật trực tuyến có 3 bất biến cấu trúc:

```
[5 Loại cạnh có ngữ nghĩa rõ ràng]:
  • depends_on(A, B)    (có hướng, bắc cầu, KHÔNG CHU TRÌNH): A bắt buộc cần tiền điều kiện B
  • specializes(D, A)   (có hướng, bắc cầu, KHÔNG CHU TRÌNH): ưu tiên D chuyên biệt hơn A tổng quát
  • composes_with(A, B) (đối xứng): dùng chung hiệu quả hơn dùng lẻ
  • similar_to(A, B)    (đối xứng): tương đương chức năng (chọn 1 cho gọn context)
  • conflicts_with(A,B) (đối xứng, CHỈ PHÁT HIỆN ONLINE!): dùng chung làm hỏng -> KHÔNG duyệt qua, chỉ trả làm tín hiệu CẮT TỈA 1-hop!

[Cold-Start Dual-View Embedding]:
  • e_self(v):  mô tả bản thân skill làm gì
  • e_needs(v): HyDE mô tả skill CẦN tiền điều kiện gì -> nối cầu vượt miền (vd. PoV ASan *needs* Build ASan)!

[Giao diện truy vấn 3 kênh tách biệt `search(q, K=5, D=2)` + `show(id)`]:
  1. matches   (top-K cosine trên e_self)
  2. neighbors (BFS 2 chiều tới độ sâu D trên 4 cạnh dương, giữ rõ đường đi & loại cạnh)
  3. conflicts (đúng 1-hop `conflicts_with` dính vào matches -> cảnh báo né xung đột)

[Tiến hóa trực tuyến 2 bước]: `propose-edge` (xem trước) ──► `edit-edge` (commit kèm reason, task_id, timestamp)
  Kiểm cứng 3 BẤT BIẾN: (1) Acyclicity trên xương sống, (2) Non-contradiction (cấm vừa conflict vừa dương), (3) Append-only Rollback log!
```

#### 8.2 Số liệu Thực nghiệm & Ablation Cốt lõi
- **SkillsBench (Table 1, quy mô 1,000 skill) & ALFWorld:**
  - *MiniMax-M2.7:* SkillsBench **`27.3%`** (vs GoS `18.7%` **`+8.6 pp`**, Vector `10.4%`); Ret@5 **`78.2%`** (vs Vector `10.8%`!). ALFWorld **`67.1%`** (vs GoS `52.9%` **`+14.3 pp`**).
  - *gpt-5.2-codex:* SkillsBench **`36.8%`** (vs GoS `34.4%`, Vector `21.5%`); Ret@1 **`70.1%`** (vs GoS `50.6%`).
- **Mở rộng quy mô 10× (Fig. 3b, 200 → 2,000 skill):** SkillDAG giữ Ret@5 phẳng **`78.2% → 74.7%`** (`-3.5 pp`), trong khi GoS (PPR) tụt xuống `60.9%` (Ret@1 chỉ còn `42.5%` vs SkillDAG `58.6%`).
- **Ablation tiến hóa trực tuyến (Fig. 4a, ALFWorld):** Flat Vector `62.14%` → Frozen Graph `63.57%` (`+1.43 pp`) → **SkillDAG + Online Edits `67.14%`** (**`+5.00 pp`**).
- **Bảo toàn đơn điệu (Table 2, §4.3, 316 truy vấn):** Sau khi thêm `+27` cạnh trực tuyến (`2,359 → 2,386`), Mean GT/query tăng `1.915 → 1.984` và **`0` truy vấn bị mất skill đúng** *(lưu ý: tác giả nêu rõ kết quả này đo trên hợp kết quả truy xuất **không cắt ngưỡng**, không phải bảo đảm cho ngân sách context bị cắt top-K)*.
- **CẢNH BÁO CHI PHÍ & VÒNG LẶP TÌM KIẾM (Table 4 & App B):**
  - Dùng giao diện tự do `search` làm số input token tăng **`2.43×`** (`21.05M` vs `8.65M` của GoS).
  - Trong `46` ca thất bại ở ALFWorld, có tới **`32/46` ca (`69.6%`) bị kẹt vòng lặp gọi `search` liên tục mà không chịu hành động!**

#### 8.3 Research Gaps & Giới hạn
- **Tác giả nêu (Sec 5):** Commit sau 1 lần quan sát đơn lẻ chưa có ngưỡng tin cậy thống kê → ổn định dài hạn là câu hỏi mở.
- **Lỗ hổng với hệ bảo mật của mình:**
  1. **Chỉ tiến hóa cạnh, KHÔNG tạo/sửa node:** Khi `repo-builder` phát hiện mẹo build mới hay `pov-generator` tìm ra mẫu khai thác mới, SkillDAG không tạo node mới được.
  2. **Cạnh nhị phân không trọng số & đơn tác tử:** Không phân biệt được kinh nghiệm tình cờ 1 lần vs mẫu đã thắng 10 lần trên bash/verifier thật; không phân tách góc nhìn theo vai trò agent.
  3. **Bẫy vòng lặp `search` (`32/46` ca lỗi):** Phải chặn ngân sách gọi truy vấn (hoặc ưu tiên đẩy chủ động `Pre-Run` + `On-Error` thay vì để LLM tự gọi `search` không giới hạn!).

#### 8.4 Kỹ thuật Kế thừa ("Đứng trên vai")
- **5 kiểu cạnh rõ nghĩa (đặc biệt `depends_on` và `conflicts_with` chỉ sinh từ thực thi online!)** — cực chuẩn cho xung đột thực tế như `-fsanitize=address` xung đột `-fsanitize=memory` hay phiên bản thư viện/Python.
- **Dual-view (`e_self` + `e_needs`)** nối cầu liên pha (vd. kinh nghiệm PoV ASan *cần* kinh nghiệm build ASan của `repo-builder`).
- **3 Bất biến cứng lúc ghi đồ thị** (Phi chu trình, Không tự mâu thuẫn, Log append-only có rollback) + **tách 3 kênh kết quả (`matches` / `neighbors` / `conflicts`)**.

---

## Phần II. Bảng Đối chiếu 8 Bài báo & 8 Khoảng trống Nghiên cứu

| Bài báo (Năm) | Cấu trúc Tri thức | Học từ Thất bại? | Cập nhật Trực tuyến? | Đa tác tử? | Điểm yếu lớn nhất cho Hệ Săn Lỗi Đa Tác tử |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **A-MEM** *(2025)* | Ghi chú nối dây không nhãn | Không rõ | Có (sửa node cũ) | Không | Không biết dây nào cần làm trước / kỵ nhau; tự sửa ghi chú cũ thiếu Undo dễ hỏng bằng chứng |
| **G-Memory** *(2025)* | Đồ thị 3 tầng (Bài học/Nhiệm vụ/Log) | Có (đối chứng) | Có | **Có** | Chỉ đưa kinh nghiệm **1 lần lúc đầu**; đang chạy vấp lỗi không tra tiếp được |
| **ReasoningBank** *(2026)* | Danh sách phẳng `{tiêu đề, nội dung}` | **Có** (`+3.2 pp`) | Có (chỉ nhét thêm) | Không | Không gộp/không xóa cái cũ; lấy `>1` mục bị đá nhau tụt điểm (`49.7% → 44.4%`); tự chấm sai `27.3%` |
| **EvoSkill** *(2026)* | Thư mục `SKILL.md` + `scripts/` | Chỉ thất bại | Không (offline) | 3-agent | Cần **bộ đề thi có sẵn đáp án** mới chấm được; skill học từ model này sang model khác sập `-15.7 pp` |
| **SkillNet** *(2026)* | Kho 500K skill + 4 loại mũi tên | Offline | Không (tĩnh) | Không | Đồ thị tĩnh; thiếu mũi tên kỵ nhau; **ép quy trình cứng làm tụt suy luận mở `-6.2 pp`**; rò rỉ đường dẫn cũ `6.4%` |
| **Trace2Skill** *(2026)* | 1 thư mục `SKILL.md` + `references/` | **Có** (có tool) | Không (batch) | Không | Gom chung 1 file lớn dễ tràn context; cần đáp án chuẩn offline; chỉ đọc log suông đoán sai `57%` |
| **ANYPoC** *(2026)* | Thư mục `.md` Shared + Project | **Có** (cả 2) | **Có** | Chỉ Generator | Chỉ cho mỗi `PoC Generator` dùng (bỏ quên `builder`, `retriever`); thư mục phẳng thiếu quan hệ; tự chấm cảm tính `-10..+10` |
| **SkillDAG** *(2026)* | Đồ thị **5 loại cạnh rõ nghĩa** + 3 bất biến | Qua `conflicts_with` | **Có** (chỉ cạnh) | Không | **Chỉ nối cạnh, KHÔNG tạo/sửa node mới**; thả rông AI gọi `search` tốn `2.43×` token và **`32/46` ca thua vì lặp `search`** |

### 8 Khoảng trống (Research Gaps) Cần Giải quyết
1. **Gap 1 — Không biết cái nào cần làm trước, cái nào kỵ nhau:** *A-MEM*, *ReasoningBank*, *ANYPoC* lưu phẳng hoặc nối dây không nhãn nên AI không biết điều kiện tiên quyết hay xung đột cờ/công cụ.
2. **Gap 2 — Đang chạy gặp lỗi không tra tiếp được:** *G-Memory*, *ReasoningBank*, *Trace2Skill* chỉ đưa kinh nghiệm 1 lần lúc bắt đầu, đang chạy vấp lỗi mới thì chịu chết.
3. **Gap 3 — Ép skill cứng làm AI học vẹt & dễ bỏ sót Zero-day:** *SkillNet* (tụt `-6.2 pp` ở suy luận mở) và *EvoSkill* (đổi model sập `-15.7 pp`) cho thấy nhồi quy trình cứng hoặc luật "bỏ qua lỗi" khiến model yếu bỏ dở lỗ hổng thật.
4. **Gap 4 — Thả rông AI gọi `search` thì tốn token & kẹt vòng lặp tìm kiếm:** *SkillDAG* tăng `2.43×` input token và `32/46` ca thất bại do AI cứ ngồi `search` lòng vòng không chịu làm; ngược lại nếu hệ thống tự đẩy sẵn bừa thì lại dễ **đưa thiếu hoặc đưa nhầm**.
5. **Gap 5 — Không tạo/sửa thêm kinh nghiệm ngay lúc chạy trực tuyến:** *SkillDAG* không tạo được node mới; *EvoSkill* và *Trace2Skill* phải chạy xong cả đợt lớn offline và đòi bộ đề có đáp án sẵn.
6. **Gap 6 — Tràn context & các mẹo đá nhau nếu dồn chung 1 file dài:** *Trace2Skill* gom vào 1 `SKILL.md` lớn; *ReasoningBank* chỉ nhét thêm không gộp nên càng lấy nhiều mục càng giảm hiệu quả.
7. **Gap 7 — Bịa / đoán sai nguyên nhân & bẫy chấm điểm (cả LLM giám khảo lẫn code chấm cứng):** LLM tự chấm/đọc log suông dễ sai (`27.3%–57%`); còn viết code cứng `if/else` để chấm điểm hoặc bắt agent này chấm điểm agent kia lại vừa máy móc vừa rối (vd. ông đọc code tĩnh không biết ông build đúng/sai).
8. **Gap 8 — Cô lập ở 1 agent & rò rỉ ngữ cảnh dự án cũ sang dự án mới:** *ANYPoC* bỏ quên `repo-builder` và `repo-retriever` (nếu chạy tiếp chunk sau hoặc chạy lại repo cũ, `repo-retriever` vẫn lặp lại lỗi nối sai hàm); *SkillNet* ghi nhận `6.4%` lỗi do rò rỉ đường dẫn dự án cũ.

---

## Phần III. Kiến trúc Đề xuất: **Đồ thị Kinh nghiệm Tự Tiến Hóa dựa trên Bằng chứng Thực thi** *(Đa Tác Tử, Đa Ngôn Ngữ, Không Chấm Điểm `win/fail`)*

> **Câu hỏi nghiên cứu trung tâm:** *Làm thế nào chuyển kinh nghiệm quan sát được trong một repository thành tri thức có thể tái sử dụng giữa các vai trò và repository, đồng thời kiểm soát việc áp dụng sai và ảnh hưởng lên khả năng phát hiện lỗ hổng (recall)?*
> **Chi tiết đầy đủ (4 ví dụ thực chiến, kế thừa mã nguồn từ `SkillDAG`/`SkillNet`/`ANYPoC`, 7 Patch Diff & I/O thực tế):** xem [docs/PLAN.md](./PLAN.md).

### 1. Sơ đồ Tổng quan

```mermaid
flowchart LR
    A["1. Đầu phiên (2-3 dòng)\n• KHÔNG nhồi Mục lục kho shared\n• Chỉ nhắc 1-3 thẻ riêng project:<repo> (nếu có)\n• Báo có công cụ `kb` (tối đa 4 lượt)"]
    B["2. Tra cứu Google + Wikipedia (`extra_actions`)\n• `kb search`: SQLite FTS5 BM25 (SkillNet) -> Top-10\n  (KHÔNG xóa oan shared; lệch máy -> đẩy xuống + [ENV MISMATCH])\n• `kb show`: mở chi tiết + kéo depends_on + cảnh báo conflicts_with"]
    C["3. Thực thi & Kiểm chứng giữ đúng vai\n• Coordinator chỉ phân việc & viết báo cáo\n• pov-verifier trực tiếp chạy utils/poc.py (1 benign + 2 attack)\n  Code Python bắt thẳng stdout thật (chống giả mạo)"]
    D["4. Tiến hóa StackOverflow + Blind Skeptic Critic\n• 1 lượt LLM phiên mới (gỡ THOUGHT, đọc vật chứng nén)\n• Phản biện mở -> ACCEPT / UNSURE / REJECT\n• create / overwrite v1->v2 (so steps_used) / retract\n• Ghi revs/rev_NEW (bất biến) -> đổi CURRENT nguyên tử"]

    A --> B --> C --> D
    D -.->|"Mount xuyên Docker container sang Repo sau"| A
```

### 2. Sáu Trụ cột Kiến trúc & Kế thừa Mã nguồn Trực tiếp từ Các Công trình

1. **Một kho đồ thị phẳng đa ngôn ngữ & Tách `shared` vs `project:<repo_key>`:**
   - Không chia thư mục cứng theo ngôn ngữ (`c/`, `rust/`, `python/`…).
   - `shared`: chứa tri thức tổng quát dùng chung xuyên repo (**cấm tuyệt đối hardcode đường dẫn cục bộ**).
   - `project:<repo_key>`: chỉ giữ chi tiết dính đích danh 1 repo (đường dẫn binary, lệnh cấu hình cục bộ) giúp tái sử dụng giữa Flow 1 → Flow N của chính repo đó và tự ẩn khi sang repo khác.
   - Định danh repo chuẩn hóa lấy trực tiếp từ `.git` (`remote origin` / `root commit` + full 40-char SHA + canonical dirty fingerprint), khắc phục lỗi `host_repo` khi chạy cục bộ qua `run.sh`.
2. **Truy vấn Google + Wikipedia (`kb` qua `BaseAgent.extra_actions`, kế thừa `SkillNet` + `SkillDAG`):**
   - **Bỏ nhồi Mục lục `shared` đầu phiên** để mở rộng mượt lên hàng trăm nghìn – triệu thẻ mà đầu phiên chỉ tốn 2–3 dòng.
   - `kb search <query>`: dùng **SQLite FTS5 `bm25()`** (kế thừa trực tiếp từ `zjunlp/SkillNet` `router/index.py`, đọc `?mode=ro` không cần thư viện ngoài) trả **Top-10 trang khớp nhất**. Không xóa cứng thẻ `shared` khi lệch môi trường (tránh mất tri thức oan): thẻ lệch chỉ bị **đẩy xuống dưới kèm nhãn `[ENV MISMATCH]`** (vẫn có cờ `strict_env_filter` để làm thí nghiệm đối chứng).
   - `kb show <id>`: mở trang chi tiết kèm liên kết Wikipedia theo **5 loại cạnh của `SkillDAG`** (`depends_on`, `specializes`, `composes_with`, `similar_to`, `conflicts_with`), tự kéo `depends_on` kèm cảnh báo `[INCOMPLETE PREREQUISITE]` sống sót sau bước cắt nếu thiếu tiền điều kiện, và luôn kèm 1 câu nhắc không tin mù quáng vào kinh nghiệm cũ.
   - Khóa ngân sách `max_kb_calls = 4` (tính lượt trước thực thi) + `max_total_kb_chars` tại `BaseAgent` để triệt tiêu bẫy vòng lặp `search` (`32/46` ca thua) của *SkillDAG*. *(Ghi rõ trung thực: trong kiến trúc 1-container `root` của `run.sh`, đây là interface-level guard cho tác tử hợp tác, chưa phải OS-level sandbox isolation.)*
3. **5 Loại Cạnh, 4 Bất biến Cấu trúc & Lưu Phiên bản Bất biến (`revs/ + CURRENT`):**
   - Kế thừa trực tiếp `Ericbai06/SkillDAG` (`graph.py` & `cli.py`) và `zjunlp/SkillNet` (`publish()`):
     - **Acyclicity** trên `depends_on ∪ specializes`.
     - **Non-contradiction** trực tiếp + **xung đột bắc cầu** trên chuỗi `depends_on`.
     - **Scope Isolation** trên cạnh (`project:A` cấm nối sang `project:B`; `shared` cấm `depends_on` sang `project:*`).
     - **Snapshot nguyên tử & Full Undo:** mỗi lần ghi tạo `revs/rev_NNNNNN/{manifest.json, graph.json, index.sqlite, nodes/*.md}` bất biến (`rev_id` đơn điệu không bao giờ ghi đè sau `undo`), `fsync` rồi đổi con trỏ `CURRENT` bằng 1 lệnh `os.replace` dưới khóa `.kb.lock`.
4. **Phân tầng Chất lượng Bằng Bằng chứng Thực thi & Cơ chế StackOverflow (0 Công thức Điểm `win/fail`):**
   - Thừa nhận trung thực **không có tín hiệu tự động nào đúng 100%** (`build READY` có thể biên dịch sai/thiếu tính năng; `PoV` chạy `benign+attack` vẫn có xác suất false positive).
   - **Tách `scope` với `confidence` + `content_hash`:** Ghi chú mới sau `build READY` chỉ ở mức `provisional` (`compiled_only`); thẻ `shared` mới luôn là `provisional`, chỉ lên `verified` khi có xác nhận độc lập trên `repo_namespace` khác biệt khớp `expected_observation`. Mọi `overwrite`/`merge` đổi `content_hash` (kể cả đổi điều kiện `requires`) tự động hạ về `provisional`.
   - **Loại bỏ cách giải "đập đầu vào đá" (yếu/cồng kềnh):** Ghi kèm thống kê thực tế (`steps_used`, `tool_errors` từ `ANYPoC/trajectory_compress.py`); khi phát hiện cách giải gọn hơn hẳn → **`overwrite v1 → v2`** thay thế bản cũ (hoặc nối `specializes` đẩy cách gọn lên trước).
5. **AI Kiểm duyệt Bịt Mắt (*Blind Skeptic Critic*) — Chống tự luyến & Tốn ~1% Token:**
   - Gộp chung kiểm duyệt và rút kinh nghiệm trong **đúng 1 lượt LLM duy nhất** ở cuối pha (~3,500–4,500 token/lần, chỉ khoảng **~1%** trên repo 2 triệu token).
   - **Tách phiên gọi LLM mới tinh** (không xóa/sửa lịch sử chat gốc của tác tử), **gỡ sạch phần `THOUGHT` tự khen** (*The Self-Correction Illusion 2026*, *MARCH 2026*), chỉ đưa vật chứng nén thật (`ANYPoC/trajectory_compress.py`, `build.sh`/`script_xxx.py`, `stdout` thật của `utils/poc.py` do `PovVerifierAgent` bắt trực tiếp).
   - AI tự phản biện mở có trích dẫn vật chứng thật và chốt **`ACCEPT` / `UNSURE` / `REJECT`** (`UNSURE`/`REJECT` → bỏ qua không ghi; nếu phát hiện thẻ cũ gây sai → `overwrite` thêm `Caveat` hoặc `retract` ẩn khỏi kết quả search).
6. **Luật "Chỉ Mở Đường" & Chống Rò rỉ Dòng Xuất xứ (`D3 Transitive Lineage`):**
   - Kinh nghiệm chỉ gợi ý hướng kiểm tra mở rộng, **không bao giờ được dùng làm điều kiện tự loại bỏ ứng viên lỗ hổng**; tác động thực tế lên Recall được đo bằng thực nghiệm.
   - Mọi thẻ kế thừa đầy đủ `provenance.lineage_sources` qua mọi lần `overwrite`/`merge`, loại tuyệt đối nguồn cấm (`test/query` hoặc commit khác của repo đang chấm) **trước** mọi bước xếp hạng/xuất cạnh trên cả 5 chế độ.

### 3. Bảng Đối chiếu: Giải quyết Trọn bộ 8 Khoảng trống

| Gap | Cách giải quyết trực tiếp |
| :-: | :--- |
| **Gap 1** *(Trước/sau/kỵ nhau)* | 5 loại cạnh `SkillDAG` + 4 bất biến (gồm xung đột bắc cầu trên `depends_on` & cảnh báo `[INCOMPLETE PREREQUISITE]` sống sót sau cắt). |
| **Gap 2** *(Gặp lỗi giữa chừng)* | Action đọc `kb` (`search` / `show`) hoạt động suốt phiên chạy thông qua `BaseAgent.extra_actions`. |
| **Gap 3** *(Học vẹt / sót Zero-day)* | Triển khai Đợt 1 cho Builder/PoV trước; Đợt 2 chỉ Mở Đường, memory không bao giờ tự loại candidate, đo trực tiếp số ca Regression. |
| **Gap 4** *(Scale triệu thẻ vs Lặp `search`)* | Bỏ nhồi Mục lục `shared`; dùng SQLite FTS5 BM25 kiểu Google (`kb search` Top-10, không xóa oan `shared`) + khóa cứng `max_kb_calls = 4` & `max_total_kb_chars`. |
| **Gap 5** *(Cập nhật trực tuyến)* | Tiến hóa kiểu StackOverflow trực tuyến (`create`, `overwrite v1→v2`, `merge`, `retract`, 5 cạnh) lưu vào `revs/ + CURRENT` nguyên tử. |
| **Gap 6** *(Tràn context & Cách giải cồng kềnh)* | Thẻ nguyên tử 1 mệnh đề tải theo nhu cầu + `overwrite` thay thế cách giải yếu/nhiều bước bằng cách giải gọn dựa trên `steps_used`/`tool_errors`. |
| **Gap 7** *(Ảo giác tự chấm & Giới hạn code verify)* | Bỏ chấm điểm `win/fail` và bỏ phụ thuộc hoàn toàn vào verify cứng; dùng **Blind Skeptic Critic** tách phiên bịt mắt `THOUGHT` + `ACCEPT/UNSURE/REJECT` + `provisional→verified` gắn `content_hash` + `Caveat`/`retract`. |
| **Gap 8** *(Cô lập 1 agent & Rò rỉ repo cũ)* | Kho phẳng đa ngôn ngữ (`manifests` + top `extensions` + `tools`), định danh `repo_key` full SHA + dirty fingerprint, tách `shared` vs `project:<repo_key>`, và `D3` lineage. |

---

## Phần IV. Lộ trình Triển khai 2 Đợt & Thiết kế Thực nghiệm Chuẩn NCKH

### 1. Lộ trình 2 Đợt
- **Đợt 1 (Ưu tiên triển khai & kiểm chứng trước):** Bật cho **`repo-builder`** và **`pov-generator` / `pov-verifier`** (gồm nâng cấp ngữ nghĩa `utils/poc.py`, bắt `stdout` thật trong `PovVerifierAgent`, lõi `tools/kb.py` kế thừa `SkillDAG`+`SkillNet`, `BaseAgent` action `kb`, và `utils/evolve.py` kèm bộ test tự động toàn bộ bất biến & crash/recovery).
- **Đợt 2 (Mở công tắc sau khi kiểm định chất lượng thẻ Đợt 1):** Mở sang **`repo-retriever`**, **`vuln-analyzer`**, **`vuln-debator`** kèm đo đối chứng Vulnerability Recall và số ca Regression.

### 2. Thiết kế Thực nghiệm (2 Protocol Tách biệt × 5 Chế độ)

**Bất biến đánh giá `D3`:** Áp dụng đồng nhất hàng rào chống nhiễm nguồn `test/query` và nguồn từ commit khác của chính repo đang chấm cho **MỌI chế độ**. Tách tập `train / validation / test` theo đơn vị độc lập (**repo hoặc họ lỗ hổng**).

| Chế độ (`kb_mode`) | Đọc KB | Ghi KB | 5 cạnh `SkillDAG` | Cổng kiểm soát đề xuất (Blind Skeptic Critic + `env_match` cảnh báo/đẩy xuống + `provisional→verified` gắn `content_hash`) | Câu hỏi được trả lời |
|---|---|---|---|---|---|
| `off` | Không | Không | Không | Không | Mốc gốc không memory |
| `flat` | Có (cùng seed & budget) | Tùy protocol | Không | Không | Riêng nội dung thẻ đóng góp gì? |
| `graph-static` | Có (cùng seed & budget) | Không (`readonly=True`) | **Có** | Không | Cấu trúc 5 loại cạnh đóng góp gì? |
| `graph-evolve` | Có | **Có** (chỉ bước học) | **Có** | **Tắt** (ghi thô không cổng kiểm soát) | Tiến hóa thô không kiểm soát tốt hay hại? |
| `graph-evolve-gated` | Có | **Có** (chỉ bước học) | **Có** | **Bật đủ** (toàn bộ cơ chế đề xuất) | Cơ chế kiểm soát đề xuất có đáng giá không? |

- **Protocol 1 — Đánh giá Chuyển giao (`Transfer Evaluation`):** Xây seed từ `train`, chọn tham số trên `validation` (`flat` và `graph-static` dùng chung cùng 1 bộ seed cards); ở pha `test`, **TẤT CẢ các chế độ đóng băng tuyệt đối (`readonly=True`, cùng `pinned_rev`, cùng ngân sách, cùng hàng rào `D3`)**. Tách 3 kịch bản: *(a) cùng repo các flow sau, (b) repo chưa thấy cùng hệ sinh thái, (c) repo khác ngôn ngữ cùng cơ chế lỗi*.
- **Protocol 2 — Tiến hóa Trực tuyến (`Online Evolution`):** Công bố trước rõ ràng từng bước là **`train/support`** (được ghi, chạy nhiều thứ tự đảo ngẫu nhiên) hay **`test/query`** (`readonly=True` trên `pinned_rev` tương ứng, cấm ghi ngược, giữ nguyên `D3`).
- **Bộ chỉ số đo trung thực (không dùng số thẻ hay số lần `show` làm bằng chứng thông minh):**
  1. **Unique Confirmed Vulns** (khử trùng theo `utils/dedup.py`) dưới cùng ngân sách.
  2. **Vulnerability Recall** (trên benchmark có ground-truth) & **Số ca Regression** (bản `off` tìm được nhưng bật memory lại bỏ sót) & **Retrieval Recall** (trên tập gán nhãn dùng log `pre_cut`/`post_cut`).
  3. **Build Success, PoV Success, Thời gian & Full End-to-End Cost** (tính cả chi phí `evolve`, retry, kiểm chứng).
  4. **Tỷ lệ thẻ sai/gây hại (`misleading card rate`), thẻ tái sử dụng thành công, và khoảng bất định** tổng hợp theo đơn vị độc lập (**repo / họ lỗ hổng**).
