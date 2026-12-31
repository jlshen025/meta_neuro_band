# Swiftlet OTBH Container Reverse Engineering

Meta/Ray-Ban **Swiftlet** 智能眼镜 OTA 包的逆向工程工具与成果。

## 概览

Swiftlet OTA 包是 Qualcomm QCC 系列芯片的固件更新包，使用自定义的 **OTBH**（Over-The-Block Header）容器格式封装多个分区镜像。本项目完整逆向了该格式，实现了从 ZIP 包到裸分区数据的提取。

## 目录结构

```
firmware/
├── otbh_parser.py              # OTBH 容器解析器（主入口）
├── decode_firmware.py          # 深度解码分析（证书链、加密检测）
├── integrity_records.py        # seg0 完整性记录扫描 + f0 自动识别
├── build_75_1107599527.zip     # Build 75 OTA 包 (2026-11-04)
├── build_64_1003366292.zip     # Build 64 OTA 包
├── build_75_1107599527_partitions/  # Build 75 提取的分区
└── build_64_1003366292_partitions/  # Build 64 提取的分区
```

## 快速开始

```bash
# 解析目录下所有 ZIP（自动提取分区）
python3 otbh_parser.py

# 解析指定 ZIP
python3 otbh_parser.py build_75_1107599527.zip

# 深度解码分析（证书、加密、字符串）
python3 decode_firmware.py

# 扫描 seg0 完整性记录（自动识别每条记录的 f0/f2 输入）
python3 integrity_records.py

# 反汇编 SBL 代码段（需要 capstone）
python3 sbl_disasm.py --range 0x2db2e6,0x2db360
```

依赖：Python 3.8+，无第三方库（只有 `sbl_disasm.py` 需要 `capstone`）。

## OTA ZIP 外层

两个 build 的 ZIP 成员相同（manifest.json / cert.pem / manifest_signature.txt / FW / ML），已核实：

- **manifest digest 验证通过**：`items[].digest` = SHA256(对应 blob)，size 字段一致（4/4 item）
- **`manifest_signature.txt` 不是 RSA 签名**：512 字符**十六进制** ASCII（100% 合法 hex，无 Base64、无换行），
  即 256 字节。熵仅 6.40 bits/byte（hex 字母表只有 16 个值），旧说法「RSA-2048 签名（512 hex）」是
  把长度当签名、把 hex 当编码的误读。按 RSA-2048 验签的话它只有 256 B（长度即不符），且
  `openssl dgst -sha{1,224,256,384,512} -verify`（证书公钥）对 manifest 的各变体全部不通过。
  两个 build 各 512 字符、单行、无填充符。
- **4 段 32 字节**（低 → 高）：四段互不相同、无全零段，两个 build 的 4 段全不同
- **与 manifest 无可见关系**：4 段与两条 item digest **逐字节全异**（4 段 × 2 item × 32 B 无一位置
  相等，期望约 1 个相等字节）。两条 digest 的全部 4652 个连续子串（≥4 字节，hex 与 raw 两种表示）
  在文件中的命中仅 2 处、各 2 字节（b75，随机期望 ~2）→ 无拷贝关系；
  「段 = digest XOR 掩码」也被排除——各段对两条 digest 的汉明距离 114~142（期望 128，σ≈8），与随机无差别。
- **不是任何已知值的拷贝**：SHA-384/SHA-512（manifest 原文与去尾换行、两条 digest 的 raw/ASCII、
  cert PEM/DER、blob、版本号、日期、path 及其 ≤3 元拼接）均未出现；与 6 个跨分区常量
  （TOC `baf55b6b…`/`61427d3b…`、trailer fixed1/2、slnv20 footer 两个魔数、keystore magic）
  的 ≥4 字节共同子串为 0
- **推论（带条件）**：文件按 32 字节分段，且不含包内任何值的可见拷贝 → 形态上是密钥化摘要
  （HMAC/KDF 类）。**但「输入含 KEK」尚未证实**：把包内一切可当密钥的值（两个 keystore 的 16 B
  密钥材料、magic `E7F87EED`、`C7 F8 FD 25`、`kek_version`、item digest 的 raw/ASCII、cert PEM/DER、
  完整 keystore body、版本号，含空前缀）与包内一切可当消息的值（manifest 原文/去尾换行、两条
  digest、blob、trailer payload、块哈希拼接/XOR 聚合等）做全交叉，SHA-1/224/256/384/512、
  MD5、blake2s/blake2b（含 keyed 与 16 B 截断）、HMAC-SHA-1/256/384/512 共约 2 万组，
  对 4 段 sig、trailer var/fixed hash **零命中** → 密钥族或消息形态确实超出包内容，
  但这是否就是 KEK 只能由设备侧观测判定（`update_kek` 的 doorbell 请求里应能看到 wrapped key）。

## OTBH 容器格式

### 主头布局（50 字节）

```
┌─────────────────────────────────────────┐  Offset 0
│  [0:4]    Magic "OTBH"                 │
│  [4:8]    Meta offset (uint32 LE)      │
│  [8:12]   Sequence number (uint32 LE)  │
│  [12:14]  Reserved (0x0000)            │
│  [14:16]  TOC data size (uint16 LE)    │  ← 实际 TOC 数据大小
│  [16:18]  Reserved (0x0000)            │
│  [18:50]  SHA256 hash (32 bytes)       │  ← hash = SHA256(blob[0:18] + blob[50:50+toc_size])
└─────────────────────────────────────────┘
```

### QcomPart TOC（从 offset 50 开始）

```
┌─────────────────────────────────────────┐  Offset 50
│  QcomPart Header (32 bytes)             │
│    [50:58]   Magic "QcomPart"          │
│    [58:62]   Version (uint32 LE) = 1   │
│    [62:66]   Number of partitions      │
│    [66:82]   Descriptor (16 bytes)     │
├─────────────────────────────────────────┤  Offset 82
│  Partition TOC Entries (64 bytes each)  │
│    +0x00    未用 (u16, 恒 0)            │
│    +0x02    起始块组号 (u16)            │
│    +0x04    分区类型 (u16)              │
│    +0x06    未用 (u16, 恒 0)            │
│    +0x08    Name (12 B, 空格补齐)       │
│    +0x16    扇区数 (u16)                │
│    +0x18    数据大小 (u32)              │
│    +0x1A    块组数 (u16)                │
│    +0x1C    Hash flag (u32, =1)         │
│    +0x20    哈希 (16 B, 见下节)          │
│    +0x30    0xFF 填充 (16 B)            │
│    ... repeated × num_parts             │
├─────────────────────────────────────────┤  Offset 82 + 64×N
│  Data Blocks (repeated)                 │
│  ┌─ Sub-OTBH Header (50 bytes) ────────┤
│  │  [0:4]   Magic "OTBH"               │
│  │  [4:8]   Meta offset                │
│  │  [8:10]  Block sequence             │
│  │  [12:16] Block type                 │
│  │  [16:18] Reserved                   │
│  │  [18:50] Block hash (32 bytes)      │
│  ├─ Payload (≤ 8192 bytes) ────────────┤
│  │  ... partition data ...             │
│  └───────────────────────────────────── ┘
└─────────────────────────────────────────┘
```

### 主头哈希验证

```python
toc_size = blob[14:16]  # uint16 LE
computed = SHA256(blob[0:18] + blob[50:50+toc_size])
assert computed == blob[18:50]  # ✓ verified (all 4 blobs)
```

### 数据块提取算法

关键发现：分区边界后数据块**不再**与 `data_start` 等距对齐。正确算法：

1. 从 `data_start` 开始扫描所有 `OTBH` magic 出现位置
2. 验证 `[12:14]`（块组索引）≥ 1 且 `[14:16]`（payload size）在 1–8192 范围
3. 按 TOC 顺序将块分配给分区，每分区消费 `ceil(size / 8192)` 块（TOC 条目自带起始块组号
   `+0x02` 与块组数 `+0x1A`，两者与顺序扫描结果一致，可作交叉校验）

### 子块头布局（50 字节）

```
┌─────────────────────────────────────────┐  Offset 0
│  [0:4]    Magic "OTBH"                 │
│  [4:8]    Meta offset (uint32 LE)      │  ← (offset & 0xFFFF) << 16
│  [8:10]   Sub-block sequence (u16)     │  ← 组内序号
│  [10:12]  Byte offset in partition     │  ← 0, 8192, 16384, …
│  [12:14]  Block group index (u16)      │  ← 累积计数器
│  [14:16]  Payload size (u16, ≤ 8192)   │
│  [16:18]  Reserved (0x0000)            │
│  [18:50]  SHA256(blob[0:18] + payload) │
└─────────────────────────────────────────┘
```

块哈希公式已验证：**SHA256(sub_header[0:18] + payload[0:payload_size])**。
四个 blob 共 2,829 个数据块哈希验证通过（b64 FW: 650, b64 ML: 637, b75 FW: 672, b75 ML: 870）。
每个 blob 另有 1 个 trailer 块（哈希字段全零，不计入验证）。

### meta_offset 编码（已验证）

每个数据块的 `meta_offset` 字段编码方式：

```
meta_offset = (byte_offset_in_blob & 0xFFFF) << 16
```

- 仅编码块在 blob 中字节偏移的低 16 位，左移 16 位
- 验证：b64 FW 650/650、b64 ML 637/637、b75 FW 672/672、b75 ML 870/870 全部匹配
- Trailer 块的 `lo16 = 1`（而非 0），见下文

### Trailer 块结构（已验证）

每个 blob 末尾有一个 182 字节的 trailer 块：

```
┌─────────────────────────────────────────┐  Offset N-182
│  [0:4]    Magic "OTBH"                 │
│  [4:8]    meta_offset = (offset & 0xFFFF) << 16 | 1  │
│  [8:10]   seq number (u16, 最后分区的 seq) │
│  [10:14]  zeros                        │
│  [14:16]  payload_size = 132           │
│  [16:18]  reserved (0x0000)            │
│  [18:50]  hash = 全零 (32 bytes)       │  ← trailer 无哈希
│  [50:182] 132-byte payload:            │
│    [0:2]    0x4000 (LE) — 标记         │
│    [2:34]   var_hash1 (32 bytes)       │  ← 每 blob 不同
│    [34:66]  var_hash2 (32 bytes)       │  ← 每 blob 不同
│    [66:68]  0x4000 (LE) — 标记         │
│    [68:100] fixed_hash1 (32 bytes)     │  ← 4 blob 全部相同
│    [100:132] fixed_hash2 (32 bytes)    │  ← 4 blob 全部相同
└─────────────────────────────────────────┘
```

**Fixed hashes**（b64 FW、b64 ML、b75 FW、b75 ML 全部相同）：
```
cc9ef9534ceec6e654a46b56776ad0c23eec83e3cf8725bc2a5c8ec21e577589
a845fce7318f0e04cb11547d2e15a33c970c268f5ba7be8a2fc89d227c4200f9
```

**Variable hashes** — 每 blob 不同，来源尚未确定（尝试 300+ 种 SHA256 组合均未匹配）。
已排除：Manifest digest（SHA256(整个 blob)）不是 var_hash1/var_hash2 —— 与 4 个 blob 的
manifest digest 逐一对照均不等；trailer 自身的各种置零/拼接、块头/块哈希拼接、
块哈希 Merkle 树、manifest 及其片段、版本号（u32 LE/BE/ASCII）前后缀等 ~140 种新组合也均不匹配。
可能包含构建时信息（如 KEK、设备密钥或构建系统盐值）。

### 分区 TOC hash 字段（16 字节 @ entry+0x20）

TOC 条目的哈希字段是 `+0x20` 起 **16 字节**，`+0x30..+0x40` 为 `0xFF` 填充
（旧版文档写 `[30:46] SHA256` 有误：`+0x1C` 是 hash_flag u32，哈希紧随其后 16 字节）。
含义：**TOC 不携带完整摘要**，16 字节要么是截断摘要、要么是非 SHA 家族的 128 位哈希。
因此此前「TOC hash = 解密后明文的 SHA-256」应降级为未证实：任何 SHA-256 输入都需要
额外约定截取规则才能比对。

已排除的候选（全部 16 字节直接比对）：提取到的密文、等长全零数据、trailer 的
var1/var2/fixed1/fixed2、Manifest digest 的前/后 16 字节、两条跨 build 相同完整性记录
（`baf55b6b…`/`61427d3b…`）的前/后 16 字节、FW 与 ML Keystore `[16:28]`。
**加密数据的派生摘要也已成组排除**（b64+b75 全部 hash_flag=1 且非空的分区，
SHA-256/SHA-384，取前 16 / 后 16 / 任意位置 16 字节均比对）：密文原文、去尾零填充（截到
TOC size）、逐块头字段流式聚合（`[0:14]`/`[0:16]`/`[0:18]`+块体等）、块头或 TOC size
或 TOC 条目字段（entry[0:0x20]）作前/后缀、分区名作前/后缀。→ 加密数据的一切直接
摘要方案出局；明文假设保留的唯一理由是空分区证据（见下）。

**关键否定证据 —— 空分区也带 TOC hash**：b64 的 `ML_CC_MODEL` 与 `ML_WAKE_MODE`
size=0（包内无任何数据块），却各有独立且跨 build 变化的 16 字节 hash。
→ TOC hash 不是包内数据的函数，而由构建图中的**明文产物**（不在包内）产生。
「解密后明文的截断哈希」仍是主假设，但在拿到 KEK 或明文前无法验证。
补充排除（b64+b75 全部 hash_flag=1 分区）：密文/去尾零填充的 **blake2b-128、blake2s-128**，
按块 payload（不含块头）SHA-256 的拼接/逐字节 XOR 聚合/两两 Merkle 树（各取前 16/后 16/
奇偶组/16 B 折叠），密文 16 B 分组 XOR 折叠，均无匹配 → 128 位原生短摘要家族出局。


FW/ML Keystore `[12:16]` = 构建版本号（u32 LE）：
- b64: `0x3BCE2794` = 1003366292
- b75: `0x4204A0A7` = 1107599527

### 块组（Block Group）结构

块按**组**组织，每组最多 8 个块（65,536 字节 = 1 flash sector）：

| 分区 | 组范围 | 块数 | 字节数 |
|------|--------|------|--------|
| QCC_RAM_patc | 1–2 | 11 | 85,024 (含 4B padding) |
| slnv20_IMAGE | 3 | 1 | 4,096 (含 padding) |
| QCC_IMAGE | 4–51 | 382 | 3,121,956 (含 padding) |
| ASSETS | 52–85 | 268 | 2,195,460 (含 padding) |
| FW_KEYSTORE | 86 | 1 | 160 (含 padding) |
| SBL_CANDIDAT | 87–88 | 9 | 66,784 (含 padding) |

组索引是**全局累积计数器**，跨分区连续递增。分区边界处组可能不完整（如 QCC_RAM_patc 的 group 2 只有 3 块）。ML blob 同理：group 1 = ML_KEYSTORE，groups 2–26 = ML_CC_MODEL，groups 38–42 = ML_WAKE_MODE，groups 84–163 = ML_HW_MODEL。

## 分区说明

### FW blob 分区

| 分区名 | 起始块组 | 块组数 | 类型 | 大小 (b75) | 说明 | 加密 |
|--------|------|------|------|------------|------|------|
| QCC_RAM_patc | 1 | 1 | 6 | 85,020 | RAM 补丁代码 (ELF) | 🔓 明文 |
| slnv20_IMAGE | 3 | 0* | 7 | 4,092 | 设备序列号/版本信息 | 🔓 明文 |
| QCC_IMAGE | 4 | 47 | 4 | 3,121,952 | 主固件 (ELF, 3 MB) | 🔒 部分加密 |
| ASSETS | 52 | 33 | 101 | 2,195,456 | 音频/UI 资源包 (2 MB) | 🔒 AES |
| FW_KEYSTORE | 86 | 0* | 200 | 150 | 固件密钥存储 | 🔓 明文 |
| SBL_CANDIDAT | 87 | 1 | 102 | 66,764 | Secondary Bootloader (ELF) | 🔓 明文 |

### ML blob 分区

| 分区名 | 起始块组 | 块组数 | 类型 | 大小 (b75) | 说明 | 加密 |
|--------|------|------|------|------------|------|------|
| ML_KEYSTORE | 1 | 0* | 200 | 256 | ML 密钥存储 | 🔓 明文 |
| ML_CC_MODEL | 2 | 24 | 121 | 1,586,708 | 通话补偿模型 | 🔒 AES |
| ML_WAKE_MODE | 38 | 4 | 122 | 316,676 | 唤醒词检测模型 | 🔒 AES |
| ML_MOCK_DATA | 52 | 0* | 120 | 0 | 模拟测试数据 | — |
| ML_HW_MODEL | 84 | 79 | 123 | 5,203,940 | 硬件推理模型 (5 MB) | 🔒 AES |

\* 数据 ≤1 个块组（<64 KB）的分区该字段为 0。

注意：`ML_MOCK_DATA` 的 TOC `sectors=32` 但无实际数据块（size=0），可能是占位或运行时填充。

## QCC_IMAGE 加密细节

QCC_IMAGE 是**部分加密**的（逐段 Shannon 熵复核）：
- ph0–ph23、ph30–ph32：明文代码和数据（熵 0~7.24）
- 连续一段高熵区间（熵 ≥ 7.96）为密文：**b75 = ph24–ph29（6 段），b64 = ph24–ph28（5 段）**
- 密文全部从偏移 0x056900 起连续排布；每段 filesz 后到下一段之间有 ≤20 字节的间隔区（如 b75 ph24 末尾 0x2A404C、ph25 起点 0x2A4060，间隔 20 B）——实测**内容全为零字节**（见「未决问题」里外层 phdr 间隙的完整清单），不是未解析的记录或标签

加密段覆盖（Build 75，熵均为 8.00 附近）：
| phdr | VMA | 大小 | 说明 |
|------|-----|------|------|
| ph24 | 0x00040000 | 2,414,412 | 主代码区 |
| ph25 | 0x20002000 | 216,460 | 数据区 |
| ph26 | 0x2300C000 | 17,688 | BSS/data |
| ph27 | 0x23023000 | 30,336 | 堆/栈 |
| ph28 | 0x2303FF80 | 5,376 | b75 新增段 |
| ph29 | 0x23069000 | 64,200 | 数据区 |

Build 64 有 32 个段（密文 ph24–ph28，ph28 VMA=0x23069000、68,852 B）；Build 75 有 33 个段
（新增 VMA=0x2303FF80 的 5,376 B 段，把密文区间挤成 ph24–ph29）。
加密占比：b75 明文 369,945 B (11.9%)、密文 2,748,472 B (88.1%)；b64 明文 369,817 B (12.6%)、密文 2,568,152 B (87.4%)。

ELF 结构：ELF32 LE，machine=40 (ARM)，entry=0x002E30B1，无 section headers，phoff=52
（phentsize=32，phnum 从 32→33）。

## 证书链（SBL_CANDIDAT）

SBL 内嵌 8 个 X.509 证书，构成两条信任链：

### Qualcomm SRoT 链
```
Qualcomm SRoT Root CA 6 (self-signed, 2020-2030)
├── SRoT Root CA 6 SubCA 1 (signed by root, 2024-2026)
│   └── CASS-SBL40 signing cert (signed by SubCA)
└── SRoT Root CA 6 (self-signed)
```

### Meta Swiftlet 链
```
Swiftlet FW Signing Certificate (signed by SubCA, 2023-2043)
├── Swiftlet FW Root 0 (self-signed, 2023-2043)
├── Swiftlet FW Root 1 (self-signed, 2023-2043)
├── Swiftlet FW Root 2 (self-signed, 2023-2043)
└── Swiftlet FW Root 3 (self-signed, 2023-2043)
```

所有 Meta 证书：`Meta Platforms, Inc.`, Menlo Park, California。

## 加密状态

### KEK（Key Encryption Key）

- Manifest 声明 `kek_version: 20`
- **一个 build 的 FW 与 ML Keystore 前 150 B 逐字节相同**（四个 key_id/密钥材料/build 相关字段全部一致）→ 一个 build 携带**一个 KEK 关联条目**，FW/ML 分区共用；ML 版多出的 `[150:256]` 106 B 全 `0xFF` 填充（`body_len=150` 之外的分区对齐填充）
- Keystore（150 B）：`[0]=版本(1) [1]=0 [2:6]=magic 0xE7F87EED [6:8]=body_len(150)=整个 body 长度 [8:12]=slot/flags(00 00 01 00) [12:16]=key_id(build u32) [16:28]=0 [0x14:0x1C]=跨 build/blob 相同的常量 00 30 C0 00 04 00 00 11 [0x1C:0x2C]=16 B 密钥材料(每 build 不同、FW/ML 相同) [0x2C:0x30]=u32 16(密钥长度) [0x30:0x40]=16 B 每 build 不透明值 [0x40:0x90]=0(空槽) [0x90:0x96]=6 B 每 build 不透明值`
- `[0x30:0x40]` 与 `[0x90:0x96]` 与 key_id 无可见算术关系（异或/加减 key_id 不产生规律），且与 trailer var hashes 无匹配 → 只能是与 KEK 绑定的构建相关值（校验值或封装物）
- `KEKValForDevOnly` slot 全部填充 `0xEE`（哨兵值 = 未嵌入）：SBL_CANDIDAT @0xFC52 与 QCC_IMAGE @0x2F9956（同一条目在两处镜像中出现）为 16 B 名称 + **104 B** `0xEE` run，尾部跟固定 4 B `C7 F8 FD 25` + 全零；生产镜像中该槽未嵌入 KEK
- **KEK 由硬件 fuse/OTP 在启动时提供**，不随 OTA 包分发
- SBL 日志确认：`Processing update_kek` → `KEK installed successfully`

### TOC Hash 验证

TOC 中 `hash_flag=1` 的分区（ASSETS、ML_CC_MODEL、ML_WAKE_MODE、ML_MOCK_DATA、ML_HW_MODEL）：
- 哈希字段只有 16 字节（见上文「分区 TOC hash 字段宽度」），无法与 32 字节 SHA-256 直接比对
- TOC hash **不匹配**提取后的加密数据（任何截取规则下）
- TOC hash 也**不匹配**各块哈希的拼接（排除逐块聚合方案）
- 空分区（b64 的 ML_CC_MODEL / ML_WAKE_MODE，size=0）也带独立 hash → 输入不在包内
- **假设（未证实）**：TOC hash 是解密后明文摘要的截断，需 KEK 才能验证

### 加密检测

通过 Shannon 熵判断：
- 明文分区：熵 4.4 ~ 7.0（含 ELF 结构）
- 加密分区：熵 ≈ 8.0（接近随机）
- ASSETS：熵 7.9999，**全分区完整加密**。旧结论「开头检测到 MPEG magic `\xff\xfb`」是误读：
  2 B magic 的出现次数（\xff\xfb/\xff\xfa/\xff\xf3/\xff\xf2 各 27–40 次）与随机数据
  期望值（2,195,456 / 65,536 ≈ 33.5）一致，属随机噪声；前 64 字节不含任何 magic。
  两个 build、ML_HW_MODEL 同样如此（无 ≥8 字节的 0x00/0xFF 连续段，无结构性低熵区）
- **分组结构探测（重复块检验）**：把每个加密分区按块长切分并统计重复块——
  ASSETS（两个 build）、ML_CC_MODEL、ML_WAKE_MODE、ML_HW_MODEL（两个 build）在
  16/32/64/256/512 B 块长下**重复块均为 0**（最大分区 325,246 个 16 B 块无一重复，
  ECB 的重复明文块特征会直接暴露）⇒ 这些分区不是 ECB，且块内无可见结构。
  与「分组密码链接模式或流密码」一致，但仅凭包内数据无法进一步区分
- **重复密文块的位置**：QCC_IMAGE 里 16 B 重复块只有 3 组，全部位于
  `0x2f9530..0x2f9f30`（外层 `phdr[32]`，文件尾 1,488 B 明文段）与其前 gap（b64 对应位置随
  seg0 长度平移 80 B），**密文段 `phdr[24]` 内一组都没有**（b75 实测 172,962 个 16 B 块零重复）。
  ⇒ 重复属于明文尾部结构，与加密模式无关；密文段内也**没有任何全零或全 `0xFF` 的 16/32 B 块**

## Build 对比

| | Build 64 | Build 75 |
|--|----------|----------|
| 版本号 | 1003366292 | 1107599527 |
| 日期 | Jun 24 2026 | Nov 04 2026 |
| FW blob | 5,326,044 bytes | 5,507,720 bytes (+181,676) |
| ML blob | 5,236,658 bytes | 7,151,732 bytes (+1,915,074) |
| QCC_IMAGE | 2,941,584 bytes (32 segs) | 3,121,952 bytes (33 segs, +180,368) |
| SBL_CANDIDAT | 66,540 | 66,764 (+224 bytes) |
| ML_CC_MODEL | 0 (空) | 1,586,708 |
| ML_WAKE_MODE | 0 (空) | 316,676 |
| ML_HW_MODEL | 5,203,940 | 5,203,940 (同大小，hash 不同) |
| ASSETS | 2,195,456 | 2,195,456 (同大小，hash 不同) |
| 证书链 | 8 certs (同) | 8 certs (同) |
| QCC_RAM_patc | 85,020 | 85,020 (同) |
| slnv20_IMAGE | 4,092 | 4,092 (同) |
| 块哈希验证 | 650/650 ✓ (b64 FW), 637/637 ✓ (b64 ML) | 672/672 ✓ (b75 FW), 870/870 ✓ (b75 ML) |
| 签名 | cert.pem RSA-2048（自签，CN=noemail.com）；`manifest_signature.txt` 与之无关，见「OTA ZIP 外层」 | 同（同证书） |

RAM 补丁版本：`BTFW.SLATE.2.0.2-00072-PATCH-1`（两个 Build 相同）。
SBL 从 offset 0x01E4 开始不同（代码段大小变化），证书完全一致。

**外层 QCC phdr 表跨 build 逐项都不同**（33 项 vs 32 项）：phdr[0..] 的 `offset` 全部随 seg0
长度平移 80 B（17488 → 17568），数据段尺寸本身也变（phdr[24] fsz 2222452 → 2414412）。
只有 seg0 内容（含其中全部完整性记录）在 `[0, 0x1A78)` 内跨 build 逐字节一致。
被完整性记录保护的那几个小段（外层 phdr[2]/[3]/[11]/[13]/[31 或 32]）内容跨 build 未变，
只有偏移平移 → 记录里的 f2 因此也相同。

Build 75 新增的 ML 模型对应设备信息中的新模型名：
- `ML_CC_MODEL` → 手势模型 (`cc_od_resetlstm`)
- `ML_WAKE_MODE` → 唤醒模型 (`ia_od`)
- `ML_HW_MODEL` → 手写模型 (`hw_t59`) + 佩戴检测 + 工频检测 + 松紧检测

解密引导 stub（b75 = 外层 `ph31`、b64 = 外层 `ph30`，vaddr 都是 `0x2e3000`）跨 build **代码逐字节
相同**，347 处差异全在字面量/数据区（字面量池整体平移，例：`0x2e3fdc` 的两个指针
`0x2e723c`/`0x2e6fe8` ↔ b64 `0x2e720c`/`0x2e6fb8`），见「KEK 安装走 doorbell…」末段。
比较两个 build 的 stub 必须按各自 phdr 的 file/vaddr 窗口对齐（b75 file `0x2f5954`、
b64 file `0x2c98f4`），否则会出现上万个伪差异。

## SBL 启动流程

SBL 代码在 `ph13`（file `0x81b8`，vaddr `0x2db000`，32,044 B，Thumb-2；`vaddr → file`：
`f = v - 0x2db000 + 0x81b8`）。入口 `0x2DB001`（`bl 0x2e12e0` → 重装 SP → `bl 0x2db144`）。
下面的调用顺序是从 `0x2DB2C8` 起的实测反汇编，**函数名与语义是推断**。这些日志字符串集中在
一个字面量池（file `0x85E4..0x862C`），所以「哪条字符串被哪段代码用」只能按池中的槽位对应：

```
[%012lu] <inf> version %d.%d              vaddr 0x2e1b88
[%012lu] <inf> booted from candidate      vaddr 0x2e1bb0
[%012lu] <inf> Processing update_kek      vaddr 0x2e1bd8
[%012lu] <inf> KEK installed successfully vaddr 0x2e1c30
[%012lu] <inf> Error installing KEK: -0x%02X   vaddr 0x2e1c00
[%012lu] <inf> Firmware image not found -- booting recovery image.   vaddr 0x2e1c5c
[%012lu] <err> Recovery image is required but not found.             vaddr 0x2e1ca0
[%012lu] <err> No image to boot - forcing EDL mode                   vaddr 0x2e1cdc
[%012lu] <inf> failed to apply flash protection                      vaddr 0x2e1d10
[%012lu] <inf> booting the app                                       vaddr 0x2e1d40
[%012lu] <inf> waited %d seconds                                     vaddr 0x2e1d60
```

- `0x2DB306` 打印 `Processing update_kek`，随后 `0x2DB30A–0x2DB344` 在栈上组装 KEK 安装的调用参数块：
  算法号 `0xC2`、slot `0x11000004`、`r0 = 0xC0`、以及从全局结构 `base = 0x2e2860`（bss）取的指针/长度对
  `+0x64`(0x40) / `+0x68`(0x20) / `+0xA8`(0x40) / `+0xC8` / `+0xD8`(0x10) 和 `+0x5c`、`+0x60` 两个字。
  调用点 `0x2DB34C: bl #0x2dfd44`，返回非零走成功路径，为零则打印 `Error installing KEK: -0x%02X`
- **`0x2e2860` 是 RAM，不是包内数据**：它所在段 `ph13` 只覆盖 `0x2db000..0x2e2fc`，
  `0x2e2fe0`（`ph14`，24 B，`RW `）是整个镜像里**唯一**落在 RAM 窗口内的初始化内容：
  `"SBL_MAGIC\0"×8` + `0x27` + `0x7`（b64 逐字节相同）。⇒ KEK 参数块（含 `+0x5c/+0x60`
  两个送进 doorbell 的字）由 SBL 之前的阶段填入，**包内看不到**
- `0x2df8f4(slot, &desc)` = **读 license 描述符**，全程没有本地密码学：
  `0x2dfb44`（把 slot 号 `& 0xc0` 分派，先 `bl 0x2df0f8` 取「接口已初始化」标志，
  未初始化返回 `mvn #6` = `-7`）→ `0x2df658`（按 `desc[0x16]` 个条目遍历，条目 stride `0x8a`，
  基址 = `desc[0] + 0xc`）→ `0x2df600`（把 `desc[0xc..0xe]` 的 u16 **license id** 映射成
  secure 侧 slot 号：`0x3000→0x1300001e`、`0x3002→0x1300001f`、`0x3003→0x13000028`、
  `0x3004→0x13000029`、`0x3005→0x13000024`、`0x3006→0x13000025`、`0x3007→0x13000026`、
  `0x3008→0x13000027`，其余 0）→ `0x2e021c`（请求 **`0x117`**/子号 **`0x1147`**，参数块 6 字：
  目标基址 `base+0x20` 长 `0x44`、`base+0x64` 长 `0x10`、`base+0x74` 长 8，即把条目读进内存）
  → 成功后 `0x2df698`（`id-0x3000 ∈ {0,2,5}` 用 base `0x12000002`，`{1,4}` 用 `0x11000007`，
  其余 `-4`；发请求 **`0x10b`**）→ `0x2df966`（遍历条目，每条先 `bl 0x2df8f4` 递归刷新再发
  **`0x10c`**，条目数上限 `0x42`）→ `0x2e0006`（释放）
- `0x2dfa58` 校验描述符签名：要求 `desc[0xc] ∈ {1, 0xffff}`，然后 `desc[0xe..0x12]` 必须是
  **`0x180781ED`**（keystore magic `0xE7F87EED` 的字节序变体；`0xE7F87EED`/`0x180781ED`/
  `0xDE0AA0ED` 三个值同时参与比较），随后用 `0x2df966` 重新取回并就地改写 `+0xe/+0x10`
- `0x2df478` 是**按 0x1000 页把 flash 页读进目标**（`bl 0x2ddf04` 读页、`bl 0x2e1218` 拷贝、
  `bl 0x2df464` 统计），即 license 条目可以从 flash 原始页直接取；`0x2df850`/`0x2df884`
  是对 `0x3ff3000`（license 表区）做 8 B 读回校验 / 0x2000 擦除的小函数
- `0x2dfb44` 返回的描述符头：`+0x00` 基址、`+0x08` 条目数组（stride `0x8a`）、
  `+0x12` 数据区偏移、`+0x16` 条目数、`+0x17` 附加块数（stride 8）；`slot & 0xc0` 选读取命令号
  （`0x00→0xc8`、`0x40→0xc8` 且先把状态字节 `1↔2` 交换、`0xc0→0xd2`、`0x80` 直接返回 4），
  长度不足 `0x2000` 时被夹到 `0x2000`；`0x2dfa58` 之后按附加块逐条用 `0x2df478` 从 flash 取页，
  取回长度与声明不符则 `mvn #2` = `-3`
- 除 `SS_LINK_ENC_LBL` 之外**没有任何密钥名字面量**（`KEKValForDevOnly` 只出现在数据里，
  代码不引用），也没有 AES/KEK 相关的字符串或常量表
- `0x2dfd44` 本身是**参数校验 + 按算法号分派**：逐项检查非空（空则 `mvn r0, #0xd` = `-14`），
  再按 `algo` 分支——`0xC2` 走 `0x2DFD86`，要求 `(slot-2) & 0x15 == 0`
  且 `(slot-2) & 0x2A != 0`，即 **slot ∈ {3, 6}**；`algo` 为 `0x60`/`0x88` 时只换一组 base 常量
  （`0x12000001`/`0x12000002` vs `0x13000004`/`0x13000005`，即 license **slot 编号**），
  其余 `algo` 返回 `mvn r0, #3` = `-4`。分派链为 `bl 0x2df8f4`（读 license 描述符，见上）
  → `bl 0x2e03c8`（探测 + 带 `SS_LINK_ENC_LBL` 的请求）→ `bl 0x2e0006`（释放）
  → `bl 0x2e0090` → `bl 0x2dfcd8`，中间用 `0x42` 与 `0x14000001` 两个常量做标记
- `0x2DB3E6: bl #0x2df8f4`（读 license 描述符）非零则 `0x2DB40C: bl #0x2e0006`（释放）再回到
  `0x2DB3EC: bl #0x2dc48c`；`0x2DB3EC` 返回零走 `Firmware image not found` /
  `No image to boot - forcing EDL mode` 分支，`0x2DB408: b .` 停机
- 调用目标已逐个反汇编确认（`0x2dfd44` / `0x2df8f4` / `0x2e0006` 等，见下两节）：
  SBL 侧**只有装参数块 + 发 doorbell 请求**，没有任何密码学

### KEK 安装走 doorbell，不在 SBL 里做加密

`0x2dfd44` 本身**不是**密码学代码，它只做「参数校验 + 按算法号分派」，最终把活交给
`0x18002000`/`0x18003000` 这对 doorbell/响应寄存器背后的执行环境（实测到此为止；
「即 XPU/RUT 的 SSI、与 QCC5100 的 `ElsManageLicenseKey` 同族」是**推断**）：

- 错误码来自 `mvn`：空参数 `mvn r0, #0xd` = `-14`，`algo ∉ {0x40, 0x60, 0x88}`
  `mvn r0, #3` = `-4`；`0x60`/`0x88` 只是换一组 base 常量
  （`0x12000001`/`0x12000002` vs `0x13000004`/`0x13000005`）
- `algo == 0xC2` 时要求 `(slot-2) & 0x15 == 0` 且 `(slot-2) & 0x2A != 0`，即 **slot ∈ {3, 6}**
- 调用链 `0x2dfd44 → 0x2e03c8 → 0x2dff7e → 0x2e04e8`。`0x2e03c8` 按 base 常量分 4 路
  （TBB 表 `1c 1e 02 1a`，`base-0x14000000 ∈ {0,1,2,3}`，对应 `0x13000012/13/09/0a`），
  先发**探测请求**（`movw` 立即数 `0x113` / `0x106`，参数 5 字），返回 0 才发
  **带 item 名的请求**（`0x1017` / `0x115`，参数 7 字，其中 `+0x14` = item 名指针、
  `+0x18` = `0x10`）。这些立即数是请求头里的接口编号字段，**含义未证实**
- 传输层 `0x2e04e8` 把请求装进 **32 B 结构**（`+0x20`：参数长度左移 1 位，≤0x17 字时内联、
  否则置 bit0 改放指针；`+0x24/0x25`：接口编号低/高字节），随后对
  `0x18002000`（请求 doorbell）/`0x18003000`（响应）做**位翻转式握手**（完整逐步时序见下条）：
  清 doorbell → 等 `0x18003000` bit1 就绪 → 依次置 doorbell bit0/1/2 → 置 bit3 触发 →
  等待响应/数据位取反（`0x18002000` bit5/6/7、`0x18003000` bit4，逐位比对状态）→
  从 `0x18003004` 逐字读回响应。最多重试 3 次；失败路径 `mvn r6, #0x28` = `-41`、
  `mvn r6, #0x1f` = `-32`。等待期间的 `bl 0x2e0474` 是对 **`0x5c500000`** 的
  bit-bang 延时，并且握手期间 `0x5c500000+0x20` 的 bit0 被置 1（链路使能，返回前清除）
  ——SBL 里 `0x5c500000` 有 6 处引用，
  `0x18002000`/`0x18003000` 这一组**只出现在这一个函数里**
- 第二个请求的 item 名是 SBL 中唯一的密钥相关字面量 **`SS_LINK_ENC_LBL`**（vaddr `0x2e2560`，
  仅 1 处引用）；SBL 里**没有** `APP_SBL_ENC_LBL` / `IMAGE_LOADER_LBL` 之类条目名
- 分派表（`0x2e03c8` 的 TBB）之后还有几个本地组装点，同样只是打包 + 发送，没有任何密码学：
  - `0x2e0006`：单发请求 **`0x109`**（接口编号 `0x2`，参数 2 字，`+0xc` = `-1`）；
    要求 `slot-0x11000000-9 > 3` 才继续
  - `0x2e002c`：请求 **`0x10b`**，参数块 `0x20` 字/实际 `0x48` B（`+0x10..0x1c` = 4 个入参，
    `+0x28` = `-1`），接口编号取字面量 **`0x2a1419`**（含义未证实）
  - `0x2dffd2`：请求 **`0x108`**（参数 5 字：4 个入参 + 两个 `-1`，`+0xc` 起）
  - `0x2e0090`：把调用者给的 0x40 字参数块清零后填 `sp+0x20..0x50`，发请求 **`0x10c`**
    （子请求号 `0x30`、参数 `0x40` 字），成功后 `bl 0x2dffa6` 对返回块末 16 B 做
    **大端 16 B 定宽累加**（`ldrb/orr/lsl #8` 逐字节加并向前进位）作为校验和；
    `slot ≤ 1` 时用返回块 `+0x16/+0x17` 组成 16 B 进位累加长度（`(0x10000-x)<<4`，夹到 `0x10000`）
  ⇒ key/iv 从不以可辨识的常量出现在这些路径上，与「key/iv 只在 secure side」一致
- **这条 doorbell 不是 SBL 专用**：`0x18002000`/`0x18003000` 在主固件 `fw_QCC_IMAGE`
  （外层 `ph31`，握手函数 `0x2e363c` 起同一套时序）与 `FW_fw_blob.bin`（`0x310c2e`、`0x539df2`、
  `0x53dd4a`）里同样出现 ⇒ 整个固件族共用这一个 secure 服务接口，**主固件也用它**
- **主固件侧的传输层与 SBL 分了两层**：主固件 `0x2e322c` = SBL `0x2dff7e`（返回码翻译段
  逐字节相同：`-34 → 2`、`-32 → 1`、其他非零 → `-1`，返回 0 时取 `[参数块 + 入参数组[+8]]`），
  它调的握手函数在 **`0x2e363c`**（`sub sp,#0x44` 在 `0x2e3640`；文件 `0x2f5954+0x63c`
  = `0x2f5f90`）= SBL `0x2e04e8` 的**同一函数的另一份编译产物**：
  同样先 `memset` 两个 0x20 B 块，把参数长度写进 `+0x24`（`bfi r3, r4, #1, #7`，≤0x17 字内联、
  否则置 bit0 改放指针并把长度写 `+0x2c`）、接口号高低字节写 `+0x25/+0x26`，然后走同一串位操作
  （等 bit8 就绪、`orr #8` 触发、`bfi/bfc #0x10/#0x18` 那对写字节计数、`ubfx/eor` 逐位比对），
  延时同样是 `bl 0x2e35c8` → `0x5c500000`。**两侧握手协议逐指令一致**（SBL 侧对应
  `0x2e04bc`/`0x2e0474`）
- **握手协议逐步（两侧同一份源码，主 `0x2e363c` ↔ SBL `0x2e04e8`）**：入参 `(接口号 r0, 参数数组 r2,
  参数字数 r3)`；先 `memset` 两个 0x20 B 块（请求块 `sp+0x20`、响应块 `sp`），组好请求块后：
  1. 最多 3 轮：清 `0x18002000`（请求门铃）→ 延时 → 查 `0x18003000`（响应）bit1，未就绪则清
     `0x5c500000+0x20` bit0 并再延时；轮数用尽 → `-41`
  2. 置 `0x5c500000+0x20` bit0（**时钟/链路使能**，成功路径在返回前清掉它）→ 轮询门铃 bit3 就绪
     → 清门铃 → 等响应 bit1 → 依次把门铃 bit0、bit1、bit2 置 1 → 延时 → 等响应 bit4
  3. 置门铃 bit3 **触发**；本轮是最后一次则 `-41`
  4. 从 **`0x18002004`** 把请求块逐字拷出（长度 = 请求块 + 参数字数，即含头 + 参数），随后
     门铃 `bfi #0x10,#8` 写入 **`0x1c`** 再 `bfc #0x18,#8` 清零（字节数/子命令窗口），
     再逐位校验回环：**门铃 bit7 ↔ 响应 bit6**、**门铃 bit5 ↔ 响应 bit4**（各自读回后翻转本地位）
  5. 从 **`0x18003004`** 把响应块逐字拷进栈（同一步长），翻转门铃 bit6 → 延时 → 门铃写 0 → 再延时
  6. 响应 **bit2 置位 ⇒ `-32`**（`mvn #0x1f`；配合传输层 `0x2e322c`/`0x2dff7e` 的
     `-32 → 1`、`-34 → 2`，1 就是上层看到的「忙/未就绪」）
  7. 返回码 = 响应块 **byte[7]（有符号）**；byte[4] bit0 置位 ⇒ 覆盖为 `-41`；否则把响应
     `+8` 起、最多 `min(参数字数, 0x18)` 字节拷回调用者的参数数组
     （`bl 0x2e3610` ↔ `0x2e04bc`）
  ⇒ 一次调用实际搬动的字节数 = `0x20 + 参数字数`（所以传输层取「返回状态」用的是
  `[参数块 + 入参数组[+8]]`，即响应的 byte[7]，不是固定偏移）；
  「服务未就绪」的唯一可观测特征是响应 bit2（`-32`）与 `-34`，二者都不区分超时种类
  —— 即「待探索」里那条 `update_kek → -11` 只能靠设备侧抓位确认
- **主固件 `ph31` 是完整的「解密并跳转」引导 stub**（vaddr `0x2e3000`，file `0x2f5954`，
  `0x43fc` B；两个 build 逻辑相同，长度 `0x43fc`/`0x43cc`），调用链与 SBL 侧同族，
  doorbell 接口号集合与 SBL 成对（见下）：

  ```
  0x2e30b0  ELF 入口 0x002E30B1 所在函数（memset(RAM 0x20139000,0,0x30ec) → sp ← [0x20139000]）
            → 0x2e3010  引导主流程
  0x2e3010    bl 0x2e30d0  装载流程；失败打印 "Error loading FW decryption key"
  0x2e30d0    0x2e5a0c(1)（写 RAM 0x2013bf7c..bf90：1/0x26/0x180/0x4d/4；参数非 0 时改写
                0/0/0xf0/0x960）→ 0x2e5bf4(2)（0x2013bf98+8 = 2）→ 0x2e58b8（内含 0x2e4d62
                的 0x2e476c id 0x4f/0x55/0x50/0x51/0x52/0x53/0x54 序列；成功写 0x48c57000=0x5c）
              → 0x2e58d0（读 vaddr 0x2e6ae4 的 u16（包内为 0）；失败走 0x2e5888/0x2e5848，
                都经 0x2e5014 访问 flash device 0x100）
              → 5 次 bl 0x2e476c（algo 0x34/0x61/0x68/0x69/0x6d，n=1、mode=3；
                0x2e476c = SoC 外设寄存器写：(sub<<6)&0x1c0 | (n<<2)&0x3c |
                (clz(len)>>5)<<9 | mode，写入 ((0x5c800+0x100+id)<<12)，即 0x5C9…000；
                len==0 时先 bl 0x2e4750；id > 0x6d 直接返回 1）
              → 0x2e5a54(0x2710) → 0x2e4524（装载 license 表）
              → bl 0x2e3d94(0, 0x11000004, &desc)
              0x2e58b8/0x2e58d0 返回 1 时 bl 0x2e45d4（写 0x5c500000+0xd8 = 1 后死循环）再重试；
              0x2e3d94 的失败码 strb 到 RAM 0x20139000 并返回 1
  0x2e3d94    0x2e3fe4 读 license 描述符 → 0x2e3af8 取条目 → 0x2e3aa0 映射 secure slot
              → 0x2e3484 用请求 0x117/子号 0x1147 读条目 → 0x2e3b38 取回条目
              → 成功 0x2e3d24（0x3ff3000 页的 0x2000 擦除 + 读页校验），失败 0x2e32b4 释放会话
  0x2e3010    0x2e30d0 成功后按 0x2e6f20 指向的段表（[+3] 段数，stride 0x24：+8 起址/+c 长度/
                +0x10 目标）逐段 bl 0x2e3340（请求 0x10c），末尾 0x2e32b4 释放会话；
                解密失败打印 "Error decrypting segment"，卸载失败 "Error unloading FW decryption key"
              成功打印 "[%012lu] <inf> booting decrypted app" 后
                ldr r3,[0x2e6f20]; ldr r3,[r3,#4]; blx r3
                （0x2e6f20 槽在包内非零：段数 3、stride 0x24、字段 `04 00 / 4c d7 24 00` 等，
                  b64 对应槽 `03 00 06 06 … 00 00 04 00 74 e9 21 00` ⇒ 段表随 build 变；
                  但 [+4] 入口槽在两侧包内都是 0，入口由更早阶段填入）
  ```

  两侧**共有**的接口号（`bl 0x2e322c`/`bl 0x2dff7e` 逐个反查；主地址 ↔ SBL 地址）：
  `0x101`/`0x203`、`0x108`、`0x109`（参数为接口号 `2`）、`0x10b`+`0x2a1419`、`0x10c`/子号 `0x30`、
  `0x111`/`0x804`、`0x116`/`0xa806`、`0x117`/`0x1147`、`0x118`/`0x16`：

  | 请求 | 主固件 ↔ SBL | 参数块 |
  |------|--------------|--------|
  | `0x101`/`0x203` | `0x2e34f2` ↔ `0x2e028a` | 4 字（slot、子号、`-1`） |
  | `0x108` | `0x2e3280` ↔ `0x2dffd2` | `0x108` + 子号 `0x14`，5 字 |
  | `0x109` | `0x2e32b4` ↔ `0x2e0006` | `0x109` + 接口号 `2`（**不是**子号 `0x8`），释放会话 |
  | `0x10b` | `0x2e32dc` ↔ `0x2e002c` | `0x10b` + `0x2a1419`（接口号），48 B 块；slot−`0x11000000`−9 ≤3 时直接返回 4 |
  | `0x10c`/`0x30` | `0x2e3340` ↔ `0x2e0090` | 0x40 字块；`0x2e3360` 处 `tbb`（`df e8 02 f0 02 22 25 28`）按 slot−`0x11000000`−4 改参数 |
  | `0x111`/`0x804` | `0x2e3592` ↔ `0x2e0354` | 6 字，长度 `0x88`，返回 4 B 写结果区（主 `0x2013a004` / SBL `0x2013bf48`） |
  | `0x116`/`0xa806` | `0x2e351c` ↔ `0x2e02b4` | 12 字：先 `0x2e34f2`(长度 `0x20`) 再 `0x2e3474` 开会话，三段参数（`+0x20`/`0x44`、`+0x64`/`0x10`、`+0x74`/8，第 3 段长度写 0），结尾 `0x2e32b4` 释放 |
  | `0x117`/`0x1147` | `0x2e3484` ↔ `0x2e021c` | 12 字：段 `+0x20`/`0x44`、`+0x64`/`0x10`、`+0x74`/8，`+0x30 = -1`；句柄写回 `[r7]` |
  | `0x118`/`0x16` | `0x2e3438` ↔ `0x2e01b4` | 5 字（常量 `0x14000001`、`+0x1c = 0x70`）；`0x2e3474` ↔ `0x2e01f0` 是硬编码 slot `0x1300001d` 的包装，`0x2e3484`/`0x2e351c` 都先调它 |

  **SBL 独有**：`0x10e`/`0x1446`（`0x2e038a`，9 字、长度 `0x24`）、`0x119`/子号 `1`
  （`0x2e0200`，4 字）、KEK 安装路径 `0x2e03c8` 内的 `0x113`/子号 `0x106`（slot
  `0x13000012/13/09/0a` 四选一，`tbb` 按 slot−`0x14000000` 选）与 `0x115`/子号 `0x1017`
  （9 字块，含 `"SS_LINK_ENC_LBL"` 指针 + 长度 `0x10`，取回句柄后 `0x2e0006` 释放）。
  **主固件独有**：无——`ph31` 内除上述 9 对之外不再出现别的接口号。

  （`0x2e34f2` 也用于 `0x2e3184` 的错误上报路径：`0x2e318c` 先放初值 `0x7b`，`0x2e3192` 的
  `0x101`/`0x203` 用**新值覆盖**它（不是累加），错误码折算 = `x % 0x6B5FCA6B`
  （`umull ×0x4c4b40 >> 21` 的取模魔数）随后打印
  `Please visit https://fburl.com/fwd_troubleshooting for more info.` + `Error code: %d`。）
- **`SS_LINK_ENC_LBL` 只存在于 SBL**：在 `fw_QCC_IMAGE`（含 seg0 与 `ph31`）里搜 `SS_LINK`/`LBL`/
  `lic_store`/`ENC` **全部 0 命中**（SBL 里该串在 file `0xf718`）⇒ 主固件的解密路径不引用任何
  密钥名字面量，只有上面那条 doorbell 请求流
- **`0x2e490c(code)` 不是错误码文本表，而是 `switch(code)` 的 `tbh` 跳转表**（表基址 `0x2e491c`，
  6 个半字项 `0xb/0x51/0xcb/0x11e/0x16c/0x2001`，`code>5` 直接返回），每个 case 播一条 LED pattern
  并写 RAM 去重标志 `0x2013bef4`（同值则跳过）；pattern 全部通过下面的 LED 驱动发：

  | code | handler | 日志串 | 写入设备 `0x64` 的寄存器对 |
  |------|---------|--------|---------------------------|
  | 0 | `0x2e4932` | `playing LED boot pattern`（`0x2e6e04`） | `0x0104 0x0107 0xff1d 0x7030 0x7031 0x0109` |
  | 1 | `0x2e49be` | `playing LED factory reset pattern`（`0x2e6e2c`） | `0x0105 0x0011 0x0013 0xff1d 0x4333 0x0808 0x0307 0x2230 0x2231 0x2235` |
  | 2 | `0x2e4ab2` | `playing LED low battery pattern`（`0x2e6e60`） | `0x0105 0x0207 0xff11 0xff1d 0x0035 0xaf36 0x0209`，再延时 `3000`（`bl 0x2e462c`） |
  | 3 | `0x2e4b58` | `playing LED EDL pattern`（`0x2e6e90`） | `0x0105 0x0207 0xff11 0xff1d 0x0035 0x0036 0x0209` |
  | 4 | `0x2e4bf4` | `playing LED FWD pattern`（`0x2e6eb8`） | `0x0106 0x0407 0xff12 0xff1e 0x003a 0x003b 0x0409` |
  | 5 | （表项 `0x2001` 跳出 `ph31`） | — | — |

  ⇒ `0x2e3184` 的错误上报路径把 `0x101`/`0x203` 的返回值折算（`% 0x6B5FCA6B`）后交给
  `0x2e490c`，即「先按错误码播灯、再打印」；`code == 5` 的表项 `0x2001` 落在 `ph31` 之外，
  所以这一路是否真有灯态取决于运行期返回值
- **LED 驱动是位敲 I²C，不是 SoC 外设**（`ph31` 内三个函数）：`0x2e4834(dev, buf, len)` 做
  `start → (dev<<1)&0xfe → 逐字节 → stop`（逐字节走 `0x2e47f4`，start/stop 与时钟走
  `0x2e47c4`/`0x2e47dc`），LED 芯片地址 **`0x64`**；`0x2e4878(init)` 幂等（RAM 标志 `0x2013bef5`），
  先写 `0x5500`、`0x0101`、`0x0103`，再对寄存器 `0x10..0x1e` 的 19 个通道逐个写 `val,0xff`
  （`0xff` = 关），成功后置 `0x2013bef5 = 1`。每个 handler 入口都先 `bl 0x2e4878`
- **license store（`ph31` 与 SBL 是同一份源码的两份编译产物）**：逐函数字节比较后确认，
  下表每对函数**只有 RAM 基址字面量与 `bl` 目标不同**（其余逐字节相同）；两侧 RAM 基址对应
  表头 `0x2013a098` ↔ `0x20139160`、条目计数 `0x2013a094` ↔ `0x20139158`、
  `0x111` 结果区 `0x2013a004` ↔ `0x2013bf48`：

  | 作用 | 主固件 | SBL |
  |------|--------|-----|
  | 传输层（doorbell 请求 + 返回码翻译） | `0x2e322c` | `0x2dff7e` |
  | doorbell 握手（`0x18002000` 位敲） | `0x2e363c` | `0x2e04e8` |
  | 大端 16 B 进位累加校验和 | `0x2e3254` | `0x2dffa6` |
  | `0x108` / `0x109` / `0x10b` / `0x10c` 包装 | `0x2e3280/0x2e32b4/0x2e32dc/0x2e3340` | `0x2dffd2/0x2e0006/0x2e002c/0x2e0090` |
  | license id → secure slot 表 | `0x2e3aa0` | `0x2df600` |
  | 取条目（stride `0x8a`） | `0x2e3af8` | `0x2df658` |
  | 取条目内容（含 `0x111`） | `0x2e3b38` | `0x2df698` |
  | 擦 `0x3ff3000` 页 / 读页+校验+必要时擦除重试 | `0x2e3cf0` / `0x2e3d24` | `0x2df850` / `0x2df884` |
  | 装载并校验单条 license | `0x2e3d94` | `0x2df8f4` |
  | 逐条目循环 / 描述符校验 | `0x2e3e06` / `0x2e3ef8` | `0x2df966` / `0x2dfa58` |
  | 读描述符（按 `slot&0xc0` 分派） | `0x2e3fe4` | `0x2dfb44` |
  | 取表头状态 / 取条目数 / 取页窗口 | `0x2e42f4` / `0x2e4310` / `0x2e434c` | `0x2df0f8` / `0x2df15c` / `0x2df228` |
  | store 命令分派 | `0x2e437c` | `0x2df258` |

  SBL 另有 `0x2df114`：与 `0x2df15c` 同名同语义但**多返回一个 `+0x83c` 字段**；
  SBL 侧没有主固件的 `0x2013be08`/`0x2013be60` 两组子项命令数组。

  **表布局（表头基址 = 上表 RAM 地址）**：`[+0]` 已初始化标志、`[+1]` 装载标志、
  `[+2]` 存在标志、`[+3]` 状态、`+0xc` 表基址、`+0x814` 条目区长度、
  **`+0x81c` 条目数（≤8，否则 `-20`）**、`+0x820` 后继基准、`+0x83c`（SBL 的 `0x2df114` 也返回它）、
  `+0x860/+0x864` 页窗口对（任一为 `-1` → `-22`）、`+0x868` 首条目基准（`-1` 时改写为
  `0x3800000`）、`+0x870` 起条目数组（stride **`0x2a0`**），条目内 `+0x87c` 子项数（≤10）、
  子项 stride **`0x40`**，字段 `+0x890`（地址基址）/`+0x894`（命令字节）/`+0x8a4`（长度）。
  **表头 tag 是 `"QCOMFWD0"`**（字面量 b75 `0x2f6f18`、b64 `0x2caeb8`、SBL `0xc25c`，
  三处都紧邻该侧 RAM 基址字面量）；**条目头**的 magic 才是立即数
  `0x6d6f6351`+`0x74726150`（`"QcomPart"`，串本身两侧都在：ph31 `0x2f6c38`、SBL `0xc1ac`）。
  命令分派 `0x2e437c(idx, cmd, &addr, &len)`：表未初始化 `-7`；`idx==0` 或 `idx>计数` `-21`；
  `cmd==0xff` `-1`；`cmd==3` 返回 `+0xc`/`+0x814`；`cmd==0xd2` 转 `0x2e434c`；
  `(cmd & 0xfd)==0` 返回条目数、长度 `0x2a0`；`cmd == 子项命令字节` 返回
  `表 + 0x2a0*(idx-1) + 子项*0x40 + 0x890 + 条目数游标`、长度 `+0x8a4`；条目子项数为 0 `-3`。

  - `0x2e4524` 装载：`memset(表+4, 0, 0x868)`（从 flash 读 `0x2013a09c` 起 0x868 B）失败、
    或前两字不是 `0x4d4f4351`+`0x30445746`（即 `"QCOMFWD0"`）→ `-5`；条目数 >8 → `-20`；
    `+0x868 == -1` 时先写 `0x3800000`；随后置 `[+1]=1` 并逐条 `bl 0x2e4178(n)`（`n=1..count`），
    计数写 RAM `0x2013a094`，置 `[+0]=1`，最后 `bl 0x2e4470` 刷新状态。
  - `0x2e4178(n)`：`n-1 ∉ 0..3` → `-20`。条目读失败、magic 不符或子项数 >10 → memset 该条目 +
    `0x2013be08[(n-1)*11] = 2` + `0x2013be60[n-1] = 0` → `-4`；否则把各子项命令字节依次写入
    `0x2013be08 + (n-1)*11`、追加 `0x02`、再用 `0xff` 凑满 11 B（子项数 0 时首字节写 `0x02`、
    计数 1），计数写 `0x2013be60[n-1]`；`+0x840` 偏移记账（后继基准取下一条的 `+0x820`，
    首条目取 `+0x868`）。
  - `0x2e4470` 刷新：清 `[+2]/[+3]`；扫 `+0x10..+0x810` 的 word 位图（bit1..31）；任一 word
    bit1 置位 → `[+2]=1`，读 flash `0x5c513000+0x170` 作计数器，为 0 则 `[+3]=1` 并返回 0；
    否则从 vaddr `0x2e6c04` 的命令表（包内 `01 02 03 00`，b75 file `0x2f9558`）逐字节
    `bl 0x2e437c(r8=4)` 重读，返回长度等于游标才推进并记 `r4 = cmd`；最终 `[+3] = r4`，
    `r4 == 0` → `-6`（扫描阶段计数器耗尽同样 `-6`）。
  - `0x2e42f4`：`[+2]` 为存在标志、`[+3]` 为状态；未初始化 → `-7`。
- **描述符/条目侧（同上表）**：
  - `0x2e3fe4`：`0x2e42f4` 取状态 → 按 `slot & 0xc0` 分派 `0xc8`（`slot&0xc0==0x40` 时先把状态
    字节 `1↔2` 交换）/ `0xd2`（`0xc0` 分支；长度 <`0x2000` 夹到 `0x2000`）；
    `0x80` 分支直接返回 4；`0xc0` 分支返回 `-22` 时强制 `0x2000/0x2000`；读 `0xc` B 头 →
    `0x2e3ef8`（`0xc0` 失败先 `0x2e3cf0` 擦页再重读重验）→ `desc[8] = desc[0]+0xc+cnt*0x8a`、
    `desc[0x12] = +0xc+cnt*0x8a + 附加块数*8`；逐附加块（stride 8）读、必要时 `0x2e3918` 回写；
    读失败 `-3`；其他 `slot & 0xc0` 值 → `-1`
  - 条目 stride = **`0x8a`**（`0x2e3af8` 用 `mla` 算 `desc[0]+0xc + (n & ~0xc0)*0x8a`），
    `n ≥ desc[0x16]` → `-1`、条目区读失败 `-3`、条目两个长度字全零 `-13`
  - `0x2e3aa0`：license id `0x3000+i` → secure slot 常量（`i=0..7` 依次
    `0x1300001e/1f/27/28/29/24/25/26`，越界返回 0），`tbb` 表两侧逐字节相同
  - `0x2e3b38`：`id < 0x3000` → `-4`；`id == 0x3000` → 清零结果区，`0x2e32dc`（slot
    `0x11000006`/`0x11000007` 二选一）再拷 4 B，失败 `-8`；`id-0x3000-2 ∈ 0..5` 时按
    mask `9`→`0x12000000`、`0x12`→`0x12000001`、`0x24`→`0x12000002` 选 slot，越界 `-4`；
    随后 `0x2e3592`（长度 `0x88`）失败 → `-7`
  - `0x2e3ef8`：`desc[0xc]`（u16 版本）**必须 ∈ {1, 0xffff}**，否则 `-10`；
    `desc[0xe]`（u32 状态）`0xe7f87eed`（keystore magic）→ `0x2e3e06(1,1)` 变体、
    `0x180781ed` → 直接返回 0、`0xde0aa0ed` → `0x2e3e06(0,0)`、`0xffffffff` → 从 vaddr
    `0x2e6fe8`/`0x2e723c` 取 12 B 写 `desc[0xc..0x18]` 再复检；其他 → `-11`；
    成功后把状态**改写为 `0x1807:81ed`**（两次 `strh`）并 `0x2e3918` 回写前 `0xc` B
    （回写失败 `-3`）
  - `0x2e3e06`：条目数 0 → 返回 0；单条目 >`0x42` → `-12`；`0x2e3af8` 返 `-13` 跳过；
    只在有 writeback 标志时 `0x2e3d94(0xc0)` 重读
  - **`0x2e3c00` 按条目 license id 分派期望请求号**（`r2 = id-0x3000`，`tst` mask 依序判，
    实测 mask `0x13` 先命中，故 `0x3007` 走 `0x20`）：`0x3000 → 0x10`、
    `{0x3001,0x3004,0x3006,0x3007} → 0x20`、`{0x3003,0x3007} → 0x44`，
    `0x3002/0x3005` 与其他 id、`id-0x3000 > 7` → `-4`；期望号与传入值不符 `-5`；
    `0x2e3280` 发请求 `0x108` 失败 `-6`（slot 由 `0x2e3aa0` 得到）→ `0x2e3b38`（条目 `+0x86`）→
    `0x2e351c`（`0x116`/`0xa806`）→ `0x2e32b4` 释放会话；`r1 == 0` 的调用方跳过 `0x108`
    直接做 `0x116`；任一环节非 0 → `-9`；成功才 `0x2e3918` 把条目写回
    `desc[0] + 0xc + 0x8a*(idx & ~0xc0)`（写回失败 `-3`）
  ⇒ **条目内容（含长度与属性）从不以明文出现在包内**：它是 secure side 用
  `0x117`/`0x1147` 返回的运行时数据，`ph31` 只搬运并逐页写回。这与上面「f2 = 明文段 +
  长度/属性」的形态一致——校验值是 secure side 按条目表算出来的，包内静态分析到此到顶
- **stub 的等待/轮询骨架**：`0x2e5a54(tick)` 是唯一的时间推进调用；`0x2e462c(ms)` 每
  `1000` tick（= 1 s，常量 `0x2710`）走一步，并把累计 tick 交给 `0x2e45f8`，后者只在
  `tick % 1000 == 0` 时打印一行 `"[%012lu] <inf> waited %d seconds"`（vaddr `0x2e6de0`、
  file `0x2f9734`；秒数 = `tick * 0x10624dd3 >> 38`，该魔数即除 1000，故 tick 是毫秒），
  ⇒ 每等待 1 秒输出一次。`0x2e45e4` = `0x2e5c40()` 之后取 `0x2e5ba4() == 1`，
  被 7 处轮询循环用作退出判据（含 CRC 循环 `0x2e4650` 与
  `0x2e4ef2/0x2e4f48/0x2e4ff4/0x2e5726/0x2e57fe/0x2e5a7e`）⇒ stub 的失败形态是
  「卡在轮询里」，不是崩溃。
- **`ph31`（b75）/ `ph30`（b64）跨 build 的字节级差异定位**：前 `0xfdc` B **逐字节相同**，
  其后共 347 处差异（段长 `0x43fc` vs `0x43cc`）**全部落在字面量/数据区**：这些偏移在反汇编里
  都落在字面量池或表体里（capstone 常把它们反成指令，须 hexdump 交叉验证），代码逐字节相同
  （实测 `0x2e3fe4`/`0x2e3b38`/`0x2e437c`/`0x2e4524`/`0x2e4470`/`0x2e3aa0`/`0x2e3af8` 处两侧一致）；
  `0x2e490c` 的跳转表与五个 handler 在 b64 里反汇编也逐指令一致。差异 run（段内偏移）：
  单字节/双字节的 `0xfdc`、`0xfe0`、`0x1d4c`、`0x1e7c`、`0x2168`、`0x2434`、`0x247c`、
  `0x258c`、`0x267c`、`0x2770`、`0x2844`、`0x28b4`、`0x3118`、`0x31e0`，加上整块数据区
  `0x3f22..0x407d`、`0x420c..0x4240`、`0x4344..0x43ca`；已核对的例子：`0x2e3fdc` 处是
  `0x2e723c`/`0x2e6fe8` 两个指针（b64 为 `0x2e720c`/`0x2e6fb8`），`0x2e6f20` 段表槽包内非零值
  随 build 变。⇒ 差异只是字面量池位置平移，`ph31` 逻辑跨 build 完全一致
- **stub 自己算的校验和是 CRC-32**（`0x2e4650`：`eor` + 右移 + 多项式常量 `0xEDB88320`，
  即标准反射 CRC-32；入口先取反、出口 `mvns` 取反，等价于带 `0xFFFFFFFF` 初值/异或输出的
  CRC-32），`0x2e4694` 先 CRC 再调 `0x2e5ca0(buf, len)`，后者是**等硬件定时器到期**：
  写 `0x4888c000+0x270/+0xc30..+0xc3c` 配常量 `0x7a1200` 与 `0x4c4b40` 及 RAM `0x2013bf94`，
  轮询 `+0xc40` bit0，退出时写 `+0xc44 = 0x3c02f`
  ⇒ `0x4888c000` 是 QCC5100 上此前未记录的外设基址（LE 字面量在 QCC 里 6 处：
  `0x2f8590`/`0x2f85ec`/`0x2f8660`/`0x2f86e0`/`0x2f870c`/`0x2f8a88`，都在 `ph31` 内；
  `0x7a1200` 1 处、`0x4c4b40` 2 处），
  形态与 GCC/GSBI 硬件定时器一致——**这段等待不消耗 CPU，也不是软件循环延时**
  ⇒ 引导链里的校验只有一级 CRC-32；
  「待探索」里 OTA 块头那个 16 bit 字段仍未被常见 CRC-16/求和解释，不要拿这条当结论

推论（**未证实**）：SBL 只是把镜像交给 secure side 并用 `SS_LINK_ENC_LBL` 这条 license 触发解密，
**AES key/iv 与 KEK 一样只在 secure side 可见**。因此「盲试零密钥 + 全零 IV」的先验进一步降低，
`0x3D44` 那条 f2（解密后 phdr[24] 明文）很可能无法在包内离线复现。

SBL 还输出板级标识：`P1 FF`, `P2 FF`, `EVT FF`, `EVT1 FF`, `EVT2 FF`, `DVT FF`, `DVT1 FF`, `PVT FF`, `PVT1 FF`。

### QCC_RAM_patc 里没有解密逻辑

`fw_QCC_RAM_patc` 只有 3 个 phdr（`ph2` = 唯一的 RWX 段，file `0x11b0`、vaddr `0x21e64`、
80,492 B，可整段用 `sbl_disasm.py --part fw_QCC_RAM_patc` 反汇编）。全段扫描结果：

- **没有**任何 secure 调用常量（`0x18002000`/`0x18003000`/`0x5c500000` 均不出现；
  只有 `0x18000000` 一处，是 ROM 基址类常量），也没有接口编号（`0x106`/`0x113`/`0x1017`/`0x115`）
- **没有任何可读字符串**与密钥相关：全部可读串只有构建信息（`Sep 30 2024`、`07:15:36`、
  `BTFW.SLATE.2.0.2-00072-PATCH-1`、` PatchVer=0x%X SoCID=0x%8X `、
  `Patch Release PF=QCC5100ROM= 0200 BUILD=…`、芯片号 `02007CC0`）与 Thumb 编码巧合形成的噪声字节

⇒ 「反汇编 patc 找密钥派生逻辑」这条线索**出局**：解密不在 patc 里，patc 只是 ROM 补丁
（版本串与 `PATCH-1` 后缀、`PF=QCC5100ROM` 相符）。密文的 key/iv 入口仍然只有上面那条
doorbell 路径。

## 日志出口：共享内存 → UNPA，腕带上没有可用物理通道

`ph31` 明文区（`[0:0x56900]`，3,339 条字符串）里日志栈的符号齐全：

| 证据 | 偏移 | 含义 |
| --- | --- | --- |
| `dbg_io_shmem.c` / `DBG_SHMEM` | `0x4feb3` / `0x4fea9` | 日志后端 = **共享内存** |
| `diag.c` / `diagbuf.c` / `DIAGBUF_SIZE` / `diag_f3_trace.c` | `0x4f949` / `0x4fa5d` / `0x4fcd6` / `0x4fe70` | 高通 diag 栈，消息进 `diagbuf` 环形缓冲 |
| `diag_get_padlen - Only non-HDLC encoding is supported` | `0x4fb79` | diag 封装 = **non-HDLC** |
| `unpa.c` / `unpa_client.c` / `unpa_resource.c` / `unpa_ipc_apps` / `unpa_pwr_mgr` | `0x4f77c` / `0x4f85c` / `0x4f7b0` / `0x4f471` / `0x4f660` | UNPA 桥（QCC 侧对主协处理器的高吞吐通道） |
| `glink_wrapper.c` / `ipc_core.c` / `shmdma_core.c` / `shmdma_platform.c` / `IPC SHMEM Heap Init failed` | `0x4ef48` / `0x4f240` / `0x4eb90` / `0x4eca0` | 搬运层 = GLINK + SHMDMA，堆在 RAM |
| `dsp_apps_diag_cmd/ctrl/data` | `0x4f0c0`+ | diag 的 command/control/data 三条 item |

⇒ 那 20 条 `[%012lu] <inf> …` 启动日志（见「SBL 启动流程」的日志字符串池）落在 `diagbuf` 里，
**没有搬运者就走不出来**；出口物理层是 diag 共享内存 → UNPA/GLINK 桥，不是 UART。

明文区关键词命中数（QCC `ph31` 的 `[0:0x56900]`、SBL 明文区 `[0:0x4260]`、patc 明文区 `[0:0x11b0]`
三份都是 **0**；密文区里 `i2c` 只在高熵噪声里偶然出现 2 次，不计）：

- `l2cap` `gatt` `ble_` `gap_` `sm_` `advertis` `psm` `credit` `connection` `ppb` → **0**
  ⇒ BLE 栈整个在 88% 密文里，明文区没有任何可挂钩的符号 ⇒ **不能指望 BLE 拿到固件日志**
- `uart` `usart` `baud` `tty` `console` `serial` `spi` `i2c` `pinmux` → **0**
  ⇒ 包内没有任何 UART/SPI 驱动痕迹（LED 那条 I²C 是位敲 GPIO，也不含 `i2c` 字面量）

**Type-C / USB 已实测出局**（腕带插到 Mac，插线时腕带有充电指示）：

```
system_profiler SPUSBDataType            # 0 行
ioreg -n IOUSBHostDevice -r              # 0 个节点
ioreg -r -c IOKit                        # kUSBProductString/VendorString/SerialNumberString 0 命中
ls /dev/cu.*                             # 无新增（只有 Bluetooth-Incoming-Port / debug-console / wlan-debug）
pmset -g batt                            # AC Power；AdapterDetails = 65W/20000mV/3250mA
```

Mac 侧 PD 协商正常 ⇒ 口子和线都在工作，是**对端没有 USB device**：腕带 C 口只接 VBUS/GND，
DP/DM 未接或 device controller 不上电。⇒ 通过 C 口接 USB 串口/diag 这条路判死。

⇒ **剩余唯一入口是拆机找 UART / JTAG 测试点**。doorbell 那两个指针（`0x18002000`/`0x18003000`）
是**纯数值字面量**：明文区没有 `0x18002000` 这类 ASCII 文本（0 命中；QCC 字面量在 `0x2f61ac`/`0x2f61b0`），
所以抓不到「带地址文本的日志」，只能做寄存器级观测。
`0x5c500000`（doorbell 握手与 LED 位敲共用的那组寄存器基址，stub 用它做 bit-bang 延时）
可作为 UART 候选基址去试；它的字面量（LE）在 QCC 里 4 处：`0x8d98`（外层 seg0 的数据表里）、
`0x2f5f60`、`0x2f61a8`、`0x2f6f34`（后三处在 `ph31` 的代码/字面量区）。同一区域里还有
`0x5c513000`（2 处：`0x8d7e`、`0x2f6e70`）与 `0x5c900004`（`0x2f70bc`；代码 `0x2e4750`/`0x2e476c`：
`base + 0xc000 + 4` 写入按索引左移 12 位的值）。
设备侧观测（doorbell 请求/响应字节流、`update_kek` 的 `-11`）都以此为前置条件。

## slnv20_IMAGE 格式（部分解析）

`fw_slnv20_IMAGE`（4,092 字节）是设备出厂 NV（non-volatile）配置镜像，**两个 build 字节完全相同** → 与 build 无关，存储工厂默认配置。非 ELF，无内部 `OTBH`/`QcomPart` magic。

### 文件头与顶层记录框架（offset 0x0000–0x085F）

文件是**记录流**，从 0x0000 起：`id(u16 LE) + len(u16 LE) + data[len] + crc(u16 LE)`。顶层仅 4 条记录，之后进入非记录区：

| 偏移 | id | len | 说明 |
|------|-----|-----|------|
| 0x0000 | 0xF802 | 15 | 镜像头。data（0x0004–0x0012）= `02 00 06 00 00×9 ad 5a 00`：**chip_id = 0x0600 @ 文件 0x0005**（data+1）、**part_id = 0x5AAD @ 文件 0x0010**（data+12）。crc = `00 00` |
| 0x0015 | 0x0651 | 2048 | NV 主体容器（见下「item 流」）。crc = `00 00` |
| 0x081B | 0x3290 | 56 | 配置（data 0x081F–0x0857）。crc = `00 00` |
| 0x0859 | 0x0000 | 0 | 终止标记（6 字节全零） |

0x085F 起进入**非记录区**：`00 c8 00 19` + 7× u32 `0x1900C808`（0x0863–0x087F）+ `08 05 a0 00 08 0a 40 01 08 37 60`（43 字节，语义未明），随后是更多 item（0x088A 起，见下）。

> 旧表（0x02–0x03 `0x000F`、0x04–0x05 `0x0002`、0x14–0x15 chip_id `0x5100`、0x16–0x17 variant）均为记录头/data 字段的误读，已按上述记录框架更正。

### 块分配表（offset 0x0128–0x019C，**唯一副本**）

30 个 u32 条目，格式 `(seq << 16) | type`，位于记录 0x0651 的 payload 内（item 0x0200 的 data+0xA2）：

- `[0]` `0x03000000`（seq=768, type=0）表头
- `[1–3]` seq=768, type=0x0012
- `[4–11]` seq 1024→2816（步长 256）, type=0x0012
- `[12–15]` seq=768 ×4, type=0x0012
- `[16–23]` seq 1024→2816 再次升序, type=0x0012
- `[24–27]` **降序** 3840/3584/3328/3072, type=0x0012（旧文档误记为升序）
- `[28]` `0x00000012`（seq=0）、`[29]` `0x00000000` 终止

表头模式（`03000000 03000012×3`）与表尾模式（`0f000012 0e000012 0d000012 0c000012`）在全文件**各只出现一次** → 旧「8× 副本」说法作废。与 OTBH 块组模型（64 KB sector）的对应关系尚未确认。

### item 流（嵌套结构）

记录格式同上。**顶层只有 4 条记录**（上表）；0x0651 的 payload 内部嵌套子 item，旧表中的多数「item」实为 0x0651 payload 内的子记录或其后非记录区的记录，并非顶层：

- 0x0651 payload 头部区：+0x00–0x08 全零、+0x09 哨兵 `ff fe 0f fe d8 3f 5b 87`、+0x11 `08 00 08 00`、+0x1D u16 `0x0355`（853，含义未明）
- 子记录（文件偏移）：0x0011@0x003E(6)、**0x0200@0x0080(360，块分配表在其 data+0xA2)**、0x0100@0x021A(31)、0x0100@0x0263(1000)、0x0702@0x0657(513)
- 0x0702（传感器配置）：EMG 采样率 2048 在 data+0xF8 与 +0x107（旧记 +0xFA，差 2）、IMU 128 在 data+0x1F9、`04 04 04 04 03 02 01 00` 查找表 ×4（首个 data+0x56）。**其 data（0x065D–0x085D）越过 0x0651 的末尾 0x0819 约 68 字节**，且与顶层记录 0x3290@0x081B、0x0000@0x0859 的字节区间重叠 → 0x0651 的 len=2048 与子记录边界矛盾，框架未完全解决
- 终止记录（0x0859）之后：非记录区 0x085F–0x088A，然后 0x088A 起又是一段可解析记录；0x0804 之后到 0x0FFF
  之间不是纯 gap，而是 76 字节（0x0956–0x09A2）低熵数值区，含多个小端 u32/偏移样字段，但不足以顺序接回记录流。
  0x0FFF@0x09A2 后可顺序扫到一个 `id=0 len=10` 的短记录（0x09A7–0x09B5），它与 0x09AF 的 `id=0x0900 len=18` 重叠；
  精确边界仍有歧义，旧「0x095A–0x09A2 gap」范围过窄

0x088A 之后的记录（含旧表遗漏的 0xFA04@0x0B53、0x0004@0x0B61）：

| 偏移 | id | len | 说明 |
|------|------|------|------|
| 0x088A | 0x0804 | 200 | 见下「item 0x0804 内部」 |
| 0x09A2 | 0x0FFF | 1 | `01` |
| 0x09AF | 0x0900 | 18 | —（与 0x09AB 的 id=0 记录重叠，扫描所得） |
| 0x09D3 | 0x1004 | 264 | 校准曲线（`00 09 00 00` 重复表） |
| 0x0B47 | 0x0001 | 4 | 两个 build 相同；payload `06 fa 80 0b`，即 u16 `0xFA06`、u32 `0x0B80FA06`；语义未确认 |
| 0x0B53 | 0xFA04 | 6 | 两个 build 相同；payload `00 00 04 e0 00 02`，即 u32 `0xE0040000`、u16@+0x04 `0x0200`；语义未确认 |
| 0x0B61 | 0x0004 | 3 | 两个 build 相同；payload `0e 0e 0d`；语义未确认 |
| 0x0B73 | 0x0227 | 518 | 配置 |
| 0x0E61 | 0x0A32 | 8 | 两个 build 相同；payload `00 00 00 08 26 14 0b 08`，u32 `0` / `0x80B1426`；语义未确认 |
| 0x0EA1 | 0x0310 | 32 | 两个 build 相同；payload 起始 4 B 零，随后 u16 表 `3840, 35863, 3840, 35863, 3840, 35863, 3840, 3105, 3843, 35880, 3842, 35880, 3842, 35863, 0x6B00`；校准值归属未确认 |
| 0x0ED6 | 0x0143 | 217 | 容器，内嵌子记录（见下） |
| 0x0FC4 | 0x0101 | 36 | 两个 build 相同；payload 含 1200@+0x00、`0x83021C00`@+0x04、40@+0x0C、8192@+0x10（u16）、`0x83022000`@+0x10、228@+0x14、20@+0x16，后续 12 B 零与 `06 06 00 fd fd` 尾标记；归属未确认 |

item 0x0143 内嵌子记录：0x00DD@0x0F58(16)、**0x00DE@0x0F74(32，旧表遗漏)**、0x0016@0x0F80(27)、0x001B@0x0F82(24，与 0x0016 框架重叠)、0x00E1@0x0FA0(12)。
0x0016/0x001B 不是两个独立记录：0xDE 的 32 B payload 本身从 0x0F80 起为
`16 00 1b 00 18 00 1d 00 30 00 22 00 52 00 0a 00 2e 00 ...`，即小端 u16 数组；
把 0x0F80 当 `id=0x0016 len=0x001b` 或把 0x0F82 当 `id=0x001b len=0x0018` 都只是在同一数组上换起点。
0x00DD 与 0x00DE 之间另有 4 字节尾字段 `02 00 90 01`（0x0F6C–0x0F6F），0x00E1 后 3 B `32 50 20` 已进入 0x0143 记录尾区；
这些尾字段与顶层记录后的 u16 字段不同，不能按同一规则解释。

### item 0x0804 内部（data 0x0890–0x0958）

旧记「重复模式 `19 08 c8 00`」不完整。实际布局：

- +0x00–0x0D：`c8 00 19 08` ×4；+0x0E–0x5B：`05 a0 00 08` 为主的重复区（穿插 `19 08`、`0a 40 01 08`、`37 60 04 08`）
- +0x5C–0x6F：5 个 float32 = 0.2250 / 0.2215 / 0.4429 / 0.4522 / 0.6384（疑似滤波系数/增益）
- +0x70–0x7B：3× u32 `0x140E8105 / 0x18028903 / 0x0202390E`（打包校准值？）
- +0x7C–0x9B：标记表 `[0c 0c 00 00]×2 [08 0c 00 00]×2 [06 0c 00 00] [0f 09 00 00]×3`（语义未明；`0c 0c 00` 同见文件尾 footer）
- +0x9C–0xB7：8× u32，high16=0x0004、low16 = 322, 578, 1090, 2370, 4930, 9794, 19522, 38978（近似 ×2 倍增序列，疑似时间常数/缓冲大小）
- +0xB8–0xC7：u32 计数 4 / 3 / 2

### 文件尾（offset 0x0FF0–0x0FFC）

最后 12 字节 = `fa fa ce 00 | 89 00 98 3a | e8 03 00 00`，即 u32 `0x00CEFAFA`、`0x3A980089`、`1000`（两个魔数 u32 在 slnv20 内唯一）。

**跨分区共享 footer**：10 字节 `ce 00 89 00 98 3a e8 03 00 00` 同时出现在 `fw_QCC_RAM_patc` @0x3B6E，且两处前面都有标记 `0c 0c 00` + 2 字节（slnv20 = `fa fa`，patc = `00 00`）。→ 版本/分区标记，非本镜像独有。crc32（整文件 / 去尾 12 B / 去尾 4 B）与 sha256 均不匹配 `0x3A980089`，哈希来源仍待定。

### 未决

- **记录框架未完全解决**：0x085F 非记录区、0x0956–0x09A2 非记录数值区、0x0651 payload 内部（稀疏区 + 子记录边界歧义）均无法顺序遍历；item 0x0702 的 data 越过宿主记录末尾
- item 0x0702 内部子记录边界（含 EMG/IMU 采样率）未完全拆分
- IMU 校准常量（protocol.md 中 −775600/389900/−165900 等）**未**以 i32/float32 出现 → 可能以其他编码存储或不在本镜像中
- 增益 380 未找到；采样率 2048/128、通道 8 多处出现但归属未定
- 块分配表 seq 与 OTBH 块组的对应关系未确认
- `0x0355`（853，item 0x0651 payload +0x1D）、`0c 0c 00` 标记表、item 0x0804 的 float/倍增序列语义未明
- 顶层 4 条记录之后的 u16 字段实测均为 `00 00`（0x0013 / 0x0819 / 0x0857 / 0x085D）；
  对常见 CRC-16/CRC-32 与简单求和、覆盖记录头/data/整文件等窗口均不能唯一解释 → CRC 算法、覆盖范围或字段用途仍未确认

## SHA-384 完整性记录（QCC_IMAGE / SBL_CANDIDAT）

QCC 和 SBL 的 phdr[0] 段（seg0）内嵌 SHA-384 完整性记录。**记录一律 148 B**，全部字段等宽：

```
[标记 56 55 15 00 @+0][f0 48B @+4][零 48B @+52][f2 48B @+100]
```

f0 = 被保护对象（内层 ELF 的「头+段表」）的 SHA-384，f2 = 对应加载段的 SHA-384；中间 48 B 恒为全零。
偏移一律为 seg0 内偏移（seg0 本身位于文件 0x454（b75 QCC）/ 0x434（b64 QCC）/ 0x234（SBL））。
记录条数：**QCC 7 条 / SBL 6 条**（两个 build 一致，只有尾部记录的偏移随段数微调）。
`SHA384(整个分区)` 与 `SHA384(外层 ELF 头+段表)` **都不在记录里、也不在 blob 里**。

> **定位输入时不要用 `range(len(seg) - K)` 扫 seg0**：seg0 长 0x44A0 而最后一个 ELF 头在 0x425C，
> `range(len(seg) - 600)` 的上界 0x4248 会正好漏掉它，让人把已解开的哈希误判成「输入在包外」。
> 用 `re.finditer(re.escape(b'\x7fELF'), seg)` 列出全部候选再逐个算，或把上界留到 `len(seg)`。
> 同理，任何「穷举未匹配」的结论都要先证明扫描上界覆盖了候选位置。

### 各条记录的输入

由 `integrity_records.py` 从分区原文推导（见「记录扫描工具」），本文件不再手抄对照表。
结论摘要（两个 build、QCC 7 条 / SBL 6 条 / patc 1 条**全部字段都已由脚本识别，除一条**）：

- `f0` = 记录旁那个嵌套 ELF 的「头+phdr」（patc 副本那条按 seg0 内的 148 B **镜像**识别，
  数值即 patc 自己那条记录的 f0）
- `f2` = **该 ELF 自己 phdr 声明的加载段**，段内容按 phdr 里的 `off` 取，而 `off` 是
  **相对整个分区文件**的偏移（不是相对该 ELF 自身）——这一点是 f2 长期「未破解」的直接原因：
  按 ELF 相对偏移取段会全部 miss。所以 QCC/SBL 记录保护的是外层 phdr 的段
  （实测 `f2` = 外层 `phdr[2]/[3]/[11]/[13]/[31 或 32]` 段），patc 副本那条保护 patc 的
  `phdr[2]`（off 0x11b0、80492 B，需读 patc 文件）
- 唯一未识别的是**主固件 ELF**（`seg0+0x3A14`，QCC 记录 `0x3D44` / b64 `0x3D24`）的 f2；
  该 ELF 的 15（b64: 14）个段已全部按文件偏移哈希比对，无一匹配

### fw_blob.bin 里的同型记录（没有逐段哈希表）

blob 里同样式 148 B 记录一共 **14 条**（b75 与 b64 各 14 条），**f0 与 seg0 的 13 条记录一一对应**——
blob 里没有 seg0 之外的哈希，也**没有**「每段一条」的逐段哈希表（旧文档的 31/14 行表是误认：
`0x0214`、`0x35C4` 等位置根本没有标记）。b75 位置与对应的 seg0 记录：

| blob 偏移（b75） | f0 | 对应 seg0 记录 |
|------------------|-----|----------------|
| 0x001320 | `e12fc672…`（patc） | QCC+0x41C8 = SBL+0x3584（在 QCC_RAM_patc 数据区内） |
| 0x016680 / 0x0177EC / 0x017CA0 | `71e58450…` / `baf55b6b…` / `61427d3b…` | 0x01B0 / 0x131C / 0x17D0（QCC 与 SBL 共用） |
| 0x019A62 / 0x01A278 | `cd0bc7a1…` / `f6e2c24a…` | QCC+0x3560 / QCC+0x3D44 |
| 0x01A6FC / 0x01A940 | `e12fc672…` / `9b2e2122…` | 0x41C8 / 0x440C |
| 0x530746 / 0x5318B2 / 0x531D66 | `71e58450…` / `baf55b6b…` / `61427d3b…` | 同上三条的第二副本 |
| 0x5338A8 | `9ab3c28d…`（b64: `221b95c5…`） | SBL+0x32E0 |
| 0x533B4C / 0x533D90 | `e12fc672…` / `9b2e2122…` | 0x41C8 / 0x440C 的第二副本 |

b64 位置：`0x1320 / 0x16660 / 0x177CC / 0x17C80 / 0x19A42 / 0x1A238 / 0x1A68C / 0x1A8D0` 与
`0x50427A / 0x5053E6 / 0x50589A / 0x5073DC / 0x507680 / 0x5078C4`。
前段（blob 偏移 ~0x16600 起，即 QCC_IMAGE 数据区）7 条 = QCC 的 7 条记录（其中 patc 那条出现两次：
一次在 patc 数据区 0x1320，一次在 QCC 数据区尾部）；后段（blob 末尾 ~0x53 起，SBL 数据区）6 条 =
SBL 的 6 条记录。也就是说 blob 里的记录是各分区原文的一部分，不是独立的清单。

## seg0 内部结构（嵌套 ELF + 证书链 + 主固件 ELF）

QCC/SBL 的 seg0（phdr[0] 段）是一个复合容器，内部包含多个嵌套结构：

- 跨 build：QCC 的**最后 94 B 与最后 148 B 的 SHA-384 在两个 build 里完全相同**
  （`50f195fd…` / `2833a604…`）⇒ 最后一个段（`ph32`/`ph31`，vaddr `0x23021000` 那 1,488 B）之后的
  文件尾部逐字节相同；`56 55 15 00` 标记在 QCC 里共 7 处（全部是 seg0 内那 7 条记录），
  `56 9a 15 00` 1 处（`0x1e68` = seg0+0x1A14 的签名记录）；**`fa fa ce 00` / `ce 00 89 00` /
  `3a 98 00 89` 在 QCC 全文件 0 命中**（slnv20 与 patc 的共享 footer 不在这个分区里），
  `e8 03 00 00`（=1000）只在密文区 `0x5325c` 撞见一次，属噪声

### 嵌套 ELF（seg0[0:148]）

- ET_REL（可重定位），machine=0x28（Qualcomm），entry=0x23008000
- 3 个 phdr 条目：
  - phdr[0]: NULL, filesz=148（ELF 头+phdr 自身）
  - phdr[1]: NULL, off=0x1000, filesz=3896（重定位/链接表，22 条目 × 32 B）
  - phdr[2]: LOAD, off=0x2000, filesz=384（证书数据）
- 重定位表位于 seg0+0x1040（704 B 有效数据）
- 证书数据（384 B）位于 seg0+0x2000

### 证书链（seg0[0x1B10:0x26EC]）

5 个 DER SEQUENCE 证书，`0x1B10` 紧接在 `56 9a 15 00` 那条签名记录之后：

| 偏移 | 大小 | 说明 |
|------|------|------|
| 0x1B10 | 658 B | **叶子**：`CN=Swiftlet Qcom FW Signing Certificate`, O=Meta Platforms Technologies, LLC；`secp384r1` + `ecdsa-with-SHA384`；EKU Code Signing、CA:FALSE；issuer `CN=Swiftlet FW Root 3` |
| 0x1DA2 | 595 B | 自签根：`CN=Swiftlet FW Root 0` |
| 0x1FF5 | 595 B | 自签根：`CN=Swiftlet FW Root 1` |
| 0x2248 | 594 B | 自签根：`CN=Swiftlet FW Root 2` |
| 0x249A | 594 B | 自签根：`CN=Swiftlet FW Root 3` |

5 张证书在 4 份 seg0（b64/b75 × QCC/SBL）里逐字节相同。全部 `secp384r1` + `ecdsa-with-SHA384`
⇒ `56 9a 15 00` 记录里 `30 65` 的 48 B 整数对用的就是这条链的曲线。
叶子带 `BasicConstraints: CA:FALSE, pathlen:0`，所以 `openssl verify` 走完整路径校验会报
`Path length invalid for non-CA cert`；单看签名本身可用
`openssl pkeyutl -verify -pubin -inkey <leaf.pem> -rawin -in <msg> -sigfile <sig.der> -digest sha384`。
证书之后：0xFF 填充从 0x26EC 到 0x30F0。

### 主固件 ELF（seg0[0x30F0:]）

- ET_EXEC，machine=0x5E（QCC5100），entry=0x20100000
- 25 个 phdr 条目，头+phdr 共 852 B
- 这是 seg0 内最大的结构，包含主固件的完整段表

### seg0 内的其他 ELF 头（由完整性记录的 f0 反查得到）

| seg0 偏移 | 类型 | machine | phnum | 头+phdr |
|-----------|------|---------|-------|---------|
| 0x0 | ET_REL | 0x28 | 3 | 148 B |
| 0xFCC | ET_EXEC | 0xF3 | 16 | 564 B |
| 0x1620 | ET_EXEC | 0x28 | 3 | 148 B |
| 0x1864 | ET_REL | 0x28 | 3 | 148 B（**无**完整性记录，其哈希 `030b05d2…` 不出现在包内任何记录里） |
| 0x30F0 | ET_EXEC | 0x5E | 25 | 852 B |
| 0x3A14 | ET_REL | 0x28 | 15（b64: 14） | 532 B（b64: 500 B） |
| 0x4018 | ET_EXEC | 0x28 | 3 | 148 B（= patc 头的前 148 B 镜像，见下） |
| 0x425C | ET_EXEC | 0x28 | 3 | 148 B（b64: 0x420C） |

### 嵌入 ELF（seg0[0x425C:]，b64: seg0[0x420C:]；SBL: seg0[0x3618:]）

三处副本（QCC b75 / QCC b64 / SBL）头+phdr 逐字节相同，其哈希就是记录 0x440C/0x43BC/0x37C8 的 f0：

- `e_type=2`（**ET_EXEC**，非 ET_DYN）、machine=0x28、`e_entry=0x83021205`（落在 phdr[2] 的 vaddr+0x205）、
  `e_flags=0x5000000`、`e_shoff=0`/`e_shnum=0`（无节表）
- 3 个 phdr 条目：
  - phdr[0]: type=0, off=0x0, filesz=0x94, flags=0x7000000（头+phdr 自身）
  - phdr[1]: type=0, off=0x1000, filesz=0x1B0, align=0x1000, flags=0x2000000（重定位/链接表）
  - phdr[2]: **LOAD**, off=0x11B0, vaddr=0x83021000, filesz=0x5D0（1,488）, flags=RWX, align=4
- f2 = 外层分区 phdr[32]（b64: phdr[31]，vaddr 0x23021000）的哈希，与该 phdr[2] 的镜像地址不同
- QCC[0x46B0] = seg0 偏移 0x425C = ELF 魔数

### patc 副本（seg0[0x4018:0x40AC]，b64: [0x3FC8:0x405C]；SBL: [0x33D4:0x3468]）

patc ELF 头的前 148 B 在 seg0 内有一份**镜像**，与 patc 文件的 `[0:148]` 逐字节相同
（patc 文件只有 `+0` 一处 `\x7fELF`，seg0 里这一处是副本而不是第二个 patc ELF）；
记录 `0x41C8`/`0x4178`（SBL `0x3584`）的 `f0` 就是这份镜像的哈希，数值上等于 patc 自己
`+0x111C` 那条记录的 `f0`（`e12fc672…`）。

### 记录语义（已确证）

`f0` = 该嵌套 ELF 的「ELF 头 + 段表」的 SHA-384（长度取 `e_ehsize`），
`f2` = **同一 ELF 自己 phdr 声明的加载段**的 SHA-384，其中段偏移按**整个分区文件**解释
（见「记录扫描工具」）。铁证是 patc：它的 phdr[0] 段就是
它自己的 148 B 头，所以 QCC/SBL 记录里那条 `f0=e12fc672… / f2=9d1c94a0…` 与 patc 文件内
`+0x111c` 记录**逐字节相同**（两个 build 也相同），且 patc 的 f2 实测就是 `phdr[2]`
（off 0x11b0、80492 B）。同一条记录在 patc 文件与 QCC/SBL 的 seg0 里各存一份。

整条规则：每条记录保护「一个 ELF 的头+段表」与「该 ELF 的一个加载段」。
被保护的那个 ELF 是 seg0 内的嵌套 ELF，但**它的 phdr 偏移按整个分区文件解释**，所以 `f2` 的
实际输入通常是**外层 phdr 声明的段**（外层与嵌套 ELF 共用同一套文件偏移）。
每条记录的**中段 48 B 全零**，其含义未定（不是哈希）。

**仍未破的一条**：QCC 记录 `0x3D44`（b64: `0x3D24`，即 seg0+0x3A14 那个 15 phdr 的主固件 ELF）的
`f2`（`7809045c…` b75 / `34f63467…` b64）不等于该 ELF 任何 phdr 段的哈希；跨 build 变化。
该子 ELF 的 phdr 描述的是整个 QCC 文件，其 phdr[3..] 已按 QCC 原文（含 memsz 补零变体、
相邻段并集、外层 phdr 表自身）逐一哈希比对，全部不匹配（完整排除清单见「未决问题」）。
它对应外层 `phdr[24]`（off 0x56900、b75 fsz 2414412 B）那个段，即**唯一一条指向密文段的记录**——
其余记录的 f2 目标全部在密文起点 `0x56900` 之前，所以「完整性体系是否覆盖密文」完全取决于这一条。
密文原文的哈希是 `32eb2d20…`，不等于该 f2，说明校验对象是**解密后的明文**（待密钥确定后验证）。

> 陷阱：密文段（ph24–ph29）在包内是密文，但它的 **vaddr 与偏移关系是已知的**——外层 phdr[24] 的
> `vaddr=0x40000`、`off=0x56900`，两者相差固定 delta `0x568C00`，而子 ELF phdr[3] 的
> `off=0x13F0` 按这个 delta 平移正好落到同一个窗口。于是把文件偏移当作 vaddr 来解释时，
> `SHA384(ph24 密文) = 32eb2d20…` 会看起来「正好等于」该 f2 而成为**假匹配**（两个 build 都是这样，
> 而密文哈希不可能等于对明文的期望值）。明文镜像（含 BSS 零填充）、按 vaddr/文件序的段拼接、
> 逐段哈希拼接、`vaddr/memsz/hash` 三元组表都不等于该 f2。

### QCC 与 SBL seg0 的差异

- 嵌套 ELF、证书链、重定位表、主固件 ELF 头部：**两个 build 均相同**
- **seg0 内 `0x1A14..0x1B0F` 是一条签名记录，与那 7/6 条 `56 55 15 00` 记录同布局**
  （4 份 seg0 框架完全一致；b75 QCC 值见下）：

  ```
  0x1A14  56 9a 15 00          标记（seg0 内仅出现 1 次；与 56 55 15 00 只差 1 字节）
  0x1A18  f0 48 B              跨 build 稳定；不是包内任何对象的 SHA-384
  0x1A48  48 B 全零
  0x1A78  f2 48 B              = **外层 phdr[12] 整段**（filesz 窗口）的 SHA-384
                               QCC 段 496 B @0x9000（跨 build 变）/ SBL 段 440 B @0x8000（跨 build 相同）
  0x1AA8  104 B：DER ECDSA 签名  30 65 | 02 30|02 31 00 <r> | 02 31|02 30 <s> | 00   （r/s 各 48 B）
  0x1B10  30 82 02 8e …        证书链（4 份相同）
  ```

  **f2 的输入已由 `integrity_records.py` 自动识别**（外层 phdr 的 filesz 窗口，4 份 seg0 全中）。
  旧说法「f2 = phdr[12] 那个 MULT 数据段的哈希」只对了一半：段确实是外层 `phdr[12]`，
  但 QCC 的该段是 **496 B**，前 0x110 B 是 `MULT` + 全零，尾部还带 4 条 32 B 值；
  只取前 384 B（旧文档按 ph2 的 384 B 尺寸推断的那个数）**哈希不匹配**。
  `30 65`（`SEQUENCE len 0x65`）在 4 份里逐字节相同；实长 104 B（= 声明的 `0x65` + 2 + 1 B 填充）。
  两条整数的长度字节是 `0x30`/`0x31`（48/49），去掉 `00` 前缀后各 **48 B** ⇒ 曲线是 **P-384**
  （`00` 前缀出现在 r 或 s 上，与「最高字节 ≥ 0x80 时补 0」一致）。曲线的旁证：紧随其后的
  `0x1B10` 起是 5 张证书组成的链（658/595/595/594/594 B，`0x1B10..0x26EC`，见「证书链（seg0…）」），
  `openssl x509` 读出 `secp384r1` + `ecdsa-with-SHA384`，Subject
  `CN=Swiftlet Qcom FW Signing Certificate, O=Meta Platforms Technologies, LLC`，
  Issuer `CN=Swiftlet FW Root 3`（⇒ 「Swivetle FW Root」是误读，实为 **Swiftlet**）
- **f0 与 r 的前段在分区类型之间就不同**（`0x1A18` 起：QCC `030b05d2…` / SBL `4fd7c615…`），
  同分区跨 build 才稳定。**QCC 侧同分区跨 build 的首个差异 = `0x1A78`（即 f2，
  随外层 `phdr[12]` 段内容变）**；SBL 的该段 440 B 跨 build 逐字节相同，
  ⇒ SBL 的这条签名记录**整条 252 B 跨 build 相同**（f0/f2/签名体全等），
  QCC 侧签名体内首个差异 = `0x1AC0`（头 4 B 加 r 的前 24 B 一致纯属偶然）
  ⇒ 该 96 B 每次构建重新生成（P-384 随机签名，或本身就是一对随机密钥）。
  **真实验签已做过，不匹配**（`openssl pkeyutl -verify -rawin -digest sha384`，
  用链上叶子证书公钥；另试 SHA-256 摘要）：`f0`、`f2`、`f0‖零‖f2`、记录 148 B、
  记录含前置 16 B、外层 `phdr[12]` 段原文（496 B 整段与截到 384 B 的变体）、`seg0` 前缀、
  嵌套 ELF 头+段表、外层头+段表 ⇒ 都不是，即「被签对象 = `f0 ‖ 零 ‖ f2`」**未成立**。
  **也不是 S14C 短私钥**（`t = s·r^k·z mod n`，`k∈{1,3}`，`t<64`，4 份 seg0 全部无候选）
  ⇒ 该 96 B 用的不是链上这把叶子私钥（另一把密钥，或它根本不是本链的签名）
- **外层 `phdr[12]` 段（QCC 496 B / SBL 440 B @ 文件 `0x9000`/`0x8000`）就是签名记录的 f2 输入**，
  内容：`MULT` + 全零 + 尾部小结构 ——
  `04 00 00 00 | 00 00 00 00 | 9efcb124` 之后是 **4 条 32 B 值**（记为 A/B/C/D）。
  QCC 与 SBL 的 **A、C、D 逐字节相同且跨 build 不变**（`6a207339…`、`abb15b39…`、`821b05a0…`），
  只有 **B 随 build 变**（QCC b64 `b5cb0158…` → b75 `6332b298…`）⇒ 这就是 QCC 侧 f2 跨 build
  变化的唯一原因；SBL 段是同一结构的 440 B 版本（B 未变），所以 SBL 的 f2/签名跨 build 不变。
  A/B/C/D 的任意顺序拼接、逐个或两两异或的 SHA-384 均不等于 f0（f0 的输入仍在包外）
- QCC phdr[2] = "MULT" 数据（384 B），与 SBL 相同；它是记录 `0x1B0` 的 f2 输入，
  **不是**签名记录的输入（内容：`MULT` + 全零 + `02 00 00 00 | 03 00 00 00 | 35 00 00 00 | 00…`
  + 两条 32 B 值 `36c78dd1…`、`77321136…`）
- QCC phdr[32] = SBL phdr[15]（vaddr=0x23021000, 1,488 B）

## 记录扫描工具（integrity_records.py）

`integrity_records.py` 从分区原文自动定位并识别 seg0 内的 148 B 完整性记录：
按标记 `56 55 15 00` + 中段 48 B 全零筛选记录，再穷举 seg0 内的 `0x7fELF` 位置，
对每条记录报告 **f0 = 哪个嵌套 ELF 的「头+phdr」**（长度取 `e_ehsize`，不是固定
`52+32·phnum`）以及**f2 = 该 ELF 自己 phdr 的哪个加载段**（偏移与长度一并打印；段偏移同时按
「相对分区文件」和「相对该 ELF」两种基准尝试，patc 的段从 patc 文件取）。
两个 build 的 QCC（7 条）、SBL（6 条）、patc（1 条）的 f0 与 f2 全部识别，
只剩主固件 ELF 那条的 f2（见「未决问题」）。

同一脚本也识别签名记录（标记 `56 9a 15 00`，每个 QCC/SBL seg0 各 1 条）的 f2：
它的输入是**外层 phdr 的 filesz 窗口**，所以只按外层段表比对（4 份 seg0 全部命中）。

```bash
python3 integrity_records.py
```

## SBL Thumb-2 反汇编（sbl_disasm.py）

`capstone` 在本机可用而系统 `objdump` 不支持 ARM，因此 `sbl_disasm.py` 用 capstone 反汇编 SBL 的
代码段（`ph13`），并把字面量池中的 `ldr [pc]` 目标标注为字符串或数据，避免把字面量当指令反汇编：

```bash
python3 sbl_disasm.py                 # 反汇编入口并列出全部代码段
python3 sbl_disasm.py --at 0x2db300   # 从某个 vaddr 开始
python3 sbl_disasm.py --range 0x2db2c8,0x2db430   # 只接受两个整数（0x2e3fe4+0x60 会 ValueError）
python3 sbl_disasm.py --part fw_QCC_IMAGE --range 0x2e3000,0x2e3100
                                      # 反汇编主固件的 stub：--range 用 ph31 的 vaddr（0x2e3000+）
                                      # 主固件的密文段（ph24..ph29）不可反汇编
python3 sbl_disasm.py --dir build_64_1003366292_partitions --part fw_QCC_IMAGE --at 0x2e3010
                                      # 换 build；b64 的 stub 在 ph30，vaddr 相同
```

## 未决问题

- **主固件 ELF 记录 0x3D44（b64: 0x3D24）的 f2**（`7809045c…` b75 / `34f63467…` b64）：跨 build 不同，
  指向外层 `phdr[24]`（密文段）的**明文**（密文原文哈希 `32eb2d20…` 不等于它）。以下输入已排除：
  包内任一分区的完整加载段（含 0x3A14 子 ELF 自己声明的那些段，其偏移落在整个 QCC 文件内）、
  内层 ELF 头/段表/两者拼接、0x3A14 子 ELF 的每个 section 段、证书链、patc 各段、这些对象的两两拼接、
  整个 QCC/SBL/patc 文件与整个 fw_blob/ML blob；
  **seg0 的全部连续子区间（≈2600 万个，逐字节步长 1）**、仅 4/16 对齐子区间、
  「明文段拼接/按 vaddr 或文件偏移重建的镜像（含 BSS 零填充）」「按 phdr 顺序或 vaddr 顺序的
  加载段拼接」「逐段哈希的拼接/XOR/两两 Merkle」「每 64 KB 扇区哈希的拼接/XOR/Merkle」
  「子 ELF 头改写 e_phnum 或 ph0.filesz 后重新哈希」「记录本身及其 f0/f2 置零变体」
  「块/块组/分区级 blob 聚合（含带块头、仅 payload、块哈希拼接）」
  「f2 = 段哈希 + f0 前后缀组合」「前缀（seg0 内 4 B 对齐）+ f0」也全部排除。
  **外层 phdr 表方向也已排除**：外层每个 phdr 段的 filesz 窗口与 memsz 窗口、按 vaddr 序的
  filesz/memsz 拼接、gap 填充镜像、BSS 零填充 VMA 镜像、声明段覆盖的连续跨度与其 gap 填充版本、
  7 个未覆盖 gap（`0x0..0x454`、`0x48f8..0x5000`、`0x8db4..0x9000`、`0x568f4..0x56900`、
  `0x2a404c..0x2a4060`、`0x2d8dec..0x2d8df0`、`0x2f5951..0x2f5954`）及其拼接、连续段 run 的拼接与跨度、
  fw_blob 的每个 OTBH 块（仅 payload / 带块头）与每个 512 B…64 KB 对齐窗口（全 blob 逐 4 B 起点）
  → 与「校验对象是解密后的明文」一致：f2 的输入不在**包内任何密文/明文区间**里
  - 再补两类否定证据（两个 build 各测一遍）：**证书链的一切切分**（整链、5 张证书各自、
    任意连续子集拼接、链 ± 任意长度 `0xFF` 填充、链 ± f0/f2、把 f2 槽置零的记录 + 链，81 种），
    **seg0 全部 4 字节对齐连续子区间**（含尾部定长填充）、外层与 0x3A14 子 ELF 每个 phdr 的
    filesz / memsz / filesz+20 B（覆盖 gap）窗口及这些窗口与外层头、子 ELF 头、f0 的前后缀拼接
    （206 种）、外层文件由 9×9 个已知边界点构成的区间（43 种）——**全部不匹配**
  - 那三个 QCC 密文段间隔区（`0x2a404c..0x2a4060`、`0x2d8dec..0x2d8df0`、`0x2f5951..0x2f5954`）
    实测**全是零字节**，不是未解析的记录或标签
  - **推广到外层 phdr 的全部间隙**（两个 build 各测一遍）：外层段表未覆盖的字节**除了文件自己的
    ELF 头+段表区，逐字节全是 `0x00`**——b75 六处间隙 `0x48f8..0x5000`(0x708 B)、`0x8db4..0x9000`、
    `0x568f4..0x56900`、`0x2a404c..0x2a4060`、`0x2d8dec..0x2d8df0`、`0x2f5951..0x2f5954`；
    b64 对应 `0x4888..0x5000`(0x778 B)、`0x8db4..0x9000`、`0x568f4..0x56900`、`0x275274..0x275280`、
    `0x2c98e4..0x2c98f0`、`0x2c98f1..0x2c98f4`。⇒ seg0 尾记录（`0x440C`/`0x43BC`）之后到 `MULT`
    段（`0x5000`）之间没有任何隐藏结构；「f2 输入藏在 gap 里」这一类候选从此对 gap 内容也排除干净
  - **密文侧再补两条否定证据**（两个 build 各测一遍）：
    ① 以密文区为锚的一切区间——密文区 ± ≤64 B 前后缀（4 B 步长）、起点/终点在密文边界外
    ±64 KB 内逐 4 B 平移的全部窗口、密文区头部 ≤64 B 的截断、明文前缀 + 密文、
    子 ELF 头+段表 + 密文，**全部不匹配**；
    ② 密文段 `phdr[24]` 内**无重复 16/32 B 块、也无全零或全 `0xFF` 块**（b75 172,962 个 16 B 块）
    ⇒ 「明文含大段 BSS 零填充、密文里能看到 keystream 片段」这一形态不成立，
    f2 的候选输入不需要考虑 BSS 补零变体
  - **输入侧最后一轮排除**（两个 build 各测一遍）：HMAC（key=f0）over 密文/phdr 描述块；
    外层与子 ELF 每个 phdr 的 memsz（BSS 补零）窗口、两个基准（文件偏移 / ELF 相对）的全部加载段；
    密文 ± 各种编码的描述块（8×u32、type/off/fsz/msz、va/fsz/msz、fsz、u64 等，前后缀及双向、
    两两组合）；`SHA384(密文)` ± 描述块与 ± f0；外层段表的明文段拼接（含头+段表、+文件尾）；
    加载段哈希的任意子集 XOR 与带序号拼接；**记录自身作输入**（f0 槽置零、前 100 B、整条 148 B、
    与密文/明文的前后缀组合）；**manifest 一族**（manifest.json 原文与 +换行、± 两个 blob、
    ± digest、± 版本号、cert.pem、f0 ± 以上对象）；**HMAC 的密钥候选**（全零、f0、版本号、
    `kek_version=20`、`SS_LINK_ENC_LBL`、`SHA256(f0)`、keystore 的两段 16 B）over 密文；
    **license 条目形态的前缀**（`0x3000+i` + u16 长度、请求号 `0x10/0x20/0x44` + u32 长度、
    子 ELF phdr 的 id/len、va/len、fl/al/len）+ 密文——**全部不匹配**
    （b75 密文窗口实测高熵区恰好覆盖 `0x56900..0x2a4060`，即 filesz `0x24d74c` 加尾部 20 B 零 gap；
    b64 到 `0x275280`、gap 12 B——**密文段内唯一的 ≥8 B 零串就是这个 gap**，
    所以「密文中途掺了明文/常量」一类候选没有立足点）
  - `SHA384(密文段 ph24 filesz 窗口)` 跨 build 是 `32eb2d20…`(b75)/`edfaf698…`(b64)，与 f2 不同；
    把尾部零 gap 并入窗口后变成 `1aedef75…`(b75，到 `0x2a4060`)/`91dca014…`(b64，到 `0x275280`)
    ⇒「f2 = 密文哈希」的误读已排除
  - **密文区间的全起点穷举**（b75）：`SHA384(data[s:0x2a4060])` 对密文区内**全部 603,608 个
    4 字节对齐起点**逐一验证，无匹配；把尾部 gap（20 B 零）并入或不并入的两种终点都测过
    ⇒ 任何「f2 = 密文某个子区间」的形态（含密文被部分覆盖/部分未加密的情形）从此排除
- **其余 6 条 f2 跨 build 相同的原因**：外层 phdr 表 33（b75）/ 32（b64）项**每一项**跨 build 都不同
  （段偏移整体随 seg0 长度平移 80 B：17568 → 17488；数据段尺寸也变，如 phdr[24] fsz 2414412 vs
  2222452），但被保护的那几个小段（384/2904/908/296/1488 B）内容未变，只有偏移平移
  → f2 相同而 phdr 表不同并不矛盾（旧「矛盾 → 构建中间态」的推论作废，前提已错）
- **f2 的输入带长度/属性，不是纯字节流**：0x3A14 子 ELF 的 `phdr[3]` **逐字段等于外层密文段
  `phdr[24]` 的明文形态描述**——`off`（`0x13f0`/`0x13c0`）按固定 delta `0x568C00` 对应外层
  `off=0x56900`、`va=0x40000`、`fsz=msz=0x24d74c`（b64 `0x21e974`）与外层同值、`fl=7` 是外层
  `fl` 的低 3 位。⇒ f2 更像是「**明文段 + 该段的长度/属性**」的派生摘要，而非任何明文区间的
  裸哈希；这解释了为何按文件偏移 / vaddr / gap / 前后缀的任何字节窗口切分都测不出
- **blob 内记录的位置**：它们只是分区原文里的字节，位置由分区在 blob 中的块布局决定，
  不是独立清单 → 无需再找「第二副本的定位规则」
- **OTBH fixed_hash1/fixed_hash2**：跨所有 build/blob 相同，来源未确定
- **OTBH var_hash1/var_hash2**：每 blob 不同，来源未确定
- **`0x5c500000` 的外设身份**：doorbell 握手用它做 bit-bang 延时、LED 位敲也基于同一组基址，
  但包内没有任何驱动符号能确认它是 UART、SSBI 还是纯 GPIO；其字面量池邻域还有 `0x5c900004`
  （`base + 0xc000 + 4`，写入值 = 索引左移 12 位）。拆机前无法定性，也不能据此断定「有 UART 引脚」
- **同一区域里的第二个外设基址 `0x5c513000`**（QCC 字面量 2 处：`0x8d7e`、`0x2f6e70`）：
  SBL 侧用它 `+0x170` 的一个 32 位读作计数器判定「是否首次」，与 `0x5c500000` 是不是同一块
  外设（同一块的 `+0x13000` 偏移）无法从包内判定

## 已验证的发现

- [x] OTBH 主头哈希公式：`SHA256(blob[0:18] + blob[50:50+toc_size])` → `blob[18:50]`
- [x] 子块哈希公式：`SHA256(sub_header[0:18] + payload[0:payload_size])`
- [x] 全部 2,829 个数据块哈希验证通过（b64 FW: 650, b64 ML: 637, b75 FW: 672, b75 ML: 870；每 blob 另有 1 个 trailer 块，哈希字段全零）
- [x] TOC size 字段在 `[14:16]`（uint16 LE），不是 `[12:16]`（uint32）
- [x] Manifest digest = SHA256(整个 blob 文件)
- [x] meta_offset 编码：`(byte_offset_in_blob & 0xFFFF) << 16`，trailer 的 lo16=1
- [x] Trailer 块结构：182 字节，132 字节 payload，含 0x4000 标记 + variable/fixed hashes
- [x] Fixed hashes 跨 4 个 blob 相同；variable hashes 每 blob 不同（来源未确定）
- [x] Keystore key_id = 构建版本号（u32 LE at `[12:16]`）
- [x] QCC_IMAGE 部分加密（ELF 头+段表明文，代码/数据段加密）
- [x] 证书链：Qualcomm SRoT + Meta Swiftlet 双链
- [x] KEK 由硬件提供，SBL 负责安装
- [x] FW/ML Keystore 同一 build 前 150 B 逐字节相同（一个 build 一个 KEK 条目）；`body_len=150`=body 全长，ML 的 `[150:256]` 为 `0xFF` 填充（`body_len` 之外只是分区对齐填充）；`[0x14:0x1C]` 为跨 build/blob 常量 `00 30 C0 00 04 00 00 11`
- [x] slnv20_IMAGE 顶层 = 4 条记录（0xF802/0x0651/0x3290/0x0000 终止）；块分配表唯一副本（在 0x0651 payload 内，[24–27] 降序）
- [x] slnv20_IMAGE 尾部 12 B footer 的 10 B 共享部分与 QCC_RAM_patc 相同（`ce 00 89 00 98 3a e8 03 00 00`）
- [x] `KEKValForDevOnly`（SBL @0xFC52 / QCC @0x2F9956）：16 B 名称 + 104 B `0xEE` 哨兵 + 固定 `C7 F8 FD 25`
- [x] Keystore 精确布局：magic `0xE7F87EED` @ `[2:6]`、body_len=150 @ `[6:8]`、16 B 密钥材料 @ `[0x1C:0x2C]`、密钥长度标记 u32=16 @ `[0x2C:0x30]`
- [x] ASSETS/ML 模型分区**完整加密**：MPEG magic 出现率 = 随机期望（~33/2.2 MB），无长 0x00/0xFF 段、无低熵区 → 旧「ASSETS 含可识别 MPEG magic」作废
- [x] manifest `items[].digest` = SHA256(对应 blob)、size 一致（4/4 item）
- [x] `manifest_signature.txt` = 512 字符 hex（256 B），**不是 RSA 签名**（长度不符 + openssl 各摘要验签不通过），
  旧「RSA-2048 签名（512 hex）」作废；结构与候选来源见「OTA ZIP 外层」
- [x] 块组索引是全局累积计数器，每组最多 8 块 = 1 flash sector (64 KB)
- [ ] ~~TOC hash（hash_flag=1）是解密后明文的哈希，不是加密数据的哈希~~ → 字段实为 16 B；空分区也带 hash → 输入在包外，「明文摘要截断」降级为假设
- [x] TOC 条目哈希字段宽度 = 16 字节 @ entry+0x20（旧文档 `[30:46] SHA256` 有误；完整条目布局见「QcomPart TOC」图）
- [x] ML_MOCK_DATA：TOC 声明 sectors=32 但实际无数据块
- [x] seg0 完整性记录结构（148 B = 标记 + f0 + 48 B 零 + f2）与记录清单：QCC 7 条 / SBL 6 条，
  除 0x3D44 的 f2 外全部字段已识别（旧「seg0 内 31/14 行逐段哈希表」「196 B 大记录 + hash_C」均为误认）
- [x] fw_blob.bin 里的同型记录 = 分区原文的一部分（14 条，f0 与 seg0 的 13 条一一对应，无独立清单）
- [x] Patc 完整性记录（f0 = patc 头+phdr，f2 = patc phdr[2]）
- [x] 嵌入 ELF 解析（seg0+0x425C，ET_EXEC, machine=0x28, 3 phdr）
- [x] SBL 完整性记录完整映射（6 条记录）
- [x] seg0 记录 f2 的**段偏移基准**：被保护 ELF 的 phdr `off` 按整个分区文件解释，
  所以 `f2` 的输入是外层 phdr 声明的那些段（实测外层 `phdr[2]/[3]/[11]/[13]/[31 或 32]`）；
  按 ELF 相对偏移取段会全部 miss——这是 f2 长期「未破解」的直接原因
- [x] 6 条 f2 跨 build 相同而外层 phdr 表 33/32 项**每项**跨 build 都不同并不矛盾：
  被保护的小段内容未变，只有偏移随 seg0 长度平移 80 B（旧「矛盾 → 构建中间态」推论作废）
- **`56 9a 15 00` 的 f0**（QCC `030b05d2…` / SBL `f1c56f56…`，同分区跨 build 稳定）：
  f2 已识别为外层 `phdr[12]` 段，但 f0 不是包内任何对象的 SHA-384；
  该段尾部 4 条 32 B 值的任意顺序拼接、逐个/两两异或的 SHA-384 也都不等于它
- [x] 0x3A14 处主固件子 ELF 的 phdr `off` 是**相对整个 QCC 文件**的偏移（phdr[3] 的 fsz 与外层
  phdr[24] 完全一致）——即它描述的是外层文件
- [x] 记录条数在两 build 一致（QCC 7 / SBL 6 / patc 1），只有尾部记录偏移随段数微调
- [x] 嵌套 ELF + 证书链 + 主固件 ELF 布局文档化
- [x] seg0 内部结构文档化（嵌套 ELF、证书链、主固件 ELF、嵌入 ELF、patc 副本）
- [x] seg0 跨 build 首个差异 = **`0x1A78`**，即 `56 9a 15 00` 那条签名记录的 `f2` 槽
  （= 外层 `phdr[12]` 整段的 SHA-384，随 build 的该段内容变）；`f0`、记录框架与 `30 65` 签名头跨 build 一致
  （见「QCC 与 SBL seg0 的差异」）；旧「0x18E8」与「恒定标签 `e3 56 00 08`」均为误认
- [x] 148 B 记录的 f0 可用「穷举 seg0 内 ELF 魔数 + 取 `e_ehsize` 长度」自动识别
  （`integrity_records.py`；长度不是固定 `52+32·phnum`）
- [x] 记录语义确证：`f0` = 被保护 ELF 的「头+段表」，`f2` = 同一 ELF 自己 phdr 声明的加载段；
  patc 记录（`f0=e12fc672… / f2=9d1c94a0…`）在 patc 文件与 QCC/SBL seg0 中逐字节相同，
  其 f2 实测为 patc `phdr[2]`（off 0x11b0、80492 B）
- [x] 除主固件 ELF 那条外，两个 build 的 QCC 7 条 / SBL 6 条 / patc 1 条的 **f0 与 f2 全部**由
  `integrity_records.py` 自动识别（不再需要人工判定）
- [x] 主固件 `ph31` 是完整的解密引导 stub（`0x2e3010` → `0x2e30d0` → `0x2e3d94` → 逐段 `0x2e3340`，
  解密成功后 `blx` 跳转），错误串 `Error loading FW decryption key` / `Error decrypting segment` /
  `Error unloading FW decryption key` / `booting decrypted app`；doorbell 接口号集合与 SBL 相同
  （仅缺 `0x10e`/`0x113`/`0x115`/`0x119`，**主固件无独有接口号**）；license store 表头在 RAM
  `0x2013a098`（flash 表 stride `0x2a0`、子项 stride `0x40`；描述符内条目区 stride `0x8a`；
  表头 tag `QCOMFWD0`、条目头 magic `QcomPart`），包内无初始内容
- [x] QCC `ph2`（"MULT"，384 B）内容：`MULT` + 全零，尾部 `02 00 00 00 | 03 00 00 00 | 35 00 00 00 | 00…`
  之后是两条 32 B 值（`36c78dd1…`、`77321136…`）；它是记录 `0x1B0` 的 f2 输入，
  **不是**签名记录的输入（旧说法作废 → 签名记录的 f2 = 外层 `phdr[12]` 整段，见上）
- [x] `56 9a 15 00` 签名记录的 **f2 = 外层 `phdr[12]` 段的 SHA-384**（QCC 496 B @0x9000 /
  SBL 440 B @0x8000，已进 `integrity_records.py`）；QCC 侧跨 build 只因该段内一条 32 B 值（B）而变，
  SBL 段不变 ⇒ SBL 的这条记录（含 96 B 签名体）整条跨 build 相同
- [x] 外层 `phdr[12]` 段结构：`MULT` + 全零 + `04 00 00 00 | 00 00 00 00 | 9efcb124` + 4 条 32 B 值；
  其中 3 条（A/C/D）跨分区、跨 build 全同，只有 B 随 build 变
- [x] `ph31` 的 `0x2e490c` 是 `tbh` 六路 `switch`：错误码 → 五条 `playing LED * pattern` 之一，
  经位敲 I²C 驱动（`0x2e4834` 写事务 / `0x2e4878` 幂等初始化）写 LED 芯片地址 `0x64`；
  去重标志 `0x2013bef4`、初始化标志 `0x2013bef5` 都在包内无内容的 RAM 区
- [x] 腕带 Type-C **只供电、无数据**（实测：`system_profiler SPUSBDataType` 0 行、
  `ioreg -n IOUSBHostDevice -r` 0 节点、整棵 IOKit 树 `kUSBProductString`/`kUSBVendorString`/
  `kUSBSerialNumberString` 0 命中、无新增 `/dev/cu.*`；同时 Mac 侧 PD 正常 65 W/20 V/3.25 A）
  ⇒ USB/EDL 这条路出局（见「日志出口…」）
- [x] 固件日志后端 = **diag 共享内存 → UNPA/GLINK 桥**（`dbg_io_shmem.c`+`DBG_SHMEM`+`diagbuf.c`+
  `unpa_*.c`+`shmdma_*.c` 全在 `ph31` 明文区，non-HDLC 封装）；明文区 BLE/UART/SPI/I²C 关键词 0 命中
  ⇒ BLE 与 Type-C 都取不到日志
- [x] `0x4888c000` 是 QCC5100 上一个此前未记录的外设基址（形态 = GCC/GSBI 硬件定时器；
  LE 字面量 6 处，见「SBL 启动流程」末尾的 CRC-32 条目）

## 待探索

> 前置条件：下面所有「设备侧观测」条目都要求**先拆机取 UART / JTAG 测试点**——
> Type-C/USB 与 BLE 两条通道已实测出局（见「日志出口：共享内存 → UNPA…」）。

- [x] SBL Thumb-2 反汇编可用（`sbl_disasm.py` + capstone；系统 objdump 不支持 ARM，
  capstone 需开 SKIPDATA 才能线性覆盖整段），启动主流程的调用顺序与 KEK 安装参数表已定位
  （见「SBL 启动流程」）
- [x] KEK 安装不在 SBL 里做密码学：`0x2dfd44` 只做校验与分派，经 `0x2e03c8`/`0x2dff7e`/`0x2e04e8`
  经 doorbell `0x18002000`/响应 `0x18003000` 交给外部执行环境（位翻转握手、3 次重试），
  item 名 `SS_LINK_ENC_LBL`；同一对寄存器在主固件 `fw_QCC_IMAGE` 与 `FW_fw_blob.bin` 中也出现
  ⇒ 需设备侧观测（doorbell 请求内容、`SS_LINK_ENC_LBL` 条目）才能继续，包内穷举已停止
- [x] QCC_RAM_patc 不含解密逻辑（ROM 补丁：无 secure 调用常量、无接口编号、无密钥相关字符串）
- [x] `0x2e03c8` 之后的本地组装点（`0x2e0006`/`0x2e002c`/`0x2dffd2`/`0x2e0090`）已反汇编：
  全部只是装参数块 + 发请求，**参数表里没有任何 key/iv 常量**
  ⇒ 记录为「包内不可解密」（见「KEK 安装走 doorbell…」）
- [x] ~~反汇编 QCC_RAM_patc 查找密钥派生逻辑~~ → patc 是 ROM 补丁，无 secure 调用常量、
  无接口编号、无密钥相关字符串（见「QCC_RAM_patc 里没有解密逻辑」），该线索出局
- [x] ~~盲试 AES-256-CTR（零密钥 + 全零 IV）~~ → 出局：KEK 与 key/iv 都由 secure side 的
  doorbell 服务持有（`0x18002000`/`0x18003000` 在 SBL/主固件/blob 中共用同一套），
  包内没有任何密钥材料可供派生
- [x] ~~主固件那一处 secure 调用点值得反汇编~~ → 已反汇编：`fw_QCC_IMAGE` `ph31` 的 `0x2e363c`
  （文件 `0x2f5f90`）是 SBL `0x2e04e8` 的**同一函数的另一份编译产物**，协议逐指令一致
  （见「KEK 安装走 doorbell…」）
- [x] ~~主固件没有新的接口号可挖~~ → 半个错：整个 `ph31` 反汇编后，接口号与 SBL **完全成对**
  （`0x101/0x108/0x109/0x10b/0x10c/0x111/0x116/0x117/0x118` 九个两侧都有对应函数），
  主固件只少了 SBL 的 KEK 安装三件套 `0x10e`/`0x113`/`0x115`（外加 `0x119`）；
  真正的产出是那条完整的「装载 license → 逐段解密 → `blx` 跳入口」引导链，
  以及 ph31↔SBL 逐函数对应表（见「KEK 安装走 doorbell…」）；
  `SS_LINK_ENC_LBL` **只在 SBL 出现**，主固件路径不引用任何密钥名字面量
- [x] ~~SBL license/KEK 路径的其余函数（`0x2dfcd8`、`0x2df8f4` 等）值得反汇编~~ → 已全部反汇编：
  只是描述符遍历 + 取页 + 发请求，无密码学；`0x2e2860` 参数块在 RAM（不在包里），
  license 表区 `0x3ff3000`（见「SBL 启动流程」）
- [x] ~~`0x1AA8` 那条 96 B 用包内消息做验签穷举~~ → 17 个候选消息全部失败（见
  「QCC 与 SBL seg0 的差异」）⇒ 只能靠设备侧观测或链外密钥，包内静态分析到此为止
- [ ] **doorbell 只有「忙/重试」这一类可观测失败**（`-41`/`-32` 经传输层翻译成 2/1，见
  「握手协议逐步」）：所有上层调用者都把非零当失败处理，
  ⇒ 若设备侧服务未就绪，`update_kek` 会以 `-11`（`0x2dfd44` 的 `mvn #0xb`）收场；
  握手只区分响应 bit2（`-32`）与 3 轮重试（`-41`），超时种类必须设备侧确认
- [ ] **设备侧抓 `0x117`/`0x1147` 与 `0x116`/`0xa806` 这两对 doorbell 的字节流**：
  调用链与参数块已全部还原（`0x2e3474` 以 slot `0x1300001d` 开会话 → `0x2e3484` 读条目 →
  `0x2e3280` 发 `0x108` → `0x2e3b38`/`0x2e351c` → `0x2e32b4` 释放），
  缺的只是 secure side 返回的 `0x42` B 条目明文（含长度/属性）
  ⇒ 抓到这一对请求/返回即可复现 f2
- [ ] 确定 TOC hash（16 B）的算法与截取规则；验证是否为解密后明文摘要（需 KEK）。加密数据的直接摘要方案（含去填充、块头聚合、条目字段/名称/长度前后缀，SHA-256/SHA-384，blake2b/blake2s-128，块级拼接/XOR/Merkle）已系统性排除
- [ ] 验证 ASSETS 分区 TOC hash 是否为解密后 hash（需 KEK）
- [ ] 解析 slnv20_IMAGE 的序列号/版本编码 → **部分完成**：顶层 4 记录、块分配表（唯一副本）、嵌套 item 流、尾部共享 footer、Keystore 布局已识别（见「slnv20_IMAGE 格式」节）；非记录区/gap 的框架、item 0x0702 子结构与校准常量编码仍未决
- [x] ~~确认 sub-header [4:8] meta offset 字段的完整编码规则~~ → `(offset & 0xFFFF) << 16`
- [x] ~~主固件记录 0x3D44 / 0x3D24 的 f2 可在包内验证~~ → 需要 KEK，而 KEK 只在对
  `0x18002000`/`0x18003000` 那对 doorbell 的 secure 服务里（见上两条）
  ⇒ 这条只能靠设备侧观测（doorbell 请求内容 / `SS_LINK_ENC_LBL` 条目）关闭
- [ ] 确定 trailer variable hashes 的来源（300+ 种 SHA256 组合未匹配；已排除 manifest digest = SHA256(blob)；
  与包内可当密钥的值全交叉的 keyed 摘要形态亦未命中，见「OTA ZIP 外层」）
- [ ] 确定 trailer fixed hashes 的来源（跨 blob 相同，可能来自证书或签名密钥；包内密钥/消息全交叉未命中）
- [x] ~~doorbell 握手的字节级时序值得逐指令核对~~ → 已核对（主 `0x2e363c` ↔ SBL `0x2e04e8`，
  见「KEK 安装走 doorbell…」的「握手协议逐步」）：请求从 `0x18002004` 拷出、响应从 `0x18003004` 拷回，
  搬动长度 `0x20 + 参数字数`；`0x5c500000+0x20` bit0 是链路使能；门铃 `+0x10..0x17` 写入常量 `0x1c`
  再清零；回环校验用门铃 bit7/bit5 对响应 bit6/bit4；**返回码 = 响应块 byte[7]（有符号）**，
  byte[4] bit0 置位则改判 `-41`，响应 bit2 置位 = `-32`（上层看到的「忙」=1 的唯一来源）
  ⇒ 设备侧只需抓 `0x18002004`/`0x18003004` 两处窗口即可复现整次调用，不需要解析门铃/响应状态位
- [ ] 确定 `manifest_signature.txt` 的算法与来源（256 B = 4×32 B，RSA-2048 签名宽度但无 RSA 可验性；
  SHA-384/512、≤3 元 manifest 字段拼接、digest 全子串、已知跨分区常量均已排除，见「OTA ZIP 外层」）

## 技术细节

- **设备**: swiftlet (Meta Ray-Ban 智能眼镜)
- **SoC**: Qualcomm QCC5100-001 (ARM Cortex-M, 32-bit ELF, Thumb-2)
- **Flash**: 64 KB sector
- **摘要算法**: SHA-256
- **容器版本**: QcomPart v1
- **签名**: cert.pem 为 RSA-2048 自签证书 (CN=noemail.com, O=EMG, sha256WithRSA, 2023 签发，两个 build 共用)；
  它**没有**签过 `manifest_signature.txt`（后者是 256 B hex 值，见「OTA ZIP 外层」）
- **块大小**: 8192 bytes payload + 50 bytes header = 8242 bytes stride（分区内连续）
- **块组**: 每组最多 8 块 = 65,536 bytes = 1 flash sector
- **分区对齐**: 每个分区数据以 flash sector 对齐，尾部有 padding