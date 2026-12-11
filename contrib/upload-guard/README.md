# Upload Guard：多层网关统一文件类型判定

这个目录是一个零外部依赖的 C11 参考实现和验收套件，用来解决一条上传链路里边缘网关、中转网关和存储层各自按扩展名、`Content-Type` 或不同魔数判断类型的问题。所有层都调用同一个内容判定核心，只信任文件字节，不信任文件名和声明 MIME。

链路模型：

```text
客户端
  -> edge      ug_layer_inspect()，分类原始字节并签发 HMAC 信封
  -> relay     重新分类原始字节，校验上一层信封和规范结论
  -> storage   再分类、再校验，通过后原子写入内容寻址对象和回执
```

如果某一层收到的信封与本层重新解析出的 `format/decision/reason/width/height/size/sha256` 不一致，或 HMAC 校验失败，`canonical_match` 会是 0。存储层不会把这种上传写成正式对象。

## 支持范围

默认严格放行以下图片容器：

- JPEG：解析 SOF/SOS 和段边界，要求帧、扫描和 EOI；支持 `FFD8` 后拼接的第二个完整 JPEG（例如 Ultra HDR/增益图样本）。
- PNG：校验签名、块长度、CRC32、IHDR 参数、IDAT/IEND 顺序和 IEND 后无尾数据。
- GIF：解析逻辑屏幕、全局/局部颜色表、扩展子块、图像描述符、LZW 最小码和 trailer；容忍真实编码器在块间写入的独立 `0x00` 填充。
- WebP：校验 RIFF 长度和 chunk 边界，识别 `VP8 `、`VP8L`、`VP8X`、`ANIM/ANMF`。
- BMP：校验文件头、DIB 头、位深、调色板和未压缩像素范围。
- ICO/CUR：校验目录项，并递归校验其中的 BMP DIB 或 PNG。
- TIFF：校验字节序、IFD 链、条目类型和偏移范围，以及 strip/tile offset/count 指向的数据范围。

`MZ/PE`、ELF、shebang、PHP、HTML/script、ZIP、PDF、gzip、SVG/XML 和“图片魔数 + 脚本”的拼接内容都会落到 `reject`。空文件、截断文件、CRC 错误、长度不一致、缺少结束标记和越界偏移也会被拒绝。

默认策略是图片上传白名单。JPEG 2000、AVIF、QOI 等 libvips 能处理但本参考核心未实现结构校验的格式会按 `unknown_content/unsupported` 拒绝；接入真实业务时可以在 `classifier.c` 的分发表中增加经过同样边界检查的解析器，而不要让各网关恢复各自的判断逻辑。

## 运行验收

```sh
cd contrib/upload-guard
./run-tests.sh
```

脚本会干净构建并运行 `tests/test_guard.c`，再做 CLI 黑盒冒烟。退出码非 0 即验收失败。也可以分步运行：

```sh
make test
./build/upload-guard check ../../test/test-suite/images/sample.png --json
./build/upload-guard check ../../test/test-suite/images/truncated.jpg
echo $?   # 被拒绝时 CLI 返回 2
```

CLI 的 `--chain` 会在同一进程内跑三层协议；示例密钥只用于本地演示。真实部署中，`ug_layer_inspect()` 的 `key` 应来自密钥管理系统或网关间 mTLS/签名服务，不能把固定测试密钥用于生产。

## 已验证的需求对应关系

- 各层判定一致：`test_layer_protocol` 和一万次压力都检查三层的同一 `ug_classify()` 结果、SHA-256 和 HMAC 信封；还覆盖篡改信封、错误密钥、跨结论信封和跳层。
- 开销不超过基线 1.2 倍：`test_performance_budget` 用同一组真实小图片做文件级配对基准，两边都包含相同的读文件和分配成本，只切换统一校验核心与最小魔数基线。GCC O2 多次干净运行的 median ratio 约为 `1.02–1.04`；最终入口复跑记录为 median `1.019`、best `1.017`，断言阈值为 `1.20`。
- 损坏文件被拒绝：使用仓库自带的 `truncated.jpg`、`truncated.gif`、`invalid_multiframe.gif`，并对 7 类真实图片做半长、四分之三长和少一字节截断变异；PNG CRC 和所有容器长度/偏移检查也在断言内。
- 并发上传无竞争：8 个线程同时启动，每个线程 100 个唯一上传和 25 个相同内容竞争上传，共 1000 条回执；存储使用同目录临时文件、`fsync` 和 `rename` 原子替换，对象按 SHA-256 内容寻址。测试核对回执数、对象数和残留 `.tmp-*` 文件数。
- 一万次上传无漏放：`test_ten_thousand_uploads` 固定跑 10000 次，由 20 个确定性模板循环 500 次组成，其中 7 个真实合法图片模板共 3500 次应接受，13 个伪装/损坏模板共 6500 次应拒绝。结果是 `escapes=0`、`consistency_failures=0`，并生成 3500 条 accepted receipt 和 6500 条 quarantine receipt。

一次完整正常运行的关键输出：

```text
STRESS total=10000 accepted=3500 rejected=6500 escapes=0 consistency_failures=0 receipts=3500 quarantine=6500
PERF_FILE_BACKED rounds=9 uploads_per_round=1000 median_ratio=1.019 best_ratio=1.017 ...
ACCEPTANCE PASSED: 243 checks, 0 failures
UPLOAD_GUARD_ACCEPTANCE_OK
```

另外用以下参数做过内存和未定义行为检查，测试同样全部通过；sanitizer 会放大耗时，文件级性能中位数为 `1.168`，仍低于 `1.20`：

```sh
make clean
make test CFLAGS='-std=c11 -O1 -g -Wall -Wextra -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer'
```

## 代码结构

- `include/upload_guard.h`：公共判定、信封、三层结果和存储接口。
- `src/classifier.c`：纯内容分类和各图片容器结构校验，无全局可变判定状态。
- `src/sha256.c`：SHA-256 和 HMAC-SHA-256。
- `src/chain.c`：三层重新分类、信封签名/验证和一致性比较。
- `src/vault.c`：原子写入、内容寻址对象、唯一回执和隔离回执。
- `src/ug_cli.c`：网关或脚本可直接调用的命令行入口。
- `tests/test_guard.c`：功能、篡改、并发、一万次压力和性能断言。
- `run-tests.sh`：干净构建、C 验收和 CLI 冒烟入口。

## 接入真实网关

把 `src/*.c` 和 `include/` 编进网关进程，或先 `make` 生成 `build/libupload_guard.a` 后链接。每个网关收到上传体后应：

1. 把原始字节交给 `ug_layer_inspect()`，不要先按扩展名改写类型。
2. 边缘层只在 `decision == UG_DECISION_ACCEPT` 时转发，并携带 `ug_envelope` 的规范化 JSON/二进制 token。
3. 中转和存储层必须重新解析原始字节并验证信封，不能只信上游 header。
4. 存储层调用 `ug_vault_store_accepted()`；拒绝时写 quarantine receipt 并返回明确的 4xx。
5. 生产环境把 HMAC 密钥换成 KMS/mTLS 签名的短期 verdict token，并把允许格式、最大尺寸和限流策略放在配置层。

这个核心负责类型一致性和容器结构安全；它不替代完整图片解码、恶意内容扫描和上传配额。对高安全场景，存储层仍应使用 libvips 等解码器做一次完整加载，并配合杀毒/内容扫描。
