# Intel Ventura 实验版

适用于 Intel Mac（x86_64），最低 macOS 13.3。首版内置 Python 3.13.18，cryptography 51.0.1 使用静态 OpenSSL 3.5.10；无需另装 Python。

## 下载与首次自测

1. 在 fork 的 Actions 中打开 **Intel Ventura**，选择 `codex/intel-ventura` 分支最新成功运行，下载 `Freefall-intel-ventura` artifact 并解压。
2. 在解压目录执行 `shasum -a 256 -c SHA256SUMS`，应显示 `Freefall.dmg: OK`。同时附有 brain manifest、Intel 构建来源与哈希记录、Mach-O 审计报告。
3. 打开 DMG，将 Freefall 拖入“应用程序”。此实验包仅 ad-hoc 签名，**未公证**；如 Gatekeeper 阻止启动，先确认下载来自自己的成功构建，再使用右键“打开”或“系统设置 → 隐私与安全性 → 仍要打开”。
4. 首次启动选择 **Demo model**，阅读并确认披露提示，运行 dry run。先确认内置 brain 正常启动，再按需配置模型和权限。

从源码构建后，可执行 `scripts/check_dmg.sh dist/Freefall.dmg`。它从只读挂载的 DMG 运行隔离自测，PATH 不含外部 Python，验证 Demo、披露门禁和 dry run；结果与截图写入 `build/dmg/check/`。

## 限制

- Intel 版禁止应用内自动更新；后续版本须从本分支成功构建手动下载，避免安装其他架构的更新包。
- 首版未打包 `local-stt`（ONNX 本地语音识别引擎）。文字输入和 Demo 可用于最初验证；外部 Whisper 服务等语音路径另行测试。
- CI 在 macOS 26 Intel 构建并自测，静态审计逐个检查 Mach-O 的 x86_64 slice、最低系统版本不高于 13.3，以及动态库和 LC_RPATH 是否引用构建机路径。它不能代替 Ventura 真机上的截图、权限和输入测试。

工作流固定 Xcode 26.6，路径为 `/Applications/Xcode_26.6.app/Contents/Developer`；当前 [官方 Intel runner 清单](https://github.com/actions/runner-images/blob/main/images/macos/macos-26-Readme.md#xcode)列有此版本，运行时也会校验。工作流只在本分支 push 或手动触发，token 只读，不发布 Release；失败诊断保留 7 天。

构建环境选择 macOS 26 Intel，是因为 macOS 15 Intel runner 的虚拟 GPU 在 SwiftUI Canvas 上触发 Metal 断言（[runner-images#15251](https://github.com/actions/runner-images/issues/15251)）。部署目标仍为13.3，测试保持完整。

Swift 测试全部串行执行，保留原断言。并行 UI 用例会在慢速虚拟机上争用主线程，导致绘图寿命和模拟音频的等待窗口超时。
