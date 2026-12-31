# meta_emg

在 Mac 上直连 Meta Neural Band，读取原始 sEMG、IMU 和板载手势，用来采集数据、训练自己的手势模型。不需要手机、眼镜或 Meta AI app。

协议来自社区逆向和本项目实测，**与 Meta 无关，固件更新后可能失效**。只在一只固件为 `79a235830f7f+` 的手环上做过真机验证。

## 使用前须知

- **认领（claim）会让手环和原来的眼镜、Meta AI app 解绑。** 要切回去，得恢复出厂设置后重新配对。
- 认领时要在 Meta 官方页面登录一次，Meta 的账号条款未必允许非官方客户端。之后连接和采集都不需要联网。
- owner key 等于手环的控制权。它只存在 macOS 登录钥匙串里，不要外传。
- 固件只能升级，由 Meta AI app 推送；想保持现状，就不要让手环连那个 app。
- 手环同一时间只能连一个程序。

## 开始使用

需要 macOS 14 以上、[uv](https://docs.astral.sh/uv/) 和 Swift 6 工具链（Xcode）。

1. 编译命令行工具 `bandctl`：

   ```sh
   make -C swift build
   alias bandctl=$PWD/swift/.build/debug/bandctl
   ```

2. 认领。先不要动手环：`claim` 会先检查钥匙串、登录 Meta，再提示你按住按钮约 16 s 恢复出厂设置，然后按住 3 s 进入配对模式。完成后手环会震一下：

   ```sh
   bandctl claim
   ```

3. 日常使用。只认领了一只手环时不用写 UUID：

   ```sh
   bandctl info       # 设备信息、EMG 配置、电量
   bandctl record     # 录到 recordings/，Ctrl-C 结束
   bandctl stream     # 每条消息输出一行 JSON，供其他语言读取
   bandctl shell      # 只连一次，之后连续输入命令，不用每次等约 4 秒
   bandctl help       # 其余命令
   ```

4. 打包并启动采集 app：

   ```sh
   make -C swift app && open swift/.build/Collector.app
   ```

   「识别」显示板载手势；「采集」显示波形、丢包和接触情况，可自由录制，也可按提示逐个做动作。录制存到 `recordings/`。

5. 分析录制。Python 只负责读取信号，其余由 `bandctl` 输出 JSON：

   ```sh
   uv sync
   bandctl labels recordings/emg_<时间>          # 提示和板载识别是否一致，--json 供训练用
   bandctl decode recordings/emg_<时间>          # 手环发来的其余消息；还不会解码的保留原文
   ```

   ```python
   from meta_emg.recorder import load

   recording = load("recordings/emg_<时间>")
   recording.emg                           # [帧, 8 通道]，2048 Hz，原始计数
   ```

## 结构

| 路径 | 内容 |
|---|---|
| `src/meta_emg/` | Python：把录制读成 numpy 数组，供分析和训练 |
| `swift/sources/band_kit/` | **BandKit**：认领、连接手环并解码数据流，只依赖 Apple 自带框架，可供其他 Mac app 引用（MacTools 的「睡眠手环」插件用它和 `collector_core` 的录制格式） |
| `swift/sources/collector*/` | 采集 app |
| `swift/sources/bandctl/` | 日常命令行工具，也含真机检查 |
| `swift/sources/meta_account/` | 登录 Meta、认领时的服务器请求、固件下载 |
| `swift/tests/band_kit_tests/support.swift` | 按文档实现的模拟手环 |
| [docs/protocol.md](docs/protocol.md) | 手环协议和实测性能 |
| [docs/plan.md](docs/plan.md) | 下一步：拇指空中鼠标 |
| [docs/landscape.md](docs/landscape.md) | 相关开源项目、官方 SDK 和数据集 |

BandKit 的入口是 `BluetoothCentral.scan` 和 `Band.connect`。常驻程序用 `BandKeeper`，它会自动重连并恢复数据流。`GestureDetector`、`WristTurn`、`PinchDial` 在数据流之上判定手势、手腕转角和“捏住旋转”。

## 测试

```sh
uv run pytest
make -C swift test   # 需要先 uv sync：录制格式由 Swift 写、Python 读
```

加密对照公开的测试向量，会话对照模拟手环。模拟手环只能证明实现符合文档，不能证明真机的行为。

第三方来源和许可见 [NOTICE.md](NOTICE.md)。
