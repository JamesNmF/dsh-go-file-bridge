# DSH-Go 电脑文件桥

通过局域网在 Windows 文件桥梁与 Android dsh-go 本机引擎之间收发文件。电脑端通过 HTTPS 提供受控的 `inbox/` 和 `outbox/`，文档由手机端处理。

## 安装与配对

1. 在 [Releases](https://github.com/JamesNmF/dsh-go-file-bridge/releases/latest) 下载 Windows x64 单文件和 Android `.tgz` 插件包。
2. 双击 Windows 程序，选择专用目录及电脑的局域网 IPv4 地址，点击「启动服务」。需要长期配对时，启动前勾选「新配对长期有效（手动吊销）」。
3. Android dsh-go 连接本机引擎后，进入「设置 → 插件 → 已安装 → 从本地导入」，选择 `.tgz` 包。插件要求 DSH `>=0.2.1-rc.2 <0.3.0-0` 和 Node.js `>=22.19`。
4. 让手机和电脑处于可互通的局域网。电脑点击「开启手机配对」，把 60 秒内有效的配对串粘贴到手机「电脑文件桥」面板。
5. 把源文件放进 `inbox/`，回传的新文件在 `outbox/`。电脑证书更换后需要重新配对。手机端使用外部模型时，进入模型上下文的内容可能随请求传给模型服务商。

Windows 成品已在本机验证桌面启动和 HTTPS 收发。Android 真机仍待验证。Windows 单文件未签名，受管设备需按组织流程批准。

## 项目文档

- [安全架构与边界](docs/01-security-architecture.md)
- [HTTP API 契约](docs/02-api-contract.md)
- [实施计划](PROJECT_PLAN.md)

开发测试可在仓库根目录运行 `python -m pip install -r bridge-win/requirements.txt`、`python -m unittest discover -s bridge-win/tests` 和 `npm --prefix plugin-dshgo test`。
