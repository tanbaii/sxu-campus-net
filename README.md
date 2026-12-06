# 山西大学校园网自动认证

连接山西大学校园无线网后，通过卓智 zportal 完成网页认证。支持单次登录、连通性检查和掉线重连。Windows 可配置为登录后自动启动。

## 快速开始

需要 Python 3.8 或更新版本。以下命令在项目目录下运行。

```powershell
python -m pip install -r requirements.txt
Copy-Item config.example.json config.json
notepad config.json
```

在 `config.json` 中填入学号或工号（`username`）和校园网门户密码（`password`）。也可通过 `SXU_NET_USERNAME` 和 `SXU_NET_PASSWORD` 环境变量提供凭据，环境变量优先。请将实际配置留在本机。

连接校园无线网后，运行：

```powershell
python sxu_net.py status
python sxu_net.py
```

也可以在 Windows 上双击 `run.bat` 执行一次。程序会先检查连通性，只在离线时认证。认证后会访问门户返回的结果页，并再次检查网络是否可用。

## 命令行

| 命令 | 用途 |
| --- | --- |
| `python sxu_net.py once` | 检查连通性，离线时认证一次。省略子命令效果相同 |
| `python sxu_net.py watch` | 每隔 30 秒检查，掉线后重连。失败间隔默认从 10 秒逐步增加，最长 5 分钟 |
| `python sxu_net.py status` | 检查连通性，退出码 0 表示在线，1 表示离线 |
| `python sxu_net.py dump` | 查看诊断信息并保存登录页，请在分享前移除学号、设备标识、查询参数和会话字段 |
| `python sxu_net.py once --force --dry-run --json` | 即使当前在线也尝试获取并解析登录页，以 JSON 输出结果，跳过认证提交 |

用 `--config <路径>` 指定配置文件，用 `-v` 输出调试日志。完整选项可通过 `python sxu_net.py --help` 查看。

### Windows 登录后自启

```powershell
powershell -ExecutionPolicy Bypass -File .\install_task.ps1
```

计划任务会立即启动 `watch`，并在之后登录 Windows 时启动。默认日志位于 `%LOCALAPPDATA%\sxu_net\sxu_net.log`。

```powershell
powershell -ExecutionPolicy Bypass -File .\install_task.ps1 -Uninstall
```

## 门户发现与配置

脚本用 `probe_urls` 和 `portal_hints` 发现门户。每次认证都会重新获取登录页，使用该页面生成的表单字段提交凭据。默认只向 `https://zportal.sxu.edu.cn` 提交账号密码，HTTPS 证书校验默认开启。

- 自动发现失败时，先用浏览器打开学校门户，确认地址可信后，把当前登录页完整地址填到 `portal_url`。地址中的会话参数可能失效。
- 门户使用另一个已知地址时，可以在 `trusted_portal_origins` 中登记它的协议、域名和端口，继续使用自动发现。仅添加你确认属于学校的门户地址。
- 如果门户要求验证码或学校统一身份认证，请在浏览器完成登录。
- 如果提示证书错误，请检查门户地址和系统时间。开启 `insecure_tls` 会关闭证书校验。

## 本地测试

测试启动本地模拟门户，覆盖发现、登录、结果页、连通性复核、凭据提交限制和证书校验，无需校园网账号。

```powershell
python -m pip install -r requirements-dev.txt
python tests/run_tests.py
```

## 参考

- 山西大学网络服务指南：<https://mets.sxu.edu.cn/fwzn/ad225ac95ad74a2bae78ea57c4587c79.htm>
  （SSID、账号密码、`2.2.2.2` 辅助弹窗说明）
- 卓智 zportal 协议实测记录：<https://github.com/RealCaCl2/joywise-autoverify/blob/main/docs/protocol.md>
  （NAS 返回 200 而非 302、隐藏字段形态、必须跟随 `nextPage` 等结论的来源）
