# -*- coding: utf-8 -*-
"""sxu_net.py 的端到端回归测试：不需要连校园网，全部打本地 mock 门户。

运行：python tests/run_tests.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "sxu_net.py"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from mock_portal import MockPortal  # noqa: E402

PASSED = 0
FAILED = []


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASSED
    if condition:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED.append(name)
        print(f"  FAIL  {name}  {detail}")


def run(portal: MockPortal, args, config: dict):
    tmp = Path(tempfile.mkdtemp(prefix="sxu_net_test_"))
    cfg = {
        "username": "20230001",
        "password": "secret",
        "probe_urls": [portal.probe_url],
        "portal_hints": [],
        "trusted_portal_origins": [portal.base],
        "https_fallback": False,
        "log_file": str(tmp / "test.log"),
        "timeout": 5,
    }
    cfg.update(config)
    cfg_path = tmp / "config.json"
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1",
               LOCALAPPDATA=str(tmp), XDG_STATE_HOME=str(tmp))
    for key in ("SXU_NET_USERNAME", "SXU_NET_PASSWORD", "SXU_NET_PORTAL_URL"):
        env.pop(key, None)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), *args, "--config", str(cfg_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        env=env,
    )
    return proc.returncode, proc.stdout, proc.stderr


def make_cert(tmp: Path):
    """生成 127.0.0.1 的自签证书，用于验证 HTTPS 场景。"""
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp / "cert.pem"
    key_path = tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def main() -> int:
    portal = MockPortal().start()
    print(f"mock portal: {portal.base}")
    try:
        # 1. 离线状态
        portal.reset()
        rc, out, err = run(portal, ["status"], {})
        check("status 离线返回 1", rc == 1, f"rc={rc} {err}")
        check("status 输出含离线", "离线" in out, out)

        # 2. 成功认证（必须跟随 goToAuthResult）
        portal.reset()
        rc, out, err = run(portal, ["once"], {})
        check("once 成功返回 0", rc == 0, f"rc={rc} {err}")
        check("once 输出认证成功", "认证成功" in out, out)
        check("mock 真正在线", portal.state["online"] is True)
        check("只提交一次", len(portal.state["posts"]) == 1)
        posted = dict(portal.state["posts"][0]) if portal.state["posts"] else {}
        check("提交了 nasip", posted.get("nasip", "").startswith("b90186"), str(posted)[:200])
        check("提交了 wlanuserip", posted.get("wlanuserip", "").startswith("874853"), "")
        check("提交了占位 qrCodeId", posted.get("qrCodeId") == "请输入编号", posted.get("qrCodeId"))
        check("validCodeFlag=false", posted.get("validCodeFlag") == "false", posted.get("validCodeFlag"))

        # 3. 已在线则跳过
        rc, out, err = run(portal, ["once"], {})
        check("已在线返回 0", rc == 0, f"rc={rc} {err}")
        check("已在线输出已在线", "已在线" in out, out)
        check("已在线不再提交", len(portal.state["posts"]) == 1)

        # 4. 密码错误
        portal.reset()
        rc, out, err = run(portal, ["once"], {"password": "wrong"})
        check("密码错误返回 1", rc == 1, f"rc={rc}")
        check("提示密码错误", "用户名或密码错误" in (out + err), out + err)
        check("未授权", portal.state["online"] is False)

        # 5. 200 + 页面内跳转
        portal.reset()
        portal.state["probe_mode"] = "meta"
        rc, out, err = run(portal, ["once"], {})
        check("meta 跳转能认证", rc == 0 and portal.state["online"], f"rc={rc} {err}")

        # 6. 200 + Location 头
        portal.reset()
        portal.state["probe_mode"] = "location200"
        rc, out, err = run(portal, ["once"], {})
        check("200+Location 能认证", rc == 0 and portal.state["online"], f"rc={rc} {err}")

        # 7. 门户返回 success 但没跟随 nextPage -> 会话不通，应报错
        portal.reset()
        portal.state["next_mode"] = "missing"
        rc, out, err = run(portal, ["once"], {})
        check("缺 nextPage 判失败", rc == 1, f"rc={rc}")
        check("缺 nextPage 有明确提示", "仍显示离线" in (out + err), out + err)
        check("缺 nextPage 未授权", portal.state["online"] is False)

        # 8. nextPage 请求失败
        portal.reset()
        portal.state["next_mode"] = "fail"
        rc, out, err = run(portal, ["once"], {})
        check("nextPage 503 判失败", rc == 1, f"rc={rc}")
        check("nextPage 错误有提示", "nextPage" in (out + err), out + err)

        # 9. 登录页缺字段
        portal.reset()
        portal.state["page_mode"] = "missing_nasip"
        rc, out, err = run(portal, ["once"], {})
        check("缺字段返回 1", rc == 1, f"rc={rc}")
        check("缺字段提示 nasip", "nasip" in (out + err), out + err)
        check("缺字段不提交", len(portal.state["posts"]) == 0)

        # 10. 验证码页面：给出警告但仍尝试
        portal.reset()
        portal.state["page_mode"] = "captcha"
        rc, out, err = run(portal, ["once"], {})
        check("验证码页面仍尝试", rc == 0 and portal.state["online"], f"rc={rc} {err}")
        check("验证码有警告", "验证码" in (out + err), out + err)

        # 10b. 页面多出"运营商"下拉框时原样提交
        portal.reset()
        portal.state["page_mode"] = "operator"
        rc, out, err = run(portal, ["once"], {})
        posted = dict(portal.state["posts"][0]) if portal.state["posts"] else {}
        check("带下拉框仍能认证", rc == 0, f"rc={rc} {err}")
        check("下拉框选中值被提交", posted.get("service") == "telecom", str(posted)[:300])

        # 11. 门户返回非 JSON
        portal.reset()
        portal.state["resp"] = "no_json"
        rc, out, err = run(portal, ["once"], {})
        check("非 JSON 返回 1", rc == 1, f"rc={rc}")
        check("非 JSON 有提示", "不是 JSON" in (out + err), out + err)

        # 12. portal_url 兜底（探测地址无法自动发现门户）
        portal.reset()
        portal.state["probe_mode"] = "plain200"
        rc, out, err = run(portal, ["once"], {"portal_url": portal.portal_url})
        check("portal_url 兜底能认证", rc == 0 and portal.state["online"], f"rc={rc} {err}")

        # 12b. 自动发现失败时给出可操作提示
        portal.reset()
        portal.state["probe_mode"] = "plain200"
        rc, out, err = run(portal, ["once"], {})
        check("发现不了门户返回 1", rc == 1, f"rc={rc}")
        check("提示填写 portal_url", "portal_url" in (out + err), out + err)

        # 12c. 探测被拦时，portal_hints 兜底
        portal.reset()
        portal.state["probe_mode"] = "plain200"
        rc, out, err = run(
            portal,
            ["once"],
            {
                "portal_hints": [portal.base + "/hint"],
            },
        )
        check("portal_hints 兜底能认证", rc == 0 and portal.state["online"], f"rc={rc} {err}")

        portal.reset()
        rc, out, err = run(portal, ["once"], {"trusted_portal_origins": []})
        check("未受信任的门户不接收密码", rc == 1 and not portal.state["posts"], err)

        portal.reset()
        portal.state["page_mode"] = "minimal"
        rc, out, err = run(portal, ["once"], {})
        check("缺少可选字段时仍能认证", rc == 0 and portal.state["online"], err)

        # 13. dry-run 不提交
        portal.reset()
        rc, out, err = run(portal, ["once", "--dry-run"], {})
        check("dry-run 返回 0", rc == 0, f"rc={rc} {err}")
        check("dry-run 不提交", len(portal.state["posts"]) == 0)
        check("dry-run 未授权", portal.state["online"] is False)

        rc, out, err = run(portal, ["watch", "--dry-run"], {})
        check("watch 拒绝 dry-run", rc == 2 and not portal.state["posts"], err)

        # 14. pwd_mode=md5
        portal.reset()
        portal.state["users"] = {"20230001": "5ebe2294ecd0e0f08eab7690d2a6ee69"}
        rc, out, err = run(portal, ["once"], {"pwd_mode": "md5"})
        check("md5 模式可认证", rc == 0 and portal.state["online"], f"rc={rc} {err}")

        # 15. dump 只诊断
        portal.reset()
        rc, out, err = run(portal, ["dump"], {})
        check("dump 返回 0", rc == 0, f"rc={rc} {err}")
        check("dump 打印字段", "wlanuserip" in out and "nasip" in out, out[:500])
        check("dump 不提交", len(portal.state["posts"]) == 0)

        # 16. POST 直接 302 到结果页
        portal.reset()
        portal.state["post_302"] = True
        rc, out, err = run(portal, ["once"], {})
        check("POST 302 能认证", rc == 0 and portal.state["online"], f"rc={rc} {err}")

        # 17. HTTPS 自签证书：默认拒绝
        cert_dir = Path(tempfile.mkdtemp(prefix="sxu_net_cert_"))
        cert, key = make_cert(cert_dir)
        https = MockPortal(cert=cert, key=key).start()
        try:
            https.reset()
            rc, out, err = run(https, ["once"], {"portal_url": https.portal_url})
            check("HTTPS 自签证书默认拒绝", rc == 1 and not https.state["posts"], f"rc={rc} {err}")
            check("有证书校验错误提示", "证书校验失败" in (out + err), out + err)

            # 18. 配置 insecure_tls 直接跳过校验
            https.reset()
            rc, out, err = run(https, ["once"], {"insecure_tls": True})
            check("insecure_tls 直接可用", rc == 0 and https.state["online"], f"rc={rc} {err}")
        finally:
            https.stop()

        # 19. 缺账号配置
        portal.reset()
        rc, out, err = run(portal, ["once"], {"username": ""})
        check("缺账号返回 2", rc == 2, f"rc={rc}")
        check("缺账号有配置错误", "配置错误" in err, err)

        # 20. status 不需要密码
        portal.reset()
        rc, out, err = run(portal, ["status"], {"password": ""})
        check("status 不要求密码", rc == 1, f"rc={rc} {err}")

        # 21. 无配置文件时用环境变量
        import sxu_net

        env_backup = {k: os.environ.get(k) for k in ("SXU_NET_USERNAME", "SXU_NET_PASSWORD")}
        os.environ["SXU_NET_USERNAME"] = "20230001"
        os.environ["SXU_NET_PASSWORD"] = "secret"
        try:
            cfg = sxu_net.Config.load(Path(tempfile.mkdtemp()) / "missing.json")
            check("环境变量可代替配置文件", cfg.username == "20230001" and cfg.password == "secret")
        finally:
            for key, value in env_backup.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    finally:
        portal.stop()

    print()
    if FAILED:
        print(f"{PASSED} passed, {len(FAILED)} failed:")
        for name in FAILED:
            print("  - " + name)
        return 1
    print(f"全部 {PASSED} 项通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
