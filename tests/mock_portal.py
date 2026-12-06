# -*- coding: utf-8 -*-
"""本地 mock 卓智 zportal 门户，用来在不连校园网的情况下回归测试 sxu_net.py。

模拟的真实行为：
  * 未认证时 NAS 用 302 或 200+页面内跳转把客户端引到登录页；
  * 登录页里的隐藏字段由服务端生成（这里是常量，脚本应原样回填）；
  * POST /zportal/login/do 只返回 result=success，**不立即授权**；
  * 必须再请求 /zportal/goToAuthResult 才真正在线（和真实门户一致）。

支持 HTTPS（传自签证书）用于验证脚本的证书校验逻辑。

独立运行：python mock_portal.py [端口]
"""

from __future__ import annotations

import http.server
import json
import ssl
import sys
import threading
import urllib.parse

LOGIN_PATH = "/zportal/loginForWeb"
PARAMS = (
    "wlanuserip=d8cd63570a27d04cb47d1a5886604503"
    "&wlanacname=f129edf1bfa85be32eddc4a7cc71cb8b"
    "&ssid=&nasip=07b734a65d7a27e152a1af1b9f38c145"
    "&mac=86e19525436da8a60fcd40d2fd8ef55f&t=wireless-v2"
    "&url=100dc664e54b142c5e8bf9a9cf091bb89c0b9f6eecfa394131abc5a83a610116cf778164ab4105ae"
)
LOGIN_URL = LOGIN_PATH + "?" + PARAMS


def login_page(mode: str = "normal") -> str:
    hidden = {
        "ssid": "d1010666092778db26b680f53a9018ca0b66008ed66337b5",
        "mac": "7e1883890d46a0282d9ac0995895d75c",
        "t": "wireless-v2-plain",
        "wlanacname": "13e2c992e520119c9124840643b7e37113dadb442e484c07",
        "url": "82059655b3223e295cb9372bce37f5e884a55b4b74395ac1",
        "nasip": "b901863f33db032eeb7b4095957c2a28",
        "wlanuserip": "87485323fa6a95e3b4c9e79ca0ad943e",
    }
    if mode == "missing_nasip":
        hidden.pop("nasip")
    if mode == "minimal":
        hidden = {name: hidden[name] for name in ("nasip", "wlanuserip", "mac")}
    inputs = []
    for name, value in hidden.items():
        inputs.append(f'<input id="{name}" name="{name}" type="hidden" value="{value}"/>')
    captcha = ""
    if mode == "captcha":
        captcha = '<img id="valid_code_img" src="/zportal/validcode?t=1"/>'
    operator = ""
    if mode == "operator":
        operator = (
            '<select name="service">'
            '<option value="xyw">校园网</option>'
            '<option value="telecom" selected>电信</option>'
            "</select>"
        )
    return (
        '<html><head><meta charset="utf-8"><title>校园网认证</title></head><body>'
        '<form id="login_form" action="login/do" method="post">'
        '<input name="qrCodeId" id="qrCodeId" type="text" value="请输入编号"/>'
        '<input id="user_name" name="username" type="text" value="用户名"/>'
        '<input id="tx" type="password" value="密码"/>'
        '<input id="password" name="pwd" type="password" value="密码" value=""/>'
        '<input name="validCode" type="text" value="验证码" value=""/>'
        '<input name="validCodeFlag" type="hidden" value=""/>'
        + "".join(inputs)
        + captcha
        + operator
        + "</form></body></html>"
    )


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass  # 客户端拒绝自签证书等握手失败不打印堆栈


class MockPortal:
    """可配置的假门户；tests/run_tests.py 直接改 state 切换场景。"""

    def __init__(self, port: int = 0, cert: str = "", key: str = ""):
        self.state = {
            "online": False,
            "probe_mode": "302",      # 302 | meta | location200 | plain200
            "resp": "success",        # success | fail_pwd | no_json
            "next_mode": "normal",    # normal | missing | fail
            "page_mode": "normal",    # normal | missing_nasip | captcha | operator
            "post_302": False,        # POST 直接 302 到结果页
            "users": {"20230001": "secret"},
            "posts": [],
        }
        self.scheme = "https" if cert else "http"
        portal = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, code, body=b"", headers=()):
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                for key, value in headers:
                    self.send_header(key, value)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _login_url(self):
                return "%s://%s%s" % (portal.scheme, self.headers.get("Host"), LOGIN_URL)

            def do_GET(self):
                path = urllib.parse.urlparse(self.path).path
                st = portal.state
                if path == "/probe":
                    if st["online"]:
                        return self._send(204)
                    if st["probe_mode"] == "meta":
                        url = self._login_url()
                        st["last_portal_url"] = url
                        body = (
                            "<html><head><script>window.location.href='%s';</script>"
                            "</head></html>" % url
                        )
                        return self._send(200, body)
                    if st["probe_mode"] == "location200":
                        return self._send(200, "redirect", [("Location", self._login_url())])
                    if st["probe_mode"] == "plain200":
                        return self._send(200, "OK")
                    return self._send(302, b"", [("Location", self._login_url())])
                if path == "/hint":
                    return self._send(302, b"", [("Location", self._login_url())])
                if path.startswith(LOGIN_PATH):
                    return self._send(
                        200,
                        login_page(st["page_mode"]),
                        [("Set-Cookie", "JSESSIONID=MOCK; Path=/zportal/")],
                    )
                if path == "/zportal/goToAuthResult":
                    if st["next_mode"] == "fail":
                        return self._send(503, "认证结果页不可用")
                    st["online"] = True
                    return self._send(200, "<html>认证成功</html>")
                return self._send(404, "not found")

            def do_POST(self):
                path = urllib.parse.urlparse(self.path).path
                st = portal.state
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length).decode("utf-8", "replace")
                fields = dict(urllib.parse.parse_qsl(body, keep_blank_values=True))
                if path != "/zportal/login/do":
                    return self._send(404, "not found")
                st["posts"].append(fields)

                if st["resp"] == "no_json":
                    return self._send(200, "OK")
                if st["resp"] == "fail_pwd":
                    return self._send(200, json.dumps({"result": "fail", "message": "密码错误"}))
                user = st["users"].get(fields.get("username", ""))
                if user is None or user != fields.get("pwd", ""):
                    return self._send(
                        200, json.dumps({"result": "fail", "message": "用户名或密码错误"})
                    )
                if st["post_302"]:
                    return self._send(302, b"", [("Location", "/zportal/goToAuthResult")])
                if st["next_mode"] == "missing":
                    return self._send(200, json.dumps({"result": "success", "nextPage": ""}))
                return self._send(
                    200, json.dumps({"result": "success", "nextPage": "goToAuthResult"})
                )

            def log_message(self, *args):
                pass

        self.httpd = QuietHTTPServer(("127.0.0.1", port), Handler)
        if cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    # -- 生命周期 ---------------------------------------------------------- #
    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def base(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.port}"

    @property
    def probe_url(self) -> str:
        return self.base + "/probe"

    @property
    def portal_url(self) -> str:
        return self.base + LOGIN_URL

    def reset(self):
        st = self.state
        st.update(
            online=False,
            probe_mode="302",
            resp="success",
            next_mode="normal",
            page_mode="normal",
            post_302=False,
            users={"20230001": "secret"},
            posts=[],
        )


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18099
    portal = MockPortal(port).start()
    print(f"mock portal: {portal.base}")
    print(f"  probe : {portal.probe_url}")
    print(f"  portal: {portal.portal_url}")
    try:
        while True:
            threading.Event().wait(1)
    except KeyboardInterrupt:
        portal.stop()
