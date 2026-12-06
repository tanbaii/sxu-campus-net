#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""山西大学校园网（卓智 zportal）自动认证脚本。

设计要点（依据对真实卓智门户的实测协议）：
  1. 未认证时 NAS 可能返回 302，也可能返回 200 + 页面内 JS 跳转，这里两种都认；
  2. 登录页里 ssid/mac/t/wlanacname/url/nasip/wlanuserip 等隐藏字段是服务端
     按当前入参实时生成的（多为 hex 密文），因此【每次认证前重新抓一次登录页，
     原样回填】，不猜测、不实现任何加密算法，换密钥/换算法都不受影响；
  3. POST /zportal/login/do 返回 {"result":"success","nextPage":"goToAuthResult"}
     后，必须再请求一次 nextPage，否则会话可能没有真正建立；
  4. 认证完成后再用 204 探测确认，避免"假成功"。

用法：
  python sxu_net.py              # 检查，离线则认证一次
  python sxu_net.py watch        # 常驻：定时检查，掉线自动重认证
  python sxu_net.py status       # 只检查在线状态（0=在线 1=离线）
  python sxu_net.py dump         # 只诊断：打印探测/登录页字段，不提交

依赖：requests（pip install requests）
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import sys
import time
import urllib.parse
from dataclasses import dataclass, field, fields
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from portal_form import analyze_page, parse_form_entries

VERSION = "1.0.0"
LOGIN_FIELDS = (
    "qrCodeId",
    "username",
    "pwd",
    "validCode",
    "validCodeFlag",
    "ssid",
    "mac",
    "t",
    "wlanacname",
    "url",
    "nasip",
    "wlanuserip",
)
REQUIRED_HIDDEN = ("nasip", "wlanuserip", "mac")

DEFAULT_PROBES = [
    "http://connect.rom.miui.com/generate_204",
    "http://www.gstatic.com/generate_204",
    "http://connectivitycheck.platform.hicloud.com/generate_204",
    "http://wifi.vivo.com.cn/generate_204",
]

# 探测地址全被拦时的兜底：山西大学的辅助门户地址（见学校网络服务指南）
DEFAULT_PORTAL_HINTS = [
    "http://2.2.2.2/",
    "https://zportal.sxu.edu.cn/",
]

DEFAULT_PORTAL_ORIGIN = "https://zportal.sxu.edu.cn"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

log = logging.getLogger("sxu_net")


# --------------------------------------------------------------------------- #
# 路径与配置
# --------------------------------------------------------------------------- #
def app_dir() -> Path:
    return Path(__file__).resolve().parent


def data_dir() -> Path:
    """可写的数据目录；优先 %LOCALAPPDATA%\\sxu_net，不可写时退到脚本目录/临时目录。"""
    import tempfile

    candidates = []
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_STATE_HOME")
    if base:
        candidates.append(Path(base) / "sxu_net")
    candidates.append(app_dir() / ".state")
    candidates.append(Path(tempfile.gettempdir()) / "sxu_net")

    for path in candidates:
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".write-test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            return path
        except OSError:
            continue
    raise OSError("找不到可写的数据目录")


def default_config_path() -> Path:
    local = app_dir() / "config.json"
    if local.exists():
        return local
    return data_dir() / "config.json"


@dataclass
class Config:
    username: str = ""
    password: str = ""
    username_suffix: str = ""
    portal_url: str = ""
    probe_urls: List[str] = field(default_factory=lambda: list(DEFAULT_PROBES))
    portal_hints: List[str] = field(default_factory=lambda: list(DEFAULT_PORTAL_HINTS))
    trusted_portal_origins: List[str] = field(default_factory=list)
    check_interval: int = 30
    retry_interval: int = 10
    max_retry_interval: int = 300
    timeout: int = 8
    user_agent: str = DEFAULT_USER_AGENT
    pwd_mode: str = "plain"
    insecure_tls: bool = False
    https_fallback: bool = True
    log_file: str = "auto"
    log_level: str = "INFO"

    @property
    def full_username(self) -> str:
        suffix = self.username_suffix.strip()
        if suffix and not suffix.startswith("@"):
            suffix = "@" + suffix
        if suffix and not self.username.endswith(suffix):
            return self.username + suffix
        return self.username

    def transformed_password(self) -> str:
        mode = (self.pwd_mode or "plain").lower()
        if mode in ("plain", "", "raw"):
            return self.password
        data = self.password.encode("utf-8")
        if mode == "md5":
            return hashlib.md5(data).hexdigest()
        if mode == "sha1":
            return hashlib.sha1(data).hexdigest()
        if mode == "base64":
            return base64.b64encode(data).decode("ascii")
        raise ConfigError(f"未知的 pwd_mode: {self.pwd_mode}（可选 plain/md5/sha1/base64）")

    @classmethod
    def load(cls, path: Path) -> "Config":
        cfg = cls()
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8-sig"))
            except json.JSONDecodeError as exc:
                raise ConfigError(f"配置文件不是合法 JSON：{path}（{exc}）") from exc
            if not isinstance(raw, dict):
                raise ConfigError(f"配置文件顶层必须是 JSON 对象：{path}")
            config_keys = {item.name for item in fields(cls)}
            for key, value in raw.items():
                if key.startswith("_"):
                    continue
                if key not in config_keys:
                    log.warning("配置里有未知项，已忽略：%s", key)
                    continue
                setattr(cfg, key, value)
        elif not (os.environ.get("SXU_NET_USERNAME") and os.environ.get("SXU_NET_PASSWORD")):
            raise ConfigError(
                f"找不到配置文件：{path}\n"
                f"请复制 config.example.json 为 config.json 并填入学号/门户密码；\n"
                f"或者设置环境变量 SXU_NET_USERNAME / SXU_NET_PASSWORD。"
            )
        else:
            log.debug("没有配置文件，改用环境变量中的账号")

        env = os.environ
        cfg.username = env.get("SXU_NET_USERNAME", cfg.username)
        cfg.password = env.get("SXU_NET_PASSWORD", cfg.password)
        cfg.portal_url = env.get("SXU_NET_PORTAL_URL", cfg.portal_url)

        cfg.username = str(cfg.username).strip()
        if cfg.portal_url:
            cfg.portal_url = str(cfg.portal_url).strip()
        if not isinstance(cfg.probe_urls, list) or not cfg.probe_urls:
            cfg.probe_urls = list(DEFAULT_PROBES)
        cfg.probe_urls = [str(u) for u in cfg.probe_urls]
        if not isinstance(cfg.portal_hints, list):
            cfg.portal_hints = list(DEFAULT_PORTAL_HINTS)
        cfg.portal_hints = [str(u) for u in cfg.portal_hints]
        if not isinstance(cfg.trusted_portal_origins, list):
            raise ConfigError("trusted_portal_origins 必须是 URL 数组")
        for url in cfg.trusted_portal_origins + ([cfg.portal_url] if cfg.portal_url else []):
            if not url_origin(url):
                raise ConfigError("门户地址必须是有效的 HTTP 或 HTTPS URL")
        if not isinstance(cfg.insecure_tls, bool):
            raise ConfigError("insecure_tls 必须是 true 或 false")
        for key in ("check_interval", "retry_interval", "max_retry_interval", "timeout"):
            try:
                setattr(cfg, key, int(getattr(cfg, key)))
            except (TypeError, ValueError, OverflowError) as exc:
                raise ConfigError(f"{key} 必须是整数") from exc
        cfg.timeout = max(3, cfg.timeout)
        cfg.check_interval = max(5, cfg.check_interval)
        cfg.retry_interval = max(3, cfg.retry_interval)
        cfg.max_retry_interval = max(cfg.retry_interval, cfg.max_retry_interval)
        return cfg

    def validate(self) -> None:
        if not self.username:
            raise ConfigError("配置缺少 username（学号/工号）")
        if not self.password:
            raise ConfigError("配置缺少 password（门户密码）")
        if self.pwd_mode.lower() not in ("plain", "raw", "", "md5", "sha1", "base64"):
            raise ConfigError(f"未知的 pwd_mode: {self.pwd_mode}")


class ConfigError(Exception):
    pass


class PortalError(Exception):
    pass


# --------------------------------------------------------------------------- #
# 日志
# --------------------------------------------------------------------------- #
def setup_logging(cfg: Config, verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else getattr(logging, str(cfg.log_level).upper(), logging.INFO)
    log.setLevel(logging.DEBUG)
    log.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(level)
    console.setFormatter(fmt)
    log.addHandler(console)

    log_path = cfg.log_file
    if not log_path or log_path == "auto":
        log_path = str(data_dir() / "sxu_net.log")
    try:
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(log_path, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
        fh.setLevel(logging.DEBUG if verbose else logging.INFO)
        fh.setFormatter(fmt)
        log.addHandler(fh)
    except OSError as exc:  # 只读目录等
        log.warning("无法写日志文件 %s：%s", log_path, exc)


# --------------------------------------------------------------------------- #
# 单实例锁
# --------------------------------------------------------------------------- #
class SingleInstance:
    """用文件锁保证同一时间只有一个守护进程在跑，避免并发认证互相顶号。"""

    def __init__(self, path: Optional[Path] = None):
        self.path = path or (data_dir() / "sxu_net.lock")
        self.fh = None

    def __enter__(self) -> "SingleInstance":
        self.fh = open(self.path, "a+")
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.fh.close()
            self.fh = None
            raise AlreadyRunning()
        return self

    def __exit__(self, *exc: Any) -> None:
        if self.fh is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                self.fh.seek(0)
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
        finally:
            self.fh.close()
            self.fh = None


class AlreadyRunning(Exception):
    pass


# --------------------------------------------------------------------------- #
# 门户客户端
# --------------------------------------------------------------------------- #
def url_origin(url: str) -> Optional[Tuple[str, str, int]]:
    if not isinstance(url, str) or "\\" in url:
        return None
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
            return None
        port = parsed.port
    except ValueError:
        return None
    return parsed.scheme, parsed.hostname, port if port is not None else (443 if parsed.scheme == "https" else 80)


class Portal:
    def __init__(self, cfg: Config):
        import requests

        self.requests = requests
        self.cfg = cfg
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": cfg.user_agent,
                "Accept-Language": "zh-CN,zh;q=0.9",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            }
        )
        self.verify = not cfg.insecure_tls
        self.login_url: str = ""
        self.origin: str = ""
        self.fields: Dict[str, str] = {}
        self.form_entries: List[Tuple[str, str]] = []

    # -- 底层请求 ---------------------------------------------------------- #
    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        kwargs.setdefault("timeout", self.cfg.timeout)
        kwargs.setdefault("verify", self.verify)
        try:
            return self.session.request(method, url, **kwargs)
        except self.requests.exceptions.SSLError as exc:
            raise PortalError("HTTPS 证书校验失败，请检查门户证书和系统时间") from exc
        except self.requests.exceptions.RequestException as exc:
            raise PortalError(f"门户请求失败（{type(exc).__name__}）") from exc

    # -- 在线探测 ---------------------------------------------------------- #
    def check_online(self) -> Tuple[bool, str]:
        last = "无可用探测结果"
        for url in self.cfg.probe_urls:
            try:
                r = self.request("GET", url, allow_redirects=False)
            except Exception as exc:  # noqa: BLE001
                last = f"{url} 请求失败：{type(exc).__name__}"
                continue
            if r.status_code == 204:
                return True, f"{url} -> 204"
            body = r.text or ""
            if "Location" in r.headers:
                # 带跳转的 200 也是被门户劫持，不能算在线
                last = f"{url} -> HTTP {r.status_code}，跳转 {r.headers['Location'][:80]}"
                continue
            if r.status_code == 200 and not body.strip():
                return True, f"{url} -> 200 空响应"
            last = f"{url} -> HTTP {r.status_code}"
        # HTTPS 兜底：能完成 TLS 握手通常说明已经放行
        if not self.cfg.https_fallback:
            return False, last
        try:
            r = self.request("GET", "https://www.baidu.com/", allow_redirects=False, timeout=6)
            if r.status_code < 400:
                return True, "HTTPS 出口可用"
        except Exception:  # noqa: BLE001
            pass
        return False, last

    # -- 找登录页 ---------------------------------------------------------- #
    def _discover_from(self, start: str) -> Optional[str]:
        """从某个探测地址出发，跟最多 6 跳，返回找到的门户登录页地址。"""
        url = start
        for _hop in range(6):
            try:
                r = self.request("GET", url, allow_redirects=False)
            except Exception:  # noqa: BLE001
                return None

            candidates: List[str] = []
            location = r.headers.get("Location")
            if location:
                candidates.append(urllib.parse.urljoin(url, location))
            if r.status_code == 200:
                candidates.extend(self.extract_portal_urls(r.text, url))

            portal = next((c for c in candidates if self._is_portal_url(c)), None)
            if portal:
                return portal
            nxt = next((c for c in candidates if c), None)
            if not nxt or nxt == url:
                return None
            url = nxt
        return None

    def find_login_url(self) -> Tuple[str, str]:
        if self.cfg.portal_url:
            return self.cfg.portal_url, "配置文件 portal_url"

        for url in list(self.cfg.probe_urls) + list(self.cfg.portal_hints):
            portal = self._discover_from(url)
            if portal:
                return portal, f"从 {url} 发现门户跳转"
        raise PortalError(
            "未能自动发现认证页（探测地址和常见门户地址都没有出现跳转）。\n"
            "  处理办法：把浏览器地址栏里的认证页完整地址填到 config.json 的 portal_url 再试。"
        )

    def _is_portal_url(self, url: str) -> bool:
        path = urllib.parse.urlparse(url).path.lower()
        return "loginforweb" in path or "/zportal/login" in path or path.rstrip("/").endswith("/zportal")

    @staticmethod
    def extract_portal_urls(text: str, base: str) -> List[str]:
        urls: List[str] = []
        for m in re.finditer(r"""(?:https?://[^\s"'<>\\]+)?/zportal/login(?:ForWeb)?[^\s"'<>\\]*""", text, re.I):
            urls.append(urllib.parse.urljoin(base, m.group(0).replace("&amp;", "&")))
        return urls

    # -- 登录页与字段 ------------------------------------------------------ #
    def fetch_login_page(self, url: str) -> str:
        self.login_url = url
        r = self.request("GET", url, allow_redirects=True)
        self.login_url = r.url
        parsed = urllib.parse.urlparse(r.url)
        self.origin = f"{parsed.scheme}://{parsed.netloc}"

        if r.status_code >= 400:
            raise PortalError(f"打开认证页失败：HTTP {r.status_code}（{r.url}）")
        html = r.text or ""
        if "login_form" not in html and "loginforweb" not in html.lower() and "zportal" not in html.lower():
            raise PortalError(
                f"认证页内容异常（HTTP {r.status_code}，{len(html)} 字节）。"
                "如果 portal_url 是之前抓的，可能已过期，请重新复制当前地址。"
            )
        self.form_entries = parse_form_entries(html)
        self.fields = {}
        for name, value in self.form_entries:
            self.fields.setdefault(name, value)
        log.debug("登录页最终地址：%s", r.url)
        log.debug("解析到字段：%s", ", ".join(sorted(self.fields)) or "（空）")
        return html

    def check_fields(self) -> None:
        missing = [k for k in REQUIRED_HIDDEN if not self.fields.get(k)]
        if missing:
            raise PortalError(
                "认证页缺少字段：" + ", ".join(missing) +
                "（门户可能改版或仍在加载）"
            )
        if not self.fields.get("t"):
            log.warning("登录页没有 t 字段，将使用 wireless-v2-plain")

    # -- 提交认证 ---------------------------------------------------------- #
    def build_payload(self) -> List[Tuple[str, str]]:
        """按浏览器序列化顺序回填：页面字段原样带上，账号/密码用配置值覆盖。"""
        values: Dict[str, str] = {name: value for name, value in self.form_entries}
        values["username"] = self.cfg.full_username
        values["pwd"] = self.cfg.transformed_password()
        values.setdefault("qrCodeId", "请输入编号")
        values.setdefault("validCode", "验证码")
        if not values.get("validCodeFlag"):
            values["validCodeFlag"] = "false"
        if not values.get("t"):
            values["t"] = "wireless-v2-plain"

        order = [name for name, _ in self.form_entries]
        order += [name for name in LOGIN_FIELDS if name in values and name not in order]
        return [(name, values[name]) for name in order]

    def login(self) -> Dict[str, Any]:
        trusted_urls = [DEFAULT_PORTAL_ORIGIN, self.cfg.portal_url, *self.cfg.trusted_portal_origins]
        trusted_origins = {origin for url in trusted_urls if (origin := url_origin(url))}
        if url_origin(self.origin) not in trusted_origins:
            raise PortalError("认证页来源未受信任。请确认学校门户地址后配置 portal_url 或 trusted_portal_origins。")
        url = self.origin + "/zportal/login/do"
        headers = {
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": self.origin,
            "Referer": self.login_url,
            "Accept": "application/json, text/javascript, */*; q=0.01",
        }
        payload = self.build_payload()
        log.debug("POST %s", url)
        log.debug("提交字段：%s", ", ".join(k for k, _ in payload))
        r = self.request("POST", url, data=payload, headers=headers, allow_redirects=False)

        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
            # 少数门户版本直接 302 到结果页
            return {"result": "success", "nextPage": r.headers["Location"]}

        text = (r.text or "").strip()
        try:
            data = r.json()
        except ValueError:
            raise PortalError(
                f"门户返回的不是 JSON（HTTP {r.status_code}）：{text[:300] or '（空响应）'}"
            )
        if not isinstance(data, dict):
            raise PortalError(f"门户返回了意外的 JSON：{text[:300]}")
        log.debug("登录响应：%s", json.dumps(data, ensure_ascii=False)[:500])
        return data

    def follow_next_page(self, data: Dict[str, Any]) -> Optional[str]:
        nxt = str(data.get("nextPage") or "").strip()
        if not nxt:
            return None
        url = urllib.parse.urljoin(self.origin + "/zportal/", nxt)
        if url_origin(url) != url_origin(self.origin):
            raise PortalError("nextPage 指向其他来源")
        log.debug("跟随 nextPage：%s", url)
        r = self.request("GET", url, allow_redirects=True)
        log.debug("nextPage 返回 HTTP %s", r.status_code)
        if r.status_code >= 400:
            raise PortalError(f"跟随 nextPage 失败：HTTP {r.status_code}（{url}）")
        return url

    # -- 完整认证 ---------------------------------------------------------- #
    def authenticate(self, force: bool = False, dry_run: bool = False) -> Dict[str, Any]:
        result: Dict[str, Any] = {"action": "", "ok": False, "detail": "", "hints": []}

        online, detail = self.check_online()
        result["online_before"] = online
        if online and not force:
            result.update(action="skip", ok=True, detail=f"已在线（{detail}）")
            return result
        if online and force:
            log.warning("当前已在线，仍按要求重新认证（可能导致原会话被顶掉）")

        url, how = self.find_login_url()
        log.info("认证页来源：%s", how)
        log.info("认证页地址：%s", url)

        html = self.fetch_login_page(url)
        hints = analyze_page(html)
        result["hints"] = hints
        for hint in hints:
            log.warning(hint)

        self.check_fields()
        log.info(
            "门户参数：nasip=%s wlanuserip=%s mac=%s t=%s",
            self.fields.get("nasip", "")[:16],
            self.fields.get("wlanuserip", "")[:16],
            self.fields.get("mac", "")[:16],
            self.fields.get("t", ""),
        )

        if dry_run:
            result.update(action="dry-run", ok=False, detail="仅诊断，未提交")
            return result

        data = self.login()
        code = str(data.get("result", "")).lower()
        if code in ("success", "online"):
            self.follow_next_page(data)
            online_after, detail_after = self.check_online()
            if online_after:
                result.update(action="login", ok=True, detail=f"认证成功（{detail_after}）")
                log.info("认证成功，出口已可用")
            else:
                result.update(
                    action="login",
                    ok=False,
                    detail=f"门户返回 {code}，但随后探测仍显示离线（{detail_after}）；"
                           "可能未真正授权，请检查 nextPage 或门户策略",
                )
                log.error(result["detail"])
        else:
            message = data.get("message") or data.get("msg") or ""
            result.update(action="login", ok=False, detail=f"认证失败：{message or code or data}")
            log.error(result["detail"])
        return result


# --------------------------------------------------------------------------- #
# 命令实现
# --------------------------------------------------------------------------- #
def cmd_status(cfg: Config, as_json: bool) -> int:
    portal = Portal(cfg)
    online, detail = portal.check_online()
    if as_json:
        print(json.dumps({"online": online, "detail": detail}, ensure_ascii=False))
    else:
        print(("在线" if online else "离线") + f"：{detail}")
    return 0 if online else 1


def cmd_once(cfg: Config, force: bool, as_json: bool) -> int:
    portal = Portal(cfg)
    res = portal.authenticate(force=force)
    if as_json:
        print(json.dumps(res, ensure_ascii=False))
    elif res["ok"]:
        print(res["detail"])
    else:
        print("失败：" + res["detail"])
    return 0 if res["ok"] else 1


def cmd_dump(cfg: Config) -> int:
    portal = Portal(cfg)
    online, detail = portal.check_online()
    print(f"== 连通性 ==\n  {'在线' if online else '离线'}（{detail}）")
    print(f"\n== 配置 ==\n  账号: {cfg.full_username}")
    print(f"  portal_url: {cfg.portal_url or '（自动探测）'}")

    url, how = portal.find_login_url()
    print(f"\n== 认证页 ==\n  来源: {how}\n  地址: {url}")
    html = portal.fetch_login_page(url)
    fields = portal.fields
    print("  字段:")
    for key in sorted(fields):
        value = fields[key]
        shown = value if len(value) <= 40 else value[:40] + "..."
        print(f"    {key} = {shown!r}")
    print(f"  页面大小: {len(html)} 字节")

    hints = analyze_page(html)
    if hints:
        print("\n== 风险提示 ==")
        for hint in hints:
            print("  - " + hint)

    out = data_dir() / "debug"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    try:
        out.mkdir(parents=True, exist_ok=True)
        (out / f"login-{stamp}.html").write_text(html, encoding="utf-8")
        (out / f"login-{stamp}.url.txt").write_text(url, encoding="utf-8")
        print(f"\n已保存登录页到：{out}")
    except OSError as exc:
        print(f"\n保存登录页失败（不影响认证）：{exc}")

    missing = [k for k in REQUIRED_HIDDEN if not fields.get(k)]
    if missing:
        print("\n缺少关键字段：" + ", ".join(missing))
        return 1
    print("\n诊断完成（未提交认证）。")
    return 0


def cmd_watch(cfg: Config) -> int:
    delay = cfg.check_interval
    retry_delay = cfg.retry_interval
    log.info("守护模式启动：每 %ss 检查一次", cfg.check_interval)
    while True:
        portal = None
        try:
            portal = Portal(cfg)
            res = portal.authenticate()
            if res["ok"]:
                retry_delay = cfg.retry_interval
                delay = cfg.check_interval
                log.debug("%s", res["detail"])
            else:
                delay = retry_delay
                retry_delay = min(retry_delay * 2, cfg.max_retry_interval)
                log.warning("认证未成功（%s），%ss 后重试", res["detail"], delay)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # noqa: BLE001
            delay = retry_delay
            retry_delay = min(retry_delay * 2, cfg.max_retry_interval)
            log.warning("本轮出错：%s，%ss 后重试", exc, delay)
            log.debug("详细错误", exc_info=True)
        finally:
            if portal is not None:
                portal.session.close()
        time.sleep(delay)


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #
def main(argv: Optional[List[str]] = None) -> int:
    # pythonw.exe 下没有控制台，sys.stdout/stderr 为 None，这里兜底避免日志/print 崩溃
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    parser = argparse.ArgumentParser(
        description="山西大学校园网（卓智 zportal）自动认证",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例：python sxu_net.py watch --verbose",
    )
    parser.add_argument("command", nargs="?", default="once",
                        choices=["once", "watch", "status", "dump", "check"],
                        help="默认 once：检查并在需要时认证一次")
    parser.add_argument("--config", default=None, help="配置文件路径（默认脚本同目录 config.json）")
    parser.add_argument("--force", action="store_true", help="即使显示在线也重新认证")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    parser.add_argument("--verbose", "-v", action="store_true", help="输出调试日志")
    parser.add_argument("--dry-run", action="store_true", help="只抓取和解析，不提交认证")
    parser.add_argument("--version", action="version", version=f"sxu_net {VERSION}")
    args = parser.parse_args(argv)
    if args.dry_run and args.command not in ("once", "check"):
        parser.error("--dry-run 仅适用于 once 或 check")

    cfg_path = Path(args.config) if args.config else default_config_path()
    try:
        cfg = Config.load(cfg_path)
        setup_logging(cfg, args.verbose)
        if args.command == "dump":
            return cmd_dump(cfg)
        if args.command == "status":
            return cmd_status(cfg, args.json)
        cfg.validate()
        if args.command in ("once", "check"):
            if args.dry_run:
                res = Portal(cfg).authenticate(force=args.force, dry_run=True)
                if args.json:
                    print(json.dumps(res, ensure_ascii=False))
                return 0 if res["ok"] or res["action"] == "dry-run" else 1
            return cmd_once(cfg, args.force, args.json)
        if args.command == "watch":
            with SingleInstance():
                return cmd_watch(cfg)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2
    except AlreadyRunning:
        print("已有一个 sxu_net 守护进程在运行。", file=sys.stderr)
        return 3
    except PortalError as exc:
        print(f"认证失败：{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已退出。", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
