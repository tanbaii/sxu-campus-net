"""解析卓智门户返回的登录表单。"""

from __future__ import annotations

import html as html_mod
import logging
import re
from typing import Dict, List, Optional, Tuple

log = logging.getLogger("sxu_net")

_ATTR_RE = re.compile(
    r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"""
)


def tag_attrs(tag: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in _ATTR_RE.finditer(tag):
        key = m.group(1).lower()
        value = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
        out.setdefault(key, value or "")  # 重复属性取第一个（浏览器行为）
    return out


def find_login_form(html: str) -> Optional[str]:
    for m in re.finditer(r"<form\b[^>]*>", html, re.I):
        attrs = tag_attrs(m.group(0))
        if attrs.get("id", "").lower() == "login_form":
            end = re.search(r"</form\s*>", html[m.end():], re.I)
            if end:
                return html[m.end():m.end() + end.start()]
            return html[m.end():]
    return None


def parse_login_fields(html: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for name, value in parse_form_entries(html):
        fields.setdefault(name, value)
    return fields


def parse_form_entries(html: str) -> List[Tuple[str, str]]:
    """按浏览器的序列化规则抓取表单字段（含 select / textarea）。

    多抓一点没有坏处：登录页若多出"运营商"下拉框或额外隐藏 token，原样带回即可；
    浏览器本来也会提交它们。
    """
    scope = find_login_form(html)
    if scope is None:
        log.debug("页面里没找到 id=login_form 的表单，退化为解析全部 input")
        scope = html

    entries: List[Tuple[str, str]] = []
    tag_re = re.compile(
        r"<input\b[^>]*>|<select\b[^>]*>.*?</select\s*>|<textarea\b[^>]*>.*?</textarea\s*>",
        re.I | re.S,
    )
    for m in tag_re.finditer(scope):
        tag = m.group(0)
        if tag[:6].lower() == "<input":
            attrs = tag_attrs(tag)
            name = attrs.get("name", "").strip()
            if not name or re.search(r"\bdisabled\b", tag, re.I):
                continue
            kind = attrs.get("type", "text").lower()
            if kind in ("submit", "button", "reset", "image", "file"):
                continue
            if kind in ("checkbox", "radio") and not re.search(r"\bchecked\b", tag, re.I):
                continue
            entries.append((name, html_mod.unescape(attrs.get("value", ""))))
        elif tag[:7].lower() == "<select":
            name = tag_attrs(tag).get("name", "").strip()
            if not name:
                continue
            options = re.findall(r"<option\b[^>]*>", tag, re.I)
            chosen = ""
            for opt in options:
                if re.search(r"\bselected\b", opt, re.I):
                    chosen = tag_attrs(opt).get("value", "")
                    break
            else:
                if options:
                    chosen = tag_attrs(options[0]).get("value", "")
            entries.append((name, html_mod.unescape(chosen)))
        else:  # textarea
            name = tag_attrs(tag.split(">", 1)[0] + ">").get("name", "").strip()
            if not name:
                continue
            body = re.sub(r"^<textarea\b[^>]*>|</textarea\s*>$", "", tag, flags=re.I)
            entries.append((name, html_mod.unescape(body)))
    return entries


def analyze_page(html: str) -> List[str]:
    """给出可能影响自动认证的风险提示（不阻断）。"""
    hints: List[str] = []
    low = html.lower()
    if re.search(r"checkvalidcode|validcode\.(?:jpg|png)|valid_code_img|/validcode", low):
        hints.append("页面疑似启用了图形验证码：自动认证可能失败，需要先手动认证一次或接入 OCR")
    if re.search(r"统一身份认证|/cas/login|caslogin|sso\.", low):
        hints.append("页面可能跳到了统一身份认证（CAS/SSO），本脚本只处理本地账号登录页")
    for kw in ("md5", "sm4", "sm2", "rsa", "encrypt"):
        if kw in low and re.search(r"(pwd|password)[^;]{0,120}" + kw, low):
            hints.append(f"页面脚本疑似对密码做了 {kw} 处理；若登录报『密码错误』，请把 pwd_mode 改成对应值")
            break
    return hints
