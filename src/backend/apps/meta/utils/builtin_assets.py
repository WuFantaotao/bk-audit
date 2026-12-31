"""审计内置资产的本地身份与共享回调路由，不影响 IAM 注册和鉴权身份。"""

import json
from urllib.parse import urlsplit

from blueapps.utils.logger import logger
from django.conf import settings

from apps.meta.constants import SystemSourceTypeEnum
from apps.meta.models import System
from apps.permission.handlers.backends import get_iam_v4_callback_url
from apps.permission.handlers.resource_types import ResourceEnum
from core.tenant import TENANT_ID_HEADER, get_bk_tenant_id, use_multi_tenant_mode
from core.utils.url_security import X_BKAPI_AUTHORIZATION_HEADER

BUILTIN_ASSET_RESOURCE_TYPES = (
    ResourceEnum.RISK,
    ResourceEnum.STRATEGY,
    ResourceEnum.STRATEGY_TAG,
    ResourceEnum.TICKET_PERMISSION,
    ResourceEnum.TICKET_NODE,
    ResourceEnum.MANUAL_EVENT,
)


def get_builtin_asset_system_id() -> str:
    """显式配置只定位本地资产；未配置或空值保持原 IAM 系统 ID。"""
    return (getattr(settings, "BUILTIN_ASSET_SYSTEM_ID", "") or "").strip() or settings.BK_IAM_SYSTEM_ID


def is_audit_asset_system(system_id: str) -> bool:
    """迁移时自有本地 V3、V4 记录可并存，不随六类资产初始化选项改变。"""
    iam_system_id = settings.BK_IAM_SYSTEM_ID
    return system_id in (
        iam_system_id,
        System.build_system_id(SystemSourceTypeEnum.IAM_V4, iam_system_id),
        get_builtin_asset_system_id(),
    )


def _callback_endpoint(url: str) -> tuple[str, str, int | None, str] | None:
    """只解析没有凭据、查询或片段的绝对 HTTP(S) 端点。"""
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        if parsed.username is not None or parsed.query or parsed.fragment:
            return None
        return parsed.scheme, parsed.hostname, parsed.port, parsed.path
    except ValueError:
        return None


def asset_callback_tenant_headers(system_id: str, callback_url: str) -> dict:
    """多租户下向可信网关或审计自身已声明回调端点传当前实例租户。"""
    if not use_multi_tenant_mode():
        return {}
    if is_trusted_gateway_url(callback_url):
        return {TENANT_ID_HEADER: get_bk_tenant_id()}
    if not is_audit_asset_system(system_id):
        return {}

    # 数据库里的地址只用于比对，不能用来声明可信端点。
    expected = _callback_endpoint(get_iam_v4_callback_url())
    if expected is not None and _callback_endpoint(callback_url) == expected:
        return {TENANT_ID_HEADER: get_bk_tenant_id()}
    return {}


def is_trusted_gateway_url(url: str) -> bool:
    """只有命中可信网关白名单才返回 True，不能只看地址长得像网关。"""
    endpoint = _callback_endpoint(url)
    if endpoint is None:
        return False
    _, hostname, port, _ = endpoint
    for entry in _gateway_hosts():
        entry_host, _, entry_port = entry.partition(":")
        if entry_host != hostname:
            continue
        if entry_port:
            # 带端口的白名单项按 host:port 精确匹配。
            if port is not None and str(port) == entry_port:
                return True
        else:
            # 不带端口的白名单项只约束主机名。
            return True
    return False


def _gateway_hosts() -> tuple:
    hosts = getattr(settings, "TRUSTED_ASSET_PULL_GATEWAY_HOSTS", ()) or ()
    return tuple(host.strip().lower() for host in hosts if isinstance(host, str) and host.strip())


def gateway_authorization_headers() -> dict:
    """可信网关用的应用身份头；专用凭据未配置时不发，避免把主密钥带到第三方。"""
    app_code = getattr(settings, "ASSET_PULL_APP_CODE", "") or ""
    app_secret = getattr(settings, "ASSET_PULL_APP_SECRET", "") or ""
    if not app_code or not app_secret:
        logger.warning("[AssetPull] asset pull credentials are not configured, skip %s", X_BKAPI_AUTHORIZATION_HEADER)
        return {}
    return {X_BKAPI_AUTHORIZATION_HEADER: json.dumps({"bk_app_code": app_code, "bk_app_secret": app_secret})}


def asset_pull_callback_headers(system, callback_url: str) -> dict:
    """统一回调头：auth_token 非空带 Basic，命中白名单带网关应用头，多租户带租户头。"""
    headers = {}
    token = system.auth_token if isinstance(system.auth_token, str) else ""
    if token.strip():
        headers["Authorization"] = system.base64_token
    if is_trusted_gateway_url(callback_url):
        headers.update(gateway_authorization_headers())
    headers.update(asset_callback_tenant_headers(system.system_id, callback_url))
    return headers
