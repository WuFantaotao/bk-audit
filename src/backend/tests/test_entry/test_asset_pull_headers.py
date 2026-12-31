"""资产拉取统一回调头：可信网关白名单、专用 AppCode、auth_token 空值兼容。"""

from unittest import mock

from django.test import SimpleTestCase, override_settings

from apps.meta.models import System
from apps.meta.utils.builtin_assets import (
    asset_callback_tenant_headers,
    asset_pull_callback_headers,
    is_trusted_gateway_url,
)

GATEWAY_URL = "https://apigw.example.test/audit/prod/iam/resources/"


@override_settings(
    ASSET_PULL_APP_CODE="audit-pull",
    ASSET_PULL_APP_SECRET="pull-secret",
    TRUSTED_ASSET_PULL_GATEWAY_HOSTS=("apigw.example.test",),
    BK_IAM_SYSTEM_ID="bk-audit",
    BK_IAM_RESOURCE_API_HOST="https://shared.example.test",
    BKPAAS_MULTI_TENANT_MODE=False,
)
class TrustedGatewayUrlTests(SimpleTestCase):
    def test_whitelist_hit_requires_exact_host(self):
        self.assertTrue(is_trusted_gateway_url(GATEWAY_URL))
        self.assertFalse(is_trusted_gateway_url("https://apigw.example.test.evil.test/x/"))
        self.assertFalse(is_trusted_gateway_url("https://other.example.test/x/"))
        self.assertFalse(is_trusted_gateway_url("ftp://apigw.example.test/x/"))
        self.assertFalse(is_trusted_gateway_url("not-a-url"))

    @override_settings(TRUSTED_ASSET_PULL_GATEWAY_HOSTS=("apigw.example.test:443",))
    def test_whitelist_with_port_matches_exact_port(self):
        self.assertTrue(is_trusted_gateway_url("https://apigw.example.test:443/x/"))
        self.assertFalse(is_trusted_gateway_url("https://apigw.example.test:80/x/"))
        self.assertFalse(is_trusted_gateway_url("https://apigw.example.test/x/"))

    @override_settings(TRUSTED_ASSET_PULL_GATEWAY_HOSTS=())
    def test_empty_whitelist_never_trusts(self):
        self.assertFalse(is_trusted_gateway_url(GATEWAY_URL))


@override_settings(
    ASSET_PULL_APP_CODE="audit-pull",
    ASSET_PULL_APP_SECRET="pull-secret",
    TRUSTED_ASSET_PULL_GATEWAY_HOSTS=("apigw.example.test",),
    BK_IAM_SYSTEM_ID="bk-audit",
    BK_IAM_RESOURCE_API_HOST="https://shared.example.test",
    BKPAAS_MULTI_TENANT_MODE=False,
)
class AssetPullHeaderTests(SimpleTestCase):
    def _system(self, **kwargs):
        fields = {
            "system_id": "external",
            "source_type": "iam_v4",
            "instance_id": "external",
            "callback_url": "https://external.example.test/api/v1/iam/resources/",
            "auth_token": "external-token",
        }
        fields.update(kwargs)
        return System(**fields)

    def test_gateway_url_receives_dedicated_app_header_and_keeps_basic(self):
        headers = asset_pull_callback_headers(self._system(), GATEWAY_URL)
        self.assertIn("Authorization", headers)
        self.assertEqual(
            headers["X-Bkapi-Authorization"],
            '{"bk_app_code": "audit-pull", "bk_app_secret": "pull-secret"}',
        )

    def test_non_gateway_url_never_receives_gateway_header(self):
        headers = asset_pull_callback_headers(self._system(), "https://external.example.test/api/v1/iam/resources/")
        self.assertNotIn("X-Bkapi-Authorization", headers)
        self.assertIn("Authorization", headers)

    def test_empty_auth_token_omits_basic_header(self):
        headers = asset_pull_callback_headers(self._system(auth_token=""), GATEWAY_URL)
        self.assertNotIn("Authorization", headers)
        self.assertIn("X-Bkapi-Authorization", headers)

    def test_none_auth_token_omits_basic_header(self):
        headers = asset_pull_callback_headers(self._system(auth_token=None), GATEWAY_URL)
        self.assertNotIn("Authorization", headers)

    @override_settings(ASSET_PULL_APP_CODE="", ASSET_PULL_APP_SECRET="")
    def test_missing_credentials_drops_gateway_header_with_warning(self):
        with mock.patch("apps.meta.utils.builtin_assets.logger.warning") as warning:
            headers = asset_pull_callback_headers(self._system(), GATEWAY_URL)
        self.assertNotIn("X-Bkapi-Authorization", headers)
        warning.assert_called_once()


@override_settings(
    TRUSTED_ASSET_PULL_GATEWAY_HOSTS=("apigw.example.test",),
    BK_IAM_SYSTEM_ID="bk-audit",
    BK_IAM_RESOURCE_API_HOST="https://shared.example.test",
    BUILTIN_ASSET_SYSTEM_ID="iam_v4_bk-audit",
    BKPAAS_MULTI_TENANT_MODE=True,
    BK_TENANT_ID="runtime-tenant",
    SYSTEM_TENANT_ID="registration-tenant",
)
class MultiTenantHeaderTests(SimpleTestCase):
    def test_whitelist_gateway_receives_tenant_header_even_for_other_systems(self):
        headers = asset_callback_tenant_headers("external", "https://apigw.example.test/x/")
        self.assertEqual(headers, {"X-Bk-Tenant-Id": "runtime-tenant"})

    def test_own_declared_endpoint_receives_tenant_header(self):
        headers = asset_callback_tenant_headers("bk-audit", "https://shared.example.test/api/v1/iam/resources/")
        self.assertEqual(headers, {"X-Bk-Tenant-Id": "runtime-tenant"})

    def test_untrusted_endpoint_for_other_system_receives_nothing(self):
        headers = asset_callback_tenant_headers("external", "https://external.example.test/x/")
        self.assertEqual(headers, {})
