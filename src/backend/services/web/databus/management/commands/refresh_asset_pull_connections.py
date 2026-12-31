"""分批刷新运行中资产快照的 BKBase DataConn（网关地址、专用 AppCode、租户头）。

默认只读预检；--apply 才写平台。单条失败不阻断整批，失败明细打到 stderr。
"""

from bk_resource import api
from blueapps.utils.logger import logger
from django.core.management.base import BaseCommand, CommandError

from apps.meta.models import ResourceType, System
from services.web.bkbase import source as bkbase_source
from services.web.bkbase.common import (
    get_bkbase_context,
    get_bkbase_version,
    resource_params,
)
from services.web.bkbase.constants import BKBaseVersion
from services.web.databus.collector.snapshot.join.http_pull import HttpPullHandler
from services.web.databus.constants import SnapshotRunningStatus
from services.web.databus.models import Snapshot


class Command(BaseCommand):
    help = "刷新运行中资产快照的 BKBase DataConn，更新为可信网关地址、专用 AppCode 与租户头"

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="只读预检，打印将要刷新的连接")
        parser.add_argument("--apply", action="store_true", help="实际刷新 BKBase DataConn")
        parser.add_argument("--system-id", help="只处理指定 system_id 的快照")
        parser.add_argument("--source-type", help="只处理指定系统来源类型（如 iam_v3 / iam_v4）的快照")

    def handle(self, *args, **options):
        if get_bkbase_version() != BKBaseVersion.V4:
            raise CommandError("仅允许在 BKBase V4 配置下刷新")
        if not options["dry_run"] and not options["apply"]:
            raise CommandError("请指定 --dry-run 或 --apply")
        context = get_bkbase_context()
        snapshots = Snapshot.objects.filter(status=SnapshotRunningStatus.RUNNING).order_by("pk")
        if options["system_id"]:
            snapshots = snapshots.filter(system_id=options["system_id"])
        if options["source_type"]:
            system_ids = System.objects.filter(source_type=options["source_type"]).values_list("system_id", flat=True)
            snapshots = snapshots.filter(system_id__in=list(system_ids))

        changed = unchanged = failed = 0
        for snapshot in snapshots.iterator():
            label = f"system={snapshot.system_id} resource={snapshot.resource_type_id}"
            try:
                system = System.objects.get(system_id=snapshot.system_id)
                resource_type = ResourceType.objects.get(
                    system_id=snapshot.system_id, resource_type_id=snapshot.resource_type_id
                )
                params = HttpPullHandler(system, resource_type, snapshot, snapshot.join_data_type).config
                plan = bkbase_source.refresh_pull_connection_plan(snapshot, params, context=context)
            except Exception as error:  # NOCC:broad-except(单条失败不阻断整批)
                failed += 1
                logger.exception("[RefreshAssetPullConnections] %s failed: %s", label, error)
                self.stderr.write(f"FAILED {label} error={error}")
                continue
            if plan is None:
                unchanged += 1
                self.stdout.write(f"UNCHANGED {label}")
                continue
            conn_ref, desired = plan
            self.stdout.write(f"REFRESH {label} conn={conn_ref['name']} url={desired['spec']['conn_info']['url']}")
            if not options["apply"]:
                changed += 1
                continue
            try:
                api.bk_base_v4.data_conn_update(
                    **resource_params(context, conn_ref),
                    metadata=desired["metadata"],
                    spec=desired["spec"],
                    status=None,
                )
                changed += 1
            except Exception as error:  # NOCC:broad-except(单条失败不阻断整批)
                failed += 1
                logger.exception("[RefreshAssetPullConnections] %s apply failed: %s", label, error)
                self.stderr.write(f"APPLY FAILED {label} error={error}")
        self.stdout.write(
            f"mode={'apply' if options['apply'] else 'dry-run'} changed={changed} unchanged={unchanged} failed={failed}"
        )
