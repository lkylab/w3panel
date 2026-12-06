from django.core.management.base import BaseCommand

from services.backup import run_due_backup_schedules


class Command(BaseCommand):
    help = 'Execute due scheduled W3Panel backups and enforce retention policies.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--force',
            action='store_true',
            help='Run all active schedules regardless of last_run_at interval.',
        )

    def handle(self, *args, **options):
        result = run_due_backup_schedules(force=bool(options.get('force')))
        self.stdout.write(
            f"executed={result['executed']} failed={result['failed']} pruned={result['pruned']}"
        )
