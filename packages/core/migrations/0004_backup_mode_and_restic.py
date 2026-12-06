from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0003_backupdestination_s3_options'),
    ]

    operations = [
        migrations.AddField(
            model_name='backup',
            name='backup_mode',
            field=models.CharField(
                choices=[('full', 'Full'), ('incremental', 'Incremental')],
                default='full',
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name='backup',
            name='engine',
            field=models.CharField(
                choices=[('tar', 'tar.gz'), ('restic', 'Restic')],
                default='tar',
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name='backup',
            name='restic_repo',
            field=models.CharField(blank=True, default='', max_length=255),
        ),
        migrations.AddField(
            model_name='backup',
            name='restic_snapshot',
            field=models.CharField(blank=True, default='', max_length=128),
        ),
        migrations.AddField(
            model_name='backupschedule',
            name='backup_mode',
            field=models.CharField(
                choices=[('full', 'Full'), ('incremental', 'Incremental')],
                default='full',
                max_length=16,
            ),
        ),
    ]
