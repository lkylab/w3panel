from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('core', '0002_backupdestination_backup_manifest_json_and_more'),
    ]

    operations = [
        migrations.AlterField(
            model_name='backupdestination',
            name='dest_type',
            field=models.CharField(
                choices=[
                    ('local', 'Local Directory'),
                    ('sftp', 'SFTP Remote Server'),
                    ('s3', 'Amazon S3'),
                    ('s3_compatible', 'S3-Compatible Storage'),
                ],
                default='local',
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name='backupdestination',
            name='s3_bucket',
            field=models.CharField(blank=True, default='', max_length=255),
        ),
        migrations.AddField(
            model_name='backupdestination',
            name='s3_region',
            field=models.CharField(blank=True, default='us-east-1', max_length=64),
        ),
        migrations.AddField(
            model_name='backupdestination',
            name='s3_endpoint',
            field=models.CharField(blank=True, default='', max_length=512),
        ),
        migrations.AddField(
            model_name='backupdestination',
            name='s3_access_key',
            field=models.CharField(blank=True, default='', max_length=255),
        ),
        migrations.AddField(
            model_name='backupdestination',
            name='s3_secret_key',
            field=models.CharField(blank=True, default='', max_length=512),
        ),
        migrations.AddField(
            model_name='backupdestination',
            name='s3_prefix',
            field=models.CharField(blank=True, default='', max_length=512),
        ),
    ]
