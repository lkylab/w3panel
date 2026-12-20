"""
W3Panel v2 — Admin URLs
Full URL routing for admin interface.
"""
from django.urls import path
from . import views

urlpatterns = [
    # Auth
    path('login/', views.admin_login, name='admin_login'),
    path('logout/', views.admin_logout, name='admin_logout'),
    
    # Dashboard
    path('', views.admin_dashboard, name='admin_dashboard'),
    path('dashboard/', views.admin_dashboard, name='admin_dashboard'),
    
    # Accounts
    path('users/', views.admin_users, name='admin_users'),
    path('users/check-username/', views.admin_user_check_username, name='admin_user_check_username'),
    path('users/create/', views.admin_user_create, name='admin_user_create'),
    path('users/<int:user_id>/edit/', views.admin_user_edit, name='admin_user_edit'),
    path('users/<int:user_id>/autologin/', views.admin_user_autologin, name='admin_user_autologin'),
    path('users/<int:user_id>/impersonate/', views.admin_user_autologin, name='admin_user_impersonate'),
    path('users/<int:user_id>/toggle-status/', views.admin_user_toggle_status, name='admin_user_toggle_status'),
    path('users/<int:user_id>/toggle-shell/', views.admin_user_toggle_shell, name='admin_user_toggle_shell'),
    path('users/<int:user_id>/delete/', views.admin_user_delete, name='admin_user_delete'),
    path('administrators/', views.admin_administrators, name='admin_administrators'),
    
    # Plans & Features
    path('plans/', views.admin_plans, name='admin_plans'),
    path('plans/<int:plan_id>/delete/', views.admin_plan_delete, name='admin_plan_delete'),
    path('features/', views.admin_features, name='admin_features'),
    
    # Domains & Websites
    path('domains/', views.admin_websites, name='admin_domains'),
    path('websites/', views.admin_websites, name='admin_websites'),
    path('websites/<int:website_id>/vhost/', views.admin_website_vhost, name='admin_website_vhost'),
    path('websites/<int:website_id>/toggle-proxy/', views.admin_website_toggle_proxy, name='admin_website_toggle_proxy'),
    path('websites/<int:website_id>/delete/', views.admin_website_delete, name='admin_website_delete'),
    path('domains/dns/', views.admin_dns_editor, name='admin_dns_editor'),

    # Email Manager
    path('email/accounts/', views.admin_email_accounts, name='admin_email_accounts'),
    path('email/<int:mailbox_id>/delete/', views.admin_email_delete, name='admin_email_delete'),
    path('email/<int:mailbox_id>/edit/', views.admin_email_edit, name='admin_email_edit'),
    path('email/<int:mailbox_id>/webmail/', views.admin_email_webmail_launch, name='admin_email_webmail_launch'),
    path('email/forwarders/<int:forwarder_id>/delete/', views.admin_email_forwarder_delete, name='admin_email_forwarder_delete'),
    path('email/autoresponders/<int:ar_id>/delete/', views.admin_email_autoresponder_delete, name='admin_email_autoresponder_delete'),
    path('email/queue/', views.admin_email_queue, name='admin_email_queue'),
    path('email/queue/flush/', views.admin_email_queue_flush, name='admin_email_queue_flush'),
    path('email/reports/', views.admin_email_reports, name='admin_email_reports'),
    path('email/settings/', views.admin_email_settings, name='admin_email_settings'),
    
    # Services & Plugins
    path('services/vhosts/', views.admin_websites, name='admin_vhosts'),
    path('plugins/', views.admin_plugins, name='admin_plugins'),
    path('services/', views.admin_services_status, name='admin_services_status'),
    path('services/db-tool/<str:tool>/', views.admin_db_tool_launch, name='admin_db_tool_launch'),
    path('services/cron/', views.admin_cron, name='admin_cron'),
    path('services/ftp/', views.admin_ftp_service, name='admin_ftp_service'),
    path('services/logs/', views.admin_system_logs, name='admin_system_logs'),
    
    # Settings & License
    path('settings/', views.admin_settings, name='admin_settings'),
    path('license/', views.license_management if hasattr(views, 'license_management') else views.admin_license, name='admin_license'),
    path('settings/api/', views.admin_api_settings, name='admin_api_settings'),
    path('software/w3packager/', views.admin_w3packager, name='admin_w3packager'),
    path('software/w3packager/provision/', views.admin_w3packager_provision, name='admin_w3packager_provision'),
    path('w3packager/', views.admin_w3packager, name='admin_w3packager_shortcut'),
    path('software/easypackager/', views.admin_w3packager, name='admin_easypackager_shortcut'),
    path('settings/php/', views.admin_php_settings, name='admin_php_settings'),
    path('php/', views.admin_php_settings, name='admin_php_shortcut'),
    path('settings/notifications/', views.admin_notifications_settings, name='admin_notifications_settings'),
    path('migration/', views.admin_migration, name='admin_migration'),
    path('migration/<str:migrator_id>/', views.admin_migration_panel, name='admin_migration_panel'),
    path('migration/<str:migrator_id>/inspect/', views.admin_migration_inspect, name='admin_migration_inspect'),
    path('migration/<str:migrator_id>/execute/', views.admin_migration_execute, name='admin_migration_execute'),
    path('migration/<str:migrator_id>/remote/accounts/', views.admin_migration_remote_accounts, name='admin_migration_remote_accounts'),
    path('migration/<str:migrator_id>/remote/execute/', views.admin_migration_remote_execute, name='admin_migration_remote_execute'),
    
    # Security
    path('security/firewall/', views.admin_firewall, name='admin_firewall'),
    path('security/2fa/', views.admin_2fa_settings, name='admin_2fa_settings'),

    # Backup & Restore
    path('backups/', views.admin_backups, name='admin_backups'),
    path('backups/inspect/', views.admin_backup_inspect, name='admin_backup_inspect'),
    path('backups/upload-restore/', views.admin_backup_upload_restore, name='admin_backup_upload_restore'),
    path('backups/<int:backup_id>/download/', views.admin_backup_download, name='admin_backup_download'),
    path('backups/<int:backup_id>/restore/', views.admin_backup_restore, name='admin_backup_restore'),
    path('backups/<int:backup_id>/delete/', views.admin_backup_delete, name='admin_backup_delete'),
    path('backups/destinations/', views.admin_backup_destinations, name='admin_backup_destinations'),
    path('backups/schedules/', views.admin_backup_schedules, name='admin_backup_schedules'),
    
    # Notifications, Wizards & Monitoring
    path('notifications/', views.admin_notifications, name='admin_notifications'),
    path('wizards/', views.wizard_dashboard, name='admin_wizard_dashboard'),
    path('wizards/', views.wizard_dashboard, name='admin_wizards'),
    path('wizards/provision/', views.admin_wizard_provision, name='admin_wizard_provision'),
    path('monitoring/', views.monitoring_dashboard, name='admin_monitoring'),

    # Web Terminal
    path('terminal/', views.admin_terminal, name='admin_terminal'),
    path('terminal/exec/', views.admin_terminal_exec, name='admin_terminal_exec'),
    path('terminal/complete/', views.admin_terminal_complete, name='admin_terminal_complete'),

    # API metrics
    path('api/metrics/', views.api_metrics, name='admin_api_metrics'),
]