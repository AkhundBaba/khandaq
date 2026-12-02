"""Writes the ADML language files next to AlKhandaq.admx.

    python packaging/windows/admx/make_adml.py

One table of strings per language; the presentations are shared, so every
language has the same controls. Check ids, value names and examples stay in
English (they are what the agent reads). Run it after changing a string and
commit the generated files.
"""
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent

# Presentation id -> list of (control, refId, label key, extra attributes).
PRESENTATIONS = {
    "DisabledChecks": [("listBox", "DisabledList", "L_DisabledList", "")],
    "CheckIntervals": [("listBox", "IntervalList", "L_IntervalList", "")],
    "AutomaticUpdates": [
        ("dropdownList", "SecurityMode", "L_SecurityMode", ' noSort="true" defaultItem="0"'),
        ("dropdownList", "OtherMode", "L_OtherMode", ' noSort="true" defaultItem="0"'),
    ],
    "MaintenanceWindow": [("textBox", "WindowStart", "L_WindowStart", ""), ("textBox", "WindowEnd", "L_WindowEnd", "")],
    "UpdateDeferral": [("decimalTextBox", "DeferDays", "L_DeferDays", ' defaultValue="7"')],
    "RestartPolicy": [
        ("dropdownList", "RestartMode", "L_RestartMode", ' noSort="true" defaultItem="0"'),
        ("decimalTextBox", "RestartDeadline", "L_RestartDeadline", ' defaultValue="7"'),
        ("textBox", "QuietStart", "L_QuietStart", ""),
        ("textBox", "QuietEnd", "L_QuietEnd", ""),
    ],
    "AvAutoResponse": [
        ("checkBox", "QuarantineMalicious", "L_QuarantineMalicious", ' defaultChecked="true"'),
        ("checkBox", "QuarantineSuspicious", "L_QuarantineSuspicious", ""),
        ("checkBox", "KillProcesses", "L_KillProcesses", ' defaultChecked="true"'),
    ],
    "AvSchedule": [
        ("checkBox", "ScheduleEnabled", "L_ScheduleEnabled", ' defaultChecked="true"'),
        ("decimalTextBox", "EveryDays", "L_EveryDays", ' defaultValue="7"'),
        ("dropdownList", "Weekday", "L_Weekday", ' noSort="true" defaultItem="0"'),
        ("decimalTextBox", "Hour", "L_Hour", ' defaultValue="12"'),
    ],
    "NotificationLevel": [("dropdownList", "Level", "L_Level", ' noSort="true" defaultItem="1"')],
    "Webhook": [
        ("textBox", "WebhookUrl", "L_WebhookUrl", ""),
        ("decimalTextBox", "WebhookTimeout", "L_WebhookTimeout", ' defaultValue="10"'),
        ("checkBox", "AllowHttp", "L_AllowHttp", ""),
    ],
    "Syslog": [
        ("textBox", "SyslogServer", "L_SyslogServer", ""),
        ("dropdownList", "SyslogTransport", "L_SyslogTransport", ' noSort="true" defaultItem="0"'),
        ("decimalTextBox", "SyslogFacility", "L_SyslogFacility", ' defaultValue="13"'),
        ("textBox", "SyslogFingerprint", "L_SyslogFingerprint", ""),
    ],
    "Proxy": [("textBox", "ProxyUrl", "L_ProxyUrl", ""), ("textBox", "NoProxy", "L_NoProxy", "")],
    "Retention": [
        ("decimalTextBox", "HistoryDays", "L_HistoryDays", ' defaultValue="90"'),
        ("decimalTextBox", "EventDays", "L_EventDays", ' defaultValue="30"'),
        ("decimalTextBox", "AuditDays", "L_AuditDays", ' defaultValue="0"'),
        ("decimalTextBox", "LogDays", "L_LogDays", ' defaultValue="14"'),
        ("decimalTextBox", "DbMaxMb", "L_DbMaxMb", ' defaultValue="512"'),
    ],
}

EN = {
    "displayName": "Al-Khandaq",
    "description": "Group Policy settings for Al-Khandaq by Akhund Baba",
    "SUPPORTED_AlKhandaq_1_0": "Al-Khandaq 1.0 or later",
    "Cat_AlKhandaq": "Al-Khandaq",
    "Cat_Checks": "Checks",
    "Cat_Updates": "Updates",
    "Cat_Antivirus": "Antivirus",
    "Cat_Reporting": "Notifications and SIEM",
    "Cat_Agent": "Agent",
    "DisabledChecks": "Turn off checks",
    "DisabledChecks_Help": "Checks whose id starts with one of these entries never run on this computer, and the app shows them as managed by your organisation. Enter one check id or prefix per line, for example os.smb1 or sw.vuln. (net. turns off every network check.)\n\nApplies when the Al-Khandaq service starts.",
    "CheckIntervals": "Check intervals",
    "CheckIntervals_Help": "How often checks run, in minutes. Value name: a check id or prefix (for example sw.vuln); value: minutes (1 to 44640). The longest matching prefix wins. Checks without an entry keep their own interval.\n\nApplies when the Al-Khandaq service starts.",
    "AutomaticUpdates": "Automatic updates",
    "AutomaticUpdates_Help": "Whether security updates (Windows security and definition updates) and other updates (including winget apps) install on their own or wait for a person. Automatic installs still respect the maintenance window, deferral and restart policy.",
    "MaintenanceWindow": "Maintenance window",
    "MaintenanceWindow_Help": "Automatic installs start only inside this daily window, local time, in HH:MM (24-hour). A window that ends before it starts runs over midnight, for example 22:00 to 05:00.",
    "UpdateDeferral": "Defer non-security updates",
    "UpdateDeferral_Help": "Non-security updates install automatically only after they have been available this many days (0 to 60). Security updates are never deferred.",
    "RestartPolicy": "Restart after updates",
    "RestartPolicy_Help": "Ask: people are told a restart is needed and choose when. Automatic: the agent schedules the restart, with a warning first. Deadline: restart anyway this many days after an update asked for it (0 turns the deadline off). Quiet hours (HH:MM): never restart inside them.",
    "AvAutoResponse": "Antivirus automatic response",
    "AvAutoResponse_Help": "What happens on its own after the file watch, a removable drive scan or a scheduled scan finds something. Quarantine Malicious detections; also quarantine Suspicious ones; stop the processes running the file first.",
    "AvSchedule": "Antivirus scheduled scan",
    "AvSchedule_Help": "The scheduled quick scan: on or off, every how many days, the preferred weekday and the preferred hour (0 to 23, local time). The scan waits for an idle computer on mains power.",
    "NotificationLevel": "Notification level",
    "NotificationLevel_Help": "Which problems show a notification for everyone on this computer. Critical only: new critical problems and a Critical verdict. Important: also new high problems and any worse verdict. All: also medium and low problems and every monitor event.",
    "Webhook": "Webhook alerts",
    "Webhook_Help": "The agent POSTs a JSON alert when the verdict gets worse, a check reports a new failure, or a monitor raises an alert. The URL must be https unless plain HTTP is allowed. Alerts are queued and retried across restarts.\n\nThe Authorization header and the HMAC signing secret are not set here: every user can read policy values. Put them in agent.toml (webhook.authorization, webhook.secret).",
    "Syslog": "Syslog (RFC 5424)",
    "Syslog_Help": "Sends every security event to a syslog collector in RFC 5424 format. Server: host or host:port (default port 514, 6514 for TLS). Facility: 0 to 23 (default 13, log audit). Fingerprint (TLS only, optional): SHA-256 of a self-signed collector certificate, in hex.",
    "EventLog": "Windows Event Log",
    "EventLog_Help": "Enabled or not configured: the agent writes security events to the Al-Khandaq log (Applications and Services Logs) with stable event ids. Disabled: it does not.",
    "Proxy": "Proxy",
    "Proxy_Help": "Every HTTP request the agent makes (webhook, vulnerability and antivirus downloads, fleet) goes through this proxy, for example http://proxy.example:3128. Bypass list: comma-separated host names or .domain suffixes.\n\nApplies when the Al-Khandaq service starts.",
    "Retention": "Data retention",
    "Retention_Help": "How long the agent keeps scan history, monitor events, the action audit log (0 keeps it for ever) and its log files, in days, and the largest size of its database in MB. Empty fields keep the agent.toml value or the default.\n\nApplies when the Al-Khandaq service starts.",
    "SelfUpdate": "Al-Khandaq self-update",
    "SelfUpdate_Help": "Enabled: the agent updates itself and its content (rules, indicator lists) from Akhund Baba's signed channel. Disabled: it never does; deploy new versions yourself. Not configured: agent.toml decides.",
    "Mode_Automatic": "Install automatically",
    "Mode_Ask": "Ask first",
    "Day_Any": "Any day",
    "Day_0": "Sunday", "Day_1": "Monday", "Day_2": "Tuesday", "Day_3": "Wednesday",
    "Day_4": "Thursday", "Day_5": "Friday", "Day_6": "Saturday",
    "Level_Critical": "Critical only",
    "Level_Important": "Important",
    "Level_All": "All",
    "Transport_Tls": "TLS",
    "Transport_Tcp": "TCP",
    "Transport_Udp": "UDP",
    "L_DisabledList": "Check ids or prefixes:",
    "L_IntervalList": "Check id or prefix, and minutes:",
    "L_SecurityMode": "Security updates:",
    "L_OtherMode": "Other updates:",
    "L_WindowStart": "Starts at (HH:MM):",
    "L_WindowEnd": "Ends at (HH:MM):",
    "L_DeferDays": "Days to wait:",
    "L_RestartMode": "Restart:",
    "L_RestartDeadline": "Deadline in days (0: none):",
    "L_QuietStart": "Quiet hours from (HH:MM):",
    "L_QuietEnd": "Quiet hours until (HH:MM):",
    "L_QuarantineMalicious": "Quarantine Malicious files",
    "L_QuarantineSuspicious": "Also quarantine Suspicious files",
    "L_KillProcesses": "Stop processes running the file first",
    "L_ScheduleEnabled": "Run the scheduled scan",
    "L_EveryDays": "Every (days):",
    "L_Weekday": "Preferred day:",
    "L_Hour": "Preferred hour (0-23):",
    "L_Level": "Show notifications for:",
    "L_WebhookUrl": "URL:",
    "L_WebhookTimeout": "Timeout (seconds):",
    "L_AllowHttp": "Allow plain http:// (test networks only)",
    "L_SyslogServer": "Server:",
    "L_SyslogTransport": "Transport:",
    "L_SyslogFacility": "Facility:",
    "L_SyslogFingerprint": "Certificate fingerprint (SHA-256):",
    "L_ProxyUrl": "Proxy URL:",
    "L_NoProxy": "Bypass for:",
    "L_HistoryDays": "Scan history (days):",
    "L_EventDays": "Monitor events (days):",
    "L_AuditDays": "Audit log (days, 0: for ever):",
    "L_LogDays": "Log files (days):",
    "L_DbMaxMb": "Database size limit (MB):",
}

FA = {
    "displayName": "الخندق",
    "description": "تنظیمات پالیسی گروپی برای الخندق از آخوند بابا",
    "SUPPORTED_AlKhandaq_1_0": "الخندق ۱.۰ یا جدیدتر",
    "Cat_AlKhandaq": "الخندق",
    "Cat_Checks": "بررسی‌ها",
    "Cat_Updates": "به‌روزرسانی‌ها",
    "Cat_Antivirus": "آنتی‌ویروس",
    "Cat_Reporting": "اطلاعیه‌ها و SIEM",
    "Cat_Agent": "ایجنت",
    "DisabledChecks": "خاموش کردن بررسی‌ها",
    "DisabledChecks_Help": "بررسی‌هایی که شناسهٔ آن‌ها با یکی از این موارد شروع شود، در این کمپیوتر اجرا نمی‌شوند و برنامه آن‌ها را «مدیریت‌شده توسط سازمان شما» نشان می‌دهد. در هر سطر یک شناسه یا پیشوند بنویسید، مثلاً os.smb1 یا sw.vuln.\n\nبا شروع سرویس الخندق اعمال می‌شود.",
    "CheckIntervals": "فاصلهٔ زمانی بررسی‌ها",
    "CheckIntervals_Help": "هر چند دقیقه یک بار بررسی‌ها اجرا شوند. نام مقدار: شناسه یا پیشوند بررسی (مثلاً sw.vuln)؛ مقدار: دقیقه (۱ تا ۴۴۶۴۰). طولانی‌ترین پیشوند مطابق برنده است.\n\nبا شروع سرویس الخندق اعمال می‌شود.",
    "AutomaticUpdates": "به‌روزرسانی خودکار",
    "AutomaticUpdates_Help": "آیا به‌روزرسانی‌های امنیتی و سایر به‌روزرسانی‌ها (با برنامه‌های winget) خودبه‌خود نصب شوند یا منتظر یک شخص بمانند. نصب خودکار پنجرهٔ نگهداری، تأخیر و پالیسی راه‌اندازی مجدد را رعایت می‌کند.",
    "MaintenanceWindow": "پنجرهٔ نگهداری",
    "MaintenanceWindow_Help": "نصب خودکار فقط در این بازهٔ روزانه (وقت محلی، HH:MM) شروع می‌شود. بازه‌ای که پیش از شروعش تمام شود از نیمه‌شب می‌گذرد، مثلاً ۲۲:۰۰ تا ۰۵:۰۰.",
    "UpdateDeferral": "تأخیر به‌روزرسانی‌های غیرامنیتی",
    "UpdateDeferral_Help": "به‌روزرسانی‌های غیرامنیتی تنها پس از این تعداد روز (۰ تا ۶۰) خودکار نصب می‌شوند. به‌روزرسانی‌های امنیتی هرگز به تأخیر نمی‌افتند.",
    "RestartPolicy": "راه‌اندازی مجدد پس از به‌روزرسانی",
    "RestartPolicy_Help": "پرسیدن: به اشخاص گفته می‌شود و خودشان زمان را انتخاب می‌کنند. خودکار: ایجنت با هشدار قبلی راه‌اندازی مجدد را زمان‌بندی می‌کند. مهلت: پس از این تعداد روز به هر حال راه‌اندازی مجدد می‌شود (۰ یعنی بدون مهلت). ساعات آرام: هرگز در این ساعات راه‌اندازی مجدد نمی‌شود.",
    "AvAutoResponse": "واکنش خودکار آنتی‌ویروس",
    "AvAutoResponse_Help": "آنچه پس از یافتن چیزی توسط نظارت فایل، اسکن درایو قابل‌حمل یا اسکن زمان‌بندی‌شده خودبه‌خود رخ می‌دهد: قرنطینهٔ موارد مخرب، قرنطینهٔ موارد مشکوک، و توقف پروسه‌هایی که فایل را اجرا می‌کنند.",
    "AvSchedule": "اسکن زمان‌بندی‌شدهٔ آنتی‌ویروس",
    "AvSchedule_Help": "اسکن سریع زمان‌بندی‌شده: روشن یا خاموش، هر چند روز، روز و ساعت ترجیحی (۰ تا ۲۳، وقت محلی).",
    "NotificationLevel": "سطح اطلاعیه‌ها",
    "NotificationLevel_Help": "کدام مشکلات برای همهٔ کاربران این کمپیوتر اطلاعیه نشان دهند: فقط بحرانی، مهم، یا همه.",
    "Webhook": "هشدارهای وب‌هوک",
    "Webhook_Help": "ایجنت هنگام بدتر شدن وضعیت، ناکامی جدید یا هشدار نظارتی یک هشدار JSON می‌فرستد. آدرس باید https باشد مگر اینکه HTTP ساده اجازه داده شود.\n\nسرآیند Authorization و کلید امضای HMAC اینجا تنظیم نمی‌شوند چون همهٔ کاربران مقادیر پالیسی را می‌خوانند؛ آن‌ها را در agent.toml بگذارید.",
    "Syslog": "Syslog (RFC 5424)",
    "Syslog_Help": "هر رویداد امنیتی را با قالب RFC 5424 به جمع‌کنندهٔ syslog می‌فرستد. سرور: host یا host:port (پورت پیش‌فرض ۵۱۴، برای TLS ۶۵۱۴). Facility: ۰ تا ۲۳. اثر انگشت (فقط TLS، اختیاری): SHA-256 گواهی خودامضا.",
    "EventLog": "لاگ رویدادهای ویندوز",
    "EventLog_Help": "فعال یا پیکربندی‌نشده: ایجنت رویدادهای امنیتی را با شناسه‌های ثابت در لاگ Al-Khandaq می‌نویسد. غیرفعال: نمی‌نویسد.",
    "Proxy": "پراکسی",
    "Proxy_Help": "همهٔ درخواست‌های HTTP ایجنت از این پراکسی می‌گذرند، مثلاً http://proxy.example:3128. فهرست استثنا: نام‌ها یا پسوندهای .domain با کامه جدا شده.\n\nبا شروع سرویس الخندق اعمال می‌شود.",
    "Retention": "نگهداری داده‌ها",
    "Retention_Help": "مدت نگهداری تاریخچهٔ اسکن، رویدادها، لاگ ممیزی (۰ یعنی برای همیشه) و فایل‌های لاگ به روز، و بیشترین اندازهٔ پایگاه داده به MB.\n\nبا شروع سرویس الخندق اعمال می‌شود.",
    "SelfUpdate": "به‌روزرسانی خودکار الخندق",
    "SelfUpdate_Help": "فعال: ایجنت خود و محتوایش را از کانال امضاشدهٔ آخوند بابا به‌روز می‌کند. غیرفعال: هرگز؛ نسخه‌های جدید را خودتان توزیع کنید. پیکربندی‌نشده: agent.toml تصمیم می‌گیرد.",
    "Mode_Automatic": "نصب خودکار",
    "Mode_Ask": "اول بپرس",
    "Day_Any": "هر روز",
    "Day_0": "یکشنبه", "Day_1": "دوشنبه", "Day_2": "سه‌شنبه", "Day_3": "چهارشنبه",
    "Day_4": "پنجشنبه", "Day_5": "جمعه", "Day_6": "شنبه",
    "Level_Critical": "فقط بحرانی",
    "Level_Important": "مهم",
    "Level_All": "همه",
    "Transport_Tls": "TLS", "Transport_Tcp": "TCP", "Transport_Udp": "UDP",
    "L_DisabledList": "شناسه‌ها یا پیشوندهای بررسی:",
    "L_IntervalList": "شناسه یا پیشوند بررسی، و دقیقه:",
    "L_SecurityMode": "به‌روزرسانی‌های امنیتی:",
    "L_OtherMode": "سایر به‌روزرسانی‌ها:",
    "L_WindowStart": "شروع (HH:MM):",
    "L_WindowEnd": "پایان (HH:MM):",
    "L_DeferDays": "روزهای انتظار:",
    "L_RestartMode": "راه‌اندازی مجدد:",
    "L_RestartDeadline": "مهلت به روز (۰: بدون مهلت):",
    "L_QuietStart": "ساعات آرام از (HH:MM):",
    "L_QuietEnd": "ساعات آرام تا (HH:MM):",
    "L_QuarantineMalicious": "قرنطینهٔ فایل‌های مخرب",
    "L_QuarantineSuspicious": "قرنطینهٔ فایل‌های مشکوک نیز",
    "L_KillProcesses": "اول پروسه‌های اجراکنندهٔ فایل را متوقف کن",
    "L_ScheduleEnabled": "اجرای اسکن زمان‌بندی‌شده",
    "L_EveryDays": "هر (روز):",
    "L_Weekday": "روز ترجیحی:",
    "L_Hour": "ساعت ترجیحی (۰-۲۳):",
    "L_Level": "نمایش اطلاعیه برای:",
    "L_WebhookUrl": "آدرس:",
    "L_WebhookTimeout": "مهلت (ثانیه):",
    "L_AllowHttp": "اجازهٔ http:// ساده (فقط شبکه‌های آزمایشی)",
    "L_SyslogServer": "سرور:",
    "L_SyslogTransport": "انتقال:",
    "L_SyslogFacility": "Facility:",
    "L_SyslogFingerprint": "اثر انگشت گواهی (SHA-256):",
    "L_ProxyUrl": "آدرس پراکسی:",
    "L_NoProxy": "استثنا برای:",
    "L_HistoryDays": "تاریخچهٔ اسکن (روز):",
    "L_EventDays": "رویدادهای نظارتی (روز):",
    "L_AuditDays": "لاگ ممیزی (روز، ۰: همیشه):",
    "L_LogDays": "فایل‌های لاگ (روز):",
    "L_DbMaxMb": "حد اندازهٔ پایگاه داده (MB):",
}

PS = {
    "displayName": "الخندق",
    "description": "د اخوند بابا د الخندق لپاره د ګروپ پالیسۍ تنظیمات",
    "SUPPORTED_AlKhandaq_1_0": "الخندق ۱.۰ یا نوې",
    "Cat_AlKhandaq": "الخندق",
    "Cat_Checks": "ازموینې",
    "Cat_Updates": "تازه‌کول",
    "Cat_Antivirus": "انټي‌ویروس",
    "Cat_Reporting": "خبرتیاوې او SIEM",
    "Cat_Agent": "اېجنټ",
    "DisabledChecks": "ازموینې بندول",
    "DisabledChecks_Help": "هغه ازموینې چې پېژند یې په دې توکو پیلېږي پر دې کمپیوټر نه چلېږي، او اپ یې «ستاسو د سازمان لخوا اداره شوي» ښيي. په هره کرښه کې یو پېژند یا مخکینی ولیکئ، لکه os.smb1 یا sw.vuln.\n\nد الخندق د خدمت له پیل سره پلي کېږي.",
    "CheckIntervals": "د ازموینو واټن",
    "CheckIntervals_Help": "ازموینې څو دقیقې وروسته چلېږي. د ارزښت نوم: د ازموینې پېژند یا مخکینی (لکه sw.vuln)؛ ارزښت: دقیقې (۱ تر ۴۴۶۴۰). تر ټولو اوږد سمون لرونکی مخکینی ګټي.\n\nد الخندق د خدمت له پیل سره پلي کېږي.",
    "AutomaticUpdates": "خپلکاره تازه‌کول",
    "AutomaticUpdates_Help": "ایا امنیتي او نور تازه‌کول (د winget اپونو په ګډون) پخپله نصب شي که د یو کس انتظار وکړي. خپلکاره نصب د ساتنې کړکۍ، ځنډ او بیا پیل پالیسي مراعاتوي.",
    "MaintenanceWindow": "د ساتنې کړکۍ",
    "MaintenanceWindow_Help": "خپلکاره نصب یوازې په دې ورځنۍ کړکۍ کې پیلېږي (سیمه‌ییز وخت، HH:MM). هغه کړکۍ چې له پیل مخکې پای ته ورسېږي له نیمې شپې تېرېږي، لکه ۲۲:۰۰ تر ۰۵:۰۰.",
    "UpdateDeferral": "غیرامنیتي تازه‌کول ځنډول",
    "UpdateDeferral_Help": "غیرامنیتي تازه‌کول یوازې له دومره ورځو (۰ تر ۶۰) وروسته پخپله نصبېږي. امنیتي تازه‌کول هېڅکله نه ځنډېږي.",
    "RestartPolicy": "له تازه‌کولو وروسته بیا پیل",
    "RestartPolicy_Help": "پوښتنه: خلکو ته ویل کېږي او دوی وخت ټاکي. خپلکاره: اېجنټ له خبرداري سره بیا پیل مهالوېشي. وروستۍ نېټه: له دومره ورځو وروسته په هر حال بیا پیلېږي (۰ یعنې نشته). ارامې ساعتونه: هېڅکله پکې بیا نه پیلېږي.",
    "AvAutoResponse": "د انټي‌ویروس خپلکاره غبرګون",
    "AvAutoResponse_Help": "کله چې د فایل څارنه، د لېږدېدونکي ډرایو سکن یا مهالوېشل شوی سکن څه ومومي، څه پخپله کېږي: ناوړه فایلونه قرنطین، شکمن هم قرنطین، او لومړی هغه پروسې ودرول چې فایل چلوي.",
    "AvSchedule": "د انټي‌ویروس مهالوېشل شوی سکن",
    "AvSchedule_Help": "مهالوېشل شوی چټک سکن: روښانه یا بند، هرو څو ورځو، غوره ورځ او غوره ساعت (۰ تر ۲۳، سیمه‌ییز وخت).",
    "NotificationLevel": "د خبرتیاوو کچه",
    "NotificationLevel_Help": "کومې ستونزې د دې کمپیوټر ټولو کاروونکو ته خبرتیا ښيي: یوازې بحراني، مهم، یا ټول.",
    "Webhook": "د وېب‌هوک خبرداري",
    "Webhook_Help": "اېجنټ هغه وخت JSON خبرداری لېږي چې حالت خراب شي، نوې ناکامي راشي یا څارنه خبرداری ورکړي. پته باید https وي مګر دا چې ساده HTTP ته اجازه ورکړل شي.\n\nد Authorization سرلیک او د HMAC لاسلیک کیلي دلته نه ټاکل کېږي ځکه ټول کاروونکي د پالیسۍ ارزښتونه لوستلای شي؛ هغه په agent.toml کې کېږدئ.",
    "Syslog": "Syslog (RFC 5424)",
    "Syslog_Help": "هره امنیتي پېښه د RFC 5424 بڼه کې syslog راټولوونکي ته لېږي. سرور: host یا host:port (اصلي پورټ ۵۱۴، د TLS لپاره ۶۵۱۴). Facility: ۰ تر ۲۳. ګوتې نښه (یوازې TLS، اختیاري): د ځان‌لاسلیک شوي سند SHA-256.",
    "EventLog": "د وینډوز د پېښو لاګ",
    "EventLog_Help": "فعال یا نه ټاکل شوی: اېجنټ امنیتي پېښې له ثابتو پېژندونو سره د Al-Khandaq لاګ ته لیکي. غیرفعال: نه یې لیکي.",
    "Proxy": "پراکسي",
    "Proxy_Help": "د اېجنټ ټولې HTTP غوښتنې له دې پراکسي تېرېږي، لکه http://proxy.example:3128. استثنا لېست: نومونه یا .domain پای‌ټکي چې په کامه جلا شوي.\n\nد الخندق د خدمت له پیل سره پلي کېږي.",
    "Retention": "د معلوماتو ساتنه",
    "Retention_Help": "د سکن تاریخچه، پېښې، د پلټنې لاګ (۰ یعنې تل) او لاګ فایلونه څو ورځې ساتل کېږي، او د ډېټابېس تر ټولو لوی اندازه په MB.\n\nد الخندق د خدمت له پیل سره پلي کېږي.",
    "SelfUpdate": "د الخندق ځان‌تازه‌کول",
    "SelfUpdate_Help": "فعال: اېجنټ ځان او خپل منځپانګه د اخوند بابا له لاسلیک شوي چینل څخه تازه کوي. غیرفعال: هېڅکله نه؛ نوې نسخې پخپله ووېشئ. نه ټاکل شوی: agent.toml پرېکړه کوي.",
    "Mode_Automatic": "خپلکاره نصب",
    "Mode_Ask": "لومړی پوښتنه",
    "Day_Any": "هره ورځ",
    "Day_0": "یکشنبه", "Day_1": "دوشنبه", "Day_2": "سه‌شنبه", "Day_3": "چهارشنبه",
    "Day_4": "پنجشنبه", "Day_5": "جمعه", "Day_6": "شنبه",
    "Level_Critical": "یوازې بحراني",
    "Level_Important": "مهم",
    "Level_All": "ټول",
    "Transport_Tls": "TLS", "Transport_Tcp": "TCP", "Transport_Udp": "UDP",
    "L_DisabledList": "د ازموینو پېژندونه یا مخکیني:",
    "L_IntervalList": "د ازموینې پېژند یا مخکینی، او دقیقې:",
    "L_SecurityMode": "امنیتي تازه‌کول:",
    "L_OtherMode": "نور تازه‌کول:",
    "L_WindowStart": "پیل (HH:MM):",
    "L_WindowEnd": "پای (HH:MM):",
    "L_DeferDays": "د انتظار ورځې:",
    "L_RestartMode": "بیا پیل:",
    "L_RestartDeadline": "وروستۍ نېټه په ورځو (۰: نشته):",
    "L_QuietStart": "ارامې ساعتونه له (HH:MM):",
    "L_QuietEnd": "ارامې ساعتونه تر (HH:MM):",
    "L_QuarantineMalicious": "ناوړه فایلونه قرنطین کړه",
    "L_QuarantineSuspicious": "شکمن فایلونه هم قرنطین کړه",
    "L_KillProcesses": "لومړی هغه پروسې ودروه چې فایل چلوي",
    "L_ScheduleEnabled": "مهالوېشل شوی سکن چلول",
    "L_EveryDays": "هرو (ورځو):",
    "L_Weekday": "غوره ورځ:",
    "L_Hour": "غوره ساعت (۰-۲۳):",
    "L_Level": "خبرتیاوې وښیه د:",
    "L_WebhookUrl": "پته:",
    "L_WebhookTimeout": "مهلت (ثانیې):",
    "L_AllowHttp": "ساده http:// ته اجازه (یوازې ازمېښتي شبکې)",
    "L_SyslogServer": "سرور:",
    "L_SyslogTransport": "لېږد:",
    "L_SyslogFacility": "Facility:",
    "L_SyslogFingerprint": "د سند ګوتې نښه (SHA-256):",
    "L_ProxyUrl": "د پراکسي پته:",
    "L_NoProxy": "استثنا د:",
    "L_HistoryDays": "د سکن تاریخچه (ورځې):",
    "L_EventDays": "د څارنې پېښې (ورځې):",
    "L_AuditDays": "د پلټنې لاګ (ورځې، ۰: تل):",
    "L_LogDays": "لاګ فایلونه (ورځې):",
    "L_DbMaxMb": "د ډېټابېس د اندازې حد (MB):",
}

LANGS = {"en-US": EN, "fa-AF": FA, "ps-AF": PS}


def label_keys():
    return {k for controls in PRESENTATIONS.values() for _, _, k, _ in controls}


def write(culture, strings):
    missing = (set(EN) | label_keys()) - set(strings)
    assert not missing, f"{culture}: missing {sorted(missing)}"
    out = ['<?xml version="1.0" encoding="utf-8"?>',
           '<!-- Generated by make_adml.py; edit that script, not this file. -->',
           '<policyDefinitionResources xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
           'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" revision="1.0" schemaVersion="1.0" '
           'xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">',
           f'  <displayName>{escape(strings["displayName"])}</displayName>',
           f'  <description>{escape(strings["description"])}</description>',
           '  <resources>', '    <stringTable>']
    labels = label_keys()
    for k, v in strings.items():
        if k in ("displayName", "description") or k in labels:
            continue
        out.append(f'      <string id="{k}">{escape(v)}</string>')
    out += ['    </stringTable>', '    <presentationTable>']
    for pid, controls in PRESENTATIONS.items():
        out.append(f'      <presentation id="{pid}">')
        for control, ref, key, extra in controls:
            text = escape(strings[key])
            if control == "textBox":
                out.append(f'        <textBox refId="{ref}"><label>{text}</label></textBox>')
            else:
                out.append(f'        <{control} refId="{ref}"{extra}>{text}</{control}>')
        out.append('      </presentation>')
    out += ['    </presentationTable>', '  </resources>', '</policyDefinitionResources>', '']
    d = HERE / culture
    d.mkdir(exist_ok=True)
    (d / "AlKhandaq.adml").write_text("\n".join(out), encoding="utf-8")


for culture, strings in LANGS.items():
    write(culture, strings)
print("wrote", ", ".join(LANGS))
