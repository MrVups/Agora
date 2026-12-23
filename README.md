# Agora (Sub-Aggregator)

سرویس تجمیع‌کننده‌ی لینک ساب‌اسکریپشن به زبان Go، سازگار با پنل‌های **PasarGuard** و **Sanaei/3x-ui**.  
کانفیگ‌های لینک‌های مادر را به‌صورت دوره‌ای در SQLite کش، پالایش و ضدتکراری کرده و به لینک ساب کاربران اضافه می‌کند؛ بدون اینکه کاربران باعث فراخوانی زنده‌ی لینک‌های مادر شوند.

## ویژگی‌های کلیدی
- پشتیبانی از **PasarGuard** (از طریق API داخلی و دسته‌بندی بر اساس روز خرید شمسی) و **Sanaei/3x-ui** (خواندن فقط‌خواندنی از `x-ui.db`)
- کش کامل در SQLite و پالایش خودکار کانفیگ‌های تکراری/تبلیغاتی
- فایروال ضد اشتراک‌گذاری (محدودیت IP) با حالت ضد جعل `SUB_AGG_IP_SOURCE=real_ip`
- ارتباط با وب‌سرور از طریق Unix Socket (`/run/sub_aggregator/aggregator.sock`) بدون تداخل پورت
- کنسول مدیریت وب (`/aggr-console`) با احراز هویت `bcrypt` و تقویم شمسی
- شامل دستیار دو‌فازی `domain-manager.sh` برای افزودن موازی و حذف بدون قطعی دامنه‌ها

## نصب سریع (Ubuntu / Debian)
نیازی به نصب Go یا GCC روی سرور نیست؛ اسکریپت نصب، باینری آماده را مستقیم از GitHub Releases دانلود و سرویس `systemd` را راه‌اندازی می‌کند:

```bash
curl -fsSL [https://raw.githubusercontent.com/MrVups/Agora/main/install.sh](https://raw.githubusercontent.com/MrVups/Agora/main/install.sh) | sudo bash
```

## اجرا، مدیریت سرویس و ورود به کنسول
- **منوی مدیریت سرویس:** در هر مسیری از سرور دستور زیر را بزنید:
  ```bash
  agora
  ```
- **بررسی وضعیت و لاگ‌ها:**
  ```bash
  systemctl status sub_aggregator_go
  journalctl -u sub_aggregator_go -n 30 --no-pager
  ```
- **آدرس کنسول وب:** `https://<SUB_DOMAIN>/aggr-console`
- **ورود اولیه:** نام کاربری و رمز عبور پیش‌فرض هر دو **`admin`** است. **بلافاصله پس از اولین ورود، رمز عبور را از داخل کنسول تغییر دهید.**

## دستیار مدیریت دامنه (`agora-domain`)
برای افزودن دامنه‌ی جدید به‌صورت **موازی و بدون قطعی** (کنار دامنه‌ی قدیمی) یا حذف تمیز دامنه‌های منقضی‌شده، دستیار دو‌فازی مدیریت دامنه را روی سرور نصب کنید:

```bash
curl -fSL -o /usr/local/sbin/agora-domain \
  "[https://raw.githubusercontent.com/MrVups/Agora/main/domain-manager.sh](https://raw.githubusercontent.com/MrVups/Agora/main/domain-manager.sh)"
chmod +x /usr/local/sbin/agora-domain
sed -i 's/\r$//' /usr/local/sbin/agora-domain
```

سپس در هر زمان با دستور زیر اجرا کنید:
```bash
agora-domain
```
- **فاز ۱ (فقط‌خواندنی):** بررسی فرمت دامنه، تطابق رکورد `A`، نبود `AAAA`، سلامت Nginx/Apache و بک‌اند مقصد، و نمایش نقشه‌ی تغییرات بدون دستکاری سرور.
- **فاز ۲ (پس از تأیید `yes`):** بکاپ خودکار، صدور SSL با Certbot، ساخت کانفیگ امن Nginx و Apache، تست سینتکس (با Rollback خودکار در صورت خطا) و ریلود سرویس‌ها.

## آپدیت ایمن باینری روی سرور
برای آپدیت بدون قطعی (و جلوگیری از خطای `curl: (23)` هنگام نوشتن روی باینری در حال اجرا)، نسخه‌ی جدید را روی فایل موقت دانلود و جایگزین کنید:

```bash
curl -fSL -o /opt/sub_aggregator/sub_aggregator_go_bin.new \
  "[https://github.com/MrVups/Agora/releases/latest/download/sub_aggregator_go_linux_amd64](https://github.com/MrVups/Agora/releases/latest/download/sub_aggregator_go_linux_amd64)"
chmod +x /opt/sub_aggregator/sub_aggregator_go_bin.new
/opt/sub_aggregator/sub_aggregator_go_bin.new version
systemctl stop sub_aggregator_go
mv -f /opt/sub_aggregator/sub_aggregator_go_bin.new /opt/sub_aggregator/sub_aggregator_go_bin
systemctl start sub_aggregator_go
```

## بیلد دستی از سورس (Go 1.22+ و GCC)
به دلیل استفاده از درایور `go-sqlite3`، فعال بودن `CGO` و بیلد کل پکیج (`.`) الزامی است:

```bash
git clone [https://github.com/MrVups/Agora.git](https://github.com/MrVups/Agora.git)
cd Agora
go mod download
CGO_ENABLED=1 go build -o sub_aggregator_go_bin .
```

## متغیرهای محیطی قابل تنظیم
> **نکته مهم:** منوی `agora` فایل `override.conf` را مدیریت و بازنویسی می‌کند. تنظیمات دستی (مانند `SUB_AGG_IP_SOURCE=real_ip`) را حتماً در یک فایل drop-in جداگانه مثل `/etc/systemd/system/sub_aggregator_go.service.d/10-ip-source.conf` قرار دهید و سپس `systemctl daemon-reload && systemctl restart sub_aggregator_go` بزنید.

| متغیر | پیش‌فرض | توضیح |
|---|---|---|
| `PANEL_TYPE` | `xui` | نوع پنل: `pasarguard` یا `xui` |
| `SUB_AGG_IP_SOURCE` | — | برای حالت ضد جعل IP پشت Nginx روی `real_ip` تنظیم شود |
| `SUB_AGG_SOCKET_PATH` | `/run/sub_aggregator/aggregator.sock` | مسیر Unix Socket |
| `SUB_AGG_DB_PATH` | `/opt/sub_aggregator/aggregator.db` | مسیر دیتابیس SQLite |
| `SUB_AGG_FETCH_INTERVAL_MINUTES` | `30` | بازه‌ی به‌روزرسانی خودکار کش (دقیقه) |
| `PASARGUARD_PORT` / `PASARGUARD_SCHEME` | `8000` / `http` | پورت و پروتکل داخلی پاسارگارد |
| `PASARGUARD_SUB_PATH` | `/sub/` | مسیر ساب در پاسارگارد |
| `PASARGUARD_ADMIN_USER` / `PASS` | — | اختیاری؛ برای نمایش لیست گروه‌های واقعی در کنسول |
| `SANAEI_DB_PATH` | `/etc/x-ui/x-ui.db` | فقط حالت `xui` (به‌صورت Read-Only باز می‌شود) |
| `MYSQL_*` / `BOT_INBOUND_FORMAT` | `plain` | اختیاری؛ سینک با دیتابیس ربات (`plain` یا `json_array`) |

## انتشار نسخه‌ی جدید (برای نگهدارنده‌ی مخزن)
ورک‌فلوی GitHub Actions برای ساخت باینری‌های `linux/amd64` و `linux/arm64` فقط با پوش کردن تگ اجرا می‌شود:

```bash
git tag -a v1.5.x -m "Release v1.5.x"
git push origin v1.5.x
```

## نکات امنیتی
- رمز عبور پیش‌فرض کنسول (`admin/admin`) را بلافاصله پس از اولین ورود تغییر دهید.
- پورت‌های داخلی پنل (`8000` یا `2096`) و بک‌اند آپاچی (`8080`) را فقط روی `127.0.0.1` و شبکه‌ی داخلی Docker محدود کنید.
- در Nginx، هدرهای `X-Real-IP` و `X-Forwarded-For` را با `$remote_addr` بازنویسی و `CF-Connecting-IP` را خالی (`""`) کنید تا امکان جعل IP وجود نداشته باشد.
- در VirtualHost آپاچی، فعال بودن `ProxyPreserveHost On` برای جلوگیری از خطای `403 CSRF` در کنسول `/aggr-console` الزامی است.