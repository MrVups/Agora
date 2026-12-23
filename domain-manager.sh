#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# دستیار هوشمند و چندمرحله‌ای مدیریت دامنه (Agora / PasarGuard / Faoxima)
# فاز ۱: پیش‌بررسی کامل و گزارش (بدون تغییر) -> تأیید کاربر -> فاز ۲: اجرای امن
# پشتیبانی از اجرای مستقیم از طریق panel-manager.sh با آرگومان: --add-sub
# ==============================================================================

NGINX_CONF_DIR="/opt/faoxima/nginx/conf.d"
FAOXIMA_DIR="/opt/faoxima"
NGINX_CONTAINER="faoxima-nginx-1"
APACHE_AVAIL="/etc/apache2/sites-available"
AGG_SOCKET="/run/sub_aggregator/aggregator.sock"
LAST_DOMAIN_FILE="/run/agora-last-domain"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${CYAN}[اطلاعات]${NC} $1"; }
ok()    { echo -e "${GREEN}[✓ سالم]${NC} $1"; }
warn()  { echo -e "${YELLOW}[! هشدار]${NC} $1"; }
err()   { echo -e "${RED}[✗ خطا]${NC} $1"; }

if [[ $EUID -ne 0 ]]; then
    err "این اسکریپت باید با دسترسی root اجرا شود (مثلاً: sudo agora-domain)."
    exit 1
fi

NGINX_STOPPED=0
cleanup() {
    if [[ $NGINX_STOPPED -eq 1 ]]; then
        warn "در حال روشن کردن مجدد کانتینر Nginx..."
        (cd "$FAOXIMA_DIR" && docker compose start nginx >/dev/null 2>&1) || true
        NGINX_STOPPED=0
    fi
}
trap cleanup EXIT

get_server_ip() {
    curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || \
    curl -4 -fsS --max-time 5 https://ifconfig.me 2>/dev/null || \
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}'
}

validate_domain() {
    local d="$1"
    [[ "$d" =~ ^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$ ]]
}

make_backup() {
    local bdir
    bdir="/root/backups/domain-manager-$(date +%F-%H%M%S)"
    mkdir -p "$bdir"
    cp -a "$NGINX_CONF_DIR" "$bdir/nginx-conf.d"
    cp -a "$APACHE_AVAIL" "$bdir/apache-sites-available"
    ok "بکاپ تنظیمات فعلی در $bdir ذخیره شد."

    # نگهداری فقط ۱۰ بکاپ آخرِ domain-manager و حذف قدیمی‌ترها
    local max_backups=10
    ls -1dt /root/backups/domain-manager-* 2>/dev/null | tail -n +$((max_backups + 1)) | xargs -r rm -rf
}

ensure_certbot_hooks() {
    local pre_hook="/etc/letsencrypt/renewal-hooks/pre/10-stop-faoxima-nginx.sh"
    local post_hook="/etc/letsencrypt/renewal-hooks/post/10-start-faoxima-nginx.sh"

    if [[ -x "$pre_hook" && -x "$post_hook" ]]; then
        return 0
    fi

    mkdir -p /etc/letsencrypt/renewal-hooks/pre /etc/letsencrypt/renewal-hooks/post

    cat <<EOF > "$pre_hook"
#!/usr/bin/env bash
set -e
if docker ps --format '{{.Names}}' | grep -qx '$NGINX_CONTAINER'; then
    cd "$FAOXIMA_DIR" && docker compose stop nginx
fi
EOF

    cat <<EOF > "$post_hook"
#!/usr/bin/env bash
set -e
cd "$FAOXIMA_DIR" && docker compose start nginx
EOF

    chmod +x "$pre_hook" "$post_hook"
    ok "هوک‌های تمدید خودکار SSL (توقف و شروع لحظه‌ای Nginx) نصب شدند."
}

# ==============================================================================
# عملیات ۱: افزودن دامنه‌ی جدید (دو فازی)
# آرگومان اختیاری $1: "sub" برای اجرای مستقیم از طرف agora
# ==============================================================================
add_domain() {
    local preset_svc="${1:-}"
    local svc_type="" svc_label=""

    if [[ "$preset_svc" == "sub" ]]; then
        svc_type="sub"
        svc_label="تجمیع‌کننده (Agora)"
    else
        echo ""
        echo -e "${BOLD}نوع سرویس برای دامنه‌ی جدید را انتخاب کنید:${NC}"
        echo "  1) تجمیع‌کننده لینک ساب (Agora / Sub-Aggregator)"
        echo "  2) پنل مدیریت پاسارگارد (PasarGuard)"
        echo "  3) ربات تلگرام فاکسیما (فقط بررسی DNS + صدور SSL + راهنمای سوییچ)"
        read -rp "انتخاب شما [1-3]: " svc_choice

        case "$svc_choice" in
            1) svc_type="sub";   svc_label="تجمیع‌کننده (Agora)" ;;
            2) svc_type="panel"; svc_label="پنل پاسارگارد" ;;
            3) svc_type="bot";   svc_label="ربات فاکسیما" ;;
            *) err "انتخاب نامعتبر."; return 1 ;;
        esac
    fi

    read -rp "نام دامنه‌ی جدید را وارد کنید (مثال: sub.newdomain.com): " domain
    domain=$(echo "$domain" | xargs)

    # --------------------------------------------------------------------------
    # فاز ۱: پیش‌بررسی کامل (فقط خواندنی — هیچ تغییری اعمال نمی‌شود)
    # --------------------------------------------------------------------------
    echo ""
    echo -e "${BOLD}==================================================${NC}"
    echo -e "${BOLD}  فاز ۱: گزارش پیش‌بررسی (بدون تغییر روی سرور)${NC}"
    echo -e "${BOLD}==================================================${NC}"

    local blockers=0
    local warnings=0

    if validate_domain "$domain"; then
        ok "فرمت دامنه معتبر است: $domain"
    else
        err "فرمت دامنه نامعتبر است: '$domain' (بدون http://، اسلش یا < > وارد کنید)."
        blockers=$((blockers + 1))
    fi

    local server_ip dns_a dns_aaaa
    server_ip=$(get_server_ip || true)
    dns_a=$(dig +short A "$domain" 2>/dev/null | tail -n 1 || true)
    dns_aaaa=$(dig +short AAAA "$domain" 2>/dev/null | tail -n 1 || true)

    if [[ -z "$server_ip" ]]; then
        warn "IP عمومی سرور خودکار تشخیص داده نشد؛ تطابق DNS را دستی چک کنید."
        warnings=$((warnings + 1))
    elif [[ -z "$dns_a" ]]; then
        err "رکورد A برای $domain پیدا نشد! باید روی IP سرور ($server_ip) ثبت شود."
        blockers=$((blockers + 1))
    elif [[ "$dns_a" != "$server_ip" ]]; then
        err "رکورد A به $dns_a اشاره دارد، اما IP این سرور $server_ip است (ابر کلودفلر باید خاکستری باشد)."
        blockers=$((blockers + 1))
    else
        ok "رکورد A با IP سرور تطابق دارد ($dns_a)."
    fi

    if [[ -n "$dns_aaaa" ]]; then
        warn "رکورد AAAA (IPv6) روی دامنه وجود دارد ($dns_aaaa). در صورت نداشتن IPv6 روی سرور، توصیه به حذف آن است."
        warnings=$((warnings + 1))
    else
        ok "رکورد AAAA مزاحم وجود ندارد."
    fi

    if grep -qx "$NGINX_CONTAINER" < <(docker ps --format '{{.Names}}'); then
        ok "کانتینر Nginx ($NGINX_CONTAINER) فعال است."
    else
        err "کانتینر $NGINX_CONTAINER در حال اجرا نیست!"
        blockers=$((blockers + 1))
    fi

    if [[ "$svc_type" != "bot" ]]; then
        if systemctl is-active --quiet apache2 && grep -q '172.17.0.1:8080' < <(ss -ltn); then
            ok "آپاچی فعال است و روی 172.17.0.1:8080 گوش می‌دهد."
        else
            err "آپاچی فعال نیست یا روی 172.17.0.1:8080 گوش نمی‌دهد."
            blockers=$((blockers + 1))
        fi
    fi

    if [[ "$svc_type" == "sub" ]]; then
        if [[ -S "$AGG_SOCKET" ]]; then
            ok "سوکت تجمیع‌کننده موجود است: $AGG_SOCKET"
        else
            err "سوکت تجمیع‌کننده ($AGG_SOCKET) پیدا نشد! سرویس sub_aggregator_go را بررسی کنید."
            blockers=$((blockers + 1))
        fi
    elif [[ "$svc_type" == "panel" ]]; then
        if grep -q '127.0.0.1:8000' < <(ss -ltn); then
            ok "پنل پاسارگارد روی 127.0.0.1:8000 فعال است."
        else
            err "پورت 127.0.0.1:8000 (پاسارگارد) در حال پاسخ‌گویی نیست."
            blockers=$((blockers + 1))
        fi
    fi

    local need_ssl=1
    if [[ -f "/etc/letsencrypt/live/$domain/fullchain.pem" ]]; then
        ok "گواهی SSL برای $domain از قبل وجود دارد (نیازی به توقف Nginx نیست)."
        need_ssl=0
    else
        info "گواهی SSL وجود ندارد → در فاز اجرا، Nginx حدود ۵ تا ۱۰ ثانیه برای Certbot متوقف و دوباره روشن می‌شود."
    fi

    local nginx_file="$NGINX_CONF_DIR/${svc_type}-${domain}.conf"
    local apache_name="${svc_type}-${domain}.conf"
    local apache_file="$APACHE_AVAIL/$apache_name"

    if grep -rnq "server_name.*${domain};" "$NGINX_CONF_DIR"/ 2>/dev/null; then
        warn "دامنه‌ی $domain هم‌اکنون در یکی از فایل‌های Nginx تعریف شده است."
        warnings=$((warnings + 1))
    fi

    echo ""
    echo -e "${BOLD}--- برنامه‌ی تغییرات در صورت تأیید شما ---${NC}"
    echo "  • سرویس هدف: $svc_label ($domain)"
    echo "  • بکاپ خودکار از کل Nginx و Apache در /root/backups/"
    if [[ $need_ssl -eq 1 ]]; then
        echo "  • صدور گواهی SSL با certbot --standalone (توقف لحظه‌ای Nginx)"
    fi
    if [[ "$svc_type" == "bot" ]]; then
        echo "  • نمایش دستورالعمل دقیق ویرایش .env و 00-main.conf (بدون دستکاری خودکار فایل‌های ربات)"
    else
        echo "  • ایجاد فایل Nginx (با هدرهای ضد جعل IP): $nginx_file"
        echo "  • ایجاد فایل Apache (با ProxyPreserveHost On): $apache_file"
        echo "  • تست سینتکس (با Rollback خودکار در صورت خطا) و ریلود Apache + Nginx"
    fi
    echo "  • دامنه‌های قدیمی دست‌نخورده و فعال باقی می‌مانند."
    echo ""

    if [[ $blockers -gt 0 ]]; then
        err "تعداد $blockers خطای مسدودکننده پیدا شد. لطفاً ابتدا موارد قرمز بالا را برطرف کنید و سپس دوباره اجرا نمایید."
        return 1
    fi

    if [[ $warnings -gt 0 ]]; then
        warn "تعداد $warnings هشدار وجود دارد (موارد زرد بالا را بررسی کنید)."
    fi

    read -rp "آیا گزارش بالا را تأیید می‌کنید و فاز ۲ (اجرا) شروع شود؟ (yes/NO): " confirm
    if [[ "$confirm" != "yes" ]]; then
        info "عملیات با درخواست شما لغو شد؛ هیچ تغییری روی سرور اعمال نشد."
        if [[ -n "$preset_svc" ]]; then
            return 2
        fi
        return 0
    fi

    # --------------------------------------------------------------------------
    # فاز ۲: اجرای امن تغییرات
    # --------------------------------------------------------------------------
    echo ""
    echo -e "${BOLD}==================================================${NC}"
    echo -e "${BOLD}  فاز ۲: اجرای تغییرات و راستی‌آزمایی${NC}"
    echo -e "${BOLD}==================================================${NC}"

    make_backup
    ensure_certbot_hooks

    if [[ $need_ssl -eq 1 ]]; then
        info "در حال توقف لحظه‌ای Nginx و صدور گواهی SSL..."
        cd "$FAOXIMA_DIR"
        docker compose stop nginx
        NGINX_STOPPED=1
        if certbot certonly --standalone -d "$domain"; then
            ok "گواهی SSL صادر شد."
        else
            err "صدور گواهی SSL ناموفق بود. در حال روشن کردن Nginx..."
            docker compose start nginx
            NGINX_STOPPED=0
            return 1
        fi
        docker compose start nginx
        NGINX_STOPPED=0
        ok "Nginx مجدداً روشن شد."
    fi

    if [[ "$svc_type" == "bot" ]]; then
        echo ""
        ok "فاز ۲ برای ربات کامل شد."
        echo -e "${YELLOW}=== اقدامات دستی مورد نیاز برای سوییچ ربات فاکسیما ===${NC}"
        echo "  1. در فایل /opt/faoxima/.env مقدار DOMAIN را به $domain تغییر دهید."
        echo "  2. در /opt/faoxima/nginx/conf.d/00-main.conf نام دامنه و مسیر گواهی را به /etc/letsencrypt/live/$domain/ تغییر دهید."
        echo "  3. دستور ریلود را بزنید: docker exec $NGINX_CONTAINER nginx -t && docker exec $NGINX_CONTAINER nginx -s reload"
        echo "  4. Webhook تلگرام (و کال‌بک درگاه پرداخت در صورت وجود) را روی https://$domain تنظیم کنید."
        printf '%s\n' "$domain" > "$LAST_DOMAIN_FILE"
        return 0
    fi

    cat <<EOF > "$nginx_file"
server {
    listen 80;
    server_name $domain;
    return 301 https://\$host\$request_uri;
}
server {
    listen 443 ssl;
    http2 on;
    server_name $domain;

    ssl_certificate /etc/letsencrypt/live/$domain/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$domain/privkey.pem;

    location / {
        proxy_pass http://172.17.0.1:8080;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header CF-Connecting-IP "";
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Port 443;
    }
}
EOF

    if [[ "$svc_type" == "sub" ]]; then
        cat <<EOF > "$apache_file"
<VirtualHost *:8080>
    ServerName $domain
    ProxyPreserveHost On
    ProxyPass / unix:$AGG_SOCKET|http://localhost/
    ProxyPassReverse / unix:$AGG_SOCKET|http://localhost/
    ErrorLog \${APACHE_LOG_DIR}/${svc_type}-${domain}-error.log
    CustomLog \${APACHE_LOG_DIR}/${svc_type}-${domain}-access.log combined
</VirtualHost>
EOF
    else
        cat <<EOF > "$apache_file"
<VirtualHost *:8080>
    ServerName $domain
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:8000/
    ProxyPassReverse / http://127.0.0.1:8000/
    ErrorLog \${APACHE_LOG_DIR}/${svc_type}-${domain}-error.log
    CustomLog \${APACHE_LOG_DIR}/${svc_type}-${domain}-access.log combined
</VirtualHost>
EOF
    fi

    a2ensite "$apache_name" >/dev/null

    if ! apache2ctl configtest >/dev/null 2>&1 || ! docker exec "$NGINX_CONTAINER" nginx -t >/dev/null 2>&1; then
        err "خطا در تست سینتکس! در حال بازگشت خودکار (Rollback)..."
        a2dissite "$apache_name" >/dev/null 2>&1 || true
        rm -f "$apache_file" "$nginx_file"
        return 1
    fi

    systemctl reload apache2
    docker exec "$NGINX_CONTAINER" nginx -s reload
    ok "Apache و Nginx بدون خطا ریلود شدند."

    local cert_subj
    cert_subj=$(openssl s_client -connect "$domain:443" -servername "$domain" </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null || true)
    if [[ "$cert_subj" == *"$domain"* ]]; then
        ok "گواهی زنده تأیید شد: $cert_subj"
    else
        warn "تأیید خودکار SSL انجام نشد؛ دستی در مرورگر چک کنید."
    fi

    printf '%s\n' "$domain" > "$LAST_DOMAIN_FILE"

    echo ""
    echo -e "${GREEN}=== پایان موفق: دامنه‌ی $domain به صورت موازی فعال شد ===${NC}"
    echo -e "${YELLOW}اقدامات دستی بعدی:${NC}"
    if [[ "$svc_type" == "sub" ]]; then
        echo "  1. کنسول ادمین: https://$domain/aggr-console"
        echo "  2. دامنه‌ی صدور لینک ساب را در پنل پاسارگارد / ربات به https://$domain تغییر دهید."
        echo "  3. دامنه‌ی قدیمی را تا روز انقضا حذف نکنید تا کاربران فعلی قطع نشوند."
    else
        echo "  1. داشبورد پنل: https://$domain/dashboard"
        echo "  2. اگر ربات با دامنه به پنل وصل است، آدرس آن را به https://$domain تغییر دهید."
    fi
}

# ==============================================================================
# عملیات ۲: حذف دامنه‌ی قدیمی (دو فازی)
# ==============================================================================
remove_domain() {
    echo ""
    info "دامنه‌های فعلی در Nginx:"
    grep -rn "server_name" "$NGINX_CONF_DIR"/ | grep -v "#" || true
    echo ""
    read -rp "نام دقیق دامنه‌ای که می‌خواهید حذف شود: " domain
    domain=$(echo "$domain" | xargs)
    validate_domain "$domain" || { err "فرمت دامنه نامعتبر است."; return 1; }

    echo ""
    echo -e "${BOLD}=== فاز ۱: گزارش فایل‌های شناسایی‌شده برای حذف ===${NC}"
    local nginx_matches=() apache_matches=()
    for f in "$NGINX_CONF_DIR"/*"$domain"*.conf; do [[ -e "$f" ]] && nginx_matches+=("$f"); done
    for f in "$APACHE_AVAIL"/*"$domain"*.conf; do [[ -e "$f" ]] && apache_matches+=("$f"); done

    if [[ ${#nginx_matches[@]} -eq 0 && ${#apache_matches[@]} -eq 0 ]]; then
        warn "فایل ماژولاری با نام $domain پیدا نشد."
        echo "  ↳ اگر این دامنه در فایل‌های قدیمی‌تر (مثل parsin.conf یا aggregator.conf) است، با دستور grep بررسی و دستی حذف کنید."
        return 0
    fi

    for f in "${nginx_matches[@]}"; do echo "  • حذف فایل Nginx:  $f"; done
    for f in "${apache_matches[@]}"; do echo "  • حذف فایل Apache: $f"; done
    [[ -d "/etc/letsencrypt/live/$domain" ]] && echo "  • گواهی Certbot موجود است (در صورت تمایل پس از حذف کانفیگ‌ها پرسیده می‌شود)."
    echo ""

    warn "مطمئن شوید کاربران دیگر به $domain وابسته نیستند (یا دامنه منقضی شده است)."
    read -rp "آیا حذف موارد بالا را تأیید می‌کنید؟ (yes/NO): " confirm
    [[ "$confirm" == "yes" ]] || { info "عملیات لغو شد؛ هیچ فایلی حذف نشد."; return 0; }

    make_backup
    for f in "${nginx_matches[@]}"; do rm -f "$f" && ok "حذف شد: $f"; done
    for f in "${apache_matches[@]}"; do
        a2dissite "$(basename "$f")" >/dev/null 2>&1 || true
        rm -f "$f" && ok "غیرفعال و حذف شد: $f"
    done

    apache2ctl configtest && systemctl reload apache2
    docker exec "$NGINX_CONTAINER" nginx -t && docker exec "$NGINX_CONTAINER" nginx -s reload
    ok "وب‌سرورها بدون خطا ریلود شدند."

    if [[ -d "/etc/letsencrypt/live/$domain" ]]; then
        read -rp "آیا گواهی SSL دامنه‌ی $domain هم از Certbot پاک شود؟ (y/N): " del_cert
        if [[ "$del_cert" =~ ^[Yy]$ ]]; then
            certbot delete --non-interactive --cert-name "$domain" || true
        fi
    fi
}

# ==============================================================================
# عملیات ۳: مشاهده‌ی لیست دامنه‌های فعال
# ==============================================================================
list_domains() {
    echo ""
    echo -e "${CYAN}=== دامنه‌های فعال در Nginx ===${NC}"
    grep -rn "server_name" "$NGINX_CONF_DIR"/ | grep -v "#" || true
    echo ""
    echo -e "${CYAN}=== VirtualHostهای فعال در Apache (پورت 8080) ===${NC}"
    apache2ctl -S 2>/dev/null | grep -E "8080|namevhost|alias" || true
}

# ==============================================================================
# عملیات ۴: بررسی و پاک‌سازی گواهی‌های SSL منقضی یا بی‌استفاده (دو فازی)
# ==============================================================================
cleanup_certs() {
    echo ""
    echo -e "${BOLD}==================================================${NC}"
    echo -e "${BOLD}  فاز ۱: بررسی وضعیت گواهی‌های SSL (بدون تغییر)${NC}"
    echo -e "${BOLD}==================================================${NC}"

    if [[ ! -d /etc/letsencrypt/live ]]; then
        info "هیچ گواهی Certbot روی سرور وجود ندارد."
        return 0
    fi

    local removable=()
    local cert_dir cert_name cert_file is_expired in_nginx

    for cert_dir in /etc/letsencrypt/live/*/; do
        [[ -d "$cert_dir" ]] || continue
        cert_name=$(basename "$cert_dir")
        cert_file="${cert_dir}fullchain.pem"
        [[ -f "$cert_file" ]] || continue

        is_expired=0
        if ! openssl x509 -checkend 0 -noout -in "$cert_file" >/dev/null 2>&1; then
            is_expired=1
        fi

        in_nginx=0
        if grep -rnq "/etc/letsencrypt/live/${cert_name}/" "$NGINX_CONF_DIR"/ 2>/dev/null; then
            in_nginx=1
        fi

        if [[ $is_expired -eq 0 && $in_nginx -eq 1 ]]; then
            ok "$cert_name → سالم و فعال در Nginx"
        elif [[ $is_expired -eq 1 && $in_nginx -eq 1 ]]; then
            warn "$cert_name → منقضی شده اما هنوز در Nginx استفاده می‌شود! (ابتدا با گزینه‌ی ۲ دامنه را حذف کنید)"
        elif [[ $is_expired -eq 1 && $in_nginx -eq 0 ]]; then
            err "$cert_name → منقضی و بدون استفاده در Nginx (آماده‌ی حذف)"
            removable+=("$cert_name")
        else
            warn "$cert_name → معتبر اما بدون استفاده در Nginx (آماده‌ی حذف)"
            removable+=("$cert_name")
        fi
    done

    echo ""
    if [[ ${#removable[@]} -eq 0 ]]; then
        ok "هیچ گواهی منقضی یا بی‌استفاده‌ای برای پاک‌سازی وجود ندارد."
        return 0
    fi

    echo -e "${BOLD}گواهی‌های قابل حذف از Certbot (برای جلوگیری از توقف بی‌مورد Nginx هنگام تمدید):${NC}"
    for c in "${removable[@]}"; do
        echo "  • $c"
    done
    echo ""

    read -rp "آیا گواهی‌های لیست بالا از Certbot حذف شوند؟ (yes/NO): " confirm
    if [[ "$confirm" != "yes" ]]; then
        info "عملیات لغو شد؛ هیچ گواهی حذف نشد."
        return 0
    fi

    for c in "${removable[@]}"; do
        if certbot delete --non-interactive --cert-name "$c"; then
            ok "گواهی $c با موفقیت از Certbot حذف شد."
        else
            err "حذف گواهی $c با خطا مواجه شد."
        fi
    done
}

# ==============================================================================
# اجرای مستقیم از طرف panel-manager.sh (بدون نمایش منو)
# ==============================================================================
if [[ "${1:-}" == "--add-sub" ]]; then
    rm -f "$LAST_DOMAIN_FILE"
    add_domain "sub"
    exit $?
fi

while true; do
    echo ""
    echo "=============================================="
    echo "   🌐 دستیار هوشمند و چندمرحله‌ای مدیریت دامنه"
    echo "=============================================="
    echo "  1) افزودن دامنه‌ی جدید (فاز ۱: بررسی ← تأیید ← فاز ۲: اجرا)"
    echo "  2) حذف دامنه‌ی قدیمی (فاز ۱: گزارش فایل‌ها ← تأیید ← فاز ۲: حذف)"
    echo "  3) مشاهده‌ی لیست دامنه‌های فعال"
    echo "  4) بررسی و پاک‌سازی گواهی‌های SSL منقضی یا بی‌استفاده"
    echo "  0) خروج"
    read -rp "انتخاب کنید [0-4]: " choice
    case "$choice" in
        1) add_domain ;;
        2) remove_domain ;;
        3) list_domains ;;
        4) cleanup_certs ;;
        0) exit 0 ;;
        *) warn "گزینه‌ی نامعتبر." ;;
    esac
done