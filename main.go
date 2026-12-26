package main

import (
	"crypto/md5"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	stdhtml "html"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata"
	"unicode"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

var (
	DB_PATH        = envOrDefault("SUB_AGG_DB_PATH", "/opt/sub_aggregator/aggregator.db")
	SANAEI_DB_PATH = envOrDefault("SANAEI_DB_PATH", "/etc/x-ui/x-ui.db")
	MYSQL_USER     = envOrDefault("MYSQL_USER", "Admin")
	MYSQL_PASS     = os.Getenv("MYSQL_PASS")
	MYSQL_DB       = envOrDefault("MYSQL_DB", "mirzaprobot")
	MYSQL_HOST     = envOrDefault("MYSQL_HOST", "127.0.0.1:3306")
	SANAEI_PORT    = envOrDefault("SANAEI_PORT", "2096")
	LISTEN_PORT    = envOrDefault("SUB_AGG_LISTEN_PORT", ":8443")

	PANEL_TYPE            = os.Getenv("PANEL_TYPE")
	PASARGUARD_PORT       = envOrDefault("PASARGUARD_PORT", "8000")
	PASARGUARD_SUB_PATH   = envOrDefault("PASARGUARD_SUB_PATH", "/sub/")
	PASARGUARD_SCHEME     = envOrDefault("PASARGUARD_SCHEME", "http")
	PASARGUARD_ADMIN_USER = os.Getenv("PASARGUARD_ADMIN_USER")
	PASARGUARD_ADMIN_PASS = os.Getenv("PASARGUARD_ADMIN_PASS")

	// 📌 پیکربندی Rate Limiter سراسری برای تماس‌های upstream به PasarGuard
	// (طبق همان الگوی envOrDefault موجود در پروژه)
	PASARGUARD_UPSTREAM_RATE_PER_SEC = envOrDefault("PASARGUARD_UPSTREAM_RATE_PER_SEC", "20")
	PASARGUARD_UPSTREAM_BURST        = envOrDefault("PASARGUARD_UPSTREAM_BURST", "40")

	// 📌 Rate Limiter و Semaphore مجزا برای مسیر داغ /sub (تا با
	// /info مصرف توکن مشترک را دوبرابر نکند؛ هر درخواست واقعی کاربر
	// می‌تواند هم /sub و هم /info را صدا بزند).
	PASARGUARD_SUB_RATE_PER_SEC   = envOrDefault("PASARGUARD_SUB_RATE_PER_SEC", "50")
	PASARGUARD_SUB_BURST          = envOrDefault("PASARGUARD_SUB_BURST", "100")
	PASARGUARD_SUB_MAX_CONCURRENT = envOrDefault("PASARGUARD_SUB_MAX_CONCURRENT", "100")

	// 📌 سقف اتصالات هم‌زمان SQLite (جلوگیری از باز شدن کانکشن نامحدود زیر بار)
	SUB_AGG_DB_MAX_OPEN_CONNS = envOrDefault("SUB_AGG_DB_MAX_OPEN_CONNS", "8")

	SUB_AGG_FETCH_DELAY_MS = envOrDefault("SUB_AGG_FETCH_DELAY_MS", "4000")

	BOT_INBOUND_FORMAT = envOrDefault("BOT_INBOUND_FORMAT", "plain")

	// 📌 منبع IP کلاینت برای فایروال: legacy (پیش‌فرض، سازگار با نصب‌های موجود) | cf | xff_last
	SUB_AGG_IP_SOURCE = envOrDefault("SUB_AGG_IP_SOURCE", "legacy")
	// 📌 کاراکترهای اضافه‌ی مجاز در توکن ساب (پیش‌فرض هیچ؛ مثلاً "." برای توکن‌های JWT-مانند)
	SUB_AGG_TOKEN_EXTRA_CHARS = os.Getenv("SUB_AGG_TOKEN_EXTRA_CHARS")
	// 📌 میزبان‌های اضافه‌ی مجاز برای CSRF کنسول (host[:port]، جداشده با کاما) — اختیاری
	SUB_AGG_ALLOWED_ORIGINS = os.Getenv("SUB_AGG_ALLOWED_ORIGINS")
)

// سقف اندازه‌ی بدنه‌ها (جلوگیری از OOM با پاسخ خراب/عظیم)
const (
	maxMotherLinkBody  = 8 << 20
	maxSubUpstreamBody = 8 << 20
	maxPGInfoBody      = 256 << 10
	maxPGAdminBody     = 1 << 20
	maxAdminFormBody   = 2 << 20
)

var errBodyTooLarge = fmt.Errorf("response body exceeds size limit")

// readLimited حداکثر max بایت می‌خواند؛ بیش از آن یا خطای I/O ← error (هرگز بدنه‌ی ناقص برنمی‌گرداند).
func readLimited(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errBodyTooLarge
	}
	return data, nil
}

// isValidSubToken ساختار توکن ساب پاسارگارد را پیش از هر ثبت‌وقایع/تماس upstream بررسی می‌کند:
// سگمنت اول ≤ ۵۱۲ نویسه از [A-Za-z0-9_-] به‌علاوه «.» (توکن‌های v3 پاسارگارد به شکل
// <base64url>.<امضا> هستند) و کاراکترهای SUB_AGG_TOKEN_EXTRA_CHARS؛ نقطه نباید اول/آخر سگمنت
// بیاید و «..» همیشه رد می‌شود. یک سگمنت دوم اختیاری (مثل client_type: clash، sing-box، links،
// info) تا ۳۲ نویسه از [A-Za-z0-9_-]. هر نویسه‌ی غیر ASCII (مثل نیم‌فاصله‌ی ناشی از
// کپی/پیست) رد می‌شود.
func isValidSubToken(token string) bool {
	if token == "" || len(token) > 512 || strings.Contains(token, "..") {
		return false
	}
	segs := strings.Split(token, "/")
	if len(segs) > 2 {
		return false
	}
	okChar := func(c byte, first bool) bool {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			return true
		}
		if !first {
			return false
		}
		if c == '.' {
			return true
		}
		return c > 32 && c < 127 && c != '/' && strings.IndexByte(SUB_AGG_TOKEN_EXTRA_CHARS, c) >= 0
	}
	for i, seg := range segs {
		if seg == "" || (i == 1 && len(seg) > 32) {
			return false
		}
		if seg[0] == '.' || seg[len(seg)-1] == '.' {
			return false
		}
		for j := 0; j < len(seg); j++ {
			if !okChar(seg[j], i == 0) {
				return false
			}
		}
	}
	return true
}

func detectPanelType() string {
	if PANEL_TYPE != "" {
		log.Printf("🧩 نوع پنل صریحاً از تنظیمات خوانده شد: %s", PANEL_TYPE)
		return PANEL_TYPE
	}

	if _, err := os.Stat(SANAEI_DB_PATH); err == nil {
		log.Printf("🔍 فایل %s پیدا شد → نوع پنل به‌صورت خودکار: xui", SANAEI_DB_PATH)
		return "xui"
	}

	probeURL := fmt.Sprintf("%s://127.0.0.1:%s/", PASARGUARD_SCHEME, PASARGUARD_PORT)
	client := &http.Client{Timeout: 2 * time.Second}
	if resp, err := client.Get(probeURL); err == nil {
		resp.Body.Close()
		log.Printf("🔍 پاسخی از پورت %s گرفته شد → نوع پنل به‌صورت خودکار: pasarguard", PASARGUARD_PORT)
		return "pasarguard"
	}

	log.Printf("⚠️  نتوانستم نوع پنل را خودکار تشخیص بدهم. پیش‌فرض xui در نظر گرفته می‌شود.")
	return "xui"
}

var (
	db      *sql.DB
	xuiDB   *sql.DB
	mysqlDB *sql.DB
	dbLock  sync.Mutex
)

func initDB() {
	_ = os.MkdirAll(filepath.Dir(DB_PATH), 0755)
	var err error

	// اتصال به دیتابیس با فعال‌سازی امکانات Performance ابری و WAL Mode
	db, err = sql.Open(
		"sqlite3",
		DB_PATH+
			"?_journal_mode=WAL"+
			"&_synchronous=NORMAL"+
			"&_busy_timeout=5000"+
			"&_temp_store=MEMORY",
	)

	if err != nil {
		log.Fatalf("Failed to open SQLite DB: %v", err)
	}

	// 📌 سقف اتصالات هم‌زمان — بدون این، زیر بار سنگین database/sql می‌تواند
	// کانکشن‌های نامحدودی به یک فایل SQLite باز کند. WAL چند Reader هم‌زمان
	// را اجازه می‌دهد، پس عدد خیلی کوچک بی‌مورد است؛ ولی باید محدود باشد.
	maxConns := parseInt(SUB_AGG_DB_MAX_OPEN_CONNS, 8)
	if maxConns <= 0 {
		maxConns = 8
	}
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)

	// sql.Open اتصال برقرار نمی‌کند؛ بدون Ping خطای دیتابیس تا اولین کوئری پنهان می‌ماند.
	if err := db.Ping(); err != nil {
		log.Fatalf("SQLite DB در دسترس نیست: %v", err)
	}

	// ============================================================
	// SQLite Performance / Concurrency PRAGMA
	// ============================================================
	pragmaQueries := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA synchronous=NORMAL;`,
		`PRAGMA busy_timeout=5000;`,
		`PRAGMA temp_store=MEMORY;`,
	}

	for _, pragma := range pragmaQueries {
		if _, err := db.Exec(pragma); err != nil {
			log.Printf("[SQLite] PRAGMA failed: %s -> %v", pragma, err)
		}
	}

	queries := []string{
		// ---- جداول اصلی سیستم شما ----
		`CREATE TABLE IF NOT EXISTS main_links (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			title TEXT,
			url TEXT,
			target_inbounds TEXT DEFAULT 'all',
			is_active INTEGER DEFAULT 1,
			last_updated TEXT DEFAULT '-',
			pool_name TEXT NOT NULL DEFAULT '',
			rotation_hours INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS category_schedules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			category_name TEXT,
			target_inbound TEXT,
			valid_from TEXT,
			valid_to TEXT
		);`,
		`CREATE TABLE IF NOT EXISTS admin_users (
			username TEXT PRIMARY KEY,
			password TEXT
		);`,
		`CREATE TABLE IF NOT EXISTS cached_configs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			link_id INTEGER DEFAULT 0,
			inbound_id TEXT,
			raw_config TEXT
		);`,

		// ---- جداول اختصاصی سیستم فایروال ----
		`CREATE TABLE IF NOT EXISTS firewall_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
		`INSERT OR IGNORE INTO firewall_settings (key, value) VALUES 
			('firewall_enabled', '1'),
			('suspicion_threshold', '3'),
			('max_devices_per_token', '5'),
			('reset_window_hours', '24'),
			('gc_interval_hours', '6'),
			('inactive_retention_days', '30'),
			('warning_fake_config', ''),
			('block_fake_config', '');`,
		`CREATE TABLE IF NOT EXISTS ip_tracking_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token TEXT NOT NULL,
			ip_address TEXT NOT NULL,
			os_type TEXT NOT NULL,
			first_seen INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_ip_tracking_token_seen ON ip_tracking_logs(token, first_seen);`,
		`CREATE INDEX IF NOT EXISTS idx_ip_tracking_first_seen ON ip_tracking_logs(first_seen);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_device ON ip_tracking_logs(token, ip_address, os_type);`,
		`CREATE TABLE IF NOT EXISTS token_status (
			token TEXT PRIMARY KEY,
			is_suspicious INTEGER NOT NULL DEFAULT 0,
			admin_warn_mode INTEGER NOT NULL DEFAULT 0,
			admin_burn_mode INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE INDEX IF NOT EXISTS idx_token_status_token ON token_status(token);`,

		// ---- جدول تنظیمات موتور Z (cycle_end) ----
		`CREATE TABLE IF NOT EXISTS cycle_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
		`INSERT OR IGNORE INTO cycle_settings (key, value) VALUES
			('shadow_mode', '0'),
			('cycle_days', '30'),
			('test_max_hours', '24'),
			('test_username_prefix', ''),
			('test_target_offset_days', '0'),
			('test_fallback_include_all', '1');`,
	}
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			log.Printf("DB Init Table Error: %v", err)
			if strings.HasPrefix(strings.TrimSpace(q), "CREATE TABLE") {
				log.Fatalf("ساخت جدول حیاتی ناموفق بود؛ سرویس بدون دیتابیس سالم ادامه نمی‌دهد.")
			}
		}
	}

	// 🛠️ BUG FIX & SAFE MIGRATION: Use int and ALTER TABLE to avoid losing any schema/data
	var linkIdCount int
	err = db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('cached_configs') WHERE name='link_id'").Scan(&linkIdCount)
	if err == nil && linkIdCount == 0 {
		log.Printf("[DBMigration] ساختار انبار قدیمی است. در حال بروزرسانی جدول کش به روش امن (ALTER TABLE)...")
		_, err = db.Exec("ALTER TABLE cached_configs ADD COLUMN link_id INTEGER DEFAULT 0")
		if err != nil {
			log.Printf("[DBMigration] ارور در اضافه کردن ستون: %v", err)
		} else {
			log.Printf("[DBMigration] ستون link_id با موفقیت به انبار اضافه شد.")
		}
	}

	migrateMainLinksPoolingSchema()
	migrateTokenStatusSchema()
	migrateIPTrackingLogsSchema()

	// 📌 ردیف‌های بدون فلگ و با last_active=0 (مثلاً حاصل نوشتن username بعد از GC) هرگز GC
	// نمی‌شدند؛ آن‌ها را «به‌فرزندی» می‌گیریم تا بعد از دوره‌ی نگهداری قابل پاک‌سازی باشند.
	if _, err := db.Exec(`UPDATE token_status SET last_active = strftime('%s','now') WHERE COALESCE(last_active, 0) = 0 AND is_suspicious = 0 AND admin_warn_mode = 0 AND admin_burn_mode = 0`); err != nil {
		log.Printf("[DBMigration] adopt orphan token_status rows failed: %v", err)
	}
	seedOrMigrateAdminPassword()
}

func migrateMainLinksPoolingSchema() {
	rows, err := db.Query("PRAGMA table_info(main_links)")
	if err != nil {
		log.Printf("[DBMigration] خواندن schema جدول main_links ناموفق بود: %v", err)
		return
	}
	defer rows.Close()

	existing := make(map[string]bool)
	for rows.Next() {
		var (
			cid      int
			name     string
			colType  string
			notNull  int
			defaultV sql.NullString
			primary  int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultV, &primary); err != nil {
			log.Printf("[DBMigration] خواندن ستون main_links ناموفق بود: %v", err)
			return
		}
		existing[name] = true
	}

	migrations := []struct {
		name string
		stmt string
	}{
		{
			name: "pool_name",
			stmt: "ALTER TABLE main_links ADD COLUMN pool_name TEXT NOT NULL DEFAULT ''",
		},
		{
			name: "rotation_hours",
			stmt: "ALTER TABLE main_links ADD COLUMN rotation_hours INTEGER NOT NULL DEFAULT 0",
		},
		{
			name: "cycle_end",
			stmt: "ALTER TABLE main_links ADD COLUMN cycle_end TEXT NOT NULL DEFAULT ''",
		},
	}

	for _, m := range migrations {
		if existing[m.name] {
			continue
		}
		if _, err := db.Exec(m.stmt); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
				continue
			}
			log.Printf("[DBMigration] افزودن ستون %s ناموفق بود: %v", m.name, err)
			continue
		}
		log.Printf("[DBMigration] ستون %s با موفقیت اضافه شد.", m.name)
	}
}

func migrateTokenStatusSchema() {
	rows, err := db.Query("PRAGMA table_info(token_status)")
	if err != nil {
		log.Printf("[DBMigration] خواندن schema جدول token_status ناموفق بود: %v", err)
		return
	}
	defer rows.Close()

	existing := make(map[string]bool)
	for rows.Next() {
		var (
			cid      int
			name     string
			colType  string
			notNull  int
			defaultV sql.NullString
			primary  int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultV, &primary); err != nil {
			log.Printf("[DBMigration] خواندن ستون token_status ناموفق بود: %v", err)
			return
		}
		existing[name] = true
	}

	migrations := []struct {
		name string
		stmt string
	}{
		{
			name: "username",
			stmt: "ALTER TABLE token_status ADD COLUMN username TEXT DEFAULT ''",
		},
		{
			name: "last_active",
			stmt: "ALTER TABLE token_status ADD COLUMN last_active INTEGER DEFAULT 0",
		},
	}

	for _, m := range migrations {
		if existing[m.name] {
			continue
		}
		if _, err := db.Exec(m.stmt); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
				continue
			}
			log.Printf("[DBMigration] افزودن ستون %s به token_status ناموفق بود: %v", m.name, err)
			continue
		}
		log.Printf("[DBMigration] ستون %s با موفقیت به token_status اضافه شد.", m.name)
	}
}

func migrateIPTrackingLogsSchema() {
	rows, err := db.Query("PRAGMA table_info(ip_tracking_logs)")
	if err != nil {
		log.Printf("[DBMigration] خواندن schema جدول ip_tracking_logs ناموفق بود: %v", err)
		return
	}
	defer rows.Close()

	existing := make(map[string]bool)
	for rows.Next() {
		var (
			cid      int
			name     string
			colType  string
			notNull  int
			defaultV sql.NullString
			primary  int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultV, &primary); err != nil {
			log.Printf("[DBMigration] خواندن ستون ip_tracking_logs ناموفق بود: %v", err)
			return
		}
		existing[name] = true
	}

	if existing["client_app"] {
		// 📌 ستون از قبل موجود است (نصب قبلی که این migration را قبلاً
		// با موفقیت اجرا کرده) — پرچم را true می‌کنیم.
		clientAppColumnAvailable.Store(true)
		return
	}

	if _, err := db.Exec("ALTER TABLE ip_tracking_logs ADD COLUMN client_app TEXT DEFAULT ''"); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
			clientAppColumnAvailable.Store(true)
			return
		}
		// 📌 مهم: اگر ALTER ناموفق بود (و علتش duplicate column نبود)،
		// پرچم روی false می‌ماند — هیچ کوئری‌ای که به client_app ارجاع
		// می‌دهد اجرا نخواهد شد. منطق اصلی فایروال کاملاً دست‌نخورده و
		// فعال باقی می‌ماند؛ فقط قابلیت تله‌متری client_app غیرفعال است.
		log.Printf("[DBMigration] افزودن ستون client_app به ip_tracking_logs ناموفق بود: %v", err)
		return
	}
	log.Printf("[DBMigration] ستون client_app با موفقیت به ip_tracking_logs اضافه شد.")
	clientAppColumnAvailable.Store(true)
}

func seedOrMigrateAdminPassword() {
	var count int
	_ = db.QueryRow("SELECT COUNT(*) FROM admin_users").Scan(&count)
	if count == 0 {
		hashed, err := bcrypt.GenerateFromPassword([]byte("admin"), bcrypt.DefaultCost)
		if err != nil {
			log.Fatalf("Failed to hash default password: %v", err)
		}
		_, _ = db.Exec("INSERT INTO admin_users (username, password) VALUES (?, ?)", "admin", string(hashed))
		log.Printf("⚠️  کاربر ادمین پیش‌فرض ساخته شد (admin/admin). فوراً از کنسول پسورد رو عوض کنید.")
		return
	}
	var username, pass string
	if err := db.QueryRow("SELECT username, password FROM admin_users LIMIT 1").Scan(&username, &pass); err == nil {
		if !strings.HasPrefix(pass, "$2a$") && !strings.HasPrefix(pass, "$2b$") && !strings.HasPrefix(pass, "$2y$") {
			hashed, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
			if err == nil {
				_, _ = db.Exec("UPDATE admin_users SET password = ? WHERE username = ?", string(hashed), username)
				log.Printf("🔐 پسورد ادمین قدیمی (plaintext) پیدا شد و به‌صورت خودکار هش شد.")
			}
		}
	}
}

func initXUIDB() {
	var err error
	xuiDB, err = sql.Open("sqlite3", fmt.Sprintf("file:%s?mode=ro&_journal_mode=WAL", SANAEI_DB_PATH))
	if err != nil {
		log.Printf("⚠️  اتصال read-only به x-ui.db برقرار نشد: %v (فیلتر per-inbound غیرفعال می‌ماند)", err)
		xuiDB = nil
		return
	}
	if err := xuiDB.Ping(); err != nil {
		log.Printf("⚠️  Ping به x-ui.db ناموفق بود: %v", err)
		xuiDB = nil
	}
}

type XUIRuntimeConfig struct {
	Path   string
	Port   string
	Domain string
}

var xuiConfigVal atomic.Value

func getXUIConfig() XUIRuntimeConfig {
	v := xuiConfigVal.Load()
	if v == nil {
		return XUIRuntimeConfig{Path: "/sub/", Port: SANAEI_PORT, Domain: ""}
	}
	return v.(XUIRuntimeConfig)
}

func loadXUIRuntimeConfig() {
	cfg := XUIRuntimeConfig{Path: "/sub/", Port: SANAEI_PORT, Domain: ""}
	if xuiDB != nil {
		rows, err := xuiDB.Query("SELECT key, value FROM settings WHERE key IN ('subPath', 'subPort', 'subDomain')")
		if err == nil {
			for rows.Next() {
				var k, v string
				if rows.Scan(&k, &v) == nil {
					if k == "subPath" && v != "" {
						if !strings.HasPrefix(v, "/") {
							v = "/" + v
						}
						if !strings.HasSuffix(v, "/") {
							v = v + "/"
						}
						cfg.Path = v
					}
					if k == "subPort" && v != "" {
						cfg.Port = v
					}
					if k == "subDomain" && v != "" {
						cfg.Domain = v
					}
				}
			}
			rows.Close()
		}
	}

	old := getXUIConfig()
	if old.Path != cfg.Path || old.Port != cfg.Port || old.Domain != cfg.Domain {
		log.Printf("🔄 تنظیمات ساب‌اسکریپشن x-ui: Path=%s Port=%s Domain=%s", cfg.Path, cfg.Port, cfg.Domain)
	}
	xuiConfigVal.Store(cfg)
}

func initMySQLDB() {
	dsn := fmt.Sprintf("%s:%s@tcp(%s)/%s?timeout=5s", MYSQL_USER, MYSQL_PASS, MYSQL_HOST, MYSQL_DB)
	var err error
	mysqlDB, err = sql.Open("mysql", dsn)
	if err != nil {
		log.Printf("⚠️  اتصال به MySQL برقرار نشد: %v (سینک ربات غیرفعال می‌ماند)", err)
		mysqlDB = nil
		return
	}
	mysqlDB.SetMaxOpenConns(3)
	mysqlDB.SetConnMaxLifetime(5 * time.Minute)
	mysqlDB.Ping()
}

func isInfoOrFakeConfig(line string) bool {
	if line == "" {
		return true
	}
	if strings.Contains(line, "@0.0.0.0:") || strings.Contains(line, "://0.0.0.0:") || strings.Contains(line, "server=0.0.0.0") {
		return true
	}
	decoded, _ := url.QueryUnescape(line)
	lower := strings.ToLower(decoded)
	strictBanners := []string{"آپدیت کنید", "آیدی کانال", "عضو شوید", "@mushak_vpn", "ssssssjjjjjjjjldkrbdhdb"}
	for _, banner := range strictBanners {
		if strings.Contains(lower, banner) {
			return true
		}
	}
	return false
}

// 📌 Pipeline: Canonical Architecture Functions

func looksLikeHTMLResponse(body []byte, contentType string) bool {
	ct := strings.ToLower(contentType)
	trimmed := strings.TrimSpace(string(body))
	return strings.Contains(ct, "text/html") ||
		strings.HasPrefix(trimmed, "<!doctype html") ||
		strings.HasPrefix(trimmed, "<html")
}

func containsValidSubscriptionURI(text string) bool {
	lines := strings.Split(text, "\n")
	validProtocols := []string{"vless://", "vmess://", "ss://", "trojan://", "tuic://", "hysteria2://", "hysteria://", "wireguard://", "wg://", "tg://", "socks://", "http://"}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		for _, proto := range validProtocols {
			if strings.HasPrefix(line, proto) {
				return true
			}
		}
	}
	return false
}

func isValidConfigLine(line string) bool {
	validProtocols := []string{"vless://", "vmess://", "ss://", "trojan://", "tuic://", "hysteria2://", "hysteria://", "wireguard://", "wg://", "tg://", "socks://", "http://"}
	for _, proto := range validProtocols {
		if strings.HasPrefix(line, proto) {
			return true
		}
	}
	return false
}

func normalizeSubscriptionText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
	}

	return strings.Join(out, "\n")
}

func decodeSubscriptionPayload(data string) (string, bool) {
	data = strings.TrimSpace(data)
	if data == "" {
		return "", false
	}

	var candidates []string
	candidates = append(candidates, data)

	if mod := len(data) % 4; mod != 0 {
		padded := data + strings.Repeat("=", 4-mod)
		candidates = append(candidates, padded)
	}

	for _, candidate := range candidates {
		decoded, err := base64.StdEncoding.DecodeString(candidate)
		if err != nil {
			continue
		}
		text := normalizeSubscriptionText(string(decoded))
		if containsValidSubscriptionURI(text) {
			return text, true
		}
	}

	return normalizeSubscriptionText(data), false
}

func copySubscriptionHeaders(dst, src http.Header) {
	for _, key := range []string{
		"Subscription-Userinfo",
		"Profile-Update-Interval",
		"Profile-Title",
		"Support-Url",
		"Profile-Web-Page-Url",
		"Announce",
		"Content-Disposition",
	} {
		values := src.Values(key)
		if len(values) == 0 {
			continue
		}
		dst.Del(key)
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func debugSubscriptionResponse(tag string, r *http.Request, resp *http.Response, body []byte) {
	if os.Getenv("SUB_AGG_DEBUG") != "1" {
		return
	}
	isBase64 := "false"
	if _, ok := decodeSubscriptionPayload(string(body)); ok {
		isBase64 = "true"
	}
	log.Printf(
		"[SUB-DEBUG][%s] UA=%q Status=%d Content-Type=%q BodyLen=%d Base64=%s",
		tag,
		r.Header.Get("User-Agent"),
		resp.StatusCode,
		resp.Header.Get("Content-Type"),
		len(body),
		isBase64,
	)
}

func getMD5Hash(text string) string {
	hasher := md5.New()
	hasher.Write([]byte(strings.TrimSpace(text)))
	return hex.EncodeToString(hasher.Sum(nil))
}

// 📌 Data Ingestion Layer: This acts as a dumb worker. It fetches everything every X minutes without executing rotation math.
var (
	fetchAndCacheMu      sync.Mutex
	fetchAndCacheRunning bool
	fetchAndCachePending bool
)

func fetchDelayDuration() time.Duration {
	delayMS, err := strconv.Atoi(strings.TrimSpace(SUB_AGG_FETCH_DELAY_MS))
	if err != nil {
		delayMS = 4000
	}
	if delayMS <= 0 {
		return 0
	}
	return time.Duration(delayMS) * time.Millisecond
}

func fetchAndCache() {
	fetchAndCacheMu.Lock()
	if fetchAndCacheRunning {
		fetchAndCachePending = true
		fetchAndCacheMu.Unlock()
		log.Printf("[CronFetch] یک اجرای قبلی هنوز در حال انجام است؛ درخواست در اجرای بعدی ادغام شد.")
		return
	}
	fetchAndCacheRunning = true
	fetchAndCachePending = false
	fetchAndCacheMu.Unlock()

	completed := false
	defer func() {
		if completed {
			return
		}
		fetchAndCacheMu.Lock()
		fetchAndCacheRunning = false
		fetchAndCacheMu.Unlock()
	}()

	for {
		fetchAndCacheOnce()

		fetchAndCacheMu.Lock()
		if fetchAndCachePending {
			fetchAndCachePending = false
			fetchAndCacheMu.Unlock()
			continue
		}
		fetchAndCacheRunning = false
		completed = true
		fetchAndCacheMu.Unlock()
		return
	}
}

func fetchAndCacheOnce() {
	type FetchItem struct {
		ID            int
		Title         string
		URL           string
		TargetInbound string
	}

	// ---- فاز ۱: خواندن لیست لینک‌ها — قفل فقط برای همین خواندن کوتاه ----
	dbLock.Lock()
	// لینک‌های Z‌دارِ منقضی‌شده هرگز تحویل داده نمی‌شوند؛ دیگر واکشی هم نمی‌شوند (۱ روز حاشیه).
	rows, err := db.Query("SELECT id, title, url, COALESCE(target_inbounds, 'all') FROM main_links WHERE COALESCE(is_active, 1) = 1 AND (COALESCE(cycle_end, '') = '' OR cycle_end >= ?)", civilDayString(civilDay(time.Now())-1))
	if err != nil {
		dbLock.Unlock()
		log.Printf("[CronFetch] DB Error: %v", err)
		return
	}
	var linksToFetch []FetchItem
	for rows.Next() {
		var item FetchItem
		if err := rows.Scan(&item.ID, &item.Title, &item.URL, &item.TargetInbound); err == nil {
			linksToFetch = append(linksToFetch, item)
		}
	}
	rows.Close()
	dbLock.Unlock()

	// ---- فاز ۲: واکشی HTTP از تمام لینک‌ها — کاملاً بدون قفل ----
	client := &http.Client{Timeout: 15 * time.Second}

	type ConfigItem struct {
		LinkID    int
		InboundID string
		Raw       string
	}
	var allFetchedConfigs []ConfigItem
	seenHashes := make(map[string]bool)
	successful := 0

	fetchDelay := fetchDelayDuration()
	for i, l := range linksToFetch {
		if i > 0 && fetchDelay > 0 {
			time.Sleep(fetchDelay)
		}
		req, reqErr := http.NewRequest("GET", strings.TrimSpace(l.URL), nil)
		if reqErr != nil {
			log.Printf("[CronFetch] URL نامعتبر برای '%s': %v", l.Title, reqErr)
			continue
		}

		// 🛡️ VPN CLIENT SPOOFING: جعل کردن درخواست به عنوان کلاینت V2rayNG برای استخراج کانفیگ خام از پنل‌های هوشمند
		req.Header.Set("User-Agent", "v2rayNG/1.8.12")
		// با عدم ارسال Accept هدرهای اضافی، دقیقاً مشابه رفتار کلاینت واقعی عمل می‌کنیم

		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[CronFetch] خطای اتصال به '%s': %v", l.Title, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			log.Printf("[CronFetch] لینک '%s' با کد %d پاسخ داد", l.Title, resp.StatusCode)
			resp.Body.Close()
			continue
		}

		bodyBytes, readErr := readLimited(resp.Body, maxMotherLinkBody)
		resp.Body.Close()
		if readErr != nil {
			log.Printf("[CronFetch] خطای خواندن پاسخ '%s': %v", l.Title, readErr)
			continue
		}

		payloadText, _ := decodeSubscriptionPayload(string(bodyBytes))
		lines := strings.Split(payloadText, "\n")

		for _, line := range lines {
			line = strings.TrimSpace(line)
			if !isValidConfigLine(line) || isInfoOrFakeConfig(line) {
				continue
			}
			// جلوگیری از اختلال هش‌های تکراری با اضافه کردن LinkID به امضای کش
			hashKey := strconv.Itoa(l.ID) + "_" + l.TargetInbound + "_" + getMD5Hash(line)
			if seenHashes[hashKey] {
				continue
			}
			seenHashes[hashKey] = true
			allFetchedConfigs = append(allFetchedConfigs, ConfigItem{LinkID: l.ID, InboundID: l.TargetInbound, Raw: line})
		}
		successful++
	}

	if len(allFetchedConfigs) == 0 && len(linksToFetch) > 0 {
		log.Printf("[CronFetch] هشدار: هیچ کانفیگ معتبری در این دوره واکشی نشد. کش قبلی حفظ می‌شود.")
		return
	}

	// ---- فاز ۳: نوشتن اتمیک در DB — قفل فقط برای همین فاز ----
	dbLock.Lock()
	defer dbLock.Unlock()

	tx, err := db.Begin()
	if err != nil {
		log.Printf("[CronFetch] DB Tx Error: %v", err)
		return
	}

	// 📌 DELETE اکنون داخل همان تراکنش INSERTهاست: یا هر دو با هم commit
	// می‌شوند یا هیچ‌کدام — دیگر پنجره‌ای برای «کش خالی بین DELETE و
	// commit» در صورت کرش پروسه وجود ندارد.
	if _, err := tx.Exec("DELETE FROM cached_configs"); err != nil {
		tx.Rollback()
		log.Printf("[CronFetch] خطا در پاکسازی کش قبلی: %v", err)
		return
	}

	stmt, err := tx.Prepare("INSERT INTO cached_configs (link_id, inbound_id, raw_config) VALUES (?, ?, ?)")
	if err != nil {
		tx.Rollback()
		log.Printf("[CronFetch] Prepare Error: %v", err)
		return
	}

	for _, cfg := range allFetchedConfigs {
		if _, err := stmt.Exec(cfg.LinkID, cfg.InboundID, cfg.Raw); err != nil {
			stmt.Close()
			tx.Rollback()
			log.Printf("[CronFetch] INSERT cached_configs Error: %v", err)
			return
		}
	}
	stmt.Close()

	if err := tx.Commit(); err != nil {
		log.Printf("[CronFetch] DB Commit Error: %v", err)
		return
	}

	log.Printf(
		"[CronFetch] کش به‌روزرسانی شد. %d/%d لینک فعال در انبار ذخیره شدند (%d کانفیگ کل).",
		successful,
		len(linksToFetch),
		len(allFetchedConfigs),
	)
}

func syncBotInbound() {
	if mysqlDB == nil {
		return
	}
	dbLock.Lock()
	rows, err := db.Query("SELECT category_name, target_inbound, valid_from, valid_to FROM category_schedules")
	if err != nil {
		dbLock.Unlock()
		return
	}
	type SchedItem struct{ Cat, Inb, VFrom, VTo string }
	var scheds []SchedItem
	for rows.Next() {
		var s SchedItem
		rows.Scan(&s.Cat, &s.Inb, &s.VFrom, &s.VTo)
		scheds = append(scheds, s)
	}
	rows.Close()
	dbLock.Unlock()

	today := time.Now().Format("2006-01-02")
	for _, s := range scheds {
		match := true
		if s.VFrom != "" && today < s.VFrom {
			match = false
		}
		if s.VTo != "" && today > s.VTo {
			match = false
		}
		if !match {
			continue
		}
		inboundValue := s.Inb
		if strings.EqualFold(BOT_INBOUND_FORMAT, "json_array") {
			inboundValue = fmt.Sprintf("[%s]", s.Inb)
		}
		_, err := mysqlDB.Exec("UPDATE product SET inbounds = ? WHERE category = ?", inboundValue, s.Cat)
		if err != nil {
			log.Printf("[SyncBot] خطا در به‌روزرسانی دسته '%s': %v", s.Cat, err)
		} else {
			log.Printf("[SyncBot] دسته '%s' → اینباند %s به‌روزرسانی شد", s.Cat, inboundValue)
		}
	}
}

func getBotCategories() []string {
	if mysqlDB == nil {
		return nil
	}
	rows, err := mysqlDB.Query(`SELECT DISTINCT category FROM product WHERE category IS NOT NULL AND category != ''`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var cats []string
	for rows.Next() {
		var c string
		if rows.Scan(&c) == nil {
			cats = append(cats, c)
		}
	}
	return cats
}

func getUserInboundID(subID string) int {
	if xuiDB == nil {
		return 1
	}
	var email string
	err := xuiDB.QueryRow("SELECT email FROM clients WHERE sub_id = ?", subID).Scan(&email)
	if err != nil || email == "" {
		return 1
	}
	var inboundID int
	err = xuiDB.QueryRow("SELECT inbound_id FROM client_traffics WHERE email = ?", email).Scan(&inboundID)
	if err != nil {
		return 1
	}
	return inboundID
}

// 📌 خواندن مستقیم و لوکال ایمیل/نام‌کاربری از x-ui.db (بدون هیچ تماس شبکه‌ای)
func getXUIUsername(subID string) string {
	if xuiDB == nil {
		return "-"
	}
	var email string
	if err := xuiDB.QueryRow("SELECT email FROM clients WHERE sub_id = ?", subID).Scan(&email); err != nil || email == "" {
		return "-"
	}
	return email
}

// 📌 Data Serving Layer: Evaluates dynamic load balancing on-the-fly when the user requests their configs
func getActiveLinkIDsForTargets(targets []string) []int {
	if len(targets) == 0 {
		return nil
	}

	placeholders := make([]string, len(targets))
	args := make([]interface{}, len(targets))
	for i, t := range targets {
		placeholders[i] = "?"
		args[i] = t
	}
	query := "SELECT id, COALESCE(pool_name, ''), COALESCE(rotation_hours, 0) FROM main_links WHERE COALESCE(is_active, 1) = 1 AND target_inbounds IN (" + strings.Join(placeholders, ",") + ")"

	rows, err := db.Query(query, args...)
	if err != nil {
		log.Printf("[DataServing] DB Query Error: %v", err)
		return nil
	}
	defer rows.Close()

	type linkMeta struct {
		ID           int
		RotationMins int
	}
	var standalone []int
	pools := make(map[string][]linkMeta)

	for rows.Next() {
		var id, rot int
		var pool string
		if err := rows.Scan(&id, &pool, &rot); err == nil {
			if pool == "" {
				standalone = append(standalone, id)
			} else {
				if rot <= 0 {
					rot = 1 // Fallback to 1 minute if user put 0
				}
				pools[pool] = append(pools[pool], linkMeta{ID: id, RotationMins: rot})
			}
		}
	}

	var activeIDs []int
	activeIDs = append(activeIDs, standalone...)

	currentUnixMinute := time.Now().Unix() / 60

	for _, poolLinks := range pools {
		sort.SliceStable(poolLinks, func(i, j int) bool {
			return poolLinks[i].ID < poolLinks[j].ID
		})

		maxRot := 1
		for _, l := range poolLinks {
			if l.RotationMins > maxRot {
				maxRot = l.RotationMins
			}
		}

		windowIndex := (currentUnixMinute / int64(maxRot)) % int64(len(poolLinks))
		selected := poolLinks[int(windowIndex)]
		activeIDs = append(activeIDs, selected.ID)
	}

	return activeIDs
}

func getCachedConfigsForActiveLinks(activeIDs []int) []string {
	if len(activeIDs) == 0 {
		return nil
	}

	placeholders := make([]string, len(activeIDs))
	args := make([]interface{}, len(activeIDs))
	for i, id := range activeIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	query := "SELECT raw_config FROM cached_configs WHERE link_id IN (" + strings.Join(placeholders, ",") + ")"

	rows, err := db.Query(query, args...)
	if err != nil {
		log.Printf("[DataServing] DB Query Error: %v", err)
		return nil
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var cfg string
		if rows.Scan(&cfg) == nil {
			out = append(out, cfg)
		}
	}
	return out
}

func getCachedConfigsForInbound(inboundID int) []string {
	targets := []string{strconv.Itoa(inboundID), "all"}
	activeIDs := getActiveLinkIDsForTargets(targets)
	return getCachedConfigsForActiveLinks(activeIDs)
}

func getCachedConfigsForGroups(groupIDs []int) []string {
	if len(groupIDs) == 0 {
		return getCachedConfigsForInbound(-1)
	}
	targets := make([]string, 0, len(groupIDs)+1)
	for _, id := range groupIDs {
		targets = append(targets, strconv.Itoa(id))
	}
	targets = append(targets, "all")
	activeIDs := getActiveLinkIDsForTargets(targets)
	return getCachedConfigsForActiveLinks(activeIDs)
}

func getCachedConfigsForDay(day int) []string {
	if day <= 0 {
		return getCachedConfigsForInbound(-1)
	}
	targets := []string{strconv.Itoa(day), "all"}
	activeIDs := getActiveLinkIDsForTargets(targets)
	return getCachedConfigsForActiveLinks(activeIDs)
}

// ============================================================
// 🗓️ موتور Z (cycle_end): انتخاب لینک «دوره‌ی قبلی/جدید» بر اساس تاریخ انقضای کاربر
//
// همه‌ی مقایسه‌ها بر پایه‌ی «تاریخ تقویم میلادی به وقت تهران» (عدد صحیح روز) انجام
// می‌شود؛ تقویم شمسی فقط برای روز خرید (cohort) و نمایش در UI استفاده می‌شود.
// لینک‌هایی که cycle_end ندارند دقیقاً با همان رفتار قدیمی (روز خرید + all) تحویل
// داده می‌شوند.
// ============================================================

var (
	cycleLocOnce sync.Once
	cycleLoc     *time.Location
)

// tehranLocation ساعت رسمی تهران را برمی‌گرداند (tzdata توکار برنامه است، پس به
// سیستم‌عامل وابسته نیست؛ در بدترین حالت منطقه‌ی ثابت +۳:۳۰ استفاده می‌شود).
func tehranLocation() *time.Location {
	cycleLocOnce.Do(func() {
		if loc, err := time.LoadLocation("Asia/Tehran"); err == nil {
			cycleLoc = loc
			return
		}
		cycleLoc = time.FixedZone("IRST", 3*3600+1800)
	})
	return cycleLoc
}

// civilDay شماره‌ی روزِ تقویم میلادی (به وقت تهران) از 1970-01-01 را برمی‌گرداند.
func civilDay(t time.Time) int {
	y, m, d := t.In(tehranLocation()).Date()
	return int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400)
}

func civilDayToTime(n int) time.Time {
	return time.Unix(int64(n)*86400, 0).UTC()
}

func civilDayString(n int) string {
	return civilDayToTime(n).Format("2006-01-02")
}

// parseCycleEnd رشته‌ی YYYY-MM-DD را به شماره‌ی روز تبدیل می‌کند.
func parseCycleEnd(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil || t.Year() < 2000 || t.Year() > 2100 {
		return 0, false
	}
	return int(t.Unix() / 86400), true
}

func jalaliOfCivilDay(n int) (int, int, int) {
	t := civilDayToTime(n)
	return gregorianToJalali(t.Year(), int(t.Month()), t.Day())
}

// jalaliDayFromTime روز شمسی (۱ تا ۳۱) یک لحظه را به وقت تهران برمی‌گرداند.
func jalaliDayFromTime(t time.Time) int {
	_, _, jd := jalaliOfCivilDay(civilDay(t))
	return jd
}

// jalaliDayOccurrence اولین روز میلادی (≥ startDay) را برمی‌گرداند که روز شمسی‌اش
// برابر targetJalaliDay باشد. اگر ماه کوتاه‌تر از آن روز باشد (مثلاً روز ۳۱ در یک
// ماه ۳۰ روزه)، آخرین روز همان ماه برگردانده می‌شود.
func jalaliDayOccurrence(startDay, targetJalaliDay int) int {
	for d := startDay; d < startDay+70; d++ {
		_, jm, jd := jalaliOfCivilDay(d)
		if jd == targetJalaliDay {
			return d
		}
		if targetJalaliDay > jd {
			if _, jm2, _ := jalaliOfCivilDay(d + 1); jm2 != jm {
				return d
			}
		}
	}
	return startDay
}

// parsePGTime زمان‌های پاسارگارد (RFC3339 با/بدون کسر ثانیه، یا بدون منطقه که UTC
// فرض می‌شود) را می‌خواند.
func parsePGTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseExpireRaw فیلد expire را می‌خواند: رشته‌ی زمان، یا عدد epoch؛ null/0 یعنی نامحدود.
func parseExpireRaw(raw json.RawMessage) (time.Time, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return time.Time{}, false
	}
	if strings.HasPrefix(s, "\"") {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return time.Time{}, false
		}
		return parsePGTime(str)
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		return time.Unix(int64(f), 0), true
	}
	return time.Time{}, false
}

// parseSecondsRaw فیلد on_hold_expire_duration (ثانیه) را به Duration تبدیل می‌کند.
func parseSecondsRaw(raw json.RawMessage) (time.Duration, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		return time.Duration(f * float64(time.Second)), true
	}
	return 0, false
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// ---------- تنظیمات موتور (جدول cycle_settings) ----------

type CycleSettings struct {
	ShadowMode           bool
	CycleDays            int
	TestMaxHours         int
	TestUsernamePrefix   string
	TestTargetOffsetDays int
	// TestFallbackIncludeAll: در fallback تست (روز هدف بدون لینک Z‌دار) لینک‌های بدون تاریخِ all هم داده شود؟
	TestFallbackIncludeAll bool
}

var (
	cycleSettingsMu      sync.RWMutex
	cycleSettingsCache   CycleSettings
	cycleSettingsExpires time.Time
)

func getCycleSettings() CycleSettings {
	now := time.Now()
	cycleSettingsMu.RLock()
	cached, expires := cycleSettingsCache, cycleSettingsExpires
	cycleSettingsMu.RUnlock()
	if now.Before(expires) {
		return cached
	}

	s := CycleSettings{CycleDays: 30, TestMaxHours: 24, TestFallbackIncludeAll: true}
	if db != nil {
		rows, err := db.Query("SELECT key, value FROM cycle_settings")
		if err != nil {
			log.Printf("[Cycle] خواندن cycle_settings ناموفق بود: %v", err)
		} else {
			for rows.Next() {
				var k, v string
				if err := rows.Scan(&k, &v); err != nil {
					continue
				}
				switch k {
				case "shadow_mode":
					s.ShadowMode = parseBool(v)
				case "cycle_days":
					s.CycleDays = parseInt(v, s.CycleDays)
				case "test_max_hours":
					s.TestMaxHours = parseInt(v, s.TestMaxHours)
				case "test_username_prefix":
					s.TestUsernamePrefix = strings.TrimSpace(v)
				case "test_target_offset_days":
					s.TestTargetOffsetDays = parseInt(v, s.TestTargetOffsetDays)
				case "test_fallback_include_all":
					s.TestFallbackIncludeAll = parseBool(v)
				}
			}
			rows.Close()
		}
	}
	if s.CycleDays <= 0 {
		s.CycleDays = 30
	}
	if s.TestMaxHours <= 0 {
		s.TestMaxHours = 24
	}
	if s.TestTargetOffsetDays < 0 || s.TestTargetOffsetDays > 7 {
		s.TestTargetOffsetDays = 0
	}

	cycleSettingsMu.Lock()
	cycleSettingsCache = s
	cycleSettingsExpires = now.Add(5 * time.Second)
	cycleSettingsMu.Unlock()
	return s
}

func invalidateCycleSettingsCache() {
	cycleSettingsMu.Lock()
	cycleSettingsExpires = time.Time{}
	cycleSettingsMu.Unlock()
}

// ---------- بارگذاری و انتخاب لینک‌ها ----------

type cycleLinkRec struct {
	ID           int
	Target       string
	Pool         string
	RotationMins int
	Z            int
	HasZ         bool
}

func loadCycleLinks(targets []string) []cycleLinkRec {
	seen := make(map[string]bool, len(targets))
	var uniq []string
	for _, t := range targets {
		if !seen[t] {
			seen[t] = true
			uniq = append(uniq, t)
		}
	}
	if len(uniq) == 0 {
		return nil
	}
	placeholders := make([]string, len(uniq))
	args := make([]interface{}, len(uniq))
	for i, t := range uniq {
		placeholders[i] = "?"
		args[i] = t
	}
	query := "SELECT id, COALESCE(target_inbounds,'all'), COALESCE(pool_name,''), COALESCE(rotation_hours,0), COALESCE(cycle_end,'') FROM main_links WHERE COALESCE(is_active, 1) = 1 AND target_inbounds IN (" + strings.Join(placeholders, ",") + ")"
	rows, err := db.Query(query, args...)
	if err != nil {
		log.Printf("[Cycle] DB Query Error: %v", err)
		return nil
	}
	defer rows.Close()

	var out []cycleLinkRec
	for rows.Next() {
		var rec cycleLinkRec
		var ce string
		if err := rows.Scan(&rec.ID, &rec.Target, &rec.Pool, &rec.RotationMins, &ce); err != nil {
			continue
		}
		rec.Z, rec.HasZ = parseCycleEnd(ce)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		log.Printf("[Cycle] خواندن لینک‌ها ناقص ماند: %v", err)
	}
	return out
}

// rotateCycleLinkIDs همان چرخش pool قدیمی را اعمال می‌کند: لینک‌های بدون pool همیشه،
// و از هر pool فقط یک لینک بر اساس پنجره‌ی زمانی.
func rotateCycleLinkIDs(links []cycleLinkRec) []int {
	if len(links) == 0 {
		return nil
	}
	var ids []int
	pools := make(map[string][]cycleLinkRec)
	for _, l := range links {
		if l.Pool == "" {
			ids = append(ids, l.ID)
			continue
		}
		if l.RotationMins <= 0 {
			l.RotationMins = 1
		}
		pools[l.Pool] = append(pools[l.Pool], l)
	}
	currentUnixMinute := time.Now().Unix() / 60
	for _, pool := range pools {
		sort.SliceStable(pool, func(i, j int) bool { return pool[i].ID < pool[j].ID })
		maxRot := 1
		for _, l := range pool {
			if l.RotationMins > maxRot {
				maxRot = l.RotationMins
			}
		}
		idx := (currentUnixMinute / int64(maxRot)) % int64(len(pool))
		ids = append(ids, pool[int(idx)].ID)
	}
	return ids
}

// pickNearestCycle از بین لینک‌های (زنده‌ی) دارای Z، آن Zای را انتخاب می‌کند که
// کمترین |E − Z| را دارد (در تساوی، Z کوچک‌تر). اگر expire نامحدود باشد، بزرگ‌ترین Z.
// همه‌ی لینک‌های هم‌Z برگردانده می‌شوند.
func pickNearestCycle(links []cycleLinkRec, hasE bool, eDay int) []cycleLinkRec {
	if len(links) == 0 {
		return nil
	}
	bestZ, bestDist := 0, 0
	found := false
	for _, l := range links {
		dist := -l.Z
		if hasE {
			dist = absInt(eDay - l.Z)
		}
		if !found || dist < bestDist || (dist == bestDist && l.Z < bestZ) {
			found, bestZ, bestDist = true, l.Z, dist
		}
	}
	var out []cycleLinkRec
	for _, l := range links {
		if l.Z == bestZ {
			out = append(out, l)
		}
	}
	return out
}

// pickTestCycle برای اکانت تست: زودترین Z در بازه‌ی [T, T+14] (جایگاه «در حال انقضا»)
// را انتخاب می‌کند؛ لینک «دوره‌ی جدید» (Z دورتر) هرگز انتخاب نمی‌شود.
func pickTestCycle(links []cycleLinkRec, tDay int) []cycleLinkRec {
	bestZ := 0
	found := false
	for _, l := range links {
		if l.Z < tDay || l.Z > tDay+14 {
			continue
		}
		if !found || l.Z < bestZ {
			found, bestZ = true, l.Z
		}
	}
	if !found {
		return nil
	}
	var out []cycleLinkRec
	for _, l := range links {
		if l.Z == bestZ {
			out = append(out, l)
		}
	}
	return out
}

// expireIsMalformed: expire «وجود دارد» (غیر null/خالی/صفر) ولی قابل parse نیست.
func expireIsMalformed(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == "0" || s == `""` {
		return false
	}
	_, ok := parseExpireRaw(raw)
	return !ok
}

// getLegacyUndatedAllConfigs: لینک‌های فعالِ all که cycle_end ندارند (رفتار قدیمی، بدون لینک‌های دوره‌ی جدید/منقضی).
func getLegacyUndatedAllConfigs() []string {
	var legacy []cycleLinkRec
	for _, l := range loadCycleLinks([]string{"all"}) {
		if !l.HasZ {
			legacy = append(legacy, l)
		}
	}
	return getCachedConfigsForActiveLinks(rotateCycleLinkIDs(legacy))
}

// computeCycleConfigs قلب موتور: کانفیگ‌های اضافه‌ی یک کاربر فعال را برمی‌گرداند.
func computeCycleConfigs(info *pasarGuardUserInfo, st CycleSettings, now time.Time) []string {
	// اطلاعات کاربر در دسترس نیست، created_at نامعتبر است، یا expire «وجود دارد ولی
	// نامعتبر» است: هویت/اعتبار کاربر نامعلوم است ← فقط لینک‌های all بدون تاریخ (هرگز
	// لینک‌های دوره‌ی جدید/منقضی).
	if info == nil || expireIsMalformed(info.Expire) {
		return getLegacyUndatedAllConfigs()
	}
	created, ok := parsePGTime(info.CreatedAt)
	if !ok {
		return getLegacyUndatedAllConfigs()
	}

	today := civilDay(now)
	createdDay := civilDay(created)
	cohortStr := strconv.Itoa(jalaliDayFromTime(created))

	expire, hasExpire := parseExpireRaw(info.Expire)
	onHoldDur, hasOnHold := parseSecondsRaw(info.OnHoldExpireDuration)

	var duration time.Duration
	durKnown := false
	if hasExpire {
		duration, durKnown = expire.Sub(created), true
	} else if hasOnHold {
		duration, durKnown = onHoldDur, true
	}

	isTest := false
	if durKnown {
		isTest = duration >= 0 && duration <= time.Duration(st.TestMaxHours)*time.Hour
	} else if st.TestUsernamePrefix != "" &&
		strings.HasPrefix(strings.ToLower(info.Username), strings.ToLower(st.TestUsernamePrefix)) {
		isTest = true
	}

	// ---------- اکانت تست: فقط مختص روز صدور (به وقت تهران) ----------
	if isTest {
		if today > createdDay {
			return nil // مرز نیمه‌شب تهران
		}
		tDay := createdDay + st.TestTargetOffsetDays
		_, _, tJalali := jalaliOfCivilDay(tDay)
		targetStr := strconv.Itoa(tJalali)

		links := loadCycleLinks([]string{targetStr, "all"})
		var targetZ, legacy []cycleLinkRec
		hasAnyZ := false
		for _, l := range links {
			if l.Target == targetStr && l.HasZ {
				hasAnyZ = true
				if l.Z >= today {
					targetZ = append(targetZ, l)
				}
				continue
			}
			if l.HasZ {
				continue // لینک Z‌دارِ all هرگز به تست داده نمی‌شود
			}
			// fallback: فقط لینک‌های بدون تاریخِ «روز هدف»، و all فقط اگر تنظیم اجازه دهد.
			if l.Target == targetStr || (l.Target == "all" && st.TestFallbackIncludeAll) {
				legacy = append(legacy, l)
			}
		}
		if hasAnyZ {
			return getCachedConfigsForActiveLinks(rotateCycleLinkIDs(pickTestCycle(targetZ, tDay)))
		}
		// روز هدف هنوز لینک Z‌دار ندارد: رفتار قدیمی (فقط لینک‌های بدون تاریخ).
		return getCachedConfigsForActiveLinks(rotateCycleLinkIDs(legacy))
	}

	// ---------- کاربر عادی ----------
	if hasExpire && today > civilDay(expire) {
		return nil // تاریخ انقضا گذشته است
	}
	hasE := false
	eDay := 0
	if hasExpire {
		hasE, eDay = true, civilDay(expire)
	} else if hasOnHold {
		base := now
		if created.After(now) {
			base = created
		}
		hasE, eDay = true, civilDay(base.Add(onHoldDur))
	}

	links := loadCycleLinks([]string{cohortStr, "all"})
	var legacy, dayZ, allZ []cycleLinkRec
	for _, l := range links {
		switch {
		case !l.HasZ:
			legacy = append(legacy, l)
		case l.Z < today:
			// لینک منقضی‌شده: هرگز تحویل داده نمی‌شود.
		case l.Target == "all":
			allZ = append(allZ, l)
		default:
			dayZ = append(dayZ, l)
		}
	}
	ids := rotateCycleLinkIDs(legacy)
	ids = append(ids, rotateCycleLinkIDs(pickNearestCycle(dayZ, hasE, eDay))...)
	ids = append(ids, rotateCycleLinkIDs(pickNearestCycle(allZ, hasE, eDay))...)
	return getCachedConfigsForActiveLinks(ids)
}

var cycleShadowLastLog atomic.Int64

// getExtraConfigsForUser نقطه‌ی ورود هندلر ساب پاسارگارد است. legacyDay همان روز خرید
// قدیمی (jalaliDayOfPurchase) است که فقط در shadow_mode برای مقایسه استفاده می‌شود.
func getExtraConfigsForUser(info *pasarGuardUserInfo, active bool, legacyDay int) []string {
	if !active {
		return nil
	}
	st := getCycleSettings()
	now := time.Now()
	if !st.ShadowMode {
		return computeCycleConfigs(info, st, now)
	}
	legacy := getCachedConfigsForDay(legacyDay)
	next := computeCycleConfigs(info, st, now)
	a := append([]string(nil), legacy...)
	b := append([]string(nil), next...)
	sort.Strings(a)
	sort.Strings(b)
	same := len(a) == len(b)
	for i := 0; same && i < len(a); i++ {
		same = a[i] == b[i]
	}
	if !same {
		if last := cycleShadowLastLog.Load(); now.Unix()-last >= 10 && cycleShadowLastLog.CompareAndSwap(last, now.Unix()) {
			log.Printf("[CycleShadow] تفاوت موتور جدید با رفتار قدیمی: قدیمی=%d جدید=%d", len(a), len(b))
		}
	}
	return legacy
}

// ---------- کمک‌تابع‌های کنسول ادمین ----------

type cycleDefault struct {
	Prev string `json:"prev"`
	Next string `json:"next"`
}

// buildCycleDefaultsJSON برای هر روز شمسی (۱ تا ۳۱) تاریخ پیش‌فرض پایان «دوره‌ی قبلی»
// (اولین وقوع آن روز از امروز) و «دوره‌ی جدید» (قبلی + cycle_days) را می‌سازد.
func buildCycleDefaultsJSON(today, cycleDays int) template.JS {
	m := make(map[string]cycleDefault, 31)
	for d := 1; d <= 31; d++ {
		prev := jalaliDayOccurrence(today, d)
		m[strconv.Itoa(d)] = cycleDefault{Prev: civilDayString(prev), Next: civilDayString(prev + cycleDays)}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return template.JS("{}")
	}
	return template.JS(string(b))
}

// normalizeCycleEndInput تاریخ پایان دوره‌ی ارسال‌شده از فرم را اعتبارسنجی/نرمال می‌کند.
// اگر خالی بود و جایگاه prev/next انتخاب شده بود، مقدار خودکار محاسبه می‌شود.
func normalizeCycleEndInput(rawEnd, slot, inbounds string) (string, error) {
	rawEnd = strings.TrimSpace(rawEnd)
	slot = strings.TrimSpace(slot)
	if rawEnd != "" {
		n, ok := parseCycleEnd(rawEnd)
		if !ok {
			return "", fmt.Errorf("تاریخ پایان دوره نامعتبر است (فرمت YYYY-MM-DD)")
		}
		return civilDayString(n), nil
	}
	if slot != "prev" && slot != "next" {
		return "", nil
	}
	day, err := strconv.Atoi(inbounds)
	if err != nil || day < 1 || day > 31 {
		return "", fmt.Errorf("برای محاسبه‌ی خودکار تاریخ پایان باید یک روز (۱ تا ۳۱) انتخاب شود؛ برای لینک عمومی تاریخ را دستی وارد کنید")
	}
	prev := jalaliDayOccurrence(civilDay(time.Now()), day)
	if slot == "next" {
		return civilDayString(prev + getCycleSettings().CycleDays), nil
	}
	return civilDayString(prev), nil
}

// annotateCycleGroup برچسب «قبلی/جدید/منقضی» را برای لینک‌های یک گروه محاسبه می‌کند و
// در صورت کمبود پوشش، یک هشدار برمی‌گرداند.
func annotateCycleGroup(rows []LinkRow, today int, warnEligible bool) string {
	liveSet := make(map[int]bool)
	hasAnyZ := false
	for i := range rows {
		if z, ok := parseCycleEnd(rows[i].CycleEnd); ok {
			hasAnyZ = true
			if z >= today && rows[i].Active {
				liveSet[z] = true
			}
		}
	}
	var liveZ []int
	for z := range liveSet {
		liveZ = append(liveZ, z)
	}
	sort.Ints(liveZ)
	for i := range rows {
		if strings.TrimSpace(rows[i].CycleEnd) == "" {
			continue
		}
		z, ok := parseCycleEnd(rows[i].CycleEnd)
		if !ok {
			rows[i].CycleBadge, rows[i].CycleBadgeClass = "نامعتبر", "bg-danger"
			continue
		}
		jy, jm, jd := jalaliOfCivilDay(z)
		rows[i].CycleEndJalali = fmt.Sprintf("%d/%02d/%02d", jy, jm, jd)
		switch {
		case z < today:
			rows[i].CycleBadge, rows[i].CycleBadgeClass = "منقضی", "bg-secondary"
		case len(liveZ) > 0 && z == liveZ[0]:
			rows[i].CycleBadge, rows[i].CycleBadgeClass = "قبلی (در حال انقضا)", "bg-warning text-dark"
		default:
			rows[i].CycleBadge, rows[i].CycleBadgeClass = "جدید", "bg-success"
		}
	}
	if warnEligible && hasAnyZ && len(liveZ) < 2 {
		return "کمتر از دو دوره‌ی زنده — خطر قطعی"
	}
	return ""
}

func normalizeURIPath(v string) string {
	if v == "" {
		return "/"
	}
	if !strings.HasPrefix(v, "/") {
		v = "/" + v
	}
	if !strings.HasSuffix(v, "/") {
		v = v + "/"
	}
	return v
}

type pasarGuardUserInfo struct {
	GroupIDs  []int  `json:"group_ids"`
	CreatedAt string `json:"created_at"`
	Status    string `json:"status"`
	Username  string `json:"username"`
	// 📌 فیلدهای موتور Z: عمداً RawMessage هستند تا یک نوع غیرمنتظره (null، رشته،
	// عدد) هرگز کل decode پاسخ /info را خراب نکند.
	Expire               json.RawMessage `json:"expire"`
	OnHoldExpireDuration json.RawMessage `json:"on_hold_expire_duration"`
}

// 📌 کش TTL برای اطلاعات کاربر PasarGuard. از نسخه‌ی قبلی حفظ شده،
// فقط یک فیلد state و persistedValue برای پشتیبانی از مدل چهار-حالته
// (VALID/NO_USERNAME/INVALID_TOKEN/TRANSIENT) اضافه شده — بدون تغییر رفتار
// مسیر اصلی سرو ساب‌اسکریپشن (handleSubPasarGuard).
type cachedUserInfo struct {
	info  *pasarGuardUserInfo
	state pgUserState
	// persistedValue آخرین مقداری است که با موفقیت در DB نوشته شده (یا "" اگر
	// هنوز هیچ‌وقت نوشته نشده)؛ برای جلوگیری از نوشتن تکراری DB به‌ازای
	// نتیجه‌ی یکسان در هر بار تازه‌سازی کش استفاده می‌شود.
	persistedValue string
	expiresAt      time.Time
	// staleUntil: تا این زمان، info معتبر قبلی در خطای موقت upstream قابل استفاده است.
	staleUntil time.Time
}

var (
	pgUserInfoCache     = make(map[string]cachedUserInfo)
	pgUserInfoCacheLock sync.RWMutex
)

// تابع واکشی اطلاعات با بررسی کش — امضای بیرونی حفظ شده تا مسیر
// handleSubPasarGuard بدون تغییر باقی بماند. اکنون داخلاً از
// resolvePasarGuardUser (چهار-حالته، پشت Circuit Breaker/Rate Limiter/
// Single-Flight) استفاده می‌کند.
func getPasarGuardUserInfoCached(token string) *pasarGuardUserInfo {
	return resolvePasarGuardUser(token).Info
}

// 📌 خواندن read-only از کش، بدون هیچ فراخوانی شبکه‌ای (برای مسیرهای رندر مثل پنل ادمین)
func getPasarGuardUserInfoIfCached(token string) *pasarGuardUserInfo {
	pgUserInfoCacheLock.RLock()
	defer pgUserInfoCacheLock.RUnlock()
	cached, exists := pgUserInfoCache[token]
	if !exists {
		return nil
	}
	return cached.info
}

// Garbage Collector: پاکسازی رم از دیتاهای قدیمی هر ۳۰ ثانیه
// purgeUserInfoCache ورودی‌هایی را حذف می‌کند که هم TTL عادی و هم مهلت stale‌شان تمام شده.
func purgeUserInfoCache(now time.Time) {
	pgUserInfoCacheLock.Lock()
	for token, cached := range pgUserInfoCache {
		if now.After(cached.expiresAt) && now.After(cached.staleUntil) {
			delete(pgUserInfoCache, token)
		}
	}
	pgUserInfoCacheLock.Unlock()
}

func startUserInfoCacheGC() {
	for {
		time.Sleep(30 * time.Second)
		purgeUserInfoCache(time.Now())
	}
}

// fetchPasarGuardUserInfo امضای قبلی را حفظ می‌کند (سازگاری با فراخوانی‌های
// موجود)؛ اکنون فقط یک wrapper نازک روی نسخه‌ی طبقه‌بندی‌شده است.
func fetchPasarGuardUserInfo(token string) *pasarGuardUserInfo {
	_, info, _ := fetchPasarGuardUserInfoClassified(token)
	return info
}

// fetchPasarGuardUserInfoClassified تنها جایی است که واقعاً به شبکه تماس
// می‌گیرد. نتیجه را از طریق classifyPasarGuardOutcome (تعریف‌شده در
// firewall.go) به یکی از چهار حالت صریح تبدیل می‌کند — این تنها محل
// تفسیر خطا/وضعیت HTTP در کل پروژه است.
// سومین مقدار بازگشتی (infra) مشخص می‌کند که آیا نتیجه یک شکست زیرساختی واقعی
// (شبکه/timeout/5xx/خطای I/O) است؛ فقط همین‌ها باید به circuit breaker گزارش شوند.
func fetchPasarGuardUserInfoClassified(token string) (pgUserState, *pasarGuardUserInfo, bool) {
	url := fmt.Sprintf("%s://127.0.0.1:%s%s%s/info", PASARGUARD_SCHEME, PASARGUARD_PORT, PASARGUARD_SUB_PATH, token)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		state, info := classifyPasarGuardOutcome(0, err, nil)
		return state, info, true
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		state, info := classifyPasarGuardOutcome(resp.StatusCode, nil, nil)
		return state, info, isPgUpstreamInfraFailure(nil, resp.StatusCode)
	}
	body, rerr := readLimited(resp.Body, maxPGInfoBody)
	if rerr != nil {
		// بدنه ناقص (I/O) = مشکل زیرساختی؛ بدنه‌ی بیش‌ازحد بزرگ = پاسخ مبهم، نه شکست زیرساخت.
		if rerr == errBodyTooLarge {
			logThrottled(&pgInfoOversizeLastLog, time.Minute, "[PasarGuard] پاسخ /info بزرگ‌تر از سقف %d بایت است؛ upstream یا مسیر /info را بررسی کنید.", maxPGInfoBody)
		}
		return pgUserStateTransient, nil, rerr != errBodyTooLarge
	}
	var info pasarGuardUserInfo
	if err := json.Unmarshal(body, &info); err != nil {
		// JSON بدشکل با وجود 200 → یک شکست مبهم upstream است، نه توکن نامعتبر.
		state, ret := classifyPasarGuardOutcome(resp.StatusCode, nil, nil)
		return state, ret, false
	}
	state, ret := classifyPasarGuardOutcome(resp.StatusCode, nil, &info)
	return state, ret, false
}

func gregorianToJalali(gy, gm, gd int) (int, int, int) {
	gDaysInMonth := []int{0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}
	var jy int
	if gy > 1600 {
		jy = 979
		gy -= 1600
	} else {
		jy = 0
		gy -= 621
	}
	var gy2 int
	if gm > 2 {
		gy2 = gy + 1
	} else {
		gy2 = gy
	}
	days := (365 * gy) + ((gy2 + 3) / 4) - ((gy2 + 99) / 100) + ((gy2 + 399) / 400) - 80 + gd + gDaysInMonth[gm-1]
	jy += 33 * (days / 12053)
	days %= 12053
	jy += 4 * (days / 1461)
	days %= 1461
	if days > 365 {
		jy += (days - 1) / 365
		days = (days - 1) % 365
	}
	var jm, jd int
	if days < 186 {
		jm = 1 + days/31
		jd = 1 + (days % 31)
	} else {
		jm = 7 + (days-186)/30
		jd = 1 + ((days - 186) % 30)
	}
	return jy, jm, jd
}

func jalaliDayOfPurchase(createdAt string) int {
	if createdAt == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		t, err = time.Parse("2006-01-02T15:04:05", createdAt)
		if err != nil {
			return 0
		}
	}
	_, _, jd := gregorianToJalali(t.Year(), int(t.Month()), t.Day())
	return jd
}

func injectExtraIntoPasarGuardHTML(htmlStr string, extraConfigs []string) string {
	if len(extraConfigs) == 0 {
		return htmlStr
	}
	marker := "<button\n                    class=\"copy-all-button\""
	idx := strings.Index(htmlStr, marker)
	if idx == -1 {
		return htmlStr
	}
	var sb strings.Builder
	for _, cfg := range extraConfigs {
		escAttr := stdhtml.EscapeString(cfg)
		escJS := strings.ReplaceAll(cfg, "\\", "\\\\")
		escJS = strings.ReplaceAll(escJS, "'", "\\'")
		sb.WriteString(`<div class="link-item">`)
		sb.WriteString(`<input type="text" class="link-input" value="`)
		sb.WriteString(escAttr)
		sb.WriteString(`" readonly />`)
		sb.WriteString(`<button class="copy-button" onclick="copyLink('`)
		sb.WriteString(escJS)
		sb.WriteString(`', this)">Copy</button>`)
		sb.WriteString(`<button class="qr-button" data-link="`)
		sb.WriteString(escAttr)
		sb.WriteString(`">QR Code</button>`)
		sb.WriteString(`</div>`)
	}
	return htmlStr[:idx] + sb.String() + htmlStr[idx:]
}

// 📌 Pipeline: PasarGuard Sub Handler
func handleSubPasarGuard(w http.ResponseWriter, r *http.Request, token string) {
	setNoCacheHeaders(w)
	if token == "" {
		http.NotFound(w, r)
		return
	}

	// ============================================================
	// 🛡️ Firewall Hook
	// MUST run before contacting PasarGuard upstream.
	// ============================================================
	firewallDecision := FirewallCheck(r, token)
	if !firewallDecision.Allow {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		blockConfig := strings.TrimSpace(firewallDecision.BlockConfig)
		if blockConfig == "" {
			blockConfig = "SUBSCRIPTION_BLOCKED"
		}
		_, _ = w.Write([]byte(blockConfig))
		return
	}

	upstreamURL := fmt.Sprintf("%s://127.0.0.1:%s%s%s", PASARGUARD_SCHEME, PASARGUARD_PORT, PASARGUARD_SUB_PATH, token)
	client := &http.Client{Timeout: 8 * time.Second}
	// 📌 خطای NewRequest دیگر نادیده گرفته نمی‌شود: این یک باگ مستقل بود
	// (nil-pointer panic روی حلقه‌ی کپی هدر در ادامه) — کاملاً مجزا از
	// موضوع Circuit Breaker، چون این خط قبل از هر تعاملی با breaker اجرا می‌شود.
	req, err := http.NewRequestWithContext(r.Context(), "GET", upstreamURL, nil)
	if err != nil {
		log.Printf("[PasarGuard] ساخت درخواست upstream ناموفق بود: %v", err)
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}

	wantsHTML := strings.Contains(r.Header.Get("Accept"), "text/html") || r.URL.Query().Get("html") == "1"

	for k, v := range r.Header {
		if strings.ToLower(k) == "accept-encoding" {
			continue
		}
		req.Header[k] = v
	}
	req.Header.Set("Accept-Encoding", "identity")

	// 🛡️ USER-AGENT PASSTHROUGH & SPOOFING
	clientUA := r.Header.Get("User-Agent")
	if strings.TrimSpace(clientUA) == "" {
		clientUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	}
	req.Header.Set("User-Agent", clientUA)

	if !wantsHTML {
		req.Header.Set("Accept", "text/plain, application/octet-stream;q=0.9, */*;q=0.1")
	}

	// ============================================================
	// 🛡️ محافظت مسیر داغ /sub: Circuit Breaker مشترک با /info + Rate
	// Limiter مجزا + Semaphore هم‌زمانی. هر سه رد شدن دقیقاً همان پاسخ
	// موجود «Subscription upstream error» را برمی‌گردانند — یعنی رفتار
	// قابل‌مشاهده برای کلاینت نهایی نسبت به قبل تغییری نکرده، فقط سریع‌تر
	// fail می‌شویم وقتی از قبل می‌دانیم upstream ناسالم/پرفشار است.
	// ============================================================
	if !pgCircuitBreaker.Allow() {
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}
	// 📌 Exception-Safe Ownership Cleanup: از همین‌جا به بعد، اگر تابع از
	// هر مسیری (return عادی یا یک panic پیش‌بینی‌نشده در آینده) خارج شود
	// بدون این‌که RecordResult واقعی صدا زده باشد، این defer به‌طور خودکار
	// "حق تماس" گرفته‌شده از Allow() را آزاد می‌کند — جلوی قفل‌شدن ابدی
	// Half-Open را می‌گیرد، حتی اگر کد آینده یک panic جدید معرفی کند.
	consumed := false
	defer func() {
		if !consumed {
			pgCircuitBreaker.ReleaseWithoutResult()
		}
	}()

	if !pgSubRateLimiter.Allow() {
		// رد شدن محلی است، نه شکست upstream؛ defer بالا "حق تماس" را آزاد می‌کند.
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}
	select {
	case pgSubConcurrency <- struct{}{}:
		defer func() { <-pgSubConcurrency }()
	default:
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}

	resp, err := client.Do(req)
	if err != nil {
		if r.Context().Err() != nil {
			// کلاینت قطع کرده؛ شکست upstream نیست (defer بالا حق تماس breaker را آزاد می‌کند).
			return
		}
		pgCircuitBreaker.RecordResult(false)
		consumed = true
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}
	// 📌 فقط خطای شبکه یا 5xx شکست زیرساختی محسوب می‌شود؛ هر status code
	// دیگر (شامل 4xx که می‌تواند معنای معتبر کسب‌وکاری داشته باشد) upstream
	// را سالم می‌داند — رفتار پاس‌شدن پاسخ به کاربر نهایی (چند خط پایین‌تر) دست‌نخورده می‌ماند.
	pgCircuitBreaker.RecordResult(!isPgUpstreamInfraFailure(nil, resp.StatusCode))
	consumed = true
	defer resp.Body.Close()

	bodyBytes, readErr := readLimited(resp.Body, maxSubUpstreamBody)
	if readErr != nil {
		// هرگز بدنه‌ی ناقص/بیش‌ازحد بزرگ به‌عنوان ساب کامل تحویل داده نمی‌شود.
		log.Printf("[PasarGuard] خواندن پاسخ upstream ناموفق/بیش‌ازحد: %v", readErr)
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}
	debugSubscriptionResponse("PasarGuard", r, resp, bodyBytes)

	if resp.StatusCode != 200 {
		ct := resp.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/json"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(resp.StatusCode)
		w.Write(bodyBytes)
		return
	}

	// 📌 استفاده از تابع کش شده به جای فراخوانی مستقیم
	userInfo := getPasarGuardUserInfoCached(token)
	var purchaseDay int
	userIsActive := true

	if userInfo != nil {
		purchaseDay = jalaliDayOfPurchase(userInfo.CreatedAt)
		statusLower := strings.ToLower(strings.TrimSpace(userInfo.Status))
		if statusLower == "expired" || statusLower == "disabled" || statusLower == "limited" {
			userIsActive = false
		}
	}

	// 📌 موتور Z: انتخاب لینک‌های اضافه بر اساس روز خرید + تاریخ انقضا (cycle_end)
	extraConfigs := getExtraConfigsForUser(userInfo, userIsActive, purchaseDay)

	var warningCfg string
	if firewallDecision.AdminWarn {
		warningCfg = strings.TrimSpace(firewallDecision.WarningConfig)
	}

	htmlExtraConfigs := extraConfigs
	if warningCfg != "" {
		htmlExtraConfigs = append([]string{warningCfg}, extraConfigs...)
	}

	ct := resp.Header.Get("Content-Type")
	isHTML := looksLikeHTMLResponse(bodyBytes, ct)

	if isHTML {
		if ct == "" {
			ct = "text/html; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(resp.StatusCode)
		w.Write([]byte(injectExtraIntoPasarGuardHTML(string(bodyBytes), htmlExtraConfigs)))
		return
	}

	payloadText, wasBase64 := decodeSubscriptionPayload(string(bodyBytes))

	var configs []string
	if payloadText != "" {
		configs = strings.Split(payloadText, "\n")
	}

	configs = append(configs, extraConfigs...)
	if warningCfg != "" {
		configs = append([]string{warningCfg}, configs...)
	}

	finalPayload := normalizeSubscriptionText(strings.Join(configs, "\n"))

	copySubscriptionHeaders(w.Header(), resp.Header)

	if wasBase64 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		encodedFinal := base64.StdEncoding.EncodeToString([]byte(finalPayload))
		w.Write([]byte(encodedFinal))
	} else {
		if ct == "" {
			ct = "text/plain; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(resp.StatusCode)
		w.Write([]byte(finalPayload))
	}
}

type pgGroupSimple struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

var (
	pgTokenCache   string
	pgTokenExpires time.Time
	pgTokenLock    sync.Mutex
)

func getPasarGuardAdminToken(forceRefresh bool) string {
	if PASARGUARD_ADMIN_USER == "" || PASARGUARD_ADMIN_PASS == "" {
		return ""
	}

	pgTokenLock.Lock()
	if !forceRefresh && pgTokenCache != "" && time.Now().Before(pgTokenExpires) {
		cached := pgTokenCache
		pgTokenLock.Unlock()
		return cached
	}
	pgTokenLock.Unlock()

	// 📌 به‌جای نگه‌داشتن pgTokenLock در طول کل تماس شبکه‌ای (که چند
	// درخواست هم‌زمان را بی‌دلیل تا ۵ ثانیه سریالایز می‌کرد)، از
	// Single-Flight موجود استفاده می‌کنیم: حداکثر یک تماس واقعی upstream
	// هم‌زمان برای گرفتن توکن ادمین در جریان است.
	v, err := pgAdminTokenSF.Do("pg-admin-token", func() (interface{}, error) {
		// Double-checked locking: شاید leader قبلی همین الان توکن را تازه کرده باشد.
		pgTokenLock.Lock()
		if pgTokenCache != "" && time.Now().Before(pgTokenExpires) {
			cached := pgTokenCache
			pgTokenLock.Unlock()
			return cached, nil
		}
		pgTokenLock.Unlock()

		form := url.Values{}
		form.Set("username", PASARGUARD_ADMIN_USER)
		form.Set("password", PASARGUARD_ADMIN_PASS)

		loginURL := fmt.Sprintf("%s://127.0.0.1:%s/api/admin/token", PASARGUARD_SCHEME, PASARGUARD_PORT)
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.PostForm(loginURL, form)
		if err != nil {
			return "", nil
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", nil
		}
		body, rerr := readLimited(resp.Body, maxPGAdminBody)
		if rerr != nil {
			return "", nil
		}
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
			return "", nil
		}

		pgTokenLock.Lock()
		pgTokenCache = tok.AccessToken
		pgTokenExpires = time.Now().Add(20 * time.Hour)
		pgTokenLock.Unlock()

		return tok.AccessToken, nil
	})
	if err != nil {
		return ""
	}
	token, ok := v.(string)
	if !ok {
		return ""
	}
	return token
}

func getPasarGuardGroups() []pgGroupSimple {
	token := getPasarGuardAdminToken(false)
	if token == "" {
		return nil
	}

	fetch := func(tok string) (*http.Response, error) {
		groupsURL := fmt.Sprintf("%s://127.0.0.1:%s/api/groups/simple?all=true", PASARGUARD_SCHEME, PASARGUARD_PORT)
		req, _ := http.NewRequest("GET", groupsURL, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		client := &http.Client{Timeout: 5 * time.Second}
		return client.Do(req)
	}

	resp, err := fetch(token)
	if err != nil {
		return nil
	}
	if resp.StatusCode == 401 {
		resp.Body.Close()
		token = getPasarGuardAdminToken(true)
		if token == "" {
			return nil
		}
		resp, err = fetch(token)
		if err != nil {
			return nil
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}

	body, rerr := readLimited(resp.Body, maxPGAdminBody)
	if rerr != nil {
		return nil
	}
	var parsed struct {
		Groups []pgGroupSimple `json:"groups"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil
	}
	return parsed.Groups
}

func checkBasicAuth(w http.ResponseWriter, r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return false
	}
	var dbUser, dbHash string
	err := db.QueryRow("SELECT username, password FROM admin_users LIMIT 1").Scan(&dbUser, &dbHash)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(dbUser)) == 1
	passOK := bcrypt.CompareHashAndPassword([]byte(dbHash), []byte(pass)) == nil
	if userOK && passOK {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
	return false
}

func basicAuthUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	if !checkBasicAuth(w, r) {
		return "", false
	}
	user, _, _ := r.BasicAuth()
	return user, true
}

type LinkRow struct {
	ID              int
	Title           string
	URL             string
	Inbounds        string
	PoolName        string
	RotationHours   int
	Active          bool
	Updated         string
	CycleEnd        string
	CycleEndJalali  string
	CycleBadge      string
	CycleBadgeClass string
}

type LinkGroup struct {
	Label     string
	Links     []LinkRow
	CycleWarn string
}

type SchedRow struct {
	ID        int
	Category  string
	Inbound   string
	ValidFrom string
	ValidTo   string
}

// 🛡️ Struct های مربوط به پنل Firewall
type FirewallSuspiciousRow struct {
	Token       string
	Suspicious  bool
	AdminWarn   bool
	AdminBurn   bool
	DeviceCount int
	Username    string
}

type FirewallConsoleData struct {
	Settings     FirewallSettings
	Suspicious   []FirewallSuspiciousRow
	CurrentPage  int
	TotalPages   int
	TotalRecords int
	SearchQuery  string
	HasPrevPage  bool
	HasNextPage  bool
	PrevPage     int
	NextPage     int
}

type ConsoleData struct {
	Username          string
	Groups            []LinkGroup
	Scheds            []SchedRow
	Categories        []string
	IsPasarGuard      bool
	PGGroups          []pgGroupSimple
	PanelLabel        string
	DayOptions        []int
	Firewall          FirewallConsoleData // 🛡️ اضافه شدن فایروال به Data
	CycleDefaultsJSON template.JS
}

// 🛡️ توابع Helper پنل فایروال
func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

const firewallDashboardPageSize = 50
const firewallSearchMaxLen = 200
const firewallCountCacheTTL = 5 * time.Second
const firewallCountCacheLimit = 200
const firewallMaxPage = 100000

// 📌 کش کوتاه‌مدت COUNT(*) — چون این کوئری با هر جست‌وجوی متفاوت هزینه‌ی
// جداگانه دارد، و زیر یک burst بازدید پنل ادمین می‌تواند تکراری/پرهزینه شود.
type firewallCountCacheItem struct {
	Count  int
	Expire time.Time
}

var firewallCountCacheMu sync.RWMutex
var firewallCountCache = make(map[string]firewallCountCacheItem)

func getSuspiciousCount(searchPattern string) int {
	now := time.Now()
	firewallCountCacheMu.RLock()
	item, ok := firewallCountCache[searchPattern]
	firewallCountCacheMu.RUnlock()
	if ok && now.Before(item.Expire) {
		return item.Count
	}

	// 📌 Single-Flight: اگر ۵۰ ادمین هم‌زمان دقیقاً همین جست‌وجو را وقتی
	// کش تازه منقضی شده انجام دهند، فقط یک COUNT(*) واقعی روی SQLite
	// اجرا می‌شود، نه ۵۰ کوئری هم‌زمان.
	v, err := firewallCountSF.Do(searchPattern, func() (interface{}, error) {
		refreshNow := time.Now()

		// Double-checked locking: شاید leader قبلی همین الان کش را پر کرده باشد.
		firewallCountCacheMu.RLock()
		if item, ok := firewallCountCache[searchPattern]; ok && refreshNow.Before(item.Expire) {
			firewallCountCacheMu.RUnlock()
			return item.Count, nil
		}
		firewallCountCacheMu.RUnlock()

		var count int
		if db != nil {
			_ = db.QueryRow(`
				SELECT COUNT(*) FROM token_status
				WHERE is_suspicious = 1 AND (token LIKE ? OR COALESCE(username,'') LIKE ?)
			`, searchPattern, searchPattern).Scan(&count)
		}

		firewallCountCacheMu.Lock()
		if len(firewallCountCache) >= firewallCountCacheLimit {
			sampledEvict(firewallCountCache, func(v firewallCountCacheItem) time.Time { return v.Expire })
		}
		firewallCountCache[searchPattern] = firewallCountCacheItem{Count: count, Expire: refreshNow.Add(firewallCountCacheTTL)}
		firewallCountCacheMu.Unlock()

		return count, nil
	})
	if err != nil {
		return 0
	}
	count, ok2 := v.(int)
	if !ok2 {
		return 0
	}
	return count
}

// getSuspiciousFirewallTokens صفحه‌بندی‌شده و قابل‌جست‌وجو است: حداکثر
// firewallDashboardPageSize ردیف در هر بار، هرگز کل جدول را یک‌جا در
// حافظه نمی‌خواند. ورودی‌ها (طول جست‌وجو، شماره صفحه) قبل از ساخت کوئری
// نرمال‌سازی/محدود می‌شوند تا از مقادیر پاتولوژیک جلوگیری شود.
func getSuspiciousFirewallTokens(searchQuery string, page int) FirewallConsoleData {
	result := FirewallConsoleData{CurrentPage: 1, TotalPages: 1}

	searchQuery = strings.TrimSpace(searchQuery)
	if len(searchQuery) > firewallSearchMaxLen {
		searchQuery = searchQuery[:firewallSearchMaxLen]
	}
	result.SearchQuery = searchQuery

	if page < 1 {
		page = 1
	}
	if page > firewallMaxPage {
		page = firewallMaxPage
	}

	if db == nil {
		return result
	}

	pattern := "%" + searchQuery + "%"
	totalRecords := getSuspiciousCount(pattern)
	result.TotalRecords = totalRecords

	totalPages := 1
	if totalRecords > 0 {
		totalPages = (totalRecords + firewallDashboardPageSize - 1) / firewallDashboardPageSize
	}
	if page > totalPages {
		page = totalPages
	}
	result.CurrentPage = page
	result.TotalPages = totalPages
	offset := (page - 1) * firewallDashboardPageSize

	rows, err := db.Query(`
		SELECT 
			t.token, 
			t.is_suspicious, 
			t.admin_warn_mode, 
			t.admin_burn_mode, 
			COUNT(l.id),
			COALESCE(t.username, '')
		FROM token_status t
		LEFT JOIN ip_tracking_logs l ON t.token = l.token
		WHERE t.is_suspicious = 1 AND (t.token LIKE ? OR COALESCE(t.username,'') LIKE ?)
		GROUP BY t.token
		ORDER BY t.token ASC
		LIMIT ? OFFSET ?
	`, pattern, pattern, firewallDashboardPageSize, offset)
	if err != nil {
		log.Printf("[FirewallConsole] suspicious query failed: %v", err)
		return result
	}
	defer rows.Close()

	isPG := strings.EqualFold(PANEL_TYPE, "pasarguard")
	var suspicious []FirewallSuspiciousRow

	for rows.Next() {
		var token, savedUsername string
		var isSuspiciousFlag, warn, burn, deviceCount int

		if err := rows.Scan(&token, &isSuspiciousFlag, &warn, &burn, &deviceCount, &savedUsername); err != nil {
			continue
		}

		username := "-"
		if isPG {
			// 📌 Persistent Memoization: هرگز در مسیر رندر تماس شبکه‌ای زده نمی‌شود.
			// مقدار ذخیره‌شده در DB می‌تواند یک نام‌کاربری واقعی، یکی از دو
			// سنتینل حالت قطعی (بدون نام / نامعتبر)، یا خالی (هنوز lookup نشده) باشد.
			savedUsername = strings.TrimSpace(savedUsername)
			switch savedUsername {
			case "":
				username = "LAZY_LOAD"
			case pgSentinelNoUsername:
				username = "بدون نام‌کاربری"
			case pgSentinelInvalid:
				username = "❌ نامعتبر"
			default:
				username = savedUsername
			}
		} else {
			// x-ui: کوئری local روی xuiDB، بدون هیچ فراخوانی شبکه‌ای
			username = getXUIUsername(token)
		}

		suspicious = append(suspicious, FirewallSuspiciousRow{
			Token:       token,
			Suspicious:  isSuspiciousFlag != 0,
			AdminWarn:   warn != 0,
			AdminBurn:   burn != 0,
			DeviceCount: deviceCount,
			Username:    username,
		})
	}

	result.Suspicious = suspicious
	result.HasPrevPage = page > 1
	result.HasNextPage = page < totalPages
	if result.HasPrevPage {
		result.PrevPage = page - 1
	}
	if result.HasNextPage {
		result.NextPage = page + 1
	}
	return result
}

const consoleTmpl = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<title>کنسول Go Sub-Aggregator</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.rtl.min.css">
<link rel="stylesheet" href="https://unpkg.com/persian-datepicker@1.2.0/dist/css/persian-datepicker.min.css"/>
<script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
<script src="https://unpkg.com/persian-date@1.1.0/dist/persian-date.min.js"></script>
<script src="https://unpkg.com/persian-datepicker@1.2.0/dist/js/persian-datepicker.min.js"></script>
<style>
body { background-color: #f8f9fa; font-family: Tahoma, sans-serif; }
.card { border-radius: 12px; }
.pdate-input { background-color: #fff !important; cursor: pointer; }
</style>
</head>
<body class="container py-4">
<div class="d-flex justify-content-between align-items-center mb-4">
<h2>⚡ کنسول هوشمند Go Sub-Aggregator</h2>
<div>
<button class="btn btn-outline-dark btn-sm me-2" data-bs-toggle="modal" data-bs-target="#changeAuthModal">🔑 تغییر اطلاعات ورود</button>
<span class="badge bg-secondary me-2">پنل: {{.PanelLabel}}</span>
<span class="badge bg-dark">کاربر: {{.Username}}</span>
</div>
</div>

<!-- ============================================================
     FIREWALL SETTINGS
     ============================================================ -->
<div class="card p-4 mb-4 shadow-sm border-start border-4 border-danger" id="firewall">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <div>
            <h4 class="mb-1">🛡️ Firewall & Anti-Sharing IDS</h4>
            <small class="text-muted">
                کنترل اتصال، تشخیص دستگاه‌های جدید و مدیریت توکن‌های مشکوک
            </small>
        </div>
        {{if .Firewall.Settings.Enabled}}
            <span class="badge bg-success fs-6">فعال</span>
        {{else}}
            <span class="badge bg-secondary fs-6">خاموش</span>
        {{end}}
    </div>
    <form method="post" action="/aggr-console/firewall/settings" class="row g-3">
        <div class="col-md-3">
            <label class="form-label">وضعیت فایروال</label>
            <select name="firewall_enabled" class="form-select">
                {{if .Firewall.Settings.Enabled}}
                    <option value="1" selected>روشن</option>
                    <option value="0">خاموش</option>
                {{else}}
                    <option value="1">روشن</option>
                    <option value="0" selected>خاموش</option>
                {{end}}
            </select>
        </div>
        <div class="col-md-3">
            <label class="form-label">آستانه مشکوک بودن</label>
            <input type="number" name="suspicion_threshold" class="form-control" min="1" value="{{.Firewall.Settings.SuspicionThreshold}}" required>
        </div>
        <div class="col-md-3">
            <label class="form-label">سقف دستگاه</label>
            <input type="number" name="max_devices_per_token" class="form-control" min="2" value="{{.Firewall.Settings.MaxDevices}}" required>
            <small class="text-muted">باید بیشتر از آستانه مشکوک بودن باشد.</small>
        </div>
        <div class="col-md-3">
            <label class="form-label">بازه اعتبار اتصال (ساعت)</label>
            <input type="number" name="reset_window_hours" class="form-control" min="1" value="{{.Firewall.Settings.ResetWindowHours}}" required>
        </div>
        <div class="col-md-3">
            <label class="form-label">فاصله GC (ساعت)</label>
            <input type="number" name="gc_interval_hours" class="form-control" min="1" value="{{.Firewall.Settings.GCIntervalHours}}" required>
        </div>
        <div class="col-md-3">
            <label class="form-label">مدت زمان نگهداری توکن‌های غیرفعال (روز)</label>
            <input type="number" name="inactive_retention_days" class="form-control" min="1" value="{{.Firewall.Settings.InactiveRetentionDays}}" required>
        </div>
        <div class="col-md-6"></div>
        <div class="col-md-6">
            <label class="form-label">⚠️ کانفیگ هشدار مشکوک</label>
            <textarea name="warning_fake_config" class="form-control" rows="4" placeholder="کانفیگ نمایشی هشدار...">{{.Firewall.Settings.WarningFakeConfig}}</textarea>
        </div>
        <div class="col-md-6">
            <label class="form-label">🚫 کانفیگ انسداد کامل</label>
            <textarea name="block_fake_config" class="form-control" rows="4" placeholder="کانفیگ نمایشی هنگام Block...">{{.Firewall.Settings.BlockFakeConfig}}</textarea>
        </div>
        <div class="col-12 text-end">
            <button type="submit" class="btn btn-danger px-4">💾 ذخیره تنظیمات Firewall</button>
        </div>
    </form>
</div>

<!-- ============================================================
     SUSPICIOUS TOKENS DASHBOARD
     ============================================================ -->
<div class="card p-4 mb-4 shadow-sm border-start border-4 border-warning">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <div>
            <h4 class="mb-1">🚨 توکن‌های مشکوک</h4>
            <small class="text-muted">مدیریت فوری Warning و Burn بدون Reload صفحه</small>
        </div>
        <span class="badge bg-warning text-dark" id="firewall-count-badge">{{.Firewall.TotalRecords}} مورد</span>
    </div>
    <form method="get" action="/aggr-console#firewall" class="row g-2 mb-3">
        <div class="col-md-6">
            <input type="text" name="search" class="form-control" placeholder="جستجو بر اساس Token یا نام‌کاربری..." value="{{.Firewall.SearchQuery}}" maxlength="200">
        </div>
        <div class="col-md-2">
            <button type="submit" class="btn btn-outline-primary w-100">🔍 جستجو</button>
        </div>
        {{if .Firewall.SearchQuery}}
        <div class="col-md-2">
            <a href="/aggr-console#firewall" class="btn btn-outline-secondary w-100">پاک کردن</a>
        </div>
        {{end}}
    </form>
    <div id="firewall-alert" class="alert d-none" role="alert"></div>
    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead>
                <tr>
                    <th>#</th>
                    <th>Token</th>
                    <th>نام کاربری</th>
                    <th>دستگاه‌ها</th>
                    <th>وضعیت</th>
                    <th>عملیات</th>
                </tr>
            </thead>
            <tbody>
            {{range $i, $row := .Firewall.Suspicious}}
                <tr id="firewall-row-{{$i}}">
                    <td><strong>{{$i | printf "%d"}}</strong></td>
                    <td><code style="word-break:break-all;">{{$row.Token}}</code></td>
                    <td>
                        {{if eq $row.Username "LAZY_LOAD"}}
                            <span class="lazy-fetch text-muted" data-token="{{$row.Token}}">در حال واکشی...</span>
                        {{else}}
                            <span class="badge bg-light text-dark border">{{$row.Username}}</span>
                        {{end}}
                    </td>
                    <td><span class="badge bg-secondary">{{$row.DeviceCount}}</span></td>
                    <td class="firewall-status-cell">
                        {{if $row.AdminBurn}}
                            <span class="badge bg-danger">🔥 Burn</span>
                        {{else if $row.AdminWarn}}
                            <span class="badge bg-warning text-dark">⚠️ Warning</span>
                        {{else}}
                            <span class="badge bg-warning text-dark">🚨 مشکوک</span>
                        {{end}}
                    </td>
                    <td>
                        <div class="btn-group" role="group">
                            <button type="button" class="btn btn-sm btn-outline-info" onclick="firewallShowHistory('{{js $row.Token}}')">🔍 جزئیات</button>
                            <button type="button" class="btn btn-sm btn-outline-warning" onclick="firewallWarn('{{js $row.Token}}', {{$i}})">⚠️ هشدار</button>
                            <button type="button" class="btn btn-sm btn-outline-danger" onclick="firewallBurn('{{js $row.Token}}', {{$i}})">🔥 قطع کامل</button>
                            <button type="button" class="btn btn-sm btn-outline-secondary" onclick="firewallReset('{{js $row.Token}}', {{$i}})">♻️ بازنشانی</button>
                        </div>
                    </td>
                </tr>
            {{else}}
                <tr>
                    <td colspan="6" class="text-center text-muted py-4">✅ فعلاً توکن مشکوکی ثبت نشده است.</td>
                </tr>
            {{end}}
            </tbody>
        </table>
    </div>
    {{if gt .Firewall.TotalPages 1}}
    <nav class="mt-3">
        <ul class="pagination pagination-sm justify-content-center mb-0">
            {{if .Firewall.HasPrevPage}}
                <li class="page-item"><a class="page-link" href="/aggr-console?page={{.Firewall.PrevPage}}&search={{.Firewall.SearchQuery}}#firewall">قبلی</a></li>
            {{else}}
                <li class="page-item disabled"><span class="page-link">قبلی</span></li>
            {{end}}
            <li class="page-item disabled"><span class="page-link">صفحه {{.Firewall.CurrentPage}} از {{.Firewall.TotalPages}}</span></li>
            {{if .Firewall.HasNextPage}}
                <li class="page-item"><a class="page-link" href="/aggr-console?page={{.Firewall.NextPage}}&search={{.Firewall.SearchQuery}}#firewall">بعدی</a></li>
            {{else}}
                <li class="page-item disabled"><span class="page-link">بعدی</span></li>
            {{end}}
        </ul>
    </nav>
    {{end}}
</div>

{{if not .IsPasarGuard}}
<div class="card p-4 mb-4 shadow-sm border-start border-4 border-primary">
<h4 class="mb-3">🤖 زمان‌بندی اینباند دسته‌بندی ربات</h4>
<form action="/aggr-console/sched/add" method="post" class="row g-3">
<div class="col-md-4">
<label class="form-label">دسته‌بندی</label>
<select name="category_name" class="form-select" required>
{{if .Categories}}{{range .Categories}}<option value="{{.}}">{{.}}</option>{{end}}{{else}}<option value="" disabled selected>هیچ دسته‌بندی‌ای یافت نشد (اتصال MySQL را بررسی کنید)</option>{{end}}
</select>
</div>
<div class="col-md-2">
<label class="form-label">Inbound ID</label>
<input type="text" name="target_inbound" class="form-control" placeholder="مثلا 1" required>
</div>
<div class="col-md-3">
<label class="form-label">از تاریخ (شمسی)</label>
<input type="text" name="valid_from" class="form-control pdate-input jalali-datepicker" placeholder="مثلا 1405/05/23" autocomplete="off">
</div>
<div class="col-md-3">
<label class="form-label">تا تاریخ (شمسی)</label>
<input type="text" name="valid_to" class="form-control pdate-input jalali-datepicker" placeholder="مثلا 1405/05/24" autocomplete="off">
</div>
<div class="col-md-12 text-end"><button type="submit" class="btn btn-primary">ثبت زمان‌بندی</button></div>
</form>

<table class="table table-sm mt-3">
<thead><tr><th>#</th><th>دسته</th><th>Inbound</th><th>بازه</th><th>عملیات</th></tr></thead>
<tbody>
{{range .Scheds}}
<tr>
<td>{{.ID}}</td><td>{{.Category}}</td><td>{{.Inbound}}</td>
<td>{{.ValidFrom}} تا {{.ValidTo}}</td>
<td><form method="post" action="/aggr-console/sched/delete/{{.ID}}" onsubmit="return confirm('حذف شود؟')" style="display:inline"><button type="submit" class="btn btn-sm btn-outline-danger">حذف</button></form></td>
</tr>
{{else}}
<tr><td colspan="5" class="text-center text-muted">زمان‌بندی ثبت نشده.</td></tr>
{{end}}
</tbody>
</table>
</div>
{{end}}

<div class="card p-4 mb-4 shadow-sm">
<h4 class="mb-3">🔗 ثبت گروهی لینک‌های مادر</h4>
<form action="/aggr-console/add" method="post" class="row g-3">
<div class="col-md-8"><input type="text" name="title" class="form-control" placeholder="عنوان" required></div>
<div class="col-md-4">
{{if .IsPasarGuard}}
  <select name="target_inbounds" id="add_target_inbounds" class="form-select" required>
    <option value="all">همه (all)</option>
    {{range $d := .DayOptions}}<option value="{{$d}}">روز {{$d}} شمسی</option>{{end}}
  </select>
  <small class="text-muted">بر اساس روز شمسی ساخت اکانت کاربر انتخاب می‌شود.</small>
{{else}}
  <input type="text" name="target_inbounds" class="form-control" value="all" required placeholder="Inbound ID یا all">
{{end}}
</div>
<div class="col-md-6">
  <label class="form-label">نام دسته/استخر</label>
  <input type="text" name="pool_name" class="form-control" placeholder="اختیاری؛ مثلاً Pool-A">
  <small class="text-muted">لینک‌هایی با نام و اینباند یکسان در یک استخر قرار می‌گیرند.</small>
</div>
<div class="col-md-6">
  <label class="form-label">زمان چرخش (به دقیقه)</label>
  <input type="number" name="rotation_hours" class="form-control" value="0" min="0" step="1" placeholder="مثلا 300 برای 5 ساعت">
  <small class="text-muted">۰ یعنی استفاده از مقدار پیش‌فرض ۱ دقیقه.</small>
</div>
{{if .IsPasarGuard}}
<div class="col-md-6">
  <label class="form-label">دوره‌ی لینک</label>
  <select name="cycle_slot" id="add_cycle_slot" class="form-select">
    <option value="">بدون تاریخ پایان (رفتار قدیمی)</option>
    <option value="prev">دوره‌ی فعلی / در حال انقضا (قبلی)</option>
    <option value="next">دوره‌ی ماه بعد (جدید)</option>
  </select>
  <small class="text-muted">با انتخاب روز و دوره، تاریخ پایان خودکار پر می‌شود.</small>
</div>
<div class="col-md-6">
  <label class="form-label">تاریخ پایان دوره (میلادی)</label>
  <input type="date" name="cycle_end" id="add_cycle_end" class="form-control">
  <small class="text-muted">آخرین روزی که کانفیگ‌های این لینک زنده‌اند (تا ۲۳:۵۹ تهران). خالی = رفتار قدیمی.</small>
</div>
{{end}}
<div class="col-md-12"><textarea name="urls" class="form-control" rows="3" placeholder="هر لینک در یک خط" required></textarea></div>
<div class="col-md-12 text-end"><button type="submit" class="btn btn-success px-4">ذخیره و آپدیت کش</button></div>
</form>
</div>

<h4 class="mb-3">📊 لینک‌های مادر بر اساس {{if .IsPasarGuard}}روز خرید (شمسی){{else}}اینباند{{end}}</h4>
{{range .Groups}}
<div class="card mb-3 border-start border-4 border-info">
<div class="card-header bg-light d-flex justify-content-between align-items-center">
<h5 class="mb-0">📌 {{.Label}}{{if .CycleWarn}} <span class="badge bg-warning text-dark ms-2">⚠️ {{.CycleWarn}}</span>{{end}}</h5>
<span class="badge bg-info text-dark">{{len .Links}} لینک</span>
</div>
<div class="card-body p-0">
<table class="table table-hover align-middle mb-0">
<thead><tr><th>#</th><th>عنوان</th><th>URL</th><th>استخر</th><th>چرخش (دقیقه)</th><th>پایان دوره</th><th>وضعیت</th><th>بروزرسانی</th><th>عملیات</th></tr></thead>
<tbody>
{{range .Links}}
<tr>
<td>{{.ID}}</td>
<td><strong>{{.Title}}</strong></td>
<td><small class="text-break" style="max-width:280px;display:inline-block;">{{.URL}}</small></td>
<td>
{{if .PoolName}}
  <span class="badge bg-primary">{{.PoolName}}</span>
{{else}}
  <span class="text-muted">مستقل</span>
{{end}}
</td>
<td>
{{if .PoolName}}
  <span class="badge bg-info text-dark">{{.RotationHours}} دقیقه</span>
{{else}}
  <span class="text-muted">—</span>
{{end}}
</td>
<td>
{{if .CycleEnd}}
  <div><code>{{.CycleEnd}}</code></div>
  {{if .CycleEndJalali}}<small class="text-muted">{{.CycleEndJalali}}</small>{{end}}
  {{if .CycleBadge}}<div><span class="badge {{.CycleBadgeClass}}">{{.CycleBadge}}</span></div>{{end}}
{{else}}
  <span class="text-muted">قدیمی</span>
{{end}}
</td>
<td>{{if .Active}}<span class="badge bg-success">فعال</span>{{else}}<span class="badge bg-secondary">غیرفعال</span>{{end}}</td>
<td><small>{{.Updated}}</small></td>
<td>
<button type="button" class="btn btn-sm btn-outline-primary me-1" onclick="openEditModal({{.ID}}, {{.Title}}, {{.URL}}, {{.Inbounds}}, {{.PoolName}}, {{.RotationHours}}, {{.CycleEnd}})">ویرایش</button>
<form method="post" action="/aggr-console/toggle/{{.ID}}" style="display:inline"><button type="submit" class="btn btn-sm btn-outline-warning me-1">تغییر وضعیت</button></form>
<form method="post" action="/aggr-console/delete/{{.ID}}" onsubmit="return confirm('حذف شود؟')" style="display:inline"><button type="submit" class="btn btn-sm btn-outline-danger">حذف</button></form>
</td>
</tr>
{{end}}
</tbody>
</table>
</div>
</div>
{{else}}
<div class="alert alert-secondary text-center">هیچ لینکی ثبت نشده است.</div>
{{end}}

<div class="modal fade" id="editModal" tabindex="-1">
<div class="modal-dialog"><div class="modal-content">
<form action="/aggr-console/edit" method="post">
<div class="modal-header"><h5 class="modal-title">ویرایش لینک مادر</h5>
<button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>
<div class="modal-body row g-3">
<input type="hidden" name="link_id" id="modal_link_id">
<div class="col-md-12"><label class="form-label">عنوان</label><input type="text" name="title" id="modal_title" class="form-control" required></div>
<div class="col-md-12"><label class="form-label">اینباند متصل (ID یا all)</label><input type="text" name="target_inbounds" id="modal_inbounds" class="form-control" required></div>
<div class="col-md-12"><label class="form-label">آدرس URL</label><input type="url" name="url" id="modal_url" class="form-control" required></div>
<div class="col-md-6"><label class="form-label">نام دسته/استخر</label><input type="text" name="pool_name" id="modal_pool_name" class="form-control" placeholder="اختیاری"></div>
<div class="col-md-6"><label class="form-label">زمان چرخش (به دقیقه)</label><input type="number" name="rotation_hours" id="modal_rotation_hours" class="form-control" min="0" step="1" value="0"></div>
{{if .IsPasarGuard}}
<div class="col-md-6"><label class="form-label">دوره‌ی لینک (پر کردن خودکار تاریخ)</label><select name="cycle_slot" id="modal_cycle_slot" class="form-select"><option value="">—</option><option value="prev">دوره‌ی فعلی / در حال انقضا (قبلی)</option><option value="next">دوره‌ی ماه بعد (جدید)</option></select></div>
<div class="col-md-6"><label class="form-label">تاریخ پایان دوره (میلادی)</label><input type="date" name="cycle_end" id="modal_cycle_end" class="form-control"><small class="text-muted">خالی = رفتار قدیمی</small></div>
{{end}}
</div>
<div class="modal-footer">
<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">انصراف</button>
<button type="submit" class="btn btn-primary">ذخیره تغییرات</button>
</div>
</form>
</div></div></div>

<div class="modal fade" id="changeAuthModal" tabindex="-1">
<div class="modal-dialog"><div class="modal-content">
<form action="/aggr-console/change-auth" method="post">
<div class="modal-header"><h5 class="modal-title">تغییر اطلاعات ورود</h5>
<button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>
<div class="modal-body row g-3">
<div class="col-md-12"><label class="form-label">نام کاربری جدید</label><input type="text" name="new_username" class="form-control" required></div>
<div class="col-md-12"><label class="form-label">رمز عبور جدید</label><input type="password" name="new_password" class="form-control" required></div>
</div>
<div class="modal-footer">
<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">انصراف</button>
<button type="submit" class="btn btn-danger">ذخیره</button>
</div>
</form>
</div></div></div>

<div class="modal fade" id="deviceHistoryModal" tabindex="-1">
<div class="modal-dialog modal-lg"><div class="modal-content">
<div class="modal-header"><h5 class="modal-title">🔍 جزئیات اتصالات توکن</h5>
<button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>
<div class="modal-body">
<table class="table table-sm table-striped mb-0">
<thead><tr><th>IP</th><th>سیستم‌عامل</th><th>کلاینت</th><th>اولین اتصال</th></tr></thead>
<tbody id="deviceHistoryBody"></tbody>
</table>
</div>
<div class="modal-footer">
<button type="button" class="btn btn-secondary" data-bs-dismiss="modal">بستن</button>
</div>
</div></div></div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<script>
$(document).ready(function() {
	$('.jalali-datepicker').persianDatepicker({
		format: 'YYYY/MM/DD',
		autoClose: true,
		initialValue: false
	});
});
function openEditModal(id, title, url, inbounds, poolName, rotationHours, cycleEnd) {
	document.getElementById('modal_link_id').value = id;
	document.getElementById('modal_title').value = title;
	document.getElementById('modal_url').value = url;
	document.getElementById('modal_inbounds').value = inbounds;
	document.getElementById('modal_pool_name').value = poolName || '';
	document.getElementById('modal_rotation_hours').value = Number.isFinite(Number(rotationHours)) ? Number(rotationHours) : 0;
	var ceEl = document.getElementById('modal_cycle_end');
	if (ceEl) { ceEl.value = cycleEnd || ''; }
	var csEl = document.getElementById('modal_cycle_slot');
	if (csEl) { csEl.value = ''; }
	var myModal = new bootstrap.Modal(document.getElementById('editModal'));
	myModal.show();
}

// ============================================================
// AJAX Functions for Firewall Dashboard
// ============================================================
var cycleDefaults = {{.CycleDefaultsJSON}};
function cycleAutoFill(dayVal, slot, targetId) {
    var el = document.getElementById(targetId);
    if (!el || !slot) return;
    var d = cycleDefaults[String(parseInt(dayVal, 10))];
    if (!d) return;
    el.value = (slot === 'next') ? d.next : d.prev;
}
(function () {
    var daySel = document.getElementById('add_target_inbounds');
    var slotSel = document.getElementById('add_cycle_slot');
    if (daySel && slotSel) {
        var applyAdd = function () { cycleAutoFill(daySel.value, slotSel.value, 'add_cycle_end'); };
        daySel.addEventListener('change', applyAdd);
        slotSel.addEventListener('change', applyAdd);
    }
    var mSlot = document.getElementById('modal_cycle_slot');
    if (mSlot) {
        mSlot.addEventListener('change', function () {
            cycleAutoFill(document.getElementById('modal_inbounds').value, mSlot.value, 'modal_cycle_end');
        });
    }
})();

function showFirewallAlert(message, success) {
    const box = document.getElementById('firewall-alert');
    if (!box) return;
    box.classList.remove('d-none');
    box.className = 'alert ' + (success ? 'alert-success' : 'alert-danger');
    box.textContent = message;
    window.clearTimeout(window.firewallAlertTimer);
    window.firewallAlertTimer = window.setTimeout(function () {
        box.classList.add('d-none');
    }, 3500);
}

function updateFirewallCount(delta) {
    const badge = document.getElementById('firewall-count-badge');
    if (!badge) return;
    const match = badge.textContent.match(/\d+/);
    const current = match ? parseInt(match[0], 10) : 0;
    badge.textContent = Math.max(0, current + delta) + ' مورد';
}

function escapeHtml(str) {
    if (str === undefined || str === null) return '';
    return String(str).replace(/[&<>"']/g, function (c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
}

async function firewallPost(url, token, rowIndex, mode) {
    const formData = new URLSearchParams();
    formData.set('token', token);
    try {
        const response = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
            body: formData.toString()
        });
        const text = await response.text();
        if (!response.ok) throw new Error(text || 'Request failed');
        let data = null;
        try { data = JSON.parse(text); } catch (_) {}
        if (!data || !data.ok) throw new Error('عملیات توسط سرور تأیید نشد.');

        if (mode === 'reset') {
            const row = document.getElementById('firewall-row-' + rowIndex);
            if (row) row.remove();
            updateFirewallCount(-1);
            showFirewallAlert('اتصالات این توکن بازنشانی و از لیست مشکوک حذف شد.', true);
            return;
        }

        const row = document.getElementById('firewall-row-' + rowIndex);
        if (row) {
            const statusCell = row.querySelector('.firewall-status-cell');
            if (statusCell) {
                if (mode === 'burn') {
                    statusCell.innerHTML = '<span class="badge bg-danger">🔥 Burn</span>';
                } else if (mode === 'warn') {
                    statusCell.innerHTML = data.state
                        ? '<span class="badge bg-warning text-dark">⚠️ Warning</span>'
                        : '<span class="badge bg-warning text-dark">🚨 مشکوک</span>';
                }
            }
        }

        const msg = mode === 'burn'
            ? 'اتصالات این توکن کاملاً قطع شد.'
            : (data.state ? 'حالت هشدار برای این توکن فعال شد.' : 'حالت هشدار برای این توکن غیرفعال شد.');
        showFirewallAlert(msg, true);
    } catch (error) {
        console.error('[Firewall]', error);
        showFirewallAlert('اجرای عملیات ناموفق بود.', false);
    }
}

function firewallWarn(token, rowIndex) {
    if (!confirm('وضعیت هشدار برای این توکن تغییر کند؟')) return;
    firewallPost('/aggr-console/firewall/warn', token, rowIndex, 'warn');
}

function firewallBurn(token, rowIndex) {
    if (!confirm('آیا از قطع کامل اتصالات این توکن مطمئن هستید؟')) return;
    firewallPost('/aggr-console/firewall/burn', token, rowIndex, 'burn');
}

function firewallReset(token, rowIndex) {
    if (!confirm('اتصالات و وضعیت این توکن کاملاً بازنشانی شود؟ این عمل توکن را از لیست مشکوک حذف می‌کند.')) return;
    firewallPost('/aggr-console/firewall/reset', token, rowIndex, 'reset');
}

async function firewallShowHistory(token) {
    const modalBody = document.getElementById('deviceHistoryBody');
    modalBody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">در حال بارگذاری...</td></tr>';
    var myModal = new bootstrap.Modal(document.getElementById('deviceHistoryModal'));
    myModal.show();
    try {
        const response = await fetch('/aggr-console/firewall/history?token=' + encodeURIComponent(token));
        if (!response.ok) throw new Error('failed');
        const devices = await response.json();
        if (!devices || devices.length === 0) {
            modalBody.innerHTML = '<tr><td colspan="4" class="text-center text-muted">دستگاهی ثبت نشده است.</td></tr>';
            return;
        }
        modalBody.innerHTML = devices.map(function (d) {
            return '<tr><td>' + escapeHtml(d.IP) + '</td><td>' + escapeHtml(d.OS) + '</td><td>' + escapeHtml(d.ClientApp) + '</td><td>' + escapeHtml(d.FirstSeen) + '</td></tr>';
        }).join('');
    } catch (e) {
        modalBody.innerHTML = '<tr><td colspan="4" class="text-center text-danger">خطا در بارگذاری اطلاعات.</td></tr>';
    }
}

// 📌 Lazy-Load نام‌کاربری پاسارگارد: صفحه فوراً رندر می‌شود، سپس همه‌ی
// ردیف‌های نیازمند lookup واکشی می‌شوند. نرخ واقعی تماس با PasarGuard
// توسط Rate Limiter/Circuit Breaker سمت سرور کنترل می‌شود، نه با تاخیر
// جاوااسکریپتی. صفحه‌بندی سمت سرور از قبل تعداد ردیف‌های هر صفحه را به
// حداکثر ۵۰ محدود کرده، اما برای اطمینان مضاعف (extreme safety)، در
// صورت وجود بیش از حد مجاز batch سمت سرور، اینجا هم به تکه‌های ۵۰تایی
// تقسیم و به‌صورت متوالی (نه موازی) پردازش می‌شود.
(async function () {
    var elements = Array.prototype.slice.call(document.querySelectorAll('.lazy-fetch'));
    if (elements.length === 0) return;

    var BATCH_MAX = 50;

    function applyResult(el, item) {
        if (!item) {
            el.textContent = '-';
            el.classList.remove('lazy-fetch');
            return;
        }
        if (item.state === 'VALID' && item.username) {
            el.outerHTML = '<span class="badge bg-light text-dark border">' + escapeHtml(item.username) + '</span>';
        } else if (item.state === 'NO_USERNAME') {
            el.outerHTML = '<span class="badge bg-light text-dark border">بدون نام‌کاربری</span>';
        } else if (item.state === 'INVALID_TOKEN') {
            el.outerHTML = '<span class="badge bg-danger">❌ نامعتبر</span>';
        } else {
            // TRANSIENT: شکست موقت upstream/rate-limit؛ با رفرش بعدی صفحه دوباره تلاش می‌شود.
            el.textContent = '-';
            el.classList.remove('lazy-fetch');
        }
    }

    for (var start = 0; start < elements.length; start += BATCH_MAX) {
        var chunk = elements.slice(start, start + BATCH_MAX);
        var tokens = chunk.map(function (el) { return el.getAttribute('data-token') || ''; });
        try {
            var res = await fetch('/aggr-console/firewall/userinfo-batch', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ tokens: tokens })
            });
            var data = res.ok ? await res.json() : null;
            var results = (data && data.results) || [];
            chunk.forEach(function (el, i) { applyResult(el, results[i]); });
        } catch (e) {
            chunk.forEach(function (el) {
                el.textContent = '-';
                el.classList.remove('lazy-fetch');
            });
        }
    }
})();
</script>
</body>
</html>`

// normalizeInboundKey cleans a target_inbounds value before numeric comparison.
// Values typed/pasted on Persian keyboards or copied from RTL sources (Telegram,
// Word, etc.) often carry invisible bidi/format characters (RLM/LRM/ALM/BOM) or
// use Persian/Arabic-Indic digits instead of ASCII digits. strconv.Atoi fails
// silently on both, which is what was causing the sort to fall back to
// lexicographic string comparison even though every value "looked" numeric.
func normalizeInboundKey(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Cf, r): // bidi/format marks: RLM, LRM, ALM, BOM, etc.
			continue
		case r >= '۰' && r <= '۹': // Persian (Extended Arabic-Indic) digits U+06F0-06F9
			b.WriteRune('0' + (r - '۰'))
		case r >= '٠' && r <= '٩': // Arabic-Indic digits U+0660-0669
			b.WriteRune('0' + (r - '٠'))
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

var tmpl = template.Must(template.New("console").Parse(consoleTmpl))

func renderConsole(w http.ResponseWriter, r *http.Request, username string) {
	rows, _ := db.Query("SELECT id, title, url, COALESCE(target_inbounds,'all'), COALESCE(pool_name,''), COALESCE(rotation_hours,0), COALESCE(is_active,1), COALESCE(last_updated,'-'), COALESCE(cycle_end,'') FROM main_links ORDER BY id DESC")
	byGroup := map[string][]LinkRow{}
	if rows != nil {
		for rows.Next() {
			var l LinkRow
			var active int
			if err := rows.Scan(&l.ID, &l.Title, &l.URL, &l.Inbounds, &l.PoolName, &l.RotationHours, &active, &l.Updated, &l.CycleEnd); err != nil {
				continue
			}
			l.Active = active != 0
			byGroup[l.Inbounds] = append(byGroup[l.Inbounds], l)
		}
		rows.Close()
	}
	var groupKeys []string
	for k := range byGroup {
		groupKeys = append(groupKeys, k)
	}
	sort.SliceStable(groupKeys, func(i, j int) bool {
		ki, kj := groupKeys[i], groupKeys[j]
		if strings.EqualFold(strings.TrimSpace(ki), "all") {
			return true
		}
		if strings.EqualFold(strings.TrimSpace(kj), "all") {
			return false
		}
		// تلاش برای تبدیل به عدد و مرتب‌سازی ریاضی
		// (پاک‌سازی کاراکترهای نامرئی/جهت‌ساز و ارقام فارسی/عربی قبل از تبدیل)
		numI, errI := strconv.Atoi(normalizeInboundKey(ki))
		numJ, errJ := strconv.Atoi(normalizeInboundKey(kj))
		if errI == nil && errJ == nil {
			return numI < numJ
		}
		// اگر عدد نبودند، همان مرتب‌سازی متنی قبلی
		return ki < kj
	})
	unitLabel := "اینباند"
	if strings.EqualFold(PANEL_TYPE, "pasarguard") {
		unitLabel = "روز"
	}
	var groups []LinkGroup
	for _, k := range groupKeys {
		label := unitLabel + " شماره " + k
		if strings.EqualFold(k, "all") {
			label = "عمومی (همه‌ی " + unitLabel + "‌ها)"
		}
		groups = append(groups, LinkGroup{
			Label:     label,
			Links:     byGroup[k],
			CycleWarn: annotateCycleGroup(byGroup[k], civilDay(time.Now()), strings.EqualFold(PANEL_TYPE, "pasarguard") && !strings.EqualFold(k, "all")),
		})
	}

	srows, _ := db.Query("SELECT id, category_name, target_inbound, COALESCE(valid_from,''), COALESCE(valid_to,'') FROM category_schedules ORDER BY id DESC")
	var scheds []SchedRow
	if srows != nil {
		for srows.Next() {
			var s SchedRow
			srows.Scan(&s.ID, &s.Category, &s.Inbound, &s.ValidFrom, &s.ValidTo)
			scheds = append(scheds, s)
		}
		srows.Close()
	}

	isPG := strings.EqualFold(PANEL_TYPE, "pasarguard")
	panelLabel := "x-ui"
	var pgGroups []pgGroupSimple
	var categories []string
	var dayOptions []int
	cycleDefaultsJSON := template.JS("{}")
	if isPG {
		panelLabel = "PasarGuard"
		pgGroups = getPasarGuardGroups()
		cycleDefaultsJSON = buildCycleDefaultsJSON(civilDay(time.Now()), getCycleSettings().CycleDays)
		for d := 1; d <= 31; d++ {
			dayOptions = append(dayOptions, d)
		}
	} else {
		categories = getBotCategories()
	}

	// 🛡️ ایجاد داده‌های مربوط به فایروال برای تزریق به پنل HTML
	// (پارامترهای page/search نرمال‌سازی/محدودسازی‌شان داخل خودِ
	// getSuspiciousFirewallTokens انجام می‌شود)
	searchQuery := r.URL.Query().Get("search")
	page, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("page")))
	firewallData := getSuspiciousFirewallTokens(searchQuery, page)
	firewallData.Settings = getFirewallSettings()

	data := ConsoleData{
		Username:          username,
		Groups:            groups,
		Scheds:            scheds,
		Categories:        categories,
		IsPasarGuard:      isPG,
		PGGroups:          pgGroups,
		PanelLabel:        panelLabel,
		DayOptions:        dayOptions,
		CycleDefaultsJSON: cycleDefaultsJSON,
		Firewall:          firewallData,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl.Execute(w, data)
}

// normalizeHostPort میزبان[:پورت] را برای مقایسه‌ی دقیق نرمال می‌کند (حروف کوچک، حذف پورت پیش‌فرض).
func normalizeHostPort(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		return h
	}
	if port == "" || port == "80" || port == "443" {
		return host
	}
	return host + ":" + port
}

// checkCSRF: تطبیق «دقیق» میزبان Origin/Referer با Host درخواست (بدون پذیرفتن زیردامنه‌ها)
// و رد درخواست‌هایی که مرورگر آن‌ها را cross-site اعلام کرده است.
func checkCSRF(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}
	requestHost := normalizeHostPort(r.Host)
	if requestHost == "" {
		return false
	}

	allowedExtra := make(map[string]bool)
	for _, h := range strings.Split(SUB_AGG_ALLOWED_ORIGINS, ",") {
		if n := normalizeHostPort(h); n != "" {
			allowedExtra[n] = true
		}
	}

	originMatches := func(raw string) bool {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return false
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return false
		}
		n := normalizeHostPort(u.Host)
		return n == requestHost || allowedExtra[n]
	}

	if o := r.Header.Get("Origin"); o != "" {
		return originMatches(o)
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		return originMatches(ref)
	}
	return false
}

func handleConsole(w http.ResponseWriter, r *http.Request) {
	username, ok := basicAuthUser(w, r)
	if !ok {
		return
	}

	if r.Method == "POST" && !checkCSRF(r) {
		http.Error(w, "CSRF validation failed", http.StatusForbidden)
		return
	}
	if r.Method == "POST" {
		r.Body = http.MaxBytesReader(w, r.Body, maxAdminFormBody)
	}

	switch {
	// ============================================================
	// 🛡️ API Endpoints for Firewall
	// ============================================================
	case r.Method == "POST" && r.URL.Path == "/aggr-console/firewall/settings":
		enabled := parseBool(r.FormValue("firewall_enabled"))
		suspicionThreshold := parseInt(r.FormValue("suspicion_threshold"), 3)
		maxDevices := parseInt(r.FormValue("max_devices_per_token"), 5)
		resetWindowHours := parseInt(r.FormValue("reset_window_hours"), 24)
		gcIntervalHours := parseInt(r.FormValue("gc_interval_hours"), 6)
		inactiveRetentionDays := parseInt(r.FormValue("inactive_retention_days"), 30)

		if maxDevices <= suspicionThreshold {
			http.Error(w, "سقف دستگاه باید بیشتر از آستانه مشکوک بودن باشد", http.StatusBadRequest)
			return
		}

		warningConfig := strings.TrimSpace(r.FormValue("warning_fake_config"))
		blockConfig := strings.TrimSpace(r.FormValue("block_fake_config"))

		settings := map[string]string{
			"firewall_enabled":        strconv.Itoa(boolToInt(enabled)),
			"suspicion_threshold":     strconv.Itoa(suspicionThreshold),
			"max_devices_per_token":   strconv.Itoa(maxDevices),
			"reset_window_hours":      strconv.Itoa(resetWindowHours),
			"gc_interval_hours":       strconv.Itoa(gcIntervalHours),
			"inactive_retention_days": strconv.Itoa(inactiveRetentionDays),
			"warning_fake_config":     warningConfig,
			"block_fake_config":       blockConfig,
		}

		tx, err := db.Begin()
		if err != nil {
			log.Printf("[FirewallConsole] begin settings transaction failed: %v", err)
			http.Error(w, "خطا در دیتابیس", http.StatusInternalServerError)
			return
		}

		settingsSaved := true
		for key, value := range settings {
			if _, err := tx.Exec(`
				INSERT INTO firewall_settings(key, value)
				VALUES (?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value
			`, key, value); err != nil {
				log.Printf("[FirewallConsole] save setting %s failed: %v", key, err)
				settingsSaved = false
				break
			}
		}

		if !settingsSaved {
			_ = tx.Rollback()
			http.Error(w, "خطا در ذخیره تنظیمات Firewall", http.StatusInternalServerError)
			return
		}

		if err := tx.Commit(); err != nil {
			log.Printf("[FirewallConsole] commit settings transaction failed: %v", err)
			http.Error(w, "خطا در دیتابیس", http.StatusInternalServerError)
			return
		}

		InvalidateFirewallSettingsCache()
		http.Redirect(w, r, "/aggr-console#firewall", http.StatusSeeOther)

	case r.Method == "POST" && r.URL.Path == "/aggr-console/firewall/warn":
		token := strings.TrimSpace(r.FormValue("token"))
		if token == "" {
			http.Error(w, "token is required", http.StatusBadRequest)
			return
		}
		newState, err := toggleFirewallWarning(token)
		if err != nil {
			http.Error(w, "خطا در تغییر حالت هشدار", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":true,"mode":"warn","state":%v}`, newState)))

	case r.Method == "POST" && r.URL.Path == "/aggr-console/firewall/reset":
		token := strings.TrimSpace(r.FormValue("token"))
		if token == "" {
			http.Error(w, "token is required", http.StatusBadRequest)
			return
		}
		if err := resetFirewallToken(token); err != nil {
			http.Error(w, "خطا در بازنشانی اتصالات", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"ok":true,"mode":"reset"}`))

	case r.Method == "GET" && r.URL.Path == "/aggr-console/firewall/history":
		token := strings.TrimSpace(r.URL.Query().Get("token"))
		if token == "" {
			http.Error(w, "token is required", http.StatusBadRequest)
			return
		}
		devices := getFirewallTokenDevices(token)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := json.NewEncoder(w).Encode(devices); err != nil {
			log.Printf("[FirewallConsole] history encode failed: %v", err)
		}

	case r.Method == "POST" && r.URL.Path == "/aggr-console/firewall/userinfo-batch":
		const maxBatchTokens = 50
		const maxTokenLen = 256

		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var req struct {
			Tokens []string `json:"tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if len(req.Tokens) == 0 {
			http.Error(w, "tokens is required", http.StatusBadRequest)
			return
		}
		if len(req.Tokens) > maxBatchTokens {
			http.Error(w, "too many tokens in one batch", http.StatusBadRequest)
			return
		}

		type userinfoResult struct {
			State    string `json:"state"`
			Username string `json:"username,omitempty"`
		}
		results := make([]userinfoResult, len(req.Tokens))

		var wg sync.WaitGroup
		batchSem := make(chan struct{}, 8) // حداکثر ۸ worker هم‌زمان به‌ازای هر batch
		for i, rawToken := range req.Tokens {
			token := strings.TrimSpace(rawToken)
			if token == "" || len(token) > maxTokenLen {
				// ورودی نامعتبر یک آیتم، کل batch را fail نمی‌کند.
				results[i] = userinfoResult{State: string(pgUserStateTransient)}
				continue
			}
			batchSem <- struct{}{}
			wg.Add(1)
			go func(idx int, tok string) {
				defer wg.Done()
				defer func() { <-batchSem }()
				// 📌 دفاع لایه‌دوم: حتی بعد از اصلاح sfGroup برای عدم
				// دوباره-panic زدن، این گوروتین خام مستقل یک recover
				// مخصوص خودش هم دارد تا هر مسیر آینده‌ای که ممکن است
				// بدون عبور از sfGroup اینجا اضافه شود هم ایمن بماند.
				defer func() {
					if r := recover(); r != nil {
						log.Printf("[FirewallConsole] recovered panic in userinfo-batch worker: %v", r)
						results[idx] = userinfoResult{State: string(pgUserStateTransient)}
					}
				}()
				// 📌 resolvePasarGuardUser خودش Single-Flight/Circuit-Breaker/
				// Rate-Limiter را اعمال می‌کند؛ توکن‌های تکراری در همین batch
				// (یا حتی در batchهای هم‌زمان دیگر ادمین‌ها) به‌طور خودکار
				// در همان‌جا collapse می‌شوند، نیازی به دی‌دوپ محلی نیست.
				res := resolvePasarGuardUser(tok)
				results[idx] = userinfoResult{State: string(res.State), Username: res.Username}
			}(i, token)
		}
		wg.Wait()

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(struct {
			Results []userinfoResult `json:"results"`
		}{Results: results})

	case r.Method == "POST" && r.URL.Path == "/aggr-console/firewall/burn":
		token := strings.TrimSpace(r.FormValue("token"))
		if token == "" {
			http.Error(w, "token is required", http.StatusBadRequest)
			return
		}
		if err := setFirewallBurn(token, true); err != nil {
			http.Error(w, "خطا در قطع کامل اتصالات", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"ok":true,"mode":"burn"}`))

	// ============================================================
	// سایر Endpoints
	// ============================================================
	case r.Method == "POST" && r.URL.Path == "/aggr-console/add":
		title := strings.TrimSpace(r.FormValue("title"))
		urls := r.FormValue("urls")
		inbounds := strings.TrimSpace(r.FormValue("target_inbounds"))
		if !strings.EqualFold(inbounds, "all") {
			inbounds = normalizeInboundKey(inbounds)
		}
		poolName := strings.TrimSpace(r.FormValue("pool_name"))
		rotationHours := 0
		if raw := strings.TrimSpace(r.FormValue("rotation_hours")); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 0 {
				http.Error(w, "زمان چرخش باید یک عدد صحیح بزرگ‌تر یا مساوی صفر باشد (به دقیقه)", http.StatusBadRequest)
				return
			}
			rotationHours = parsed
		}
		cycleEnd, cycleErr := normalizeCycleEndInput(r.FormValue("cycle_end"), r.FormValue("cycle_slot"), inbounds)
		if cycleErr != nil {
			http.Error(w, cycleErr.Error(), http.StatusBadRequest)
			return
		}
		lines := strings.Split(urls, "\n")
		nowStr := time.Now().Format("2006-01-02 15:04")
		for idx, u := range lines {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			itemTitle := title
			if len(lines) > 1 {
				itemTitle = fmt.Sprintf("%s #%d", title, idx+1)
			}
			if _, err := db.Exec(
				"INSERT INTO main_links (title, url, target_inbounds, pool_name, rotation_hours, cycle_end, is_active, last_updated) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
				itemTitle, u, inbounds, poolName, rotationHours, cycleEnd, nowStr,
			); err != nil {
				log.Printf("[Console] افزودن لینک ناموفق بود: %v", err)
			}
		}
		go fetchAndCache()
		http.Redirect(w, r, "/aggr-console", http.StatusSeeOther)

	case r.Method == "POST" && r.URL.Path == "/aggr-console/edit":
		id := strings.TrimSpace(r.FormValue("link_id"))
		title := strings.TrimSpace(r.FormValue("title"))
		urlVal := strings.TrimSpace(r.FormValue("url"))
		inbounds := strings.TrimSpace(r.FormValue("target_inbounds"))
		if !strings.EqualFold(inbounds, "all") {
			inbounds = normalizeInboundKey(inbounds)
		}
		poolName := strings.TrimSpace(r.FormValue("pool_name"))
		rotationHours := 0
		if raw := strings.TrimSpace(r.FormValue("rotation_hours")); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 0 {
				http.Error(w, "زمان چرخش باید یک عدد صحیح بزرگ‌تر یا مساوی صفر باشد (به دقیقه)", http.StatusBadRequest)
				return
			}
			rotationHours = parsed
		}
		cycleEnd, cycleErr := normalizeCycleEndInput(r.FormValue("cycle_end"), r.FormValue("cycle_slot"), inbounds)
		if cycleErr != nil {
			http.Error(w, cycleErr.Error(), http.StatusBadRequest)
			return
		}
		nowStr := time.Now().Format("2006-01-02 15:04")
		if _, err := db.Exec(
			"UPDATE main_links SET title=?, url=?, target_inbounds=?, pool_name=?, rotation_hours=?, cycle_end=?, last_updated=? WHERE id=?",
			title, urlVal, inbounds, poolName, rotationHours, cycleEnd, nowStr, id,
		); err != nil {
			log.Printf("[Console] ویرایش لینک ناموفق بود: %v", err)
		}
		go fetchAndCache()
		http.Redirect(w, r, "/aggr-console", http.StatusSeeOther)

	case r.Method == "POST" && r.URL.Path == "/aggr-console/change-auth":
		newUser := strings.TrimSpace(r.FormValue("new_username"))
		newPass := strings.TrimSpace(r.FormValue("new_password"))
		if newUser == "" || newPass == "" {
			http.Error(w, "نام کاربری و رمز عبور نمی‌توانند خالی باشند", http.StatusBadRequest)
			return
		}
		hashed, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
		if err != nil {
			http.Error(w, "خطا در پردازش رمز عبور", http.StatusInternalServerError)
			return
		}
		tx, err := db.Begin()
		if err != nil {
			http.Error(w, "خطا در دیتابیس", http.StatusInternalServerError)
			return
		}
		if _, err := tx.Exec("DELETE FROM admin_users"); err != nil {
			tx.Rollback()
			http.Error(w, "خطا در دیتابیس", http.StatusInternalServerError)
			return
		}
		if _, err := tx.Exec("INSERT INTO admin_users (username, password) VALUES (?, ?)", newUser, string(hashed)); err != nil {
			tx.Rollback()
			http.Error(w, "خطا در دیتابیس", http.StatusInternalServerError)
			return
		}
		if err := tx.Commit(); err != nil {
			http.Error(w, "خطا در دیتابیس", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/aggr-console", http.StatusSeeOther)

	case r.Method == "POST" && r.URL.Path == "/aggr-console/sched/add":
		cat := r.FormValue("category_name")
		inb := r.FormValue("target_inbound")
		vFromJalali := r.FormValue("valid_from")
		vToJalali := r.FormValue("valid_to")
		db.Exec("INSERT INTO category_schedules (category_name, target_inbound, valid_from, valid_to) VALUES (?, ?, ?, ?)", cat, inb, vFromJalali, vToJalali)
		go syncBotInbound()
		http.Redirect(w, r, "/aggr-console", http.StatusSeeOther)

	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/aggr-console/sched/delete/"):
		id := strings.TrimPrefix(r.URL.Path, "/aggr-console/sched/delete/")
		db.Exec("DELETE FROM category_schedules WHERE id = ?", id)
		http.Redirect(w, r, "/aggr-console", http.StatusSeeOther)

	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/aggr-console/toggle/"):
		id := strings.TrimPrefix(r.URL.Path, "/aggr-console/toggle/")
		db.Exec("UPDATE main_links SET is_active = NOT COALESCE(is_active,1) WHERE id = ?", id)
		go fetchAndCache()
		http.Redirect(w, r, "/aggr-console", http.StatusSeeOther)

	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/aggr-console/delete/"):
		id := strings.TrimPrefix(r.URL.Path, "/aggr-console/delete/")
		db.Exec("DELETE FROM main_links WHERE id = ?", id)
		go fetchAndCache()
		http.Redirect(w, r, "/aggr-console", http.StatusSeeOther)

	default:
		renderConsole(w, r, username)
	}
}

func injectExtraIntoSanaeiHTML(htmlStr string, extraConfigs []string) string {
	if len(extraConfigs) == 0 {
		return htmlStr
	}

	markerJSON := `"links":[`
	if idx := strings.Index(htmlStr, markerJSON); idx != -1 {
		insertPos := idx + len(markerJSON)
		var quoted []string
		for _, c := range extraConfigs {
			b, err := json.Marshal(c)
			if err == nil {
				quoted = append(quoted, string(b))
			}
		}
		formattedExtra := strings.Join(quoted, ",")
		if insertPos < len(htmlStr) && htmlStr[insertPos] != ']' {
			formattedExtra += ","
		}
		return htmlStr[:insertPos] + formattedExtra + htmlStr[insertPos:]
	}

	markerB64 := `id="raw-configs" style="display:none;">`
	if idx := strings.Index(htmlStr, markerB64); idx != -1 {
		insertPos := idx + len(markerB64)
		extraB64 := base64.StdEncoding.EncodeToString([]byte(strings.Join(extraConfigs, "\n")))
		return htmlStr[:insertPos] + extraB64 + "\n" + htmlStr[insertPos:]
	}

	return htmlStr
}

func setNoCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
}

// 📌 Pipeline: x-ui Sub Handler
func handleSub(w http.ResponseWriter, r *http.Request, subID string) {
	setNoCacheHeaders(w)
	if subID == "" {
		http.NotFound(w, r)
		return
	}

	// ============================================================
	// 🛡️ Firewall Hook
	// MUST run before contacting Upstream.
	// ============================================================
	firewallDecision := FirewallCheck(r, subID)
	if !firewallDecision.Allow {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		blockConfig := strings.TrimSpace(firewallDecision.BlockConfig)
		if blockConfig == "" {
			blockConfig = "SUBSCRIPTION_BLOCKED"
		}
		_, _ = w.Write([]byte(blockConfig))
		return
	}

	cfg := getXUIConfig()
	sanaeiURL := fmt.Sprintf("https://127.0.0.1:%s%s%s", cfg.Port, cfg.Path, subID)
	req, _ := http.NewRequest("GET", sanaeiURL, nil)

	wantsHTML := strings.Contains(r.Header.Get("Accept"), "text/html") || r.URL.Query().Get("html") == "1"

	for k, v := range r.Header {
		if strings.ToLower(k) == "accept-encoding" {
			continue
		}
		req.Header[k] = v
	}
	req.Header.Set("Accept-Encoding", "identity")

	// 🛡️ USER-AGENT PASSTHROUGH & SPOOFING
	clientUA := r.Header.Get("User-Agent")
	if strings.TrimSpace(clientUA) == "" {
		clientUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	}
	req.Header.Set("User-Agent", clientUA)

	if !wantsHTML {
		req.Header.Set("Accept", "text/plain, application/octet-stream;q=0.9, */*;q=0.1")
	}

	if cfg.Domain != "" {
		req.Host = cfg.Domain
	}

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	bodyBytes, readErr := readLimited(resp.Body, maxSubUpstreamBody)
	if readErr != nil {
		log.Printf("[x-ui] خواندن پاسخ upstream ناموفق/بیش‌ازحد: %v", readErr)
		http.Error(w, "Subscription upstream error", http.StatusBadGateway)
		return
	}
	debugSubscriptionResponse("x-ui", r, resp, bodyBytes)

	if resp.StatusCode != 200 {
		w.WriteHeader(resp.StatusCode)
		w.Write(bodyBytes)
		return
	}

	userInboundID := getUserInboundID(subID)
	extraConfigs := getCachedConfigsForInbound(userInboundID)

	var warningCfg string
	if firewallDecision.AdminWarn {
		warningCfg = strings.TrimSpace(firewallDecision.WarningConfig)
	}

	// 🛡️ برای نمای HTML، هشدار اولین آیتم بلوک تزریق‌شونده است
	htmlExtraConfigs := extraConfigs
	if warningCfg != "" {
		htmlExtraConfigs = append([]string{warningCfg}, extraConfigs...)
	}

	ct := resp.Header.Get("Content-Type")
	isHTML := looksLikeHTMLResponse(bodyBytes, ct)

	if isHTML {
		if ct == "" {
			ct = "text/html; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(resp.StatusCode)
		w.Write([]byte(injectExtraIntoSanaeiHTML(string(bodyBytes), htmlExtraConfigs)))
		return
	}

	payloadText, wasBase64 := decodeSubscriptionPayload(string(bodyBytes))

	var configs []string
	if payloadText != "" {
		configs = strings.Split(payloadText, "\n")
	}
	configs = append(configs, extraConfigs...)
	if warningCfg != "" {
		configs = append([]string{warningCfg}, configs...)
	}

	finalPayload := normalizeSubscriptionText(strings.Join(configs, "\n"))

	copySubscriptionHeaders(w.Header(), resp.Header)

	if wasBase64 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		encodedFinal := base64.StdEncoding.EncodeToString([]byte(finalPayload))
		w.Write([]byte(encodedFinal))
	} else {
		if ct == "" {
			ct = "text/plain; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(resp.StatusCode)
		w.Write([]byte(finalPayload))
	}
}

func masterHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/aggr-console" || strings.HasPrefix(r.URL.Path, "/aggr-console/") {
		handleConsole(w, r)
		return
	}

	if strings.EqualFold(PANEL_TYPE, "pasarguard") {
		pgPath := normalizeURIPath(PASARGUARD_SUB_PATH)
		if strings.HasPrefix(r.URL.Path, pgPath) {
			token := strings.TrimPrefix(r.URL.Path, pgPath)
			// یک «/» انتهایی نادیده گرفته می‌شود تا `tok` و `tok/` یک موجودیت فایروال باشند.
			token = strings.TrimSuffix(token, "/")
			// 📌 توکن نامعتبر قبل از فایروال، DB و upstream رد می‌شود (جلوگیری از آلودگی DB/RAM).
			if !isValidSubToken(token) {
				http.NotFound(w, r)
				return
			}
			handleSubPasarGuard(w, r, token)
			return
		}
		http.NotFound(w, r)
		return
	}

	cfg := getXUIConfig()
	if strings.HasPrefix(r.URL.Path, cfg.Path) {
		subID := strings.TrimPrefix(r.URL.Path, cfg.Path)
		handleSub(w, r, subID)
		return
	}

	http.NotFound(w, r)
}

func cliResetAdminPassword() {
	if len(os.Args) < 4 {
		fmt.Println("Usage: sub_aggregator_go_bin reset-admin-password <username> <new_password>")
		os.Exit(1)
	}
	username := os.Args[2]
	newPass := os.Args[3]

	if err := os.MkdirAll(filepath.Dir(DB_PATH), 0755); err != nil {
		fmt.Println("Failed to create DB directory:", err)
		os.Exit(1)
	}
	localDB, err := sql.Open(
		"sqlite3",
		DB_PATH+
			"?_journal_mode=WAL"+
			"&_synchronous=NORMAL"+
			"&_busy_timeout=5000"+
			"&_temp_store=MEMORY",
	)
	if err != nil {
		fmt.Println("Failed to open database:", err)
		os.Exit(1)
	}
	defer localDB.Close()

	localDB.Exec(`CREATE TABLE IF NOT EXISTS admin_users (username TEXT PRIMARY KEY, password TEXT)`)

	hashed, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
	if err != nil {
		fmt.Println("Failed to hash password:", err)
		os.Exit(1)
	}

	localDB.Exec("DELETE FROM admin_users")
	if _, err := localDB.Exec("INSERT INTO admin_users (username, password) VALUES (?, ?)", username, string(hashed)); err != nil {
		fmt.Println("Failed to write new password:", err)
		os.Exit(1)
	}

	fmt.Printf("OK: admin password for '%s' has been reset.\n", username)
	fmt.Println("If the service is running, no restart is needed — the change applies immediately.")
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "reset-admin-password":
			cliResetAdminPassword()
			return
		case "version":
			fmt.Println("sub-aggregator (build from source)")
			return
		}
	}

	initDB()
	initMySQLDB()

	// 🔐 Anti-Sharing Firewall background collector
	StartFirewallGC()
	log.Printf("🛡️ Firewall Anti-Sharing GC started.")

	PANEL_TYPE = detectPanelType()
	logIPSourceMode()

	if strings.EqualFold(PANEL_TYPE, "pasarguard") {
		log.Printf("🧩 حالت پنل: PasarGuard (Port=%s Path=%s Scheme=%s)", PASARGUARD_PORT, normalizeURIPath(PASARGUARD_SUB_PATH), PASARGUARD_SCHEME)

		// 📌 پچ جدید: راه‌اندازی Garbage Collector برای پاکسازی خودکار رم
		go startUserInfoCacheGC()
		log.Printf("🧹 پردازشگر پاکسازی حافظه موقت (Garbage Collector) با موفقیت فعال شد.")

	} else {
		log.Printf("🧩 حالت پنل: x-ui")
		initXUIDB()
	}

	fetchIntervalMin := 30
	if v := os.Getenv("SUB_AGG_FETCH_INTERVAL_MINUTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			fetchIntervalMin = n
		}
	}
	log.Printf("⏱️  فاصله‌ی به‌روزرسانی خودکار کش کانفیگ‌ها: هر %d دقیقه", fetchIntervalMin)
	log.Printf("⏳ فاصله‌ی بین درخواست‌های واکشی لینک‌ها (SUB_AGG_FETCH_DELAY_MS): %d میلی‌ثانیه", fetchDelayDuration().Milliseconds())
	go func() {
		for {
			fetchAndCache()
			syncBotInbound()
			time.Sleep(time.Duration(fetchIntervalMin) * time.Minute)
		}
	}()

	if !strings.EqualFold(PANEL_TYPE, "pasarguard") {
		loadXUIRuntimeConfig()
		go func() {
			for {
				time.Sleep(2 * time.Minute)
				loadXUIRuntimeConfig()
			}
		}()
	}

	http.HandleFunc("/", masterHandler)

	socketPath := envOrDefault("SUB_AGG_SOCKET_PATH", "/run/sub_aggregator/aggregator.sock")
	if err := os.MkdirAll(filepath.Dir(socketPath), 0755); err != nil {
		log.Fatalf("ساخت پوشه‌ی سوکت (%s) ناموفق بود: %v", filepath.Dir(socketPath), err)
	}
	_ = os.Remove(socketPath)

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatalf("گوش دادن روی Unix Socket (%s) ناموفق بود: %v", socketPath, err)
	}

	if grp, err := user.LookupGroup("www-data"); err == nil {
		if gid, err2 := strconv.Atoi(grp.Gid); err2 == nil {
			if err3 := os.Chown(socketPath, -1, gid); err3 == nil {
				os.Chmod(socketPath, 0660)
			} else {
				log.Printf("⚠️  تغییر مالکیت گروه سوکت ناموفق بود، fallback به 0666: %v", err3)
				os.Chmod(socketPath, 0666)
			}
		} else {
			os.Chmod(socketPath, 0666)
		}
	} else {
		log.Printf("⚠️  گروه www-data پیدا نشد؛ مجوز سوکت روی 0666 باقی می‌ماند")
		os.Chmod(socketPath, 0666)
	}

	log.Printf("🚀 Go Sub-Aggregator از طریق Unix Socket در حال اجراست: %s", socketPath)
	log.Printf("   (بدون استفاده از پورت TCP — هرگز با اینباندهای x-ui یا هر سرویس دیگری تداخل پیدا نمی‌کند)")
	log.Fatal(http.Serve(listener, nil))
}
