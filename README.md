# Tunnelify Less — Serverless VPN Panel (Cloudflare Workers + D1) 🛡

[English](#english) | [فارسی](#persian)

> The Python panel ([morinohikarii/tunnelify-panel](https://github.com/morinohikarii/tunnelify-panel)) manages VLESS users on your own 3x-ui servers.
> This repo is the **serverless** variant — it runs **without any server** — on Cloudflare Workers + D1 —
> for people who have no VPS at all. Same brand, same design, MIT licensed.

---

<a id="english"></a>
## English

A free, open-source VPN panel that runs entirely on Cloudflare's free tier:
**Workers + D1, no server, no dependencies, no build step.**

### How it differs from the Python panel

| | Python panel | Serverless (this repo) |
|---|---|---|
| Runs on | Your server (3x-ui) | Cloudflare Workers |
| Protocols | VLESS + Reality (TCP) | VLESS / Trojan / Shadowsocks over WS + TLS |
| Storage | JSON files | D1 (SQLite) |
| Users | Reads/writes 3x-ui inbounds | Own user table in D1 |
| Limits | None (your server) | Workers free tier: 100k req/day, D1 5M reads / 100k writes per day |
| Needs | A server with 3x-ui | Only a (free) Cloudflare account |

### Features

- **Admin auth:** first run forces creating an admin password (SHA-256 salted,
  WebCrypto). Login issues an HttpOnly cookie session; the password can be
  changed from Settings (old sessions are invalidated).
- **Users (D1):** create / list / toggle / extend / reset / delete.
  Fields: email, protocol (vless/trojan/ss), GB limit (0 = unlimited),
  days, expiry, sub token. Same validation as the Python panel
  (email 3–64 chars, GB 0–10000, days 1–3650).
- **Config links:** exact VLESS / Trojan / Shadowsocks URIs (WS + TLS on
  port 443), with QR codes (server-side SVG, Nayuki generator, MIT).
  A custom domain and a clean Cloudflare IP can be set in Settings —
  the clean IP becomes the link address while SNI stays your domain.
- **Direct mode (v0.4.0, on by default):** the Worker itself is the
  VLESS endpoint — no server of your own is needed. The client connects
  to this panel host; the Worker checks the UUID against D1, dials the
  requested address with Cloudflare TCP sockets and pipes the traffic,
  counting bytes toward the user's cap. TCP only (no UDP/MUX); the
  internet sees a Cloudflare edge IP. If you also enable the tunnel
  with an upstream VLESS+WebSocket origin, the tunnel takes priority.
- **Subscription:** `GET /sub/{token}` returns a base64 list of the user's
  configs; `?format=clash` returns Clash YAML, `?format=singbox` returns
  Sing-box JSON. Includes the `Subscription-Userinfo` header
  (upload/download/total/expiry).
- **Quota sentinel:** the dashboard tracks this Worker's own request count
  and D1 reads/writes against the free-tier limits (100k req/day,
  5M reads/day, 100k writes/day) with progress bars and warnings above 80%.
- **Daily cron:** disables users past their expiry date and rolls the
  daily counters to a fresh row.
- **Clean-IP scanner (in-browser):** measures latency to Cloudflare-fronted
  hostnames from your browser and lists recommended Cloudflare Anycast IPs
  with copy buttons.
- **UI:** Persian RTL by default, English toggle, dark navy glass cards,
  teal → violet gradient — the same design as the Python panel.
  No external fonts, no CDN.

### Deploy (with your own Cloudflare account — no middleman)

You need a free Cloudflare account and Node.js. Your API token never
leaves your machine; nothing here asks a third-party bot to deploy for you.

```bash
npx wrangler login
npx wrangler d1 create tunnelify-less-db
# paste the returned database_id into wrangler.toml
npx wrangler d1 execute tunnelify-less-db --file=schema.sql
npx wrangler deploy
```

Open the printed `https://tunnelify-less.<you>.workers.dev` URL and create
your admin password on the setup page. Done.

**Dashboard method (no CLI):** create a Worker in the Cloudflare dashboard,
paste `worker.js` (+ `qrcodegen.js` and `ui.js` as modules), create a D1
database, bind it as `DB`, paste `schema.sql` into the D1 console, and
deploy. The cron trigger (`0 0 * * *`) can be added in the Worker settings.

**Deploy button** (for this public repo):

```md
[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/morinohikarii/tunnelify-less)
```

### Tests

```bash
node test_worker.mjs   # 18 tests, stdlib only, fake in-memory D1
node --check worker.js
```

Tests cover: exact VLESS/Trojan/SS URIs, clean-IP behaviour, Clash YAML +
Sing-box JSON contents, quota math, validation rejections, and a full
end-to-end run of the Worker's fetch handler against stubbed D1
(setup → login → create → subscription → toggle → extend → reset →
delete), plus QR output and the scheduled expiry job.

### Honest limits

- **No raw TCP / VLESS-Reality:** Workers cannot do raw TCP proxying, so
  configs are WebSocket + TLS on port 443 (the standard Cloudflare way),
  not Reality. If you need Reality, use the Python panel on a VPS.
- **Free-tier ceilings:** 100,000 requests/day, D1 5M reads / 100k writes
  per day. The dashboard warns above 80%, but these are the Worker's own
  counters — Cloudflare's dashboard is authoritative.
- **No login rate limiting:** Workers are stateless across isolates, so
  brute-force protection is not built in. Use a strong admin password and,
  if you want, add a Cloudflare WAF rate-limit rule in front of the Worker.
- **Scanner honesty:** a browser cannot `fetch()` a raw Cloudflare IP over
  HTTPS (the TLS certificate does not match the IP), so the scanner measures
  latency to Cloudflare-fronted hostnames and lists known Anycast IPs for
  manual use. The numbers are approximate, not a speed test.
- **One admin session:** logging in elsewhere invalidates the old session.
- **D1 is eventually consistent in some edge cases:** counters are
  best-effort bookkeeping, not billing data.

### Improvements over ZEUS (the panel that inspired this)

- **MIT licensed** — commercial use allowed, derivatives allowed.
- **Persian-first** UI (ZEUS is English-first).
- **No third-party bot in the deploy path** — you deploy with your own
  Cloudflare token; nobody else ever sees it.
- **D1 usage guards** with visible warnings before you hit a limit.
- **Changeable admin password** from Settings.
- **Documented limits** instead of hidden ceilings.

### Donate

If this panel helped you, you can support the author:

- **TRON (TRX / USDT-TRC20):** `TFpP1DWfTKLVjNRLkz8hQGaNUp7XRPuk9g`
- **TON:** `UQAvj384oQ59SNXKJcS204zKLzqle-n4W5sWbmZ7Ujsm1XC1`

### Layout

```
worker.js         # Worker: routing, auth, D1, links, subs, QR, cron
ui.js             # inline panel UI (Persian RTL + EN toggle)
qrcodegen.js      # Nayuki QR generator (MIT, vendored, ESM export appended)
schema.sql        # D1 tables: users, daily_stats, settings
wrangler.toml     # Workers + D1 binding + daily cron
test_worker.mjs   # 18 tests (fake in-memory D1, no network)
package.json      # {"type": "module"} so Node treats .js as ESM
```

### Requirements

Node.js 18+ for tests. For deploy: a free Cloudflare account + wrangler.

---

<a id="persian"></a>
## فارسی

یه پنل VPN رایگان و متن‌باز که کاملاً روی پلن رایگان Cloudflare اجرا می‌شه:
**Workers + D1، بدون سرور، بدون وابستگی، بدون بیلد.**

### فرقش با پنل پایتون چیه؟

| | پنل پایتون | سرورلس (این ریپو) |
|---|---|---|
| اجرا روی | سرور خودت (3x-ui) | Cloudflare Workers |
| پروتکل‌ها | VLESS + Reality (TCP) | VLESS / Trojan / Shadowsocks روی WS + TLS |
| ذخیره‌سازی | فایل JSON | دیتابیس D1 |
| کاربرها | می‌خونه/می‌نویسه روی اینباند 3x-ui | جدول خودش تو D1 |
| محدودیت | نداره (سرور خودته) | پلن رایگان: ۱۰۰ هزار درخواست در روز، D1 ‏۵ میلیون خواندن / ۱۰۰ هزار نوشتن در روز |
| نیاز داره | سرور با 3x-ui | فقط یه حساب رایگان Cloudflare |

### قابلیت‌ها

- **ورود ادمین:** اولین بار مجبورید یه پسورد ادمین بسازید (هش SHA-256 با salt).
  ورود سشن با کوکی HttpOnly می‌ده؛ پسورد از تنظیمات قابل تغییره
  (سشن‌های قبلی باطل می‌شن).
- **کاربرها (D1):** ساخت / لیست / فعال‌غیرفعال / تمدید / ریست / حذف.
  فیلدها: ایمیل، پروتکل (vless/trojan/ss)، سقف GB (صفر = نامحدود)، روز،
  انقضا، توکن ساب. اعتبارسنجی دقیقاً مثل پنل پایتون
  (ایمیل ۳ تا ۶۴ کاراکتر، GB ‏۰ تا ۱۰۰۰۰، روز ۱ تا ۳۶۵۰).
- **لینک کانفیگ:** لینک‌های دقیق VLESS / Trojan / Shadowsocks (روی WS + TLS
  پورت 443)، با QR کد (SVG سمت سرور). دامنه‌ی سفارشی و آی‌پی تمیز
  از تنظیمات قابل تنظیمه — آی‌پی تمیز آدرس لینک می‌شه و SNI همان دامنه
  می‌مونه.
- **سابسکرایپشن:** `GET /sub/{token}` لیست base64 کانفیگ‌های کاربر رو می‌ده؛
  `?format=clash` یامل Clash و `?format=singbox` جیسون Sing-box می‌ده.
  هدر `Subscription-Userinfo` هم داره (آپلود/دانلود/سقف/انقضا).
- **نگهبان سهمیه:** داشبورد تعداد درخواست‌ها و خواندن/نوشتن D1 رو با سقف‌های
  پلن رایگان مقایسه می‌کنه (۱۰۰ هزار درخواست در روز، ۵ میلیون خواندن،
  ۱۰۰ هزار نوشتن) با نوار پیشرفت و هشدار بالای ۸۰٪.
- **کرون روزانه:** کاربرهای منقضی رو غیرفعال می‌کنه و شمارنده‌های روزانه رو
  تازه می‌کنه.
- **اسکنر آی‌پی تمیز (داخل مرورگر):** سرعت رسیدن به هاست‌های جلوی Cloudflare
  رو از مرورگر شما اندازه می‌گیره و آی‌پی‌های Anycast پیشنهادی رو با دکمه‌ی
  کپی نشون می‌ده.
- **رابط کاربری:** پیش‌فرض فارسی راست‌چین، با دکمه‌ی انگلیسی، تم تیره‌ی
  شیشه‌ای، گرادیان فیروزه‌ای به بنفش — همون طراحی پنل پایتون.
  بدون فونت خارجی، بدون CDN.

### نصب (با حساب Cloudflare خودت — بدون واسطه)

به یه حساب رایگان Cloudflare و Node.js نیاز داری. توکن API هیچ‌وقت از
کامپیوترت بیرون نمی‌ره؛ هیچ ربات شخص ثالثی اینجا نصب رو برات انجام نمی‌ده.

```bash
npx wrangler login
npx wrangler d1 create tunnelify-less-db
# آیدی دیتابیس رو تو wrangler.toml بذار
npx wrangler d1 execute tunnelify-less-db --file=schema.sql
npx wrangler deploy
```

آدرس `https://tunnelify-less.<you>.workers.dev` رو باز کن و تو صفحه‌ی
راه‌اندازی پسورد ادمین رو بساز. تمام.

**روش داشبورد (بدون CLI):** تو داشبورد Cloudflare یه Worker بساز،
`worker.js` (به‌همراه `qrcodegen.js` و `ui.js` به‌عنوان ماژول) رو پیست کن،
یه دیتابیس D1 بساز و با نام `DB` وصلش کن، `schema.sql` رو تو کنسول D1
اجرا کن و دیپلوی کن. کرون (`0 0 * * *`) رو می‌تونی تو تنظیمات Worker
اضافه کنی.

### تست‌ها

```bash
node test_worker.mjs   # ۱۸ تست، فقط stdlib، با D1 تقلبی تو حافظه
node --check worker.js
```

تست‌ها شامل: لینک‌های دقیق VLESS/Trojan/SS، رفتار آی‌پی تمیز، محتوای
Clash YAML و Sing-box JSON، محاسبات سهمیه، رد ورودی‌های بد، و یه تست
سرتاسری کامل از fetch هندلر Worker با D1 تقلبی
(راه‌اندازی → ورود → ساخت کاربر → سابسکرایپشن → تغییر وضعیت → تمدید →
ریست → حذف)، به‌علاوه خروجی QR و کرون انقضا.

### محدودیت‌های صادقانه

- **TCP خام / VLESS-Reality نداره:** ورکرها نمی‌تونن TCP خام پروکسی کنن،
  پس کانفیگ‌ها WebSocket + TLS روی پورت 443 هستن (روش استاندارد Cloudflare)،
  نه Reality. اگه Reality می‌خوای، از پنل پایتون روی VPS استفاده کن.
- **حالت مستقیم (جدید در 0.4.0، پیش‌فرض روشن):** خودِ ورکر سرور VLESS است
  و هیچ VPSای لازم نیست — ولی فقط TCP کار می‌کنه (UDP نه) و آی‌پی‌ای که
  سایت‌ها می‌بینن آی‌پی کلادفلره. اگه تانل رو هم روشن کنی و سرور اصلی بدی،
  تانل اولویت داره.
- **سقف‌های پلن رایگان:** ۱۰۰ هزار درخواست در روز، D1 ‏۵ میلیون خواندن /
  ۱۰۰ هزار نوشتن در روز. داشبورد بالای ۸۰٪ هشدار می‌ده، ولی این شمارنده‌ها
  حساب خود ورکره — داشبورد Cloudflare مرجع نهاییه.
- **محدودیت تلاش ورود نداره:** ورکرها بین ایزوله‌ها state ندارن، پس محافظت
  brute-force توش نیست. پسورد ادمین قوی بذار و اگه خواستی یه رول
  rate-limit تو WAF رایگان Cloudflare جلوی ورکر بذار.
- **صداقت اسکنر:** مرورگر نمی‌تونه مستقیم با HTTPS به یه آی‌پی خام وصل بشه
  (گواهی TLS با آی‌پی جور نیست)، پس اسکنر سرعت رسیدن به هاست‌های جلوی
  Cloudflare رو اندازه می‌گیره و آی‌پی‌های Anycast معروف رو برای استفاده‌ی
  دستی لیست می‌کنه. عددها تقریبی‌ان، نه تست سرعت.
- **یه سشن ادمین:** ورود از جای دیگه سشن قبلی رو باطل می‌کنه.
- **D1 تو بعضی حالت‌ها eventual consistency داره:** شمارنده‌ها حساب
  تقریبی‌ان، نه داده‌ی صورتحساب.

### بهتر از ZEUS (پنلی که ایده از اون اومد)

- **لایسنس MIT** — استفاده‌ی تجاری و مشتق مجازه.
- **اول فارسی** (ZEUS اول انگلیسیه).
- **بدون ربات شخص ثالث تو مسیر نصب** — با توکن Cloudflare خودت نصب می‌کنی؛
  هیچ‌کس دیگه‌ای نمی‌بیندش.
- **نگهبان مصرف D1** با هشدار قابل‌مشاهده قبل از رسیدن به سقف.
- **پسورد ادمین قابل تغییر** از تنظیمات.
- **محدودیت‌های مستند** به‌جای سقف‌های پنهان.

### دونیت

اگه این پنل بهت کمک کرد، می‌تونی از سازنده‌اش حمایت کنی:

- **ترون (TRX / USDT-TRC20):** `TFpP1DWfTKLVjNRLkz8hQGaNUp7XRPuk9g`
- **تون (TON):** `UQAvj384oQ59SNXKJcS204zKLzqle-n4W5sWbmZ7Ujsm1XC1`

### ساختار

```
worker.js         # ورکر: روتینگ، احراز هویت، D1، لینک‌ها، ساب، QR، کرون
ui.js             # رابط کاربری پنل (فارسی RTL + دکمه‌ی انگلیسی)
qrcodegen.js      # ژنراتور QR آقای Nayuki (MIT، vendored، با export اضافه‌شده)
schema.sql        # جدول‌های D1: users، daily_stats، settings
wrangler.toml     # ورکر + اتصال D1 + کرون روزانه
test_worker.mjs   # ۱۸ تست (D1 تقلبی تو حافظه، بدون شبکه)
package.json      # {"type": "module"} تا Node فایل‌های js رو ESM ببینه
```

### نیازمندی‌ها

برای تست: Node.js ‏۱۸ به بالا. برای نصب: حساب رایگان Cloudflare + ‏wrangler.
